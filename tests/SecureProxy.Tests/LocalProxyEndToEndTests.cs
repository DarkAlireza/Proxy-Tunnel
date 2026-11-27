using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SecureProxy.Core.Interception;
using SecureProxy.Core.Models;
using Xunit;

namespace SecureProxy.Tests;

public class LocalProxyEndToEndTests
{
    [Fact]
    public async Task LocalProxyServer_TunnelsHttpConnectAndSocks5ThroughUpstream_AndEnforcesFailClosed()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        // 1. Mock echo target server
        var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

        var echoLoop = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                var c = await echoListener.AcceptTcpClientAsync(cts.Token);
                _ = Task.Run(async () =>
                {
                    using (c)
                    using (var s = c.GetStream())
                    {
                        await s.CopyToAsync(s, cts.Token);
                    }
                }, cts.Token);
            }
        }, cts.Token);

        // 2. Mock upstream SOCKS5 proxy server that relays to echoListener
        var upstreamListener = new TcpListener(IPAddress.Loopback, 0);
        upstreamListener.Start();
        int upstreamPort = ((IPEndPoint)upstreamListener.LocalEndpoint).Port;

        var upstreamLoop = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                var client = await upstreamListener.AcceptTcpClientAsync(cts.Token);
                _ = Task.Run(async () =>
                {
                    using (client)
                    using (var cs = client.GetStream())
                    {
                        var hdr = new byte[2];
                        await cs.ReadExactlyAsync(hdr, cts.Token);
                        var methods = new byte[hdr[1]];
                        await cs.ReadExactlyAsync(methods, cts.Token);
                        await cs.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

                        var req = new byte[4];
                        await cs.ReadExactlyAsync(req, cts.Token);
                        int port;
                        if (req[3] == 0x01)
                        {
                            var ip = new byte[6];
                            await cs.ReadExactlyAsync(ip, cts.Token);
                            port = BinaryPrimitives.ReadUInt16BigEndian(ip.AsSpan(4, 2));
                        }
                        else if (req[3] == 0x03)
                        {
                            var len = new byte[1];
                            await cs.ReadExactlyAsync(len, cts.Token);
                            var dom = new byte[len[0] + 2];
                            await cs.ReadExactlyAsync(dom, cts.Token);
                            port = BinaryPrimitives.ReadUInt16BigEndian(dom.AsSpan(len[0], 2));
                        }
                        else
                        {
                            return;
                        }

                        using var target = new TcpClient();
                        await target.ConnectAsync(IPAddress.Loopback, port, cts.Token);
                        await cs.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);

                        using var ts = target.GetStream();
                        var t1 = cs.CopyToAsync(ts, cts.Token);
                        var t2 = ts.CopyToAsync(cs, cts.Token);
                        await Task.WhenAny(t1, t2);
                    }
                }, cts.Token);
            }
        }, cts.Token);

        try
        {
            var tracker = new ProcessTracker { AllowSelfForTesting = true };
            tracker.UpdateRules(
            [
                new TargetRule
                {
                    Type = TargetRuleType.RunningProcess,
                    DisplayName = "TestRunner",
                    ProcessId = Environment.ProcessId,
                    Enabled = true
                }
            ]);

            using var localProxy = new LocalProxyServer(tracker);
            var settings = new AppSettings { FailClosedKillSwitch = true, ConnectTimeoutMs = 3000 };
            var profile = new ProxyProfile { Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = upstreamPort };
            localProxy.UpdateUpstream(profile, null, settings);
            int localPort = localProxy.Start(0);

            // A) Local HTTP CONNECT -> upstream SOCKS5 -> Echo target
            using (var httpClient = new TcpClient())
            {
                await httpClient.ConnectAsync(IPAddress.Loopback, localPort, cts.Token);
                using var hs = httpClient.GetStream();
                var connectReq = Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\n\r\n");
                await hs.WriteAsync(connectReq, cts.Token);

                var respBuf = new byte[512];
                int r = await hs.ReadAsync(respBuf, cts.Token);
                var respStr = Encoding.ASCII.GetString(respBuf, 0, r);
                Assert.Contains("200 Connection Established", respStr);

                var msg = "HTTP-CONNECT-TUNNEL-OK"u8.ToArray();
                await hs.WriteAsync(msg, cts.Token);
                var echo = new byte[msg.Length];
                await hs.ReadExactlyAsync(echo, cts.Token);
                Assert.Equal(msg, echo);
            }

            // B) Local SOCKS5 -> upstream SOCKS5 -> Echo target
            using (var socksClient = new TcpClient())
            {
                await socksClient.ConnectAsync(IPAddress.Loopback, localPort, cts.Token);
                using var ss = socksClient.GetStream();
                await ss.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, cts.Token);
                var method = new byte[2];
                await ss.ReadExactlyAsync(method, cts.Token);
                Assert.Equal(new byte[] { 0x05, 0x00 }, method);

                var req = new byte[10];
                req[0] = 0x05; req[1] = 0x01; req[3] = 0x01;
                req[4] = 127; req[7] = 1;
                BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(8, 2), (ushort)echoPort);
                await ss.WriteAsync(req, cts.Token);

                var reply = new byte[10];
                await ss.ReadExactlyAsync(reply, cts.Token);
                Assert.Equal(0x00, reply[1]);

                var msg = "SOCKS5-TUNNEL-OK"u8.ToArray();
                await ss.WriteAsync(msg, cts.Token);
                var echo = new byte[msg.Length];
                await ss.ReadExactlyAsync(echo, cts.Token);
                Assert.Equal(msg, echo);
            }

            // C) Fail-closed when upstream proxy is stopped
            upstreamListener.Stop();
            using (var failClient = new TcpClient())
            {
                await failClient.ConnectAsync(IPAddress.Loopback, localPort, cts.Token);
                using var fs = failClient.GetStream();
                var connectReq = Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\n\r\n");
                await fs.WriteAsync(connectReq, cts.Token);

                var respBuf = new byte[512];
                int r = await fs.ReadAsync(respBuf, cts.Token);
                var respStr = Encoding.ASCII.GetString(respBuf, 0, r);
                Assert.Contains("502 Bad Gateway", respStr);
            }
            Assert.True(localProxy.BlockedLeaks >= 1);

            // D) Strict Allowlist blocks non-targeted process
            tracker.UpdateRules([]); // remove test runner
            settings.StrictAllowlistMode = true;
            localProxy.UpdateUpstream(profile, null, settings);
            using (var blockedClient = new TcpClient())
            {
                await blockedClient.ConnectAsync(IPAddress.Loopback, localPort, cts.Token);
                using var bs = blockedClient.GetStream();
                var connectReq = Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\n\r\n");
                await bs.WriteAsync(connectReq, cts.Token);

                var respBuf = new byte[512];
                int r = await bs.ReadAsync(respBuf, cts.Token);
                var respStr = Encoding.ASCII.GetString(respBuf, 0, r);
                Assert.Contains("403 Forbidden", respStr);
            }
        }
        finally
        {
            echoListener.Stop();
            upstreamListener.Stop();
        }
    }
}
