using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SecureProxy.Core.Models;
using SecureProxy.Core.Services;
using Xunit;

namespace SecureProxy.Tests;

public class NetworkDiagnosticsTests
{
    [Fact]
    public async Task DetectIpsAndPingComparison_ReturnDirectAndProxiedResults()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        // 1. Mock Direct IP HTTP server
        var directIpListener = new TcpListener(IPAddress.Loopback, 0);
        directIpListener.Start();
        int directIpPort = ((IPEndPoint)directIpListener.LocalEndpoint).Port;

        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                var c = await directIpListener.AcceptTcpClientAsync(cts.Token);
                _ = Task.Run(async () =>
                {
                    using (c)
                    using (var s = c.GetStream())
                    {
                        var buf = new byte[1024];
                        int n = await s.ReadAsync(buf, cts.Token);
                        if (n > 0)
                        {
                            var body = "203.0.113.42";
                            var resp = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}");
                            await s.WriteAsync(resp, cts.Token);
                        }
                    }
                }, cts.Token);
            }
        }, cts.Token);

        // 2. Mock Proxied IP HTTP server (reached through SOCKS5)
        var proxiedTargetListener = new TcpListener(IPAddress.Loopback, 0);
        proxiedTargetListener.Start();
        int proxiedTargetPort = ((IPEndPoint)proxiedTargetListener.LocalEndpoint).Port;

        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                var c = await proxiedTargetListener.AcceptTcpClientAsync(cts.Token);
                _ = Task.Run(async () =>
                {
                    using (c)
                    using (var s = c.GetStream())
                    {
                        var buf = new byte[1024];
                        int n = await s.ReadAsync(buf, cts.Token);
                        if (n > 0)
                        {
                            var body = "198.51.100.77";
                            var resp = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}");
                            await s.WriteAsync(resp, cts.Token);
                        }
                    }
                }, cts.Token);
            }
        }, cts.Token);

        // 3. Mock SOCKS5 server forwarding to requested target port
        var socksListener = new TcpListener(IPAddress.Loopback, 0);
        socksListener.Start();
        int socksPort = ((IPEndPoint)socksListener.LocalEndpoint).Port;

        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                var c = await socksListener.AcceptTcpClientAsync(cts.Token);
                _ = Task.Run(async () =>
                {
                    using (c)
                    using (var cs = c.GetStream())
                    {
                        var hdr = new byte[2];
                        await cs.ReadExactlyAsync(hdr, cts.Token);
                        var methods = new byte[hdr[1]];
                        await cs.ReadExactlyAsync(methods, cts.Token);
                        await cs.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

                        var req = new byte[4];
                        await cs.ReadExactlyAsync(req, cts.Token);
                        int targetPort;
                        if (req[3] == 0x01)
                        {
                            var ipPort = new byte[6];
                            await cs.ReadExactlyAsync(ipPort, cts.Token);
                            targetPort = BinaryPrimitives.ReadUInt16BigEndian(ipPort.AsSpan(4, 2));
                        }
                        else
                        {
                            var len = new byte[1];
                            await cs.ReadExactlyAsync(len, cts.Token);
                            var dom = new byte[len[0] + 2];
                            await cs.ReadExactlyAsync(dom, cts.Token);
                            targetPort = BinaryPrimitives.ReadUInt16BigEndian(dom.AsSpan(len[0], 2));
                        }

                        using var target = new TcpClient();
                        await target.ConnectAsync(IPAddress.Loopback, targetPort, cts.Token);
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
            var diagnostics = new NetworkDiagnosticsService();
            var profile = new ProxyProfile { Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = socksPort };

            var ipResult = await diagnostics.DetectIpsAsync(
                profile,
                null,
                timeoutMs: 5000,
                directEndpoints: [$"http://127.0.0.1:{directIpPort}/"],
                proxiedEndpoints: [$"http://127.0.0.1:{proxiedTargetPort}/"],
                cts.Token);

            Assert.Equal("203.0.113.42", ipResult.DirectIp);
            Assert.Equal("198.51.100.77", ipResult.ProxiedIp);
            Assert.True(ipResult.IsMasked);

            var pingResult = await diagnostics.RunPingComparisonAsync(
                "127.0.0.1",
                proxiedTargetPort,
                profile,
                null,
                sampleCount: 3,
                timeoutMs: 5000,
                cts.Token);

            Assert.True(pingResult.Direct.Success);
            Assert.True(pingResult.Proxied.Success);
            Assert.Equal(3, pingResult.Direct.SamplesSucceeded);
            Assert.Equal(3, pingResult.Proxied.SamplesSucceeded);
            Assert.True(pingResult.Direct.AvgMs >= 0);
            Assert.True(pingResult.Proxied.AvgMs >= 0);
            Assert.NotNull(pingResult.OverheadMs);
        }
        finally
        {
            directIpListener.Stop();
            proxiedTargetListener.Stop();
            socksListener.Stop();
        }
    }
}
