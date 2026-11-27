using System.Net;
using System.Net.Sockets;
using System.Text;
using SecureProxy.Core.Interception;
using SecureProxy.Core.Models;
using SecureProxy.Core.Services;
using Xunit;

namespace SecureProxy.Tests;

public class LocalProxyDetectorTests
{
    [Fact]
    public async Task ScanAsync_DetectsRunningSocks5AndHttpProxies()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var socksListener = new TcpListener(IPAddress.Loopback, 0);
        socksListener.Start();
        int socksPort = ((IPEndPoint)socksListener.LocalEndpoint).Port;

        var httpListener = new TcpListener(IPAddress.Loopback, 0);
        httpListener.Start();
        int httpPort = ((IPEndPoint)httpListener.LocalEndpoint).Port;

        var socksTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                var c = await socksListener.AcceptTcpClientAsync(cts.Token);
                _ = Task.Run(async () =>
                {
                    using (c)
                    using (var s = c.GetStream())
                    {
                        var buf = new byte[16];
                        int n = await s.ReadAsync(buf, cts.Token);
                        if (n >= 3 && buf[0] == 0x05)
                        {
                            await s.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);
                        }
                    }
                }, cts.Token);
            }
        }, cts.Token);

        var httpTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                var c = await httpListener.AcceptTcpClientAsync(cts.Token);
                _ = Task.Run(async () =>
                {
                    using (c)
                    using (var s = c.GetStream())
                    {
                        var buf = new byte[512];
                        int n = await s.ReadAsync(buf, cts.Token);
                        if (n > 0)
                        {
                            var resp = Encoding.ASCII.GetBytes("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Proxy\"\r\nConnection: close\r\n\r\n");
                            await s.WriteAsync(resp, cts.Token);
                        }
                    }
                }, cts.Token);
            }
        }, cts.Token);

        try
        {
            var tracker = new ProcessTracker();
            var detector = new LocalProxyDetector();
            var detected = await detector.ScanAsync(tracker, excludePort: null, includeSelfForTesting: true, cts.Token);

            var socksMatch = detected.FirstOrDefault(d => d.Port == socksPort);
            Assert.NotNull(socksMatch);
            Assert.Equal(ProxyProtocol.Socks5, socksMatch!.Protocol);
            Assert.False(socksMatch.RequiresAuth);
            Assert.Equal(Environment.ProcessId, socksMatch.ProcessId);

            var httpMatch = detected.FirstOrDefault(d => d.Port == httpPort);
            Assert.NotNull(httpMatch);
            Assert.Equal(ProxyProtocol.Http, httpMatch!.Protocol);
            Assert.True(httpMatch.RequiresAuth);
            Assert.Equal(Environment.ProcessId, httpMatch.ProcessId);

            // Excluded port is omitted
            var filtered = await detector.ScanAsync(tracker, excludePort: socksPort, includeSelfForTesting: true, cts.Token);
            Assert.DoesNotContain(filtered, d => d.Port == socksPort);
            Assert.Contains(filtered, d => d.Port == httpPort);
        }
        finally
        {
            socksListener.Stop();
            httpListener.Stop();
        }
    }
}
