using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SecureProxy.Core.Models;
using SecureProxy.Core.Protocols;
using Xunit;

namespace SecureProxy.Tests;

public class Socks5ProxyClientTests
{
    [Fact]
    public async Task ConnectAsync_NoAuth_DomainTarget_TunnelsEchoData()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            using var stream = client.GetStream();

            var greeting = new byte[3];
            await stream.ReadExactlyAsync(greeting, cts.Token);
            Assert.Equal(new byte[] { 0x05, 0x01, 0x00 }, greeting);

            await stream.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

            var reqHdr = new byte[5];
            await stream.ReadExactlyAsync(reqHdr, cts.Token);
            Assert.Equal(0x05, reqHdr[0]);
            Assert.Equal(0x01, reqHdr[1]);
            Assert.Equal(0x03, reqHdr[3]); // Domain ATYP

            int domLen = reqHdr[4];
            var domAndPort = new byte[domLen + 2];
            await stream.ReadExactlyAsync(domAndPort, cts.Token);
            Assert.Equal("example.com", Encoding.ASCII.GetString(domAndPort, 0, domLen));
            Assert.Equal(443, BinaryPrimitives.ReadUInt16BigEndian(domAndPort.AsSpan(domLen, 2)));

            await stream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80 }, cts.Token);

            var buf = new byte[5];
            await stream.ReadExactlyAsync(buf, cts.Token);
            await stream.WriteAsync(buf, cts.Token);
        }, cts.Token);

        try
        {
            var client = new Socks5ProxyClient();
            var profile = new ProxyProfile { Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = port };
            await using var stream = await client.ConnectAsync(profile, null, "example.com", 443, isDomainName: true, 5000, cts.Token);

            var payload = "HELLO"u8.ToArray();
            await stream.WriteAsync(payload, cts.Token);
            var reply = new byte[5];
            await stream.ReadExactlyAsync(reply, cts.Token);
            Assert.Equal(payload, reply);
            await serverTask;
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task ConnectAsync_UserPassAuth_ValidatesCredentials_AndRejectsInvalid()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        async Task RunServerAsync(bool acceptCreds)
        {
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            using var stream = client.GetStream();

            var hdr = new byte[2];
            await stream.ReadExactlyAsync(hdr, cts.Token);
            var methods = new byte[hdr[1]];
            await stream.ReadExactlyAsync(methods, cts.Token);
            Assert.Contains((byte)0x02, methods);
            await stream.WriteAsync(new byte[] { 0x05, 0x02 }, cts.Token);

            var authHdr = new byte[2];
            await stream.ReadExactlyAsync(authHdr, cts.Token);
            var user = new byte[authHdr[1]];
            await stream.ReadExactlyAsync(user, cts.Token);
            var passLen = new byte[1];
            await stream.ReadExactlyAsync(passLen, cts.Token);
            var pass = new byte[passLen[0]];
            await stream.ReadExactlyAsync(pass, cts.Token);

            Assert.Equal("alice", Encoding.UTF8.GetString(user));
            Assert.Equal("secret", Encoding.UTF8.GetString(pass));

            await stream.WriteAsync(new byte[] { 0x01, acceptCreds ? (byte)0x00 : (byte)0x01 }, cts.Token);
            if (!acceptCreds) return;

            var req = new byte[10]; // IPv4 connect
            await stream.ReadExactlyAsync(req, cts.Token);
            await stream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0, 53 }, cts.Token);
        }

        try
        {
            var client = new Socks5ProxyClient();
            var profile = new ProxyProfile
            {
                Protocol = ProxyProtocol.Socks5,
                Host = "127.0.0.1",
                Port = port,
                Username = "alice"
            };

            var t1 = RunServerAsync(acceptCreds: true);
            await using (var s = await client.ConnectAsync(profile, "secret", "1.1.1.1", 53, isDomainName: false, 5000, cts.Token))
            {
                Assert.True(s.CanRead);
            }
            await t1;

            var t2 = RunServerAsync(acceptCreds: false);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                client.ConnectAsync(profile, "secret", "1.1.1.1", 53, isDomainName: false, 5000, cts.Token));
            await t2;
        }
        finally
        {
            listener.Stop();
        }
    }
}
