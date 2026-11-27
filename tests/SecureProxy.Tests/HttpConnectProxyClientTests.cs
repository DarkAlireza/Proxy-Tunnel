using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SecureProxy.Core.Models;
using SecureProxy.Core.Protocols;
using Xunit;

namespace SecureProxy.Tests;

public class HttpConnectProxyClientTests
{
    [Fact]
    public async Task ConnectAsync_Http_WithBasicAuth_AndPipelinedBytes_Works()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            using var stream = client.GetStream();

            var buf = new byte[4096];
            int n = await stream.ReadAsync(buf, cts.Token);
            var req = Encoding.ASCII.GetString(buf, 0, n);
            Assert.Contains("CONNECT example.com:443 HTTP/1.1", req);
            var expectedB64 = Convert.ToBase64String("bob:p@ss"u8.ToArray());
            Assert.Contains($"Proxy-Authorization: Basic {expectedB64}", req);

            // Send HTTP 200 + immediate pipelined target bytes in same segment
            var resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\nPING");
            await stream.WriteAsync(resp, cts.Token);
        }, cts.Token);

        try
        {
            var client = new HttpConnectProxyClient();
            var profile = new ProxyProfile { Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = port, Username = "bob" };
            await using var stream = await client.ConnectAsync(profile, "p@ss", "example.com", 443, isDomainName: true, 5000, cts.Token);

            var buf = new byte[4];
            await stream.ReadExactlyAsync(buf, cts.Token);
            Assert.Equal("PING"u8.ToArray(), buf);
            await serverTask;
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task ConnectAsync_Https_StrictTlsRejectsUntrustedCert_AndRejectsCrlfInjection()
    {
        var client = new HttpConnectProxyClient();
        var profile = new ProxyProfile { Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 8080 };
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.ConnectAsync(profile, null, "evil.com\r\nInjected: true", 443, isDomainName: true, 5000, CancellationToken.None));

        using var rsa = RSA.Create(2048);
        var certReq = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var rawCert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var cert = X509CertificateLoader.LoadPkcs12(rawCert.Export(X509ContentType.Pfx), null);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        async Task AcceptTlsOnceAsync(bool expectConnect)
        {
            using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
            await using var ssl = new SslStream(tcp.GetStream(), false);
            try
            {
                await ssl.AuthenticateAsServerAsync(cert, false, SslProtocols.Tls12 | SslProtocols.Tls13, false);
                if (expectConnect)
                {
                    var buf = new byte[1024];
                    int read = await ssl.ReadAsync(buf, cts.Token);
                    Assert.True(read > 0);
                    await ssl.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), cts.Token);
                }
            }
            catch
            {
                // Expected when client rejects untrusted cert
            }
        }

        try
        {
            var strictProfile = new ProxyProfile { Protocol = ProxyProtocol.Https, Host = "127.0.0.1", Port = port, StrictTlsValidation = true };
            var t1 = AcceptTlsOnceAsync(expectConnect: false);
            await Assert.ThrowsAnyAsync<AuthenticationException>(() =>
                client.ConnectAsync(strictProfile, null, "example.com", 443, true, 5000, cts.Token));
            await t1;

            var relaxedProfile = new ProxyProfile { Protocol = ProxyProtocol.Https, Host = "127.0.0.1", Port = port, StrictTlsValidation = false };
            var t2 = AcceptTlsOnceAsync(expectConnect: true);
            await using var s = await client.ConnectAsync(relaxedProfile, null, "example.com", 443, true, 5000, cts.Token);
            Assert.True(s.CanWrite);
            await t2;
        }
        finally
        {
            listener.Stop();
        }
    }
}
