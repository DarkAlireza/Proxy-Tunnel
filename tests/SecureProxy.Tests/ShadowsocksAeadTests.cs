using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using SecureProxy.Core.Models;
using SecureProxy.Core.Protocols;
using Xunit;

namespace SecureProxy.Tests;

public class ShadowsocksAeadTests
{
    [Theory]
    [InlineData(ShadowsocksCipher.Aes256Gcm)]
    [InlineData(ShadowsocksCipher.Aes128Gcm)]
    [InlineData(ShadowsocksCipher.ChaCha20Poly1305)]
    public async Task ShadowsocksAeadStream_RoundTripsMultiChunkTraffic(ShadowsocksCipher cipher)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        const string password = "strong-ss-password";
        var payload = RandomNumberGenerator.GetBytes(35_000); // > 2 * 0x3FFF chunks

        var serverTask = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
            await using var serverSs = new ShadowsocksAeadStream(
                tcp.GetStream(),
                cipher,
                password,
                initialTargetHeader: null,
                replayFilter: new SaltReplayFilter(),
                leaveOpen: false);

            var expectedHeader = ShadowsocksProxyClient.BuildSocks5AddressHeader("example.com", 443, isDomainName: true);
            var received = new byte[expectedHeader.Length + payload.Length];
            await serverSs.ReadExactlyAsync(received, cts.Token);

            Assert.Equal(expectedHeader, received[..expectedHeader.Length]);
            Assert.Equal(payload, received[expectedHeader.Length..]);

            await serverSs.WriteAsync(payload, cts.Token);
        }, cts.Token);

        try
        {
            var client = new ShadowsocksProxyClient(new SaltReplayFilter());
            var profile = new ProxyProfile
            {
                Protocol = ProxyProtocol.Shadowsocks,
                Host = "127.0.0.1",
                Port = port,
                ShadowsocksCipher = cipher
            };

            await using var stream = await client.ConnectAsync(profile, password, "example.com", 443, isDomainName: true, 5000, cts.Token);
            await stream.WriteAsync(payload, cts.Token);

            var echoed = new byte[payload.Length];
            await stream.ReadExactlyAsync(echoed, cts.Token);
            Assert.Equal(payload, echoed);

            await serverTask;
        }
        finally
        {
            listener.Stop();
        }
    }

    [Theory]
    [InlineData(ShadowsocksCipher.Aes256Gcm)]
    [InlineData(ShadowsocksCipher.ChaCha20Poly1305)]
    public async Task ShadowsocksAeadStream_RejectsTamperedCiphertext_AndDuplicateSaltReplay(ShadowsocksCipher cipher)
    {
        var filter = new SaltReplayFilter();
        var salt = RandomNumberGenerator.GetBytes(32);
        Assert.True(filter.TryRegister(salt));
        Assert.False(filter.TryRegister(salt));

        // Tampered frame over memory stream must throw CryptographicException
        using var pipe = new MemoryStream();
        await using (var writer = new ShadowsocksAeadStream(pipe, cipher, "pw", null, new SaltReplayFilter(), leaveOpen: true))
        {
            await writer.WriteAsync("secret-data"u8.ToArray());
        }

        var wire = pipe.ToArray();
        wire[^1] ^= 0x55; // Corrupt AEAD tag

        using var tamperedInput = new MemoryStream(wire);
        await using var reader = new ShadowsocksAeadStream(tamperedInput, cipher, "pw", null, new SaltReplayFilter(), leaveOpen: true);
        var outBuf = new byte[32];
        await Assert.ThrowsAnyAsync<CryptographicException>(() => reader.ReadAsync(outBuf).AsTask());
    }
}
