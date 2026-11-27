using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SecureProxy.Core.Models;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Protocols;

/// <summary>
/// SIP004 Shadowsocks AEAD upstream proxy client.
/// </summary>
public sealed class ShadowsocksProxyClient : IUpstreamProxyClient
{
    private readonly SaltReplayFilter _replayFilter;

    public ShadowsocksProxyClient(SaltReplayFilter? replayFilter = null)
    {
        _replayFilter = replayFilter ?? new SaltReplayFilter();
    }

    public async Task<Stream> ConnectAsync(
        ProxyProfile profile,
        string? passwordPlaintext,
        string targetHost,
        int targetPort,
        bool isDomainName,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        if (!InputValidator.IsValidHost(profile.Host))
            throw new ArgumentException("Invalid proxy host.", nameof(profile));
        if (!InputValidator.IsValidPort(profile.Port))
            throw new ArgumentOutOfRangeException(nameof(profile), "Invalid proxy port.");
        if (!InputValidator.IsValidHost(targetHost))
            throw new ArgumentException("Invalid target host.", nameof(targetHost));
        if (!InputValidator.IsValidPort(targetPort))
            throw new ArgumentOutOfRangeException(nameof(targetPort), "Invalid target port.");
        if (string.IsNullOrEmpty(passwordPlaintext))
            throw new InvalidOperationException("Shadowsocks profile requires an encryption password/key.");

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(Math.Clamp(timeoutMs, 1000, 60000));
        var ct = timeoutCts.Token;

        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync(profile.Host, profile.Port, ct).ConfigureAwait(false);
            var targetHeader = BuildSocks5AddressHeader(targetHost, targetPort, isDomainName);
            return new ShadowsocksAeadStream(
                tcp.GetStream(),
                profile.ShadowsocksCipher,
                passwordPlaintext,
                targetHeader,
                _replayFilter,
                leaveOpen: false);
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    public async Task<ProxyTestResult> TestConnectionAsync(
        ProxyProfile profile,
        string? passwordPlaintext,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(passwordPlaintext))
            return new ProxyTestResult(false, 0, "Shadowsocks password/key is required.");

        var sw = Stopwatch.StartNew();
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(Math.Clamp(timeoutMs, 1000, 30000));
            using var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(profile.Host, profile.Port, timeoutCts.Token).ConfigureAwait(false);
            sw.Stop();
            return new ProxyTestResult(true, sw.ElapsedMilliseconds,
                $"TCP connection to Shadowsocks server ({ProxyProfile.ShadowsocksCipherName(profile.ShadowsocksCipher)}) succeeded in {sw.ElapsedMilliseconds} ms.");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new ProxyTestResult(false, sw.ElapsedMilliseconds, ex.Message);
        }
    }

    public static byte[] BuildSocks5AddressHeader(string targetHost, int targetPort, bool isDomainName)
    {
        if (!isDomainName && IPAddress.TryParse(targetHost, out var ip))
        {
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                var hdr = new byte[1 + 4 + 2];
                hdr[0] = 0x01;
                ip.TryWriteBytes(hdr.AsSpan(1, 4), out _);
                BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(5, 2), (ushort)targetPort);
                return hdr;
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var hdr = new byte[1 + 16 + 2];
                hdr[0] = 0x04;
                ip.TryWriteBytes(hdr.AsSpan(1, 16), out _);
                BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(17, 2), (ushort)targetPort);
                return hdr;
            }
        }

        var domainBytes = Encoding.ASCII.GetBytes(targetHost);
        if (domainBytes.Length == 0 || domainBytes.Length > 255)
            throw new ArgumentException("Target domain must be 1..255 bytes.");

        var domHdr = new byte[1 + 1 + domainBytes.Length + 2];
        domHdr[0] = 0x03;
        domHdr[1] = (byte)domainBytes.Length;
        Buffer.BlockCopy(domainBytes, 0, domHdr, 2, domainBytes.Length);
        BinaryPrimitives.WriteUInt16BigEndian(domHdr.AsSpan(2 + domainBytes.Length, 2), (ushort)targetPort);
        return domHdr;
    }
}
