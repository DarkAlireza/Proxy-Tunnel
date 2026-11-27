using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using SecureProxy.Core.Models;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Protocols;

/// <summary>
/// RFC 1928 &amp; RFC 1929 compliant SOCKS5 upstream proxy client.
/// </summary>
public sealed class Socks5ProxyClient : IUpstreamProxyClient
{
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

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(Math.Clamp(timeoutMs, 1000, 60000));
        var ct = timeoutCts.Token;

        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync(profile.Host, profile.Port, ct).ConfigureAwait(false);
            var stream = tcp.GetStream();

            bool hasAuth = !string.IsNullOrEmpty(profile.Username) || !string.IsNullOrEmpty(passwordPlaintext);

            // 1. Greeting: VER(5), NMETHODS, METHODS
            byte[] greeting = hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00];
            await stream.WriteAsync(greeting, ct).ConfigureAwait(false);

            var methodReply = new byte[2];
            await stream.ReadExactlyAsync(methodReply, ct).ConfigureAwait(false);
            if (methodReply[0] != 0x05)
                throw new InvalidDataException($"Unexpected SOCKS version 0x{methodReply[0]:X2}.");

            if (methodReply[1] == 0xFF)
                throw new UnauthorizedAccessException("SOCKS5 proxy rejected all offered authentication methods.");

            if (methodReply[1] == 0x02)
            {
                if (!hasAuth)
                    throw new UnauthorizedAccessException("SOCKS5 proxy requires username/password authentication.");

                await AuthenticateUserPassAsync(stream, profile.Username ?? string.Empty, passwordPlaintext ?? string.Empty, ct).ConfigureAwait(false);
            }
            else if (methodReply[1] != 0x00)
            {
                throw new NotSupportedException($"Unsupported SOCKS5 auth method 0x{methodReply[1]:X2}.");
            }

            // 2. CONNECT Request
            var connectReq = BuildConnectRequest(targetHost, targetPort, isDomainName);
            await stream.WriteAsync(connectReq, ct).ConfigureAwait(false);

            // 3. CONNECT Reply: VER(1), REP(1), RSV(1), ATYP(1)
            var replyHeader = new byte[4];
            await stream.ReadExactlyAsync(replyHeader, ct).ConfigureAwait(false);
            if (replyHeader[0] != 0x05)
                throw new InvalidDataException($"Unexpected SOCKS5 reply version 0x{replyHeader[0]:X2}.");

            if (replyHeader[1] != 0x00)
                throw new IOException($"SOCKS5 CONNECT failed with reply code 0x{replyHeader[1]:X2} ({DescribeReplyCode(replyHeader[1])}).");

            int addrLen = replyHeader[3] switch
            {
                0x01 => 4,  // IPv4
                0x04 => 16, // IPv6
                0x03 => await ReadDomainLengthAsync(stream, ct).ConfigureAwait(false),
                _ => throw new InvalidDataException($"Unsupported SOCKS5 BND.ATYP 0x{replyHeader[3]:X2}.")
            };

            var discard = new byte[addrLen + 2];
            await stream.ReadExactlyAsync(discard, ct).ConfigureAwait(false);

            return stream;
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
        var sw = Stopwatch.StartNew();
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(Math.Clamp(timeoutMs, 1000, 30000));
            var ct = timeoutCts.Token;

            using var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(profile.Host, profile.Port, ct).ConfigureAwait(false);
            var stream = tcp.GetStream();

            bool hasAuth = !string.IsNullOrEmpty(profile.Username) || !string.IsNullOrEmpty(passwordPlaintext);
            byte[] greeting = hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00];
            await stream.WriteAsync(greeting, ct).ConfigureAwait(false);

            var reply = new byte[2];
            await stream.ReadExactlyAsync(reply, ct).ConfigureAwait(false);
            if (reply[0] != 0x05)
                return new ProxyTestResult(false, sw.ElapsedMilliseconds, $"Invalid SOCKS5 response (0x{reply[0]:X2}).");
            if (reply[1] == 0xFF)
                return new ProxyTestResult(false, sw.ElapsedMilliseconds, "Authentication methods rejected by SOCKS5 server.");

            if (reply[1] == 0x02)
            {
                await AuthenticateUserPassAsync(stream, profile.Username ?? string.Empty, passwordPlaintext ?? string.Empty, ct).ConfigureAwait(false);
            }
            else if (reply[1] != 0x00)
            {
                return new ProxyTestResult(false, sw.ElapsedMilliseconds, $"Unsupported SOCKS5 auth method 0x{reply[1]:X2}.");
            }

            sw.Stop();
            return new ProxyTestResult(true, sw.ElapsedMilliseconds, $"SOCKS5 handshake succeeded in {sw.ElapsedMilliseconds} ms.");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new ProxyTestResult(false, sw.ElapsedMilliseconds, ex.Message);
        }
    }

    private static async Task AuthenticateUserPassAsync(Stream stream, string username, string password, CancellationToken ct)
    {
        byte[]? userBytes = null;
        byte[]? passBytes = null;
        byte[]? req = null;
        try
        {
            userBytes = Encoding.UTF8.GetBytes(username);
            passBytes = Encoding.UTF8.GetBytes(password);
            if (userBytes.Length > 255 || passBytes.Length > 255)
                throw new ArgumentException("SOCKS5 username and password must each be <= 255 UTF-8 bytes.");

            req = new byte[3 + userBytes.Length + passBytes.Length];
            req[0] = 0x01; // RFC 1929 version
            req[1] = (byte)userBytes.Length;
            Buffer.BlockCopy(userBytes, 0, req, 2, userBytes.Length);
            req[2 + userBytes.Length] = (byte)passBytes.Length;
            Buffer.BlockCopy(passBytes, 0, req, 3 + userBytes.Length, passBytes.Length);

            await stream.WriteAsync(req, ct).ConfigureAwait(false);

            var authReply = new byte[2];
            await stream.ReadExactlyAsync(authReply, ct).ConfigureAwait(false);
            if (authReply[0] != 0x01 || authReply[1] != 0x00)
                throw new UnauthorizedAccessException("SOCKS5 username/password authentication failed.");
        }
        finally
        {
            if (userBytes != null) CryptographicOperations.ZeroMemory(userBytes);
            if (passBytes != null) CryptographicOperations.ZeroMemory(passBytes);
            if (req != null) CryptographicOperations.ZeroMemory(req);
        }
    }

    public static byte[] BuildConnectRequest(string targetHost, int targetPort, bool isDomainName)
    {
        if (!isDomainName && IPAddress.TryParse(targetHost, out var ip))
        {
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                var req = new byte[4 + 4 + 2];
                req[0] = 0x05;
                req[1] = 0x01;
                req[2] = 0x00;
                req[3] = 0x01;
                ip.TryWriteBytes(req.AsSpan(4, 4), out _);
                BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(8, 2), (ushort)targetPort);
                return req;
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var req = new byte[4 + 16 + 2];
                req[0] = 0x05;
                req[1] = 0x01;
                req[2] = 0x00;
                req[3] = 0x04;
                ip.TryWriteBytes(req.AsSpan(4, 16), out _);
                BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(20, 2), (ushort)targetPort);
                return req;
            }
        }

        // Domain or IP string fallback as domain if requested
        if (IPAddress.TryParse(targetHost, out var ipFallback) && !isDomainName)
        {
            targetHost = ipFallback.ToString();
        }

        var domainBytes = Encoding.ASCII.GetBytes(targetHost);
        if (domainBytes.Length == 0 || domainBytes.Length > 255)
            throw new ArgumentException("SOCKS5 domain name must be 1..255 bytes.");

        var domReq = new byte[4 + 1 + domainBytes.Length + 2];
        domReq[0] = 0x05;
        domReq[1] = 0x01;
        domReq[2] = 0x00;
        domReq[3] = 0x03;
        domReq[4] = (byte)domainBytes.Length;
        Buffer.BlockCopy(domainBytes, 0, domReq, 5, domainBytes.Length);
        BinaryPrimitives.WriteUInt16BigEndian(domReq.AsSpan(5 + domainBytes.Length, 2), (ushort)targetPort);
        return domReq;
    }

    private static async Task<int> ReadDomainLengthAsync(Stream stream, CancellationToken ct)
    {
        var lenBuf = new byte[1];
        await stream.ReadExactlyAsync(lenBuf, ct).ConfigureAwait(false);
        return lenBuf[0];
    }

    private static string DescribeReplyCode(byte rep) => rep switch
    {
        0x01 => "General SOCKS server failure",
        0x02 => "Connection not allowed by ruleset",
        0x03 => "Network unreachable",
        0x04 => "Host unreachable",
        0x05 => "Connection refused",
        0x06 => "TTL expired",
        0x07 => "Command not supported",
        0x08 => "Address type not supported",
        _ => "Unknown error"
    };
}
