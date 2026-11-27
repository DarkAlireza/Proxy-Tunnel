using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using SecureProxy.Core.Models;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Protocols;

/// <summary>
/// RFC 9110 HTTP / HTTPS (TLS 1.2/1.3) CONNECT upstream proxy client.
/// </summary>
public sealed class HttpConnectProxyClient : IUpstreamProxyClient
{
    private const int MaxResponseHeaderBytes = 16 * 1024;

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

        var authority = InputValidator.FormatHostPort(targetHost, targetPort);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(Math.Clamp(timeoutMs, 1000, 60000));
        var ct = timeoutCts.Token;

        var tcp = new TcpClient { NoDelay = true };
        Stream? stream = null;
        try
        {
            await tcp.ConnectAsync(profile.Host, profile.Port, ct).ConfigureAwait(false);
            stream = tcp.GetStream();

            if (profile.Protocol == ProxyProtocol.Https)
            {
                stream = await UpgradeToTlsAsync(stream, profile, ct).ConfigureAwait(false);
            }

            byte[]? reqBytes = BuildConnectRequestBytes(authority, profile.Username, passwordPlaintext);
            try
            {
                await stream.WriteAsync(reqBytes, ct).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(reqBytes);
            }

            var (statusCode, statusLine, leftover) = await ReadConnectResponseAsync(stream, ct).ConfigureAwait(false);
            if (statusCode < 200 || statusCode >= 300)
            {
                throw new IOException($"HTTP proxy CONNECT failed: {statusLine}");
            }

            return leftover.Length > 0
                ? new PrefixedStream(stream, leftover, leftover.Length)
                : stream;
        }
        catch
        {
            if (stream != null) await stream.DisposeAsync().ConfigureAwait(false);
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
            Stream stream = tcp.GetStream();

            if (profile.Protocol == ProxyProtocol.Https)
            {
                await using var ssl = await UpgradeToTlsAsync(stream, profile, ct).ConfigureAwait(false);
                sw.Stop();
                return new ProxyTestResult(true, sw.ElapsedMilliseconds,
                    $"HTTPS TLS ({ssl.SslProtocol}) connection succeeded in {sw.ElapsedMilliseconds} ms.");
            }

            sw.Stop();
            return new ProxyTestResult(true, sw.ElapsedMilliseconds,
                $"TCP connection to HTTP proxy succeeded in {sw.ElapsedMilliseconds} ms.");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new ProxyTestResult(false, sw.ElapsedMilliseconds, ex.Message);
        }
    }

    private static async Task<SslStream> UpgradeToTlsAsync(Stream inner, ProxyProfile profile, CancellationToken ct)
    {
        var ssl = new SslStream(
            inner,
            leaveInnerStreamOpen: false,
            userCertificateValidationCallback: profile.StrictTlsValidation
                ? null
                : static (_, _, _, _) => true);

        var options = new SslClientAuthenticationOptions
        {
            TargetHost = profile.Host,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
        };

        await ssl.AuthenticateAsClientAsync(options, ct).ConfigureAwait(false);
        return ssl;
    }

    private static byte[] BuildConnectRequestBytes(string authority, string? username, string? password)
    {
        if (username != null && username.IndexOfAny(['\r', '\n']) >= 0)
            throw new ArgumentException("Proxy username contains invalid control characters.");
        if (password != null && password.IndexOfAny(['\r', '\n']) >= 0)
            throw new ArgumentException("Proxy password contains invalid control characters.");

        var sb = new StringBuilder(256);
        sb.Append("CONNECT ").Append(authority).Append(" HTTP/1.1\r\n");
        sb.Append("Host: ").Append(authority).Append("\r\n");
        sb.Append("Proxy-Connection: keep-alive\r\n");

        if (!string.IsNullOrEmpty(username) || !string.IsNullOrEmpty(password))
        {
            var rawCreds = $"{username ?? string.Empty}:{password ?? string.Empty}";
            byte[]? credBytes = null;
            try
            {
                credBytes = Encoding.UTF8.GetBytes(rawCreds);
                var b64 = Convert.ToBase64String(credBytes);
                sb.Append("Proxy-Authorization: Basic ").Append(b64).Append("\r\n");
            }
            finally
            {
                if (credBytes != null) CryptographicOperations.ZeroMemory(credBytes);
            }
        }

        sb.Append("\r\n");
        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private static async Task<(int StatusCode, string StatusLine, byte[] Leftover)> ReadConnectResponseAsync(
        Stream stream,
        CancellationToken ct)
    {
        var buffer = new byte[MaxResponseHeaderBytes];
        int totalRead = 0;
        int headerEnd = -1;

        while (totalRead < MaxResponseHeaderBytes)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(totalRead, MaxResponseHeaderBytes - totalRead), ct).ConfigureAwait(false);
            if (read == 0)
                throw new EndOfStreamException("HTTP proxy closed connection before completing CONNECT response.");

            totalRead += read;
            headerEnd = FindHeaderTerminator(buffer.AsSpan(0, totalRead));
            if (headerEnd >= 0)
                break;
        }

        if (headerEnd < 0)
            throw new InvalidDataException($"HTTP proxy response headers exceeded {MaxResponseHeaderBytes} bytes.");

        var headerText = Encoding.ASCII.GetString(buffer, 0, headerEnd);
        int firstLineEnd = headerText.IndexOf("\r\n", StringComparison.Ordinal);
        var statusLine = firstLineEnd >= 0 ? headerText[..firstLineEnd] : headerText;

        var parts = statusLine.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || !parts[0].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) || !int.TryParse(parts[1], out int statusCode))
            throw new InvalidDataException($"Malformed HTTP proxy status line: '{statusLine}'.");

        int bodyStart = headerEnd + 4;
        int leftoverLen = totalRead - bodyStart;
        var leftover = leftoverLen > 0 ? buffer.AsSpan(bodyStart, leftoverLen).ToArray() : Array.Empty<byte>();
        return (statusCode, statusLine, leftover);
    }

    private static int FindHeaderTerminator(ReadOnlySpan<byte> span)
    {
        for (int i = 0; i <= span.Length - 4; i++)
        {
            if (span[i] == (byte)'\r' && span[i + 1] == (byte)'\n' && span[i + 2] == (byte)'\r' && span[i + 3] == (byte)'\n')
                return i;
        }
        return -1;
    }
}
