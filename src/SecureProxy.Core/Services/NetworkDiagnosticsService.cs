using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SecureProxy.Core.Models;
using SecureProxy.Core.Protocols;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Services;

public sealed record IpDetectionResult(
    string? DirectIp,
    string? DirectError,
    string? ProxiedIp,
    string? ProxiedError,
    bool IsMasked);

public sealed record PingMeasurement(
    bool Success,
    double AvgMs,
    double MinMs,
    double MaxMs,
    int SamplesSucceeded,
    int SamplesTotal,
    string? Error);

public sealed record PingComparisonResult(
    string TargetHost,
    int TargetPort,
    PingMeasurement Direct,
    PingMeasurement Proxied,
    double? OverheadMs);

/// <summary>
/// Provides direct vs. proxied public IP detection and direct vs. proxied latency/ping comparison.
/// </summary>
public sealed class NetworkDiagnosticsService
{
    public static readonly IReadOnlyList<string> DefaultIpEndpoints =
    [
        "https://api.ipify.org",
        "https://icanhazip.com",
        "https://checkip.amazonaws.com"
    ];

    public async Task<IpDetectionResult> DetectIpsAsync(
        ProxyProfile? activeProfile,
        string? passwordPlaintext,
        int timeoutMs = 6000,
        IReadOnlyList<string>? directEndpoints = null,
        IReadOnlyList<string>? proxiedEndpoints = null,
        CancellationToken ct = default)
    {
        var directUrls = directEndpoints ?? DefaultIpEndpoints;
        var proxiedUrls = proxiedEndpoints ?? DefaultIpEndpoints;

        var directTask = QueryIpDirectAsync(directUrls, timeoutMs, ct);
        var proxiedTask = activeProfile == null
            ? Task.FromResult<(string? Ip, string? Error)>((null, "No active proxy profile selected."))
            : QueryIpViaProxyAsync(activeProfile, passwordPlaintext, proxiedUrls, timeoutMs, ct);

        await Task.WhenAll(directTask, proxiedTask).ConfigureAwait(false);
        var direct = await directTask.ConfigureAwait(false);
        var proxied = await proxiedTask.ConfigureAwait(false);

        bool masked = direct.Ip != null &&
                      proxied.Ip != null &&
                      !string.Equals(direct.Ip, proxied.Ip, StringComparison.OrdinalIgnoreCase);

        return new IpDetectionResult(direct.Ip, direct.Error, proxied.Ip, proxied.Error, masked);
    }

    public async Task<PingComparisonResult> RunPingComparisonAsync(
        string targetHost,
        int targetPort,
        ProxyProfile? activeProfile,
        string? passwordPlaintext,
        int sampleCount = 3,
        int timeoutMs = 5000,
        CancellationToken ct = default)
    {
        if (!InputValidator.IsValidHost(targetHost))
            throw new ArgumentException("Invalid ping target host.", nameof(targetHost));
        if (!InputValidator.IsValidPort(targetPort))
            throw new ArgumentOutOfRangeException(nameof(targetPort), "Port must be between 1 and 65535.");

        sampleCount = Math.Clamp(sampleCount, 1, 10);

        var directTask = MeasureDirectPingAsync(targetHost, targetPort, sampleCount, timeoutMs, ct);
        var proxiedTask = activeProfile == null
            ? Task.FromResult(new PingMeasurement(false, 0, 0, 0, 0, sampleCount, "No active proxy profile selected."))
            : MeasureProxiedPingAsync(targetHost, targetPort, activeProfile, passwordPlaintext, sampleCount, timeoutMs, ct);

        await Task.WhenAll(directTask, proxiedTask).ConfigureAwait(false);
        var direct = await directTask.ConfigureAwait(false);
        var proxied = await proxiedTask.ConfigureAwait(false);

        double? overhead = direct.Success && proxied.Success
            ? proxied.AvgMs - direct.AvgMs
            : null;

        return new PingComparisonResult(targetHost, targetPort, direct, proxied, overhead);
    }

    private static async Task<(string? Ip, string? Error)> QueryIpDirectAsync(
        IReadOnlyList<string> endpoints,
        int timeoutMs,
        CancellationToken ct)
    {
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromMilliseconds(Math.Clamp(timeoutMs, 1000, 30000))
        };
        using var http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMilliseconds(Math.Clamp(timeoutMs, 1000, 30000))
        };

        return await QueryIpWithClientAsync(http, endpoints, ct).ConfigureAwait(false);
    }

    private static async Task<(string? Ip, string? Error)> QueryIpViaProxyAsync(
        ProxyProfile profile,
        string? passwordPlaintext,
        IReadOnlyList<string> endpoints,
        int timeoutMs,
        CancellationToken ct)
    {
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (context, token) =>
            {
                var client = UpstreamProxyFactory.GetClient(profile.Protocol);
                bool isDomain = !IPAddress.TryParse(context.DnsEndPoint.Host, out _);
                return await client.ConnectAsync(
                    profile,
                    passwordPlaintext,
                    context.DnsEndPoint.Host,
                    context.DnsEndPoint.Port,
                    isDomain,
                    timeoutMs,
                    token).ConfigureAwait(false);
            }
        };
        using var http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMilliseconds(Math.Clamp(timeoutMs, 1000, 30000))
        };

        return await QueryIpWithClientAsync(http, endpoints, ct).ConfigureAwait(false);
    }

    private static async Task<(string? Ip, string? Error)> QueryIpWithClientAsync(
        HttpClient http,
        IReadOnlyList<string> endpoints,
        CancellationToken ct)
    {
        string? lastError = null;
        foreach (var url in endpoints)
        {
            try
            {
                using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    lastError = $"HTTP {(int)resp.StatusCode} from {url}";
                    continue;
                }

                await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                var buf = new byte[256];
                int read = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
                var text = Encoding.ASCII.GetString(buf, 0, read).Trim();

                if (IPAddress.TryParse(text, out var parsed))
                {
                    return (parsed.ToString(), null);
                }

                lastError = $"Invalid IP response from {url}";
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }
        }

        return (null, lastError ?? "Unable to detect IP.");
    }

    private static async Task<PingMeasurement> MeasureDirectPingAsync(
        string targetHost,
        int targetPort,
        int sampleCount,
        int timeoutMs,
        CancellationToken ct)
    {
        var samples = new List<double>(sampleCount);
        string? lastError = null;

        for (int i = 0; i < sampleCount; i++)
        {
            using var sampleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            sampleCts.CancelAfter(Math.Clamp(timeoutMs, 500, 30000));
            var sw = Stopwatch.StartNew();
            try
            {
                using var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(targetHost, targetPort, sampleCts.Token).ConfigureAwait(false);

                if (targetPort == 80)
                {
                    using var stream = tcp.GetStream();
                    await SendAndWaitHttpHeadAsync(stream, targetHost, sampleCts.Token).ConfigureAwait(false);
                }

                sw.Stop();
                samples.Add(sw.Elapsed.TotalMilliseconds);
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }
        }

        return Summarize(samples, sampleCount, lastError);
    }

    private static async Task<PingMeasurement> MeasureProxiedPingAsync(
        string targetHost,
        int targetPort,
        ProxyProfile profile,
        string? passwordPlaintext,
        int sampleCount,
        int timeoutMs,
        CancellationToken ct)
    {
        var samples = new List<double>(sampleCount);
        string? lastError = null;
        bool isDomain = !IPAddress.TryParse(targetHost, out _);
        var client = UpstreamProxyFactory.GetClient(profile.Protocol);

        for (int i = 0; i < sampleCount; i++)
        {
            using var sampleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            sampleCts.CancelAfter(Math.Clamp(timeoutMs, 500, 30000));
            var sw = Stopwatch.StartNew();
            try
            {
                await using var stream = await client.ConnectAsync(
                    profile,
                    passwordPlaintext,
                    targetHost,
                    targetPort,
                    isDomain,
                    timeoutMs,
                    sampleCts.Token).ConfigureAwait(false);

                if (targetPort == 80)
                {
                    await SendAndWaitHttpHeadAsync(stream, targetHost, sampleCts.Token).ConfigureAwait(false);
                }

                sw.Stop();
                samples.Add(sw.Elapsed.TotalMilliseconds);
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }
        }

        return Summarize(samples, sampleCount, lastError);
    }

    private static async Task SendAndWaitHttpHeadAsync(Stream stream, string targetHost, CancellationToken ct)
    {
        var req = Encoding.ASCII.GetBytes($"HEAD /generate_204 HTTP/1.1\r\nHost: {targetHost}\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(req, ct).ConfigureAwait(false);
        var buf = new byte[128];
        int n = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
        if (n <= 0)
            throw new EndOfStreamException("Target closed without HTTP response.");
    }

    private static PingMeasurement Summarize(List<double> samples, int total, string? lastError)
    {
        if (samples.Count == 0)
        {
            return new PingMeasurement(false, 0, 0, 0, 0, total, lastError ?? "Timeout");
        }

        return new PingMeasurement(
            true,
            samples.Average(),
            samples.Min(),
            samples.Max(),
            samples.Count,
            total,
            null);
    }
}
