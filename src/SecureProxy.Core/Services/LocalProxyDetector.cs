using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Win32;
using SecureProxy.Core.Interception;
using SecureProxy.Core.Models;

namespace SecureProxy.Core.Services;

public sealed record DetectedProxyInfo(
    string Host,
    int Port,
    ProxyProtocol Protocol,
    bool RequiresAuth,
    int ProcessId,
    string ProcessName,
    string? ExecutablePath,
    string DetectionSource)
{
    public string Endpoint => $"{Host}:{Port}";
    public string AuthText => RequiresAuth ? "Auth Required" : "No Auth";
    public string ProtocolText => Protocol == ProxyProtocol.Socks5 ? "SOCKS5" : "HTTP";
    public string ProcessDisplay => ProcessId > 0 ? $"{ProcessName} ({ProcessId})" : ProcessName;

    public ProxyProfile ToProxyProfile() => new()
    {
        Name = $"{ProcessName} ({ProtocolText}:{Port})",
        Protocol = Protocol,
        Host = Host,
        Port = Port,
        IsActive = true
    };
}

/// <summary>
/// Discovers running local SOCKS5 and HTTP proxy services on this PC by inspecting
/// listening TCP sockets, Windows Internet Settings, and proxy environment variables,
/// then safely probing candidate loopback endpoints.
/// </summary>
public sealed class LocalProxyDetector
{
    private static readonly HashSet<int> CommonProxyPorts =
    [
        1080, 1081, 1082, 1086, 1087, 10808, 10809,
        7890, 7891, 7897, 8080, 8118, 8888, 8889,
        9050, 9150, 2080, 2081, 20170, 20171, 20172,
        12334, 12335, 3128, 8123
    ];

    private static readonly string[] KnownProxyProcessKeywords =
    [
        "clash", "mihomo", "v2ray", "xray", "sing-box", "privoxy", "fiddler",
        "charles", "mitmproxy", "nekoray", "nekobox", "hiddify", "tor",
        "ss-local", "shadowsocks", "squid", "tinyproxy", "3proxy", "gost",
        "polipo", "cntlm", "brook", "trojan", "naive", "v2rayn"
    ];

    public async Task<IReadOnlyList<DetectedProxyInfo>> ScanAsync(
        ProcessTracker tracker,
        int? excludePort = null,
        bool includeSelfForTesting = false,
        CancellationToken ct = default)
    {
        var selfPid = Environment.ProcessId;
        var candidates = new Dictionary<int, (int Pid, string ProcessName, string? ExePath, bool KnownOrConfigured, string Source)>();

        foreach (var ep in IpHelperNative.GetListeningTcpEndpoints())
        {
            if (excludePort.HasValue && ep.Port == excludePort.Value)
                continue;
            if (!includeSelfForTesting && ep.ProcessId == selfPid)
                continue;

            var (procName, exePath) = tracker.ResolveProcessInfo(ep.ProcessId);
            bool isKnown = IsKnownProxyProcess(procName, exePath) || CommonProxyPorts.Contains(ep.Port);
            string source = IsKnownProxyProcess(procName, exePath)
                ? "Known Proxy Process"
                : (CommonProxyPorts.Contains(ep.Port) ? "Common Proxy Port" : "Loopback Listener");

            if (!candidates.ContainsKey(ep.Port))
            {
                candidates[ep.Port] = (ep.ProcessId, procName, exePath, isKnown, source);
            }
        }

        foreach (var (port, source) in GetConfiguredLocalProxyPorts())
        {
            if (excludePort.HasValue && port == excludePort.Value)
                continue;

            if (candidates.TryGetValue(port, out var existing))
            {
                candidates[port] = existing with { KnownOrConfigured = true, Source = $"{existing.Source} + {source}" };
            }
            else
            {
                candidates[port] = (0, "Local Proxy", null, true, source);
            }
        }

        var detected = new List<DetectedProxyInfo>();
        var gate = new SemaphoreSlim(16, 16);
        var listLock = new object();

        var tasks = candidates.Select(async kvp =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var c = kvp.Value;
                var info = await ProbeEndpointAsync("127.0.0.1", kvp.Key, c.Pid, c.ProcessName, c.ExePath, c.KnownOrConfigured, c.Source, ct)
                    .ConfigureAwait(false);
                if (info != null)
                {
                    lock (listLock)
                    {
                        detected.Add(info);
                    }
                }
            }
            finally
            {
                gate.Release();
            }
        });

        await Task.WhenAll(tasks).ConfigureAwait(false);

        return detected
            .OrderByDescending(d => IsKnownProxyProcess(d.ProcessName, d.ExecutablePath))
            .ThenBy(d => d.Port)
            .ToList();
    }

    public static async Task<DetectedProxyInfo?> ProbeEndpointAsync(
        string host,
        int port,
        int pid,
        string processName,
        string? exePath,
        bool isKnownOrConfiguredSource,
        string source,
        CancellationToken ct)
    {
        var socks = await TryProbeSocks5Async(host, port, ct).ConfigureAwait(false);
        if (socks.Detected)
        {
            return new DetectedProxyInfo(host, port, ProxyProtocol.Socks5, socks.RequiresAuth, pid, processName, exePath, source);
        }

        var http = await TryProbeHttpProxyAsync(host, port, isKnownOrConfiguredSource, ct).ConfigureAwait(false);
        if (http.Detected)
        {
            return new DetectedProxyInfo(host, port, ProxyProtocol.Http, http.RequiresAuth, pid, processName, exePath, source);
        }

        return null;
    }

    private static async Task<(bool Detected, bool RequiresAuth)> TryProbeSocks5Async(string host, int port, CancellationToken ct)
    {
        using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        probeCts.CancelAfter(350);
        try
        {
            using var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(host, port, probeCts.Token).ConfigureAwait(false);
            using var stream = tcp.GetStream();

            await stream.WriteAsync(new byte[] { 0x05, 0x02, 0x00, 0x02 }, probeCts.Token).ConfigureAwait(false);
            var reply = new byte[2];
            int total = 0;
            while (total < 2)
            {
                int n = await stream.ReadAsync(reply.AsMemory(total, 2 - total), probeCts.Token).ConfigureAwait(false);
                if (n == 0) return (false, false);
                total += n;
            }

            if (reply[0] == 0x05 && reply[1] is 0x00 or 0x02 or 0xFF)
            {
                return (true, reply[1] == 0x02);
            }
            return (false, false);
        }
        catch
        {
            return (false, false);
        }
    }

    private static async Task<(bool Detected, bool RequiresAuth)> TryProbeHttpProxyAsync(
        string host,
        int port,
        bool isKnownOrConfiguredSource,
        CancellationToken ct)
    {
        using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        probeCts.CancelAfter(400);
        try
        {
            using var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(host, port, probeCts.Token).ConfigureAwait(false);
            using var stream = tcp.GetStream();

            var req = "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\nConnection: close\r\n\r\n"u8.ToArray();
            await stream.WriteAsync(req, probeCts.Token).ConfigureAwait(false);

            var buf = new byte[512];
            int n = await stream.ReadAsync(buf, probeCts.Token).ConfigureAwait(false);
            if (n <= 12) return (false, false);

            var text = Encoding.ASCII.GetString(buf, 0, n);
            if (!text.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase))
                return (false, false);

            var parts = text.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !int.TryParse(parts[1], out int code))
                return (false, false);

            if (code == 407)
                return (true, true);

            if (code is 502 or 503 or 504)
                return (true, false);

            if (isKnownOrConfiguredSource && code is 200 or 400 or 403 or 405)
                return (true, false);

            return (false, false);
        }
        catch
        {
            return (false, false);
        }
    }

    private static bool IsKnownProxyProcess(string? processName, string? exePath)
    {
        foreach (var kw in KnownProxyProcessKeywords)
        {
            if ((!string.IsNullOrEmpty(processName) && processName.Contains(kw, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrEmpty(exePath) && exePath.Contains(kw, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }
        return false;
    }

    private static IEnumerable<(int Port, string Source)> GetConfiguredLocalProxyPorts()
    {
        var seen = new HashSet<int>();
        var list = new List<(int, string)>();

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            var proxyServer = key?.GetValue("ProxyServer") as string;
            if (!string.IsNullOrWhiteSpace(proxyServer))
            {
                foreach (var part in proxyServer.Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    var eqIdx = part.IndexOf('=');
                    var endpoint = eqIdx >= 0 ? part[(eqIdx + 1)..] : part;
                    if (TryExtractLocalPort(endpoint, out int port) && seen.Add(port))
                    {
                        list.Add((port, "System Proxy"));
                    }
                }
            }
        }
        catch { }

        foreach (var envName in new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy" })
        {
            var val = Environment.GetEnvironmentVariable(envName);
            if (!string.IsNullOrWhiteSpace(val) && TryExtractLocalPort(val, out int port) && seen.Add(port))
            {
                list.Add((port, "Env Var"));
            }
        }

        return list;
    }

    public static bool TryExtractLocalPort(string value, out int port)
    {
        port = 0;
        var trimmed = value.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) && uri.Port > 0)
        {
            if (uri.Host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
                uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            {
                port = uri.Port;
                return true;
            }
            return false;
        }

        int colon = trimmed.LastIndexOf(':');
        if (colon > 0 && int.TryParse(trimmed[(colon + 1)..], out int parsedPort) && parsedPort is >= 1 and <= 65535)
        {
            var hostPart = trimmed[..colon];
            if (hostPart.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
                hostPart.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            {
                port = parsedPort;
                return true;
            }
        }

        return false;
    }
}
