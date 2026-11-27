using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SecureProxy.Core.Models;
using SecureProxy.Core.Protocols;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Interception;

/// <summary>
/// Loopback-only dual-protocol (HTTP/HTTPS CONNECT + SOCKS5) local proxy server
/// with per-process PID attribution and fail-closed routing.
/// </summary>
public sealed class LocalProxyServer : IDisposable
{
    private const int MaxConcurrentConnections = 2048;
    private const int MaxHttpHeaderBytes = 16 * 1024;

    private readonly ProcessTracker _processTracker;
    private readonly SemaphoreSlim _connSlots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly CancellationTokenSource _cts = new();

    private TcpListener? _listener;
    private Task? _acceptLoop;

    private ProxyProfile _activeProfile = new();
    private string? _activePassword;
    private AppSettings _settings = new();

    private long _activeConnections;
    private long _totalBytesSent;
    private long _totalBytesReceived;
    private long _tunneledBytesSent;
    private long _tunneledBytesReceived;
    private long _blockedLeaks;

    public int ListeningPort { get; private set; }
    public long ActiveConnections => Interlocked.Read(ref _activeConnections);
    public long TotalBytesSent => Interlocked.Read(ref _totalBytesSent);
    public long TotalBytesReceived => Interlocked.Read(ref _totalBytesReceived);
    public long TunneledBytesSent => Interlocked.Read(ref _tunneledBytesSent);
    public long TunneledBytesReceived => Interlocked.Read(ref _tunneledBytesReceived);
    public long BlockedLeaks => Interlocked.Read(ref _blockedLeaks);

    public event Action<ConnectionRecord>? ConnectionLogged;
    public event Action<string>? LogMessage;

    public LocalProxyServer(ProcessTracker processTracker)
    {
        _processTracker = processTracker;
    }

    public void UpdateUpstream(ProxyProfile profile, string? passwordPlaintext, AppSettings settings)
    {
        _activeProfile = profile.Clone();
        _activePassword = passwordPlaintext;
        _settings = settings;
    }

    public int Start(int desiredPort)
    {
        if (_listener != null) return ListeningPort;

        _listener = new TcpListener(IPAddress.Loopback, desiredPort);
        _listener.Start();
        ListeningPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
        LogMessage?.Invoke($"Local loopback proxy listening on 127.0.0.1:{ListeningPort}");
        return ListeningPort;
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener != null)
        {
            TcpClient? client = null;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                if (!await _connSlots.WaitAsync(0, ct).ConfigureAwait(false))
                {
                    AbortClient(client);
                    continue;
                }

                _ = HandleClientWrapperAsync(client, ct);
            }
            catch (OperationCanceledException)
            {
                client?.Dispose();
                break;
            }
            catch (ObjectDisposedException)
            {
                client?.Dispose();
                break;
            }
            catch (Exception ex)
            {
                client?.Dispose();
                LogMessage?.Invoke($"Accept error: {ex.Message}");
            }
        }
    }

    private async Task HandleClientWrapperAsync(TcpClient client, CancellationToken ct)
    {
        Interlocked.Increment(ref _activeConnections);
        try
        {
            await HandleClientAsync(client, ct).ConfigureAwait(false);
        }
        catch
        {
            // Individual connection teardown is handled inside HandleClientAsync
        }
        finally
        {
            Interlocked.Decrement(ref _activeConnections);
            _connSlots.Release();
            client.Dispose();
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        client.NoDelay = true;
        if (client.Client.RemoteEndPoint is not IPEndPoint remoteEp ||
            client.Client.LocalEndPoint is not IPEndPoint localEp ||
            !IPAddress.IsLoopback(remoteEp.Address))
        {
            AbortClient(client);
            return;
        }

        int callerPid = 0;
        string callerName = "Unknown";
        bool hasPid = IpHelperNative.TryGetOwningPidForLoopbackClient(remoteEp, localEp, out callerPid);
        bool isTargeted = hasPid && _processTracker.IsTargeted(callerPid, out callerName);

        using var clientStream = client.GetStream();
        var firstByteBuf = new byte[1];
        int firstRead = await clientStream.ReadAsync(firstByteBuf, ct).ConfigureAwait(false);
        if (firstRead == 0) return;

        if (firstByteBuf[0] == 0x05)
        {
            await HandleLocalSocks5Async(client, clientStream, callerPid, callerName, isTargeted, ct).ConfigureAwait(false);
        }
        else
        {
            await HandleLocalHttpAsync(client, clientStream, firstByteBuf[0], callerPid, callerName, isTargeted, ct).ConfigureAwait(false);
        }
    }

    private async Task HandleLocalSocks5Async(
        TcpClient client,
        NetworkStream clientStream,
        int callerPid,
        string callerName,
        bool isTargeted,
        CancellationToken ct)
    {
        var countBuf = new byte[1];
        await clientStream.ReadExactlyAsync(countBuf, ct).ConfigureAwait(false);
        int nMethods = countBuf[0];
        if (nMethods == 0) return;

        var methods = new byte[nMethods];
        await clientStream.ReadExactlyAsync(methods, ct).ConfigureAwait(false);

        if (!methods.Contains((byte)0x00))
        {
            await clientStream.WriteAsync(new byte[] { 0x05, 0xFF }, ct).ConfigureAwait(false);
            return;
        }

        await clientStream.WriteAsync(new byte[] { 0x05, 0x00 }, ct).ConfigureAwait(false);

        var reqHdr = new byte[4];
        await clientStream.ReadExactlyAsync(reqHdr, ct).ConfigureAwait(false);
        if (reqHdr[0] != 0x05 || reqHdr[1] != 0x01)
        {
            await clientStream.WriteAsync(new byte[] { 0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
            return;
        }

        string targetHost;
        bool isDomain = false;
        switch (reqHdr[3])
        {
            case 0x01:
            {
                var ip4 = new byte[4];
                await clientStream.ReadExactlyAsync(ip4, ct).ConfigureAwait(false);
                targetHost = new IPAddress(ip4).ToString();
                break;
            }
            case 0x04:
            {
                var ip6 = new byte[16];
                await clientStream.ReadExactlyAsync(ip6, ct).ConfigureAwait(false);
                targetHost = new IPAddress(ip6).ToString();
                break;
            }
            case 0x03:
            {
                var lenBuf = new byte[1];
                await clientStream.ReadExactlyAsync(lenBuf, ct).ConfigureAwait(false);
                var domBytes = new byte[lenBuf[0]];
                await clientStream.ReadExactlyAsync(domBytes, ct).ConfigureAwait(false);
                targetHost = Encoding.ASCII.GetString(domBytes);
                isDomain = true;
                break;
            }
            default:
                await clientStream.WriteAsync(new byte[] { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
                return;
        }

        var portBuf = new byte[2];
        await clientStream.ReadExactlyAsync(portBuf, ct).ConfigureAwait(false);
        int targetPort = BinaryPrimitives.ReadUInt16BigEndian(portBuf);

        if (!InputValidator.IsValidHost(targetHost) || !InputValidator.IsValidPort(targetPort))
        {
            await clientStream.WriteAsync(new byte[] { 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
            return;
        }

        var (route, upstream, isPolicyBlock) = await OpenRouteAsync(callerPid, callerName, targetHost, targetPort, isDomain, ct).ConfigureAwait(false);
        if (upstream == null)
        {
            byte rep = isPolicyBlock ? (byte)0x02 : (byte)0x04;
            await clientStream.WriteAsync(new byte[] { 0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
            return;
        }

        await using (upstream)
        {
            await clientStream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
            await PumpBidirectionalAsync(clientStream, upstream, callerPid, callerName, $"{targetHost}:{targetPort}", route, ct).ConfigureAwait(false);
        }
    }

    private async Task HandleLocalHttpAsync(
        TcpClient client,
        NetworkStream clientStream,
        byte firstByte,
        int callerPid,
        string callerName,
        bool isTargeted,
        CancellationToken ct)
    {
        var buffer = new byte[MaxHttpHeaderBytes];
        buffer[0] = firstByte;
        int totalRead = 1;
        int headerEnd = -1;

        while (totalRead < MaxHttpHeaderBytes)
        {
            headerEnd = FindHeaderTerminator(buffer.AsSpan(0, totalRead));
            if (headerEnd >= 0) break;

            int read = await clientStream.ReadAsync(buffer.AsMemory(totalRead, MaxHttpHeaderBytes - totalRead), ct).ConfigureAwait(false);
            if (read == 0) return;
            totalRead += read;
        }

        if (headerEnd < 0)
        {
            await SendHttpErrorAsync(clientStream, "431 Request Header Fields Too Large", ct).ConfigureAwait(false);
            return;
        }

        var headerText = Encoding.ASCII.GetString(buffer, 0, headerEnd);
        var lines = headerText.Split("\r\n");
        if (lines.Length == 0) return;

        var requestLineParts = lines[0].Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (requestLineParts.Length < 3)
        {
            await SendHttpErrorAsync(clientStream, "400 Bad Request", ct).ConfigureAwait(false);
            return;
        }

        var method = requestLineParts[0];
        var target = requestLineParts[1];
        var version = requestLineParts[2];
        int bodyStart = headerEnd + 4;
        int leftoverLen = totalRead - bodyStart;
        Stream clientReaderStream = leftoverLen > 0
            ? new PrefixedStream(clientStream, buffer.AsSpan(bodyStart, leftoverLen).ToArray(), leftoverLen, leaveOpen: true)
            : clientStream;

        if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
        {
            if (!TryParseHostPort(target, defaultPort: 443, out var host, out var port))
            {
                await SendHttpErrorAsync(clientStream, "400 Bad Request", ct).ConfigureAwait(false);
                return;
            }

            bool isDomain = !IPAddress.TryParse(host, out _);
            var (route, upstream, isPolicyBlock) = await OpenRouteAsync(callerPid, callerName, host, port, isDomain, ct).ConfigureAwait(false);
            if (upstream == null)
            {
                var status = isPolicyBlock ? "403 Forbidden" : "502 Bad Gateway";
                await SendHttpErrorAsync(clientStream, status, ct).ConfigureAwait(false);
                return;
            }

            await using (upstream)
            {
                var okBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                await clientStream.WriteAsync(okBytes, ct).ConfigureAwait(false);
                await PumpBidirectionalAsync(clientReaderStream, upstream, callerPid, callerName, $"{host}:{port}", route, ct).ConfigureAwait(false);
            }
        }
        else
        {
            if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) ||
                !InputValidator.IsValidHost(uri.Host))
            {
                await SendHttpErrorAsync(clientStream, "400 Bad Request", ct).ConfigureAwait(false);
                return;
            }

            int port = uri.Port > 0 ? uri.Port : 80;
            bool isDomain = !IPAddress.TryParse(uri.Host, out _);
            var (route, upstream, isPolicyBlock) = await OpenRouteAsync(callerPid, callerName, uri.Host, port, isDomain, ct).ConfigureAwait(false);
            if (upstream == null)
            {
                var status = isPolicyBlock ? "403 Forbidden" : "502 Bad Gateway";
                await SendHttpErrorAsync(clientStream, status, ct).ConfigureAwait(false);
                return;
            }

            await using (upstream)
            {
                var rebuilt = RebuildHttpRequestHeaders(method, uri.PathAndQuery, version, lines);
                await upstream.WriteAsync(rebuilt, ct).ConfigureAwait(false);
                await PumpBidirectionalAsync(clientReaderStream, upstream, callerPid, callerName, $"{uri.Host}:{port}", route, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task<(ConnectionRoute Route, Stream? Upstream, bool IsPolicyBlock)> OpenRouteAsync(
        int pid,
        string processName,
        string targetHost,
        int targetPort,
        bool isDomain,
        CancellationToken ct)
    {
        bool targeted = pid > 0 && _processTracker.IsTargeted(pid, out processName);

        if (targeted)
        {
            try
            {
                var proxyClient = UpstreamProxyFactory.GetClient(_activeProfile.Protocol);
                var upstream = await proxyClient.ConnectAsync(
                    _activeProfile,
                    _activePassword,
                    targetHost,
                    targetPort,
                    isDomain,
                    _settings.ConnectTimeoutMs,
                    ct).ConfigureAwait(false);

                return (ConnectionRoute.Tunneled, upstream, false);
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _blockedLeaks);
                LogMessage?.Invoke($"[FAIL-CLOSED] Blocked {processName} ({pid}) -> {targetHost}:{targetPort} (upstream error: {ex.Message})");
                ConnectionLogged?.Invoke(new ConnectionRecord
                {
                    ProcessId = pid,
                    ProcessName = processName,
                    Destination = $"{targetHost}:{targetPort}",
                    Route = ConnectionRoute.Blocked,
                    Note = "Fail-closed: upstream proxy failed"
                });
                return (ConnectionRoute.Blocked, null, false);
            }
        }

        if (_settings.StrictAllowlistMode)
        {
            Interlocked.Increment(ref _blockedLeaks);
            LogMessage?.Invoke($"[STRICT BLOCK] Non-targeted {processName} ({pid}) -> {targetHost}:{targetPort}");
            ConnectionLogged?.Invoke(new ConnectionRecord
            {
                ProcessId = pid,
                ProcessName = processName,
                Destination = $"{targetHost}:{targetPort}",
                Route = ConnectionRoute.Blocked,
                Note = "Strict allowlist blocked non-targeted process"
            });
            return (ConnectionRoute.Blocked, null, true);
        }

        // Non-targeted process in pass-through mode
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(Math.Clamp(_settings.ConnectTimeoutMs, 1000, 60000));
            var direct = new TcpClient { NoDelay = true };
            await direct.ConnectAsync(targetHost, targetPort, timeoutCts.Token).ConfigureAwait(false);
            return (ConnectionRoute.Direct, direct.GetStream(), false);
        }
        catch
        {
            return (ConnectionRoute.Direct, null, false);
        }
    }

    private async Task PumpBidirectionalAsync(
        Stream clientStream,
        Stream upstreamStream,
        int pid,
        string processName,
        string destination,
        ConnectionRoute route,
        CancellationToken ct)
    {
        var record = new ConnectionRecord
        {
            ProcessId = pid,
            ProcessName = processName,
            Destination = destination,
            Route = route
        };
        ConnectionLogged?.Invoke(record);

        long sent = 0;
        long received = 0;
        var idleTimeout = TimeSpan.FromSeconds(Math.Clamp(_settings.IdleTimeoutSeconds, 30, 3600));

        using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        idleCts.CancelAfter(idleTimeout);

        var upTask = Task.Run(async () =>
        {
            var buf = new byte[16384];
            try
            {
                while (true)
                {
                    int n = await clientStream.ReadAsync(buf, idleCts.Token).ConfigureAwait(false);
                    if (n <= 0) break;
                    idleCts.CancelAfter(idleTimeout);
                    await upstreamStream.WriteAsync(buf.AsMemory(0, n), idleCts.Token).ConfigureAwait(false);
                    Interlocked.Add(ref sent, n);
                    Interlocked.Add(ref _totalBytesSent, n);
                    if (route == ConnectionRoute.Tunneled)
                        Interlocked.Add(ref _tunneledBytesSent, n);
                }
            }
            catch { }
        }, CancellationToken.None);

        var downTask = Task.Run(async () =>
        {
            var buf = new byte[16384];
            try
            {
                while (true)
                {
                    int n = await upstreamStream.ReadAsync(buf, idleCts.Token).ConfigureAwait(false);
                    if (n <= 0) break;
                    idleCts.CancelAfter(idleTimeout);
                    await clientStream.WriteAsync(buf.AsMemory(0, n), idleCts.Token).ConfigureAwait(false);
                    Interlocked.Add(ref received, n);
                    Interlocked.Add(ref _totalBytesReceived, n);
                    if (route == ConnectionRoute.Tunneled)
                        Interlocked.Add(ref _tunneledBytesReceived, n);
                }
            }
            catch { }
        }, CancellationToken.None);

        await Task.WhenAny(upTask, downTask).ConfigureAwait(false);
        idleCts.Cancel();
        await Task.WhenAll(upTask, downTask).ConfigureAwait(false);

        record.BytesSent = sent;
        record.BytesReceived = received;
    }

    private static byte[] RebuildHttpRequestHeaders(string method, string pathAndQuery, string version, string[] lines)
    {
        var sb = new StringBuilder();
        sb.Append(method).Append(' ').Append(pathAndQuery).Append(' ').Append(version).Append("\r\n");
        for (int i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            sb.Append(line).Append("\r\n");
        }
        sb.Append("\r\n");
        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private static bool TryParseHostPort(string authority, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;
        if (string.IsNullOrWhiteSpace(authority)) return false;

        if (authority.StartsWith('['))
        {
            int endBracket = authority.IndexOf(']');
            if (endBracket <= 1) return false;
            host = authority[1..endBracket];
            if (endBracket + 1 < authority.Length)
            {
                if (authority[endBracket + 1] != ':' || !int.TryParse(authority[(endBracket + 2)..], out port))
                    return false;
            }
        }
        else
        {
            int colon = authority.LastIndexOf(':');
            if (colon > 0)
            {
                host = authority[..colon];
                if (!int.TryParse(authority[(colon + 1)..], out port))
                    return false;
            }
            else
            {
                host = authority;
            }
        }

        return InputValidator.IsValidHost(host) && InputValidator.IsValidPort(port);
    }

    private static async Task SendHttpErrorAsync(Stream stream, string status, CancellationToken ct)
    {
        try
        {
            var bytes = Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
            await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
        }
        catch { }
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

    private static void AbortClient(TcpClient client)
    {
        try { client.LingerState = new LingerOption(true, 0); } catch { }
        try { client.Dispose(); } catch { }
    }

    public void Stop()
    {
        _cts.Cancel();
        try { _listener?.Stop(); } catch { }
        try { _acceptLoop?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        _listener = null;
    }

    public void Dispose()
    {
        Stop();
        _cts.Dispose();
        _connSlots.Dispose();
    }
}
