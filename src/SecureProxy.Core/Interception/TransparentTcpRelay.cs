using System.Net;
using System.Net.Sockets;
using SecureProxy.Core.Models;
using SecureProxy.Core.Protocols;

namespace SecureProxy.Core.Interception;

/// <summary>
/// Loopback-only transparent TCP relay for WinDivert kernel packet redirection.
/// Strictly authorizes every incoming loopback client against NatTable.
/// </summary>
public sealed class TransparentTcpRelay : IDisposable
{
    private const int MaxConcurrentConnections = 2048;

    private readonly NatTable _natTable;
    private readonly SemaphoreSlim _slots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly CancellationTokenSource _cts = new();

    private TcpListener? _listener4;
    private TcpListener? _listener6;
    private Task? _accept4;
    private Task? _accept6;

    private ProxyProfile _profile = new();
    private string? _password;
    private AppSettings _settings = new();

    private long _activeConnections;
    private long _bytesSent;
    private long _bytesReceived;
    private long _blockedLeaks;

    public int Port4 { get; private set; }
    public int Port6 { get; private set; }
    public long ActiveConnections => Interlocked.Read(ref _activeConnections);
    public long TotalBytesSent => Interlocked.Read(ref _bytesSent);
    public long TotalBytesReceived => Interlocked.Read(ref _bytesReceived);
    public long BlockedLeaks => Interlocked.Read(ref _blockedLeaks);

    public event Action<ConnectionRecord>? ConnectionLogged;
    public event Action<string>? LogMessage;

    public TransparentTcpRelay(NatTable natTable)
    {
        _natTable = natTable;
    }

    public void UpdateUpstream(ProxyProfile profile, string? passwordPlaintext, AppSettings settings)
    {
        _profile = profile.Clone();
        _password = passwordPlaintext;
        _settings = settings;
    }

    public void Start()
    {
        if (_listener4 != null) return;

        _listener4 = new TcpListener(IPAddress.Loopback, 0);
        _listener4.Start();
        Port4 = ((IPEndPoint)_listener4.LocalEndpoint).Port;
        _accept4 = Task.Run(() => AcceptLoopAsync(_listener4, isIPv6: false, _cts.Token));

        try
        {
            _listener6 = new TcpListener(IPAddress.IPv6Loopback, 0);
            _listener6.Start();
            Port6 = ((IPEndPoint)_listener6.LocalEndpoint).Port;
            _accept6 = Task.Run(() => AcceptLoopAsync(_listener6, isIPv6: true, _cts.Token));
        }
        catch
        {
            Port6 = 0;
            _listener6 = null;
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, bool isIPv6, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient? client = null;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                if (!await _slots.WaitAsync(0, ct).ConfigureAwait(false))
                {
                    AbortClient(client);
                    continue;
                }
                _ = HandleConnectionWrapperAsync(client, isIPv6, ct);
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
            catch
            {
                client?.Dispose();
            }
        }
    }

    private async Task HandleConnectionWrapperAsync(TcpClient client, bool isIPv6, CancellationToken ct)
    {
        Interlocked.Increment(ref _activeConnections);
        try
        {
            await HandleConnectionAsync(client, isIPv6, ct).ConfigureAwait(false);
        }
        catch
        {
            // Handled cleanly
        }
        finally
        {
            Interlocked.Decrement(ref _activeConnections);
            _slots.Release();
            client.Dispose();
        }
    }

    private async Task HandleConnectionAsync(TcpClient client, bool isIPv6, CancellationToken ct)
    {
        client.NoDelay = true;
        if (client.Client.RemoteEndPoint is not IPEndPoint remoteEp ||
            !IPAddress.IsLoopback(remoteEp.Address) ||
            !_natTable.TryAuthorizeClient(isIPv6, (ushort)remoteEp.Port, out var nat) ||
            nat == null)
        {
            Interlocked.Increment(ref _blockedLeaks);
            AbortClient(client);
            return;
        }

        using var clientStream = client.GetStream();
        Stream clientReadStream = clientStream;
        string targetHost = nat.GetOrigDstAddress().ToString();
        bool isDomain = false;

        if (_settings.RemoteDnsViaSni && nat.OrigDstPort == 443)
        {
            var peekBuf = new byte[2048];
            using var peekCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            peekCts.CancelAfter(350);
            try
            {
                int peeked = await clientStream.ReadAsync(peekBuf, peekCts.Token).ConfigureAwait(false);
                if (peeked > 0)
                {
                    if (TlsSniParser.TryExtractSni(peekBuf.AsSpan(0, peeked), out var sni) && !string.IsNullOrEmpty(sni))
                    {
                        targetHost = sni;
                        isDomain = true;
                    }
                    clientReadStream = new PrefixedStream(clientStream, peekBuf, peeked, leaveOpen: true);
                }
            }
            catch (OperationCanceledException)
            {
                // No initial client payload within peek window; fall back to IP
            }
        }

        Stream upstream;
        try
        {
            var proxyClient = UpstreamProxyFactory.GetClient(_profile.Protocol);
            upstream = await proxyClient.ConnectAsync(
                _profile,
                _password,
                targetHost,
                nat.OrigDstPort,
                isDomain,
                _settings.ConnectTimeoutMs,
                ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _blockedLeaks);
            LogMessage?.Invoke($"[FAIL-CLOSED] {nat.ProcessName} ({nat.Pid}) -> {targetHost}:{nat.OrigDstPort} blocked ({ex.Message})");
            ConnectionLogged?.Invoke(new ConnectionRecord
            {
                ProcessId = nat.Pid,
                ProcessName = nat.ProcessName,
                Destination = $"{targetHost}:{nat.OrigDstPort}",
                Route = ConnectionRoute.Blocked,
                Note = "Fail-closed: upstream proxy failed"
            });
            AbortClient(client);
            return;
        }

        await using (upstream)
        {
            var record = new ConnectionRecord
            {
                ProcessId = nat.Pid,
                ProcessName = nat.ProcessName,
                Destination = $"{targetHost}:{nat.OrigDstPort}",
                Route = ConnectionRoute.Tunneled
            };
            ConnectionLogged?.Invoke(record);

            long sent = 0;
            long recv = 0;
            var idleTimeout = TimeSpan.FromSeconds(Math.Clamp(_settings.IdleTimeoutSeconds, 30, 3600));
            using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            idleCts.CancelAfter(idleTimeout);

            var up = Task.Run(async () =>
            {
                var buf = new byte[16384];
                try
                {
                    while (true)
                    {
                        int n = await clientReadStream.ReadAsync(buf, idleCts.Token).ConfigureAwait(false);
                        if (n <= 0) break;
                        idleCts.CancelAfter(idleTimeout);
                        await upstream.WriteAsync(buf.AsMemory(0, n), idleCts.Token).ConfigureAwait(false);
                        Interlocked.Add(ref sent, n);
                        Interlocked.Add(ref _bytesSent, n);
                    }
                }
                catch { }
            }, CancellationToken.None);

            var down = Task.Run(async () =>
            {
                var buf = new byte[16384];
                try
                {
                    while (true)
                    {
                        int n = await upstream.ReadAsync(buf, idleCts.Token).ConfigureAwait(false);
                        if (n <= 0) break;
                        idleCts.CancelAfter(idleTimeout);
                        await clientStream.WriteAsync(buf.AsMemory(0, n), idleCts.Token).ConfigureAwait(false);
                        Interlocked.Add(ref recv, n);
                        Interlocked.Add(ref _bytesReceived, n);
                    }
                }
                catch { }
            }, CancellationToken.None);

            await Task.WhenAny(up, down).ConfigureAwait(false);
            idleCts.Cancel();
            await Task.WhenAll(up, down).ConfigureAwait(false);

            record.BytesSent = sent;
            record.BytesReceived = recv;
        }
    }

    private static void AbortClient(TcpClient client)
    {
        try { client.LingerState = new LingerOption(true, 0); } catch { }
        try { client.Dispose(); } catch { }
    }

    public void Stop()
    {
        _cts.Cancel();
        try { _listener4?.Stop(); } catch { }
        try { _listener6?.Stop(); } catch { }
        try { _accept4?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        try { _accept6?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        _listener4 = null;
        _listener6 = null;
    }

    public void Dispose()
    {
        Stop();
        _cts.Dispose();
        _slots.Dispose();
    }
}
