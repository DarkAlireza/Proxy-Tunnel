using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using SecureProxy.Core.Models;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Interception;

/// <summary>
/// Optional WinDivert 2.2 kernel packet redirection engine (enabled only when
/// verified WinDivert.dll + WinDivert64.sys are installed and running elevated).
/// </summary>
public sealed class WinDivertTunnelEngine : IDisposable
{
    private static readonly byte[] LoopbackV4 = [127, 0, 0, 1];
    private static readonly byte[] LoopbackV6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    private readonly ProcessTracker _tracker;
    private readonly NatTable _natTable = new();
    private readonly TransparentTcpRelay _relay;
    private readonly DnsOverTcpForwarder _dnsForwarder = new();
    private readonly ConcurrentDictionary<(byte Proto, ushort LocalPort), int> _socketPids = new();
    private readonly object _sendLock = new();

    private IntPtr _socketHandle = WinDivertNative.InvalidHandleValue;
    private IntPtr _networkHandle = WinDivertNative.InvalidHandleValue;
    private Thread? _socketThread;
    private Thread? _networkThread;
    private volatile bool _running;

    private ProxyProfile _profile = new();
    private string? _password;
    private AppSettings _settings = new();
    private uint _loopbackIfIdx4 = 1;
    private uint _loopbackIfIdx6 = 1;
    private long _udpBlockedLeaks;

    public bool IsRunning => _running;
    public long ActiveConnections => _relay.ActiveConnections;
    public long TotalBytesSent => _relay.TotalBytesSent;
    public long TotalBytesReceived => _relay.TotalBytesReceived;
    public long BlockedLeaks => _relay.BlockedLeaks + Interlocked.Read(ref _udpBlockedLeaks);

    public event Action<ConnectionRecord>? ConnectionLogged;
    public event Action<string>? LogMessage;

    public WinDivertTunnelEngine(ProcessTracker tracker)
    {
        _tracker = tracker;
        _relay = new TransparentTcpRelay(_natTable);
        _relay.ConnectionLogged += r => ConnectionLogged?.Invoke(r);
        _relay.LogMessage += m => LogMessage?.Invoke(m);
    }

    public void UpdateUpstream(ProxyProfile profile, string? passwordPlaintext, AppSettings settings)
    {
        _profile = profile.Clone();
        _password = passwordPlaintext;
        _settings = settings;
        _relay.UpdateUpstream(_profile, _password, _settings);
    }

    public void Start(ProxyProfile profile, string? passwordPlaintext, AppSettings settings)
    {
        if (_running) return;
        if (!PrivilegeHelper.IsAdministrator())
            throw new InvalidOperationException("WinDivert kernel mode requires Administrator privileges.");

        var integrity = BinaryIntegrityChecker.VerifyWinDivert();
        if (integrity.Status != IntegrityStatus.Verified)
            throw new InvalidOperationException(integrity.Summary);

        UpdateUpstream(profile, passwordPlaintext, settings);
        DiscoverLoopbackIndices();
        _relay.Start();

        _socketHandle = WinDivertNative.WinDivertOpen(
            "tcp or udp",
            WinDivertLayer.Socket,
            priority: 10,
            flags: (ulong)(WinDivertFlags.Sniff | WinDivertFlags.RecvOnly));

        if (_socketHandle == WinDivertNative.InvalidHandleValue)
        {
            _relay.Stop();
            throw new InvalidOperationException($"WinDivertOpen(Socket) failed (Win32 error {Marshal.GetLastWin32Error()}).");
        }

        string netFilter = _relay.Port6 > 0
            ? $"(outbound and !loopback and (tcp or udp)) or (loopback and !ipv6 and tcp and tcp.SrcPort == {_relay.Port4}) or (loopback and ipv6 and tcp and tcp.SrcPort == {_relay.Port6})"
            : $"(outbound and !loopback and (tcp or udp)) or (loopback and !ipv6 and tcp and tcp.SrcPort == {_relay.Port4})";

        _networkHandle = WinDivertNative.WinDivertOpen(netFilter, WinDivertLayer.Network, priority: 0, flags: 0);
        if (_networkHandle == WinDivertNative.InvalidHandleValue)
        {
            WinDivertNative.WinDivertClose(_socketHandle);
            _socketHandle = WinDivertNative.InvalidHandleValue;
            _relay.Stop();
            throw new InvalidOperationException($"WinDivertOpen(Network) failed (Win32 error {Marshal.GetLastWin32Error()}).");
        }

        _running = true;
        _socketThread = new Thread(SocketLoop) { IsBackground = true, Name = "WinDivert-Socket" };
        _networkThread = new Thread(NetworkLoop) { IsBackground = true, Name = "WinDivert-Network" };
        _socketThread.Start();
        _networkThread.Start();
        LogMessage?.Invoke($"WinDivert kernel mode active (Relay 127.0.0.1:{_relay.Port4}).");
    }

    private unsafe void SocketLoop()
    {
        while (_running)
        {
            if (!WinDivertNative.WinDivertRecv(_socketHandle, null, 0, out _, out var addr))
            {
                if (!_running) break;
                continue;
            }

            var ev = (WinDivertEvent)addr.Event;
            if (ev is WinDivertEvent.SocketBind or WinDivertEvent.SocketConnect)
            {
                _socketPids[(addr.Protocol, addr.LocalPort)] = (int)addr.ProcessId;
            }
            else if (ev == WinDivertEvent.SocketClose)
            {
                _socketPids.TryRemove((addr.Protocol, addr.LocalPort), out _);
            }
        }
    }

    private unsafe void NetworkLoop()
    {
        var packet = new byte[WinDivertNative.MtuMax];
        long lastEvictTicks = Environment.TickCount64;

        fixed (byte* pPacket = packet)
        {
            while (_running)
            {
                if (!WinDivertNative.WinDivertRecv(_networkHandle, pPacket, (uint)packet.Length, out uint recvLen, out var addr))
                {
                    if (!_running) break;
                    continue;
                }

                if (Environment.TickCount64 - lastEvictTicks > 30_000)
                {
                    _natTable.EvictExpired(TimeSpan.FromMinutes(10));
                    lastEvictTicks = Environment.TickCount64;
                }

                var span = packet.AsSpan(0, (int)recvLen);
                if (!PacketParser.TryParse(span, out var parsed))
                {
                    SendPacketSafe(pPacket, recvLen, ref addr);
                    continue;
                }

                if (addr.Loopback)
                {
                    HandleLoopbackReply(pPacket, span, recvLen, in parsed, ref addr);
                    continue;
                }

                int pid = ResolvePid(parsed.IsIPv6, parsed.Protocol, parsed.SrcPort);
                if (pid <= 0 || !_tracker.IsTargeted(pid, out var processName))
                {
                    SendPacketSafe(pPacket, recvLen, ref addr);
                    continue;
                }

                if (parsed.Protocol == PacketParser.ProtoTcp)
                {
                    HandleTargetedTcp(pPacket, span, recvLen, in parsed, ref addr, pid, processName);
                }
                else if (parsed.Protocol == PacketParser.ProtoUdp)
                {
                    if (!HandleTargetedUdp(span, in parsed, ref addr))
                    {
                        SendPacketSafe(pPacket, recvLen, ref addr);
                    }
                }
            }
        }
    }

    private unsafe void HandleLoopbackReply(byte* pPacket, Span<byte> span, uint recvLen, in ParsedPacket parsed, ref WinDivertAddress addr)
    {
        if (!_natTable.TryGet(parsed.IsIPv6, parsed.DstPort, out var nat) || nat == null)
        {
            SendPacketSafe(pPacket, recvLen, ref addr);
            return;
        }

        PacketParser.RewriteEndpoints(span, parsed, nat.OrigDstIp, nat.OrigDstPort, nat.OrigSrcIp, nat.OrigSrcPort);
        addr.Loopback = false;
        addr.Outbound = false;
        addr.IfIdx = nat.OrigIfIdx;
        addr.SubIfIdx = nat.OrigSubIfIdx;
        WinDivertNative.WinDivertHelperCalcChecksums(pPacket, recvLen, ref addr, 0);
        SendPacketSafe(pPacket, recvLen, ref addr);
    }

    private unsafe void HandleTargetedTcp(byte* pPacket, Span<byte> span, uint recvLen, in ParsedPacket parsed, ref WinDivertAddress addr, int pid, string processName)
    {
        ushort relayPort = (ushort)(parsed.IsIPv6 ? _relay.Port6 : _relay.Port4);
        if (relayPort == 0) return; // Fail closed if IPv6 relay unavailable

        if (parsed.IsTcpSynOnly)
        {
            var entry = new NatEntry
            {
                IsIPv6 = parsed.IsIPv6,
                OrigSrcIp = PacketParser.GetSrcIp(span, parsed).ToArray(),
                OrigSrcPort = parsed.SrcPort,
                OrigDstIp = PacketParser.GetDstIp(span, parsed).ToArray(),
                OrigDstPort = parsed.DstPort,
                OrigIfIdx = addr.IfIdx,
                OrigSubIfIdx = addr.SubIfIdx,
                Pid = pid,
                ProcessName = processName
            };
            _natTable.RegisterOrUpdate(entry);
        }
        else if (!_natTable.TryGet(parsed.IsIPv6, parsed.SrcPort, out _))
        {
            if (_settings.ResetPreExistingConnections)
            {
                var rst = PacketParser.BuildTcpRstResponse(span, parsed);
                if (rst != null)
                {
                    var rstAddr = addr;
                    rstAddr.Outbound = false;
                    rstAddr.Loopback = false;
                    fixed (byte* pRst = rst)
                    {
                        WinDivertNative.WinDivertHelperCalcChecksums(pRst, (uint)rst.Length, ref rstAddr, 0);
                        SendPacketSafe(pRst, (uint)rst.Length, ref rstAddr);
                    }
                }
            }
            Interlocked.Increment(ref _udpBlockedLeaks);
            return;
        }

        var loopbackIp = parsed.IsIPv6 ? LoopbackV6 : LoopbackV4;
        PacketParser.RewriteEndpoints(span, parsed, loopbackIp, parsed.SrcPort, loopbackIp, relayPort);
        addr.Loopback = true;
        addr.Outbound = true;
        addr.IfIdx = parsed.IsIPv6 ? _loopbackIfIdx6 : _loopbackIfIdx4;
        addr.SubIfIdx = 0;
        WinDivertNative.WinDivertHelperCalcChecksums(pPacket, recvLen, ref addr, 0);
        SendPacketSafe(pPacket, recvLen, ref addr);
    }

    private bool HandleTargetedUdp(Span<byte> span, in ParsedPacket parsed, ref WinDivertAddress addr)
    {
        if (parsed.DstPort == 53 && _settings.TunnelDnsViaProxy)
        {
            var queryPayload = span[parsed.PayloadOffset..].ToArray();
            var srcIp = PacketParser.GetSrcIp(span, parsed).ToArray();
            var dstIp = PacketParser.GetDstIp(span, parsed).ToArray();
            var srcPort = parsed.SrcPort;
            var isIPv6 = parsed.IsIPv6;
            var replyAddr = addr;
            replyAddr.Outbound = false;
            replyAddr.Loopback = false;

            _ = Task.Run(async () =>
            {
                try
                {
                    var resp = await _dnsForwarder.ForwardDnsQueryAsync(
                        queryPayload, _profile, _password, _settings.DnsServerIp, _settings.ConnectTimeoutMs, CancellationToken.None).ConfigureAwait(false);
                    if (resp == null)
                    {
                        Interlocked.Increment(ref _udpBlockedLeaks);
                        return;
                    }
                    var replyPkt = PacketParser.BuildUdpDnsReplyPacket(isIPv6, dstIp, 53, srcIp, srcPort, resp);
                    InjectRawInbound(replyPkt, replyAddr);
                }
                catch
                {
                    Interlocked.Increment(ref _udpBlockedLeaks);
                }
            });
            return true;
        }

        if (_settings.BlockUdpLeaks)
        {
            Interlocked.Increment(ref _udpBlockedLeaks);
            return true;
        }

        return false;
    }

    private unsafe void InjectRawInbound(byte[] pkt, WinDivertAddress addr)
    {
        if (!_running || _networkHandle == WinDivertNative.InvalidHandleValue) return;
        fixed (byte* pPkt = pkt)
        {
            WinDivertNative.WinDivertHelperCalcChecksums(pPkt, (uint)pkt.Length, ref addr, 0);
            SendPacketSafe(pPkt, (uint)pkt.Length, ref addr);
        }
    }

    private unsafe void SendPacketSafe(byte* pPacket, uint len, ref WinDivertAddress addr)
    {
        lock (_sendLock)
        {
            if (_networkHandle != WinDivertNative.InvalidHandleValue)
            {
                WinDivertNative.WinDivertSend(_networkHandle, pPacket, len, out _, ref addr);
            }
        }
    }

    private int ResolvePid(bool isIPv6, byte proto, ushort localPort)
    {
        if (_socketPids.TryGetValue((proto, localPort), out int pid))
            return pid;
        return IpHelperNative.TryGetOwningPid(isIPv6, proto, localPort, out int fallbackPid) ? fallbackPid : 0;
    }

    private void DiscoverLoopbackIndices()
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            {
                var props = nic.GetIPProperties();
                var v4 = props.GetIPv4Properties();
                if (v4 != null) _loopbackIfIdx4 = (uint)v4.Index;
                var v6 = props.GetIPv6Properties();
                if (v6 != null) _loopbackIfIdx6 = (uint)v6.Index;
                break;
            }
        }
    }

    public void Stop()
    {
        _running = false;
        if (_socketHandle != WinDivertNative.InvalidHandleValue)
        {
            WinDivertNative.WinDivertShutdown(_socketHandle, WinDivertShutdown.Both);
            WinDivertNative.WinDivertClose(_socketHandle);
            _socketHandle = WinDivertNative.InvalidHandleValue;
        }
        if (_networkHandle != WinDivertNative.InvalidHandleValue)
        {
            WinDivertNative.WinDivertShutdown(_networkHandle, WinDivertShutdown.Both);
            WinDivertNative.WinDivertClose(_networkHandle);
            _networkHandle = WinDivertNative.InvalidHandleValue;
        }
        _socketThread?.Join(1500);
        _networkThread?.Join(1500);
        _relay.Stop();
        _natTable.Clear();
        _socketPids.Clear();
    }

    public void Dispose()
    {
        Stop();
        _relay.Dispose();
    }
}
