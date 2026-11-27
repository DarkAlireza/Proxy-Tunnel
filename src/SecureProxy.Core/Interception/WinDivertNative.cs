using System.Runtime.InteropServices;

namespace SecureProxy.Core.Interception;

public enum WinDivertLayer : byte
{
    Network = 0,
    NetworkForward = 1,
    Flow = 2,
    Socket = 3,
    Reflect = 4
}

public enum WinDivertEvent : byte
{
    NetworkPacket = 0,
    FlowEstablished = 1,
    FlowDeleted = 2,
    SocketBind = 3,
    SocketConnect = 4,
    SocketListen = 5,
    SocketAccept = 6,
    SocketClose = 7
}

[Flags]
public enum WinDivertFlags : ulong
{
    None = 0,
    Sniff = 0x0001,
    Drop = 0x0002,
    RecvOnly = 0x0004,
    SendOnly = 0x0008,
    NoInstall = 0x0010,
    Fragments = 0x0020
}

public enum WinDivertShutdown : uint
{
    Recv = 0x1,
    Send = 0x2,
    Both = 0x3
}

[StructLayout(LayoutKind.Explicit, Size = 80)]
public unsafe struct WinDivertAddress
{
    [FieldOffset(0)] public long Timestamp;
    [FieldOffset(8)] public byte Layer;
    [FieldOffset(9)] public byte Event;
    [FieldOffset(10)] public byte Flags;
    [FieldOffset(11)] public byte Reserved1;
    [FieldOffset(12)] public uint Reserved2;

    // Network layer data
    [FieldOffset(16)] public uint IfIdx;
    [FieldOffset(20)] public uint SubIfIdx;

    // Socket / Flow layer data
    [FieldOffset(16)] public ulong EndpointId;
    [FieldOffset(24)] public ulong ParentEndpointId;
    [FieldOffset(32)] public uint ProcessId;
    [FieldOffset(36)] public fixed uint LocalAddr[4];
    [FieldOffset(52)] public fixed uint RemoteAddr[4];
    [FieldOffset(68)] public ushort LocalPort;
    [FieldOffset(70)] public ushort RemotePort;
    [FieldOffset(72)] public byte Protocol;

    public bool Sniffed
    {
        readonly get => (Flags & 0x01) != 0;
        set => Flags = value ? (byte)(Flags | 0x01) : (byte)(Flags & ~0x01);
    }

    public bool Outbound
    {
        readonly get => (Flags & 0x02) != 0;
        set => Flags = value ? (byte)(Flags | 0x02) : (byte)(Flags & ~0x02);
    }

    public bool Loopback
    {
        readonly get => (Flags & 0x04) != 0;
        set => Flags = value ? (byte)(Flags | 0x04) : (byte)(Flags & ~0x04);
    }

    public bool Impostor
    {
        readonly get => (Flags & 0x08) != 0;
        set => Flags = value ? (byte)(Flags | 0x08) : (byte)(Flags & ~0x08);
    }

    public bool IPv6
    {
        readonly get => (Flags & 0x10) != 0;
        set => Flags = value ? (byte)(Flags | 0x10) : (byte)(Flags & ~0x10);
    }

    public bool IPChecksum
    {
        readonly get => (Flags & 0x20) != 0;
        set => Flags = value ? (byte)(Flags | 0x20) : (byte)(Flags & ~0x20);
    }

    public bool TCPChecksum
    {
        readonly get => (Flags & 0x40) != 0;
        set => Flags = value ? (byte)(Flags | 0x40) : (byte)(Flags & ~0x40);
    }

    public bool UDPChecksum
    {
        readonly get => (Flags & 0x80) != 0;
        set => Flags = value ? (byte)(Flags | 0x80) : (byte)(Flags & ~0x80);
    }
}

public static class WinDivertNative
{
    public static readonly IntPtr InvalidHandleValue = new(-1);
    public const int MtuMax = 40 + 0xFFFF;

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true, CharSet = CharSet.Ansi)]
    public static extern IntPtr WinDivertOpen(
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        WinDivertLayer layer,
        short priority,
        ulong flags);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern unsafe bool WinDivertRecv(
        IntPtr handle,
        byte* pPacket,
        uint packetLen,
        out uint pRecvLen,
        out WinDivertAddress pAddr);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern unsafe bool WinDivertSend(
        IntPtr handle,
        byte* pPacket,
        uint packetLen,
        out uint pSendLen,
        ref WinDivertAddress pAddr);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertShutdown(IntPtr handle, WinDivertShutdown how);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertClose(IntPtr handle);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern unsafe bool WinDivertHelperCalcChecksums(
        byte* pPacket,
        uint packetLen,
        ref WinDivertAddress pAddr,
        ulong flags);
}
