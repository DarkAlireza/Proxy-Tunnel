using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace SecureProxy.Core.Interception;

public sealed record ListeningTcpEndpoint(IPAddress LocalAddress, int Port, int ProcessId);

/// <summary>
/// Maps active TCP/UDP sockets to owning Windows Process IDs via iphlpapi.dll.
/// </summary>
public static class IpHelperNative
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const int NO_ERROR = 0;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucRemoteAddr;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibUdpRowOwnerPid
    {
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibUdp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        public uint dwOwningPid;
    }

    private static ushort DecodePort(uint rawPort) =>
        (ushort)(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF));

    public static IReadOnlyList<ListeningTcpEndpoint> GetListeningTcpEndpoints()
    {
        const uint MibTcpStateListen = 2;
        var results = new List<ListeningTcpEndpoint>();
        int size = 0;
        int res = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (res != ERROR_INSUFFICIENT_BUFFER || size <= 0) return results;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
                return results;

            int count = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                if (row.dwState == MibTcpStateListen && row.dwOwningPid > 0)
                {
                    var ip = new IPAddress((long)row.dwLocalAddr);
                    if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any))
                    {
                        results.Add(new ListeningTcpEndpoint(ip, DecodePort(row.dwLocalPort), (int)row.dwOwningPid));
                    }
                }
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return results;
    }

    /// <summary>
    /// Resolves the exact Windows PID that initiated a loopback TCP connection to our local proxy server.
    /// </summary>
    public static bool TryGetOwningPidForLoopbackClient(IPEndPoint clientEndPoint, IPEndPoint serverEndPoint, out int pid)
    {
        pid = 0;
        var clientPort = (ushort)clientEndPoint.Port;
        var serverPort = (ushort)serverEndPoint.Port;

        if (clientEndPoint.AddressFamily == AddressFamily.InterNetwork)
        {
            return TryFindTcp4Pid(clientPort, serverPort, requireRemoteMatch: true, out pid);
        }

        if (clientEndPoint.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return TryFindTcp6Pid(clientPort, serverPort, requireRemoteMatch: true, out pid);
        }

        return false;
    }

    public static bool TryGetOwningPid(bool isIPv6, byte protocol, ushort localPort, out int pid)
    {
        pid = 0;
        if (protocol == 6)
        {
            return isIPv6
                ? TryFindTcp6Pid(localPort, 0, requireRemoteMatch: false, out pid)
                : TryFindTcp4Pid(localPort, 0, requireRemoteMatch: false, out pid);
        }
        if (protocol == 17)
        {
            return isIPv6
                ? TryFindUdp6Pid(localPort, out pid)
                : TryFindUdp4Pid(localPort, out pid);
        }
        return false;
    }

    private static bool TryFindTcp4Pid(ushort localPort, ushort remotePort, bool requireRemoteMatch, out int pid)
    {
        pid = 0;
        int size = 0;
        int res = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (res != ERROR_INSUFFICIENT_BUFFER || size <= 0) return false;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
                return false;

            int count = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                if (DecodePort(row.dwLocalPort) == localPort &&
                    (!requireRemoteMatch || DecodePort(row.dwRemotePort) == remotePort) &&
                    row.dwOwningPid > 0)
                {
                    pid = (int)row.dwOwningPid;
                    return true;
                }
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool TryFindTcp6Pid(ushort localPort, ushort remotePort, bool requireRemoteMatch, out int pid)
    {
        pid = 0;
        int size = 0;
        int res = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        if (res != ERROR_INSUFFICIENT_BUFFER || size <= 0) return false;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
                return false;

            int count = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MibTcp6RowOwnerPid>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibTcp6RowOwnerPid>(rowPtr);
                if (DecodePort(row.dwLocalPort) == localPort &&
                    (!requireRemoteMatch || DecodePort(row.dwRemotePort) == remotePort) &&
                    row.dwOwningPid > 0)
                {
                    pid = (int)row.dwOwningPid;
                    return true;
                }
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool TryFindUdp4Pid(ushort localPort, out int pid)
    {
        pid = 0;
        int size = 0;
        int res = GetExtendedUdpTable(IntPtr.Zero, ref size, false, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (res != ERROR_INSUFFICIENT_BUFFER || size <= 0) return false;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buffer, ref size, false, AF_INET, UDP_TABLE_OWNER_PID, 0) != NO_ERROR)
                return false;

            int count = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MibUdpRowOwnerPid>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibUdpRowOwnerPid>(rowPtr);
                if (DecodePort(row.dwLocalPort) == localPort && row.dwOwningPid > 0)
                {
                    pid = (int)row.dwOwningPid;
                    return true;
                }
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool TryFindUdp6Pid(ushort localPort, out int pid)
    {
        pid = 0;
        int size = 0;
        int res = GetExtendedUdpTable(IntPtr.Zero, ref size, false, AF_INET6, UDP_TABLE_OWNER_PID, 0);
        if (res != ERROR_INSUFFICIENT_BUFFER || size <= 0) return false;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buffer, ref size, false, AF_INET6, UDP_TABLE_OWNER_PID, 0) != NO_ERROR)
                return false;

            int count = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MibUdp6RowOwnerPid>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibUdp6RowOwnerPid>(rowPtr);
                if (DecodePort(row.dwLocalPort) == localPort && row.dwOwningPid > 0)
                {
                    pid = (int)row.dwOwningPid;
                    return true;
                }
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }
}
