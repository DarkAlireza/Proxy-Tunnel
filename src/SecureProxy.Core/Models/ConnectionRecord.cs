namespace SecureProxy.Core.Models;

public enum ConnectionRoute
{
    Tunneled,
    Direct,
    Blocked
}

public sealed class ConnectionRecord
{
    public DateTime TimestampUtc { get; init; } = DateTime.UtcNow;
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string Destination { get; init; } = string.Empty;
    public string Protocol { get; init; } = "TCP";
    public ConnectionRoute Route { get; init; }
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public string? Note { get; init; }

    public string LocalTimeText => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");
    public string ProcessDisplay => ProcessId > 0 ? $"{ProcessName} ({ProcessId})" : ProcessName;
}

public sealed class RunningProcessInfo
{
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string? ExecutablePath { get; init; }
    public string? WindowTitle { get; init; }

    public string ExecutableFileName => string.IsNullOrWhiteSpace(ExecutablePath)
        ? $"{ProcessName}.exe"
        : Path.GetFileName(ExecutablePath);
}

public sealed record TunnelStats(
    bool IsRunning,
    TunnelMode ActiveMode,
    int LocalProxyPort,
    long ActiveConnections,
    long TotalBytesSent,
    long TotalBytesReceived,
    long TunneledBytesSent,
    long TunneledBytesReceived,
    long BlockedLeaks,
    bool SystemProxyActive,
    bool WfpKillSwitchActive);
