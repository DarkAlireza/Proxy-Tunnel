using System.Collections.Concurrent;
using System.Net;

namespace SecureProxy.Core.Interception;

public sealed class NatEntry
{
    public required bool IsIPv6 { get; init; }
    public required byte[] OrigSrcIp { get; init; }
    public required ushort OrigSrcPort { get; init; }
    public required byte[] OrigDstIp { get; init; }
    public required ushort OrigDstPort { get; init; }
    public required uint OrigIfIdx { get; init; }
    public required uint OrigSubIfIdx { get; init; }
    public required int Pid { get; init; }
    public required string ProcessName { get; init; }
    public DateTime CreatedUtc { get; } = DateTime.UtcNow;
    public long LastSeenTicks = DateTime.UtcNow.Ticks;

    public IPAddress GetOrigDstAddress() => new(OrigDstIp);
}

public sealed class NatTable
{
    private readonly ConcurrentDictionary<(bool IsIPv6, ushort ClientPort), NatEntry> _entries = new();

    public void RegisterOrUpdate(NatEntry entry)
    {
        entry.LastSeenTicks = DateTime.UtcNow.Ticks;
        _entries[(entry.IsIPv6, entry.OrigSrcPort)] = entry;
    }

    public bool TryAuthorizeClient(bool isIPv6, ushort clientPort, out NatEntry? entry)
    {
        if (_entries.TryGetValue((isIPv6, clientPort), out entry))
        {
            entry.LastSeenTicks = DateTime.UtcNow.Ticks;
            return true;
        }
        return false;
    }

    public bool TryGet(bool isIPv6, ushort clientPort, out NatEntry? entry) =>
        _entries.TryGetValue((isIPv6, clientPort), out entry);

    public int EvictExpired(TimeSpan maxAge)
    {
        long cutoff = DateTime.UtcNow.Subtract(maxAge).Ticks;
        int removed = 0;
        foreach (var kvp in _entries)
        {
            if (Interlocked.Read(ref kvp.Value.LastSeenTicks) < cutoff)
            {
                if (_entries.TryRemove(kvp.Key, out _))
                    removed++;
            }
        }
        return removed;
    }

    public void Clear() => _entries.Clear();
    public int Count => _entries.Count;
}
