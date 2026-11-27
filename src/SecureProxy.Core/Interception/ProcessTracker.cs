using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using SecureProxy.Core.Models;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Interception;

/// <summary>
/// Thread-safe matcher tracking which executables and running PIDs should be tunneled.
/// Unconditionally excludes the current process unless explicitly enabled for isolated unit tests.
/// </summary>
public sealed class ProcessTracker
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    private readonly int _selfPid = Environment.ProcessId;
    private readonly ConcurrentDictionary<int, (string Name, string? FullPath)> _pidCache = new();
    private readonly object _rulesLock = new();

    private HashSet<string> _targetPaths = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _targetNames = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<int> _targetPids = [];

    public bool AllowSelfForTesting { get; set; }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    public void UpdateRules(IEnumerable<TargetRule> rules)
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pids = new HashSet<int>();

        foreach (var rule in rules)
        {
            if (!rule.Enabled) continue;

            if (rule.Type == TargetRuleType.RunningProcess && rule.ProcessId is > 0 and var pid)
            {
                if (AllowSelfForTesting || pid != _selfPid)
                    pids.Add(pid);
            }

            if (!string.IsNullOrWhiteSpace(rule.ExecutablePath))
            {
                var normalized = InputValidator.NormalizeExecutablePath(rule.ExecutablePath);
                if (!string.IsNullOrEmpty(normalized))
                    paths.Add(normalized);
            }

            if (!string.IsNullOrWhiteSpace(rule.ExecutableName))
            {
                names.Add(rule.ExecutableName.Trim());
            }
        }

        lock (_rulesLock)
        {
            _targetPaths = paths;
            _targetNames = names;
            _targetPids = pids;
        }
    }

    public bool IsTargeted(int pid, out string processName)
    {
        processName = "Unknown";
        if (pid <= 0) return false;
        if (!AllowSelfForTesting && pid == _selfPid)
        {
            processName = "SecureProxy";
            return false;
        }

        var (name, fullPath) = ResolveProcessInfo(pid);
        processName = name;
        return IsMatch(pid, name, fullPath);
    }

    public bool IsMatch(int pid, string? processName, string? fullExecutablePath)
    {
        if (pid <= 0) return false;
        if (!AllowSelfForTesting && pid == _selfPid) return false;

        HashSet<string> paths;
        HashSet<string> names;
        HashSet<int> pids;

        lock (_rulesLock)
        {
            paths = _targetPaths;
            names = _targetNames;
            pids = _targetPids;
        }

        if (pids.Contains(pid))
            return true;

        if (!string.IsNullOrWhiteSpace(fullExecutablePath))
        {
            var normalized = InputValidator.NormalizeExecutablePath(fullExecutablePath);
            if (!string.IsNullOrEmpty(normalized) && paths.Contains(normalized))
                return true;

            var fileName = Path.GetFileName(fullExecutablePath);
            if (!string.IsNullOrEmpty(fileName) && names.Contains(fileName))
                return true;
        }

        if (!string.IsNullOrWhiteSpace(processName))
        {
            var exe = processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? processName
                : processName + ".exe";
            if (names.Contains(processName) || names.Contains(exe))
                return true;
        }

        return false;
    }

    public (string Name, string? FullPath) ResolveProcessInfo(int pid)
    {
        if (_pidCache.TryGetValue(pid, out var cached))
            return cached;

        string? fullPath = TryQueryProcessPath(pid);
        string name = !string.IsNullOrEmpty(fullPath)
            ? Path.GetFileNameWithoutExtension(fullPath)
            : $"PID:{pid}";

        try
        {
            using var proc = Process.GetProcessById(pid);
            name = proc.ProcessName;
            if (string.IsNullOrEmpty(fullPath))
            {
                try { fullPath = proc.MainModule?.FileName; } catch { /* Access denied */ }
            }
        }
        catch
        {
            // Process may have exited or is protected
        }

        var info = (name, fullPath);
        if (_pidCache.Count > 4096) _pidCache.Clear();
        _pidCache[pid] = info;
        return info;
    }

    public void EvictPid(int pid) => _pidCache.TryRemove(pid, out _);

    public IReadOnlyList<RunningProcessInfo> GetRunningProcesses()
    {
        var list = new List<RunningProcessInfo>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id <= 4 || proc.Id == _selfPid)
                    continue;

                var fullPath = TryQueryProcessPath(proc.Id);
                string? title = null;
                try { title = string.IsNullOrWhiteSpace(proc.MainWindowTitle) ? null : proc.MainWindowTitle; } catch { }

                list.Add(new RunningProcessInfo
                {
                    ProcessId = proc.Id,
                    ProcessName = proc.ProcessName,
                    ExecutablePath = fullPath,
                    WindowTitle = title
                });
            }
            catch
            {
                // Skip protected or exited processes
            }
            finally
            {
                proc.Dispose();
            }
        }

        return list
            .OrderByDescending(p => !string.IsNullOrWhiteSpace(p.WindowTitle))
            .ThenBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.ProcessId)
            .ToList();
    }

    private static string? TryQueryProcessPath(int pid)
    {
        var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            uint len = (uint)sb.Capacity;
            if (QueryFullProcessImageName(handle, 0, sb, ref len))
            {
                return InputValidator.NormalizeExecutablePath(sb.ToString(0, (int)len));
            }
            return null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }
}
