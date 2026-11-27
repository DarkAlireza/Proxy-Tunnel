using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows.Threading;
using SecureProxy.Core.Interception;
using SecureProxy.Core.Models;
using SecureProxy.Core.Protocols;
using SecureProxy.Core.Security;
using SecureProxy.Core.Services;

namespace SecureProxy.App.ViewModels;

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly SecureConfigStore _configStore;
    private readonly CredentialProtector _protector;
    private readonly TunnelCoordinator _coordinator;
    private readonly Dispatcher _dispatcher;
    private readonly TrafficMeterTracker _trafficMeter = new();
    private readonly NetworkDiagnosticsService _diagnostics = new();

    private bool _isRunning;
    private string _statusTitle = "Idle";
    private string _activeProxyDisplay = "No proxy profile selected";
    private string _statsText = "Connections: 0  |  Up: 0 B  |  Down: 0 B  |  Blocked Leaks: 0";
    private string _elevationBadgeText = "Standard User";
    private bool _isElevated;
    private IntegrityReport _winDivertReport;

    // Live Proxy Traffic Meter properties
    private string _uploadRateText = "0 B/s";
    private string _downloadRateText = "0 B/s";
    private string _totalSentText = "0 B";
    private string _totalReceivedText = "0 B";
    private string _peakUploadText = "Peak: 0 B/s";
    private string _peakDownloadText = "Peak: 0 B/s";
    private double _uploadMeterPercent;
    private double _downloadMeterPercent;

    // IP Detection & Ping properties
    private string _directIpText = "Not checked";
    private string _proxiedIpText = "Not checked";
    private string _ipStatusText = "Click 'Detect IPs' to compare your real IP vs. proxied exit IP.";
    private bool _isCheckingIps;

    private string _pingTargetHost = "cp.cloudflare.com";
    private string _pingTargetPortText = "80";
    private string _directPingText = "—";
    private string _proxiedPingText = "—";
    private string _pingOverheadText = "—";
    private bool _isRunningPing;

    public AppSettings Settings { get; }
    public ObservableCollection<TargetRule> Rules { get; } = [];
    public ObservableCollection<ProxyProfile> Profiles { get; } = [];
    public ObservableCollection<ConnectionRecord> Connections { get; } = [];
    public ObservableCollection<string> SecurityLogs { get; } = [];

    public event PropertyChangedEventHandler? PropertyChanged;

    public bool IsRunning
    {
        get => _isRunning;
        private set { _isRunning = value; OnPropertyChanged(); OnPropertyChanged(nameof(TunnelButtonText)); }
    }

    public string TunnelButtonText => IsRunning ? "Stop Tunneling" : "Start Tunneling";

    public string StatusTitle
    {
        get => _statusTitle;
        private set { _statusTitle = value; OnPropertyChanged(); }
    }

    public string ActiveProxyDisplay
    {
        get => _activeProxyDisplay;
        private set { _activeProxyDisplay = value; OnPropertyChanged(); }
    }

    public string StatsText
    {
        get => _statsText;
        private set { _statsText = value; OnPropertyChanged(); }
    }

    public string ElevationBadgeText
    {
        get => _elevationBadgeText;
        private set { _elevationBadgeText = value; OnPropertyChanged(); }
    }

    public bool IsElevated
    {
        get => _isElevated;
        private set { _isElevated = value; OnPropertyChanged(); OnPropertyChanged(nameof(ShowElevateButton)); }
    }

    public bool ShowElevateButton => !IsElevated;

    public IntegrityReport WinDivertReport
    {
        get => _winDivertReport;
        private set
        {
            _winDivertReport = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(WinDivertAuditText));
            OnPropertyChanged(nameof(CanUseWinDivert));
        }
    }

    public bool CanUseWinDivert => WinDivertReport.Status == IntegrityStatus.Verified;
    public string WinDivertAuditText => WinDivertReport.Summary;
    public string WfpAuditText => _coordinator.WfpStatus;
    public string ModeAuditText => Settings.Mode == TunnelMode.WinDivertKernel
        ? "WinDivert 2.2 Kernel Redirection"
        : "Zero-Driver Secure Mode (Loopback Proxy + WFP)";

    public int? ActiveLocalProxyPort
    {
        get
        {
            var s = _coordinator.GetStats();
            return s.IsRunning && s.LocalProxyPort > 0 ? s.LocalProxyPort : null;
        }
    }

    public string UploadRateText { get => _uploadRateText; private set { _uploadRateText = value; OnPropertyChanged(); } }
    public string DownloadRateText { get => _downloadRateText; private set { _downloadRateText = value; OnPropertyChanged(); } }
    public string TotalSentText { get => _totalSentText; private set { _totalSentText = value; OnPropertyChanged(); } }
    public string TotalReceivedText { get => _totalReceivedText; private set { _totalReceivedText = value; OnPropertyChanged(); } }
    public string PeakUploadText { get => _peakUploadText; private set { _peakUploadText = value; OnPropertyChanged(); } }
    public string PeakDownloadText { get => _peakDownloadText; private set { _peakDownloadText = value; OnPropertyChanged(); } }
    public double UploadMeterPercent { get => _uploadMeterPercent; private set { _uploadMeterPercent = value; OnPropertyChanged(); } }
    public double DownloadMeterPercent { get => _downloadMeterPercent; private set { _downloadMeterPercent = value; OnPropertyChanged(); } }

    public IReadOnlyList<TrafficSample> TrafficHistory => _trafficMeter.GetHistorySnapshot();

    public string DirectIpText { get => _directIpText; private set { _directIpText = value; OnPropertyChanged(); } }
    public string ProxiedIpText { get => _proxiedIpText; private set { _proxiedIpText = value; OnPropertyChanged(); } }
    public string IpStatusText { get => _ipStatusText; private set { _ipStatusText = value; OnPropertyChanged(); } }
    public bool IsCheckingIps { get => _isCheckingIps; private set { _isCheckingIps = value; OnPropertyChanged(); OnPropertyChanged(nameof(CanCheckIps)); } }
    public bool CanCheckIps => !IsCheckingIps;

    public string PingTargetHost { get => _pingTargetHost; set { _pingTargetHost = value; OnPropertyChanged(); } }
    public string PingTargetPortText { get => _pingTargetPortText; set { _pingTargetPortText = value; OnPropertyChanged(); } }
    public string DirectPingText { get => _directPingText; private set { _directPingText = value; OnPropertyChanged(); } }
    public string ProxiedPingText { get => _proxiedPingText; private set { _proxiedPingText = value; OnPropertyChanged(); } }
    public string PingOverheadText { get => _pingOverheadText; private set { _pingOverheadText = value; OnPropertyChanged(); } }
    public bool IsRunningPing { get => _isRunningPing; private set { _isRunningPing = value; OnPropertyChanged(); OnPropertyChanged(nameof(CanRunPing)); } }
    public bool CanRunPing => !IsRunningPing;

    public MainViewModel(
        SecureConfigStore configStore,
        CredentialProtector protector,
        TunnelCoordinator coordinator,
        Dispatcher dispatcher)
    {
        _configStore = configStore;
        _protector = protector;
        _coordinator = coordinator;
        _dispatcher = dispatcher;

        Settings = _configStore.Load();
        foreach (var p in Settings.Profiles) Profiles.Add(p);
        foreach (var r in Settings.Rules) Rules.Add(r);

        IsElevated = PrivilegeHelper.IsAdministrator();
        ElevationBadgeText = IsElevated ? "Administrator (WFP Kill-Switch Ready)" : "Standard User Mode";
        _winDivertReport = BinaryIntegrityChecker.VerifyWinDivert();

        if (!CanUseWinDivert && Settings.Mode == TunnelMode.WinDivertKernel)
        {
            Settings.Mode = TunnelMode.UserModeProxy;
        }

        _coordinator.ConnectionLogged += rec => _dispatcher.BeginInvoke(() =>
        {
            Connections.Insert(0, rec);
            while (Connections.Count > 300)
                Connections.RemoveAt(Connections.Count - 1);
        });

        _coordinator.LogMessage += msg => _dispatcher.BeginInvoke(() => AppendLog(msg));

        UpdateActiveProxyBanner();
        AppendLog("Proxy Tunnel initialized. Credentials protected via Windows DPAPI.");
    }

    public ProxyProfile? GetActiveProfile() =>
        Profiles.FirstOrDefault(p => p.IsActive) ?? Profiles.FirstOrDefault();

    public void SaveSettings()
    {
        Settings.Profiles = [.. Profiles];
        Settings.Rules = [.. Rules];
        _configStore.Save(Settings);
        _coordinator.RefreshRules(Settings);
        UpdateActiveProxyBanner();
        OnPropertyChanged(nameof(ModeAuditText));
        OnPropertyChanged(nameof(WfpAuditText));
    }

    public void SetActiveProfile(ProxyProfile profile)
    {
        foreach (var p in Profiles) p.IsActive = p.Id == profile.Id;
        SaveSettings();
        var snapshot = Profiles.ToList();
        Profiles.Clear();
        foreach (var p in snapshot) Profiles.Add(p);
        AppendLog($"Active proxy switched to '{profile.Name}'.");
    }

    public ProxyProfile ImportDetectedProxy(DetectedProxyInfo info)
    {
        var existing = Profiles.FirstOrDefault(p =>
            string.Equals(p.Host, info.Host, StringComparison.OrdinalIgnoreCase) &&
            p.Port == info.Port &&
            p.Protocol == info.Protocol);

        if (existing != null)
        {
            SetActiveProfile(existing);
            AppendLog($"Selected existing detected proxy '{existing.Name}' ({info.Endpoint}).");
            return existing;
        }

        var created = info.ToProxyProfile();
        Profiles.Add(created);
        SetActiveProfile(created);
        AppendLog($"Imported detected {info.ProtocolText} proxy '{created.Name}' ({info.Endpoint}).");
        return created;
    }

    public void AddOrUpdateProfile(ProxyProfile profile)
    {
        var idx = -1;
        for (int i = 0; i < Profiles.Count; i++)
        {
            if (Profiles[i].Id == profile.Id) { idx = i; break; }
        }

        if (idx >= 0)
            Profiles[idx] = profile;
        else
        {
            if (Profiles.Count == 0) profile.IsActive = true;
            Profiles.Add(profile);
        }
        SaveSettings();
    }

    public void RemoveProfile(ProxyProfile profile)
    {
        Profiles.Remove(profile);
        if (Profiles.Count > 0 && !Profiles.Any(p => p.IsActive))
            Profiles[0].IsActive = true;
        SaveSettings();
    }

    public void AddRule(TargetRule rule)
    {
        bool duplicate = Rules.Any(r =>
            r.Type == rule.Type &&
            string.Equals(r.ExecutablePath, rule.ExecutablePath, StringComparison.OrdinalIgnoreCase) &&
            r.ProcessId == rule.ProcessId);

        if (!duplicate)
        {
            Rules.Add(rule);
            SaveSettings();
            AppendLog($"Added target rule: {rule.DisplayName} ({rule.TargetDetail})");
        }
    }

    public void RemoveRule(TargetRule rule)
    {
        Rules.Remove(rule);
        SaveSettings();
        AppendLog($"Removed target rule: {rule.DisplayName}");
    }

    public void StartTunneling()
    {
        var profile = GetActiveProfile()
            ?? throw new InvalidOperationException("Add and select a Proxy Profile before starting tunneling.");

        if (!Rules.Any(r => r.Enabled))
            throw new InvalidOperationException("Add at least one enabled target executable or running process.");

        SaveSettings();
        _coordinator.Start(profile, Settings);
        IsRunning = true;
        var stats = _coordinator.GetStats();
        StatusTitle = stats.ActiveMode == TunnelMode.WinDivertKernel
            ? $"Active (WinDivert Kernel) -> {profile.Name}"
            : $"Active (127.0.0.1:{stats.LocalProxyPort}) -> {profile.Name}";
        OnPropertyChanged(nameof(WfpAuditText));
    }

    public void StopTunneling()
    {
        _coordinator.Stop();
        IsRunning = false;
        StatusTitle = "Idle";
        OnPropertyChanged(nameof(WfpAuditText));
        RefreshStats();
    }

    public int LaunchAndTunnel(string exePath, string? args = null)
    {
        var fileName = Path.GetFileName(exePath);
        AddRule(new TargetRule
        {
            Type = TargetRuleType.Executable,
            DisplayName = Path.GetFileNameWithoutExtension(exePath),
            ExecutablePath = InputValidator.NormalizeExecutablePath(exePath),
            ExecutableName = fileName,
            Enabled = true
        });

        if (!IsRunning && GetActiveProfile() != null)
        {
            StartTunneling();
        }

        return _coordinator.LaunchExecutable(exePath, args);
    }

    public async Task<ProxyTestResult> TestProfileAsync(ProxyProfile profile)
    {
        var client = UpstreamProxyFactory.GetClient(profile.Protocol);
        var pwd = _protector.Unprotect(profile.EncryptedPassword);
        var res = await client.TestConnectionAsync(profile, pwd, Settings.ConnectTimeoutMs, CancellationToken.None);
        AppendLog($"Proxy test [{profile.Name}]: {(res.Success ? "PASS" : "FAIL")} - {res.Message}");
        return res;
    }

    public async Task DetectIpsAsync()
    {
        if (IsCheckingIps) return;
        IsCheckingIps = true;
        DirectIpText = "Checking...";
        ProxiedIpText = GetActiveProfile() != null ? "Checking..." : "No active proxy";
        IpStatusText = "Querying direct and proxied public IP endpoints...";

        try
        {
            var profile = GetActiveProfile();
            var pwd = profile != null ? _protector.Unprotect(profile.EncryptedPassword) : null;
            var res = await _diagnostics.DetectIpsAsync(profile, pwd, Settings.ConnectTimeoutMs);

            DirectIpText = res.DirectIp ?? $"Failed ({res.DirectError})";
            ProxiedIpText = res.ProxiedIp ?? $"Failed ({res.ProxiedError})";

            if (res.IsMasked)
                IpStatusText = $"IP Masked: Direct ({res.DirectIp}) != Proxy Exit ({res.ProxiedIp})";
            else if (res.DirectIp != null && res.ProxiedIp != null)
                IpStatusText = $"Warning: Proxied IP matches Direct IP ({res.DirectIp})";
            else
                IpStatusText = "IP check completed with partial errors.";

            AppendLog($"IP Detection -> Direct: {DirectIpText} | Proxied: {ProxiedIpText}");
        }
        finally
        {
            IsCheckingIps = false;
        }
    }

    public async Task RunPingAsync()
    {
        if (IsRunningPing) return;

        var host = PingTargetHost.Trim();
        if (!InputValidator.IsValidHost(host))
        {
            PingOverheadText = "Invalid target host";
            return;
        }

        if (!int.TryParse(PingTargetPortText.Trim(), out int port) || !InputValidator.IsValidPort(port))
        {
            PingOverheadText = "Port must be 1..65535";
            return;
        }

        IsRunningPing = true;
        DirectPingText = "Pinging...";
        ProxiedPingText = GetActiveProfile() != null ? "Pinging..." : "No active proxy";
        PingOverheadText = "Measuring...";

        try
        {
            var profile = GetActiveProfile();
            var pwd = profile != null ? _protector.Unprotect(profile.EncryptedPassword) : null;
            var res = await _diagnostics.RunPingComparisonAsync(host, port, profile, pwd, sampleCount: 3, Settings.ConnectTimeoutMs);

            DirectPingText = res.Direct.Success
                ? $"{res.Direct.AvgMs:F1} ms avg  (min {res.Direct.MinMs:F1} / max {res.Direct.MaxMs:F1} ms, {res.Direct.SamplesSucceeded}/{res.Direct.SamplesTotal})"
                : $"Failed ({res.Direct.Error})";

            ProxiedPingText = res.Proxied.Success
                ? $"{res.Proxied.AvgMs:F1} ms avg  (min {res.Proxied.MinMs:F1} / max {res.Proxied.MaxMs:F1} ms, {res.Proxied.SamplesSucceeded}/{res.Proxied.SamplesTotal})"
                : $"Failed ({res.Proxied.Error})";

            PingOverheadText = res.OverheadMs.HasValue
                ? (res.OverheadMs.Value >= 0 ? $"+{res.OverheadMs.Value:F1} ms proxy overhead" : $"{res.OverheadMs.Value:F1} ms (faster via proxy)")
                : "Unavailable";

            AppendLog($"Ping [{host}:{port}] -> Direct: {DirectPingText} | Proxied: {ProxiedPingText}");
        }
        finally
        {
            IsRunningPing = false;
        }
    }

    public void ResetTrafficMeter()
    {
        var s = _coordinator.GetStats();
        _trafficMeter.Reset(s.TunneledBytesSent, s.TunneledBytesReceived);
        UpdateMeterBindings();
    }

    public void RefreshStats()
    {
        var s = _coordinator.GetStats();
        _trafficMeter.RecordSample(s.TunneledBytesSent, s.TunneledBytesReceived);
        UpdateMeterBindings();

        StatsText = $"Connections: {s.ActiveConnections}  |  Proxy Up: {TrafficMeterTracker.FormatBytes(_trafficMeter.TotalSentBytes)}  |  Proxy Down: {TrafficMeterTracker.FormatBytes(_trafficMeter.TotalReceivedBytes)}  |  Blocked Leaks: {s.BlockedLeaks}";
    }

    private void UpdateMeterBindings()
    {
        UploadRateText = TrafficMeterTracker.FormatRate(_trafficMeter.CurrentUploadBytesPerSec);
        DownloadRateText = TrafficMeterTracker.FormatRate(_trafficMeter.CurrentDownloadBytesPerSec);
        TotalSentText = TrafficMeterTracker.FormatBytes(_trafficMeter.TotalSentBytes);
        TotalReceivedText = TrafficMeterTracker.FormatBytes(_trafficMeter.TotalReceivedBytes);
        PeakUploadText = $"Peak: {TrafficMeterTracker.FormatRate(_trafficMeter.PeakUploadBytesPerSec)}";
        PeakDownloadText = $"Peak: {TrafficMeterTracker.FormatRate(_trafficMeter.PeakDownloadBytesPerSec)}";

        double maxScale = Math.Max(1024.0, Math.Max(_trafficMeter.PeakUploadBytesPerSec, _trafficMeter.PeakDownloadBytesPerSec));
        UploadMeterPercent = Math.Clamp((_trafficMeter.CurrentUploadBytesPerSec / maxScale) * 100.0, 0, 100);
        DownloadMeterPercent = Math.Clamp((_trafficMeter.CurrentDownloadBytesPerSec / maxScale) * 100.0, 0, 100);
    }

    public void RefreshIntegrity() => WinDivertReport = BinaryIntegrityChecker.VerifyWinDivert();

    public void AppendLog(string message)
    {
        SecurityLogs.Insert(0, $"[{DateTime.Now:HH:mm:ss}] {message}");
        while (SecurityLogs.Count > 500)
            SecurityLogs.RemoveAt(SecurityLogs.Count - 1);
    }

    private void UpdateActiveProxyBanner()
    {
        var active = GetActiveProfile();
        ActiveProxyDisplay = active == null ? "No proxy profile configured" : $"{active.Name} ({active.DisplaySummary})";
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
