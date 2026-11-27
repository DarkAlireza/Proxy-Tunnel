using SecureProxy.Core.Models;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Interception;

/// <summary>
/// Unified lifecycle coordinator for Zero-Driver Secure Mode (LocalProxyServer +
/// SystemProxyManager + WFP Kill-Switch) and optional WinDivert Kernel Mode.
/// </summary>
public sealed class TunnelCoordinator : IDisposable
{
    private readonly ProcessTracker _processTracker = new();
    private readonly LocalProxyServer _localProxy;
    private readonly SystemProxyManager _systemProxy = new();
    private readonly WfpKillSwitchManager _wfpKillSwitch = new();
    private readonly WinDivertTunnelEngine _winDivertEngine;
    private readonly CredentialProtector _protector;

    private bool _isRunning;
    private TunnelMode _activeMode = TunnelMode.UserModeProxy;
    private AppSettings _settings = new();

    public ProcessTracker ProcessTracker => _processTracker;
    public bool IsRunning => _isRunning;
    public TunnelMode ActiveMode => _activeMode;
    public string WfpStatus => _wfpKillSwitch.LastStatus;

    public event Action<ConnectionRecord>? ConnectionLogged;
    public event Action<string>? LogMessage;

    public TunnelCoordinator(CredentialProtector protector)
    {
        _protector = protector;
        _localProxy = new LocalProxyServer(_processTracker);
        _localProxy.ConnectionLogged += r => ConnectionLogged?.Invoke(r);
        _localProxy.LogMessage += m => LogMessage?.Invoke(m);

        _winDivertEngine = new WinDivertTunnelEngine(_processTracker);
        _winDivertEngine.ConnectionLogged += r => ConnectionLogged?.Invoke(r);
        _winDivertEngine.LogMessage += m => LogMessage?.Invoke(m);
    }

    public void Start(ProxyProfile profile, AppSettings settings)
    {
        if (_isRunning) return;

        _settings = settings;
        _processTracker.UpdateRules(settings.Rules);
        var password = _protector.Unprotect(profile.EncryptedPassword);

        if (settings.Mode == TunnelMode.WinDivertKernel)
        {
            _winDivertEngine.Start(profile, password, settings);
            _activeMode = TunnelMode.WinDivertKernel;
            _isRunning = true;
            return;
        }

        _localProxy.UpdateUpstream(profile, password, settings);
        int port = _localProxy.Start(settings.LocalProxyPort);

        if (settings.EnableSystemProxyRouting)
        {
            _systemProxy.Enable(port);
            LogMessage?.Invoke($"Windows System Proxy enabled -> 127.0.0.1:{port} (selective per-process routing).");
        }

        if (settings.EnableWfpKillSwitch)
        {
            _wfpKillSwitch.ApplyRules(settings.Rules, port);
            LogMessage?.Invoke(_wfpKillSwitch.LastStatus);
        }

        _activeMode = TunnelMode.UserModeProxy;
        _isRunning = true;
    }

    public void RefreshRules(AppSettings settings)
    {
        _settings = settings;
        _processTracker.UpdateRules(settings.Rules);
        if (_isRunning && _activeMode == TunnelMode.UserModeProxy && settings.EnableWfpKillSwitch)
        {
            _wfpKillSwitch.ApplyRules(settings.Rules, _localProxy.ListeningPort);
        }
    }

    public int LaunchExecutable(string executablePath, string? arguments)
    {
        int port = _isRunning && _activeMode == TunnelMode.UserModeProxy ? _localProxy.ListeningPort : 0;
        int pid = ExecutableLauncher.Launch(executablePath, arguments, port);
        LogMessage?.Invoke($"Launched '{Path.GetFileName(executablePath)}' (PID {pid})" +
                           (port > 0 ? $" routed through 127.0.0.1:{port}." : "."));
        return pid;
    }

    public TunnelStats GetStats() => _activeMode == TunnelMode.WinDivertKernel && _isRunning
        ? new TunnelStats(
            true,
            TunnelMode.WinDivertKernel,
            0,
            _winDivertEngine.ActiveConnections,
            _winDivertEngine.TotalBytesSent,
            _winDivertEngine.TotalBytesReceived,
            _winDivertEngine.TotalBytesSent,
            _winDivertEngine.TotalBytesReceived,
            _winDivertEngine.BlockedLeaks,
            false,
            false)
        : new TunnelStats(
            _isRunning,
            TunnelMode.UserModeProxy,
            _isRunning ? _localProxy.ListeningPort : 0,
            _localProxy.ActiveConnections,
            _localProxy.TotalBytesSent,
            _localProxy.TotalBytesReceived,
            _localProxy.TunneledBytesSent,
            _localProxy.TunneledBytesReceived,
            _localProxy.BlockedLeaks,
            _systemProxy.IsApplied,
            _wfpKillSwitch.IsActive);

    public void Stop()
    {
        if (!_isRunning) return;

        _wfpKillSwitch.Stop();
        _systemProxy.Restore();
        _localProxy.Stop();
        _winDivertEngine.Stop();
        _isRunning = false;
        LogMessage?.Invoke("Tunneling stopped. System proxy & WFP filters restored.");
    }

    public void Dispose()
    {
        Stop();
        _wfpKillSwitch.Dispose();
        _systemProxy.Dispose();
        _localProxy.Dispose();
        _winDivertEngine.Dispose();
    }
}
