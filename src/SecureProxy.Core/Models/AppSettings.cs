namespace SecureProxy.Core.Models;

public enum TunnelMode
{
    UserModeProxy,
    WinDivertKernel
}

public sealed class AppSettings
{
    public TunnelMode Mode { get; set; } = TunnelMode.UserModeProxy;
    public int LocalProxyPort { get; set; } = 10809;
    public bool EnableSystemProxyRouting { get; set; } = true;
    public bool StrictAllowlistMode { get; set; } = false;
    public bool EnableWfpKillSwitch { get; set; } = true;

    public bool FailClosedKillSwitch { get; set; } = true;
    public bool TunnelDnsViaProxy { get; set; } = true;
    public string DnsServerIp { get; set; } = "1.1.1.1";
    public bool BlockUdpLeaks { get; set; } = true;
    public bool RemoteDnsViaSni { get; set; } = true;
    public bool ResetPreExistingConnections { get; set; } = true;

    public bool MinimizeToTray { get; set; } = true;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool ShowTrayNotifications { get; set; } = true;

    public int ConnectTimeoutMs { get; set; } = 10000;
    public int IdleTimeoutSeconds { get; set; } = 300;

    public List<ProxyProfile> Profiles { get; set; } = [];
    public List<TargetRule> Rules { get; set; } = [];
}
