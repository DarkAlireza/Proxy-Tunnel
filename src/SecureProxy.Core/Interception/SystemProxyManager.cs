using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace SecureProxy.Core.Interception;

/// <summary>
/// Manages Windows per-user WinINET System Proxy settings safely with snapshot/restore.
/// </summary>
public sealed class SystemProxyManager : IDisposable
{
    private const string InternetSettingsSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
    private const int INTERNET_OPTION_REFRESH = 37;

    private readonly object _lock = new();
    private bool _applied;
    private int _origEnable;
    private string? _origServer;
    private string? _origOverride;

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    public bool IsApplied
    {
        get { lock (_lock) return _applied; }
    }

    public void Enable(int localPort)
    {
        lock (_lock)
        {
            using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, writable: true)
                ?? throw new InvalidOperationException("Cannot open Windows Internet Settings registry key.");

            if (!_applied)
            {
                _origEnable = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
                _origServer = key.GetValue("ProxyServer") as string;
                _origOverride = key.GetValue("ProxyOverride") as string;
            }

            key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
            key.SetValue("ProxyServer", $"127.0.0.1:{localPort}", RegistryValueKind.String);
            key.SetValue("ProxyOverride", "localhost;127.*;10.*;172.16.*;192.168.*;<local>", RegistryValueKind.String);
            _applied = true;
            NotifyWinInet();
        }
    }

    public void Restore()
    {
        lock (_lock)
        {
            if (!_applied) return;
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, writable: true);
                if (key != null)
                {
                    key.SetValue("ProxyEnable", _origEnable, RegistryValueKind.DWord);
                    if (_origServer != null)
                        key.SetValue("ProxyServer", _origServer, RegistryValueKind.String);
                    else
                        key.DeleteValue("ProxyServer", throwOnMissingValue: false);

                    if (_origOverride != null)
                        key.SetValue("ProxyOverride", _origOverride, RegistryValueKind.String);
                    else
                        key.DeleteValue("ProxyOverride", throwOnMissingValue: false);

                    NotifyWinInet();
                }
            }
            catch
            {
                // Best-effort restore
            }
            finally
            {
                _applied = false;
            }
        }
    }

    private static void NotifyWinInet()
    {
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
    }

    public void Dispose() => Restore();
}
