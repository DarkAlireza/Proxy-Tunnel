using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Forms;
using System.Windows.Media;
using System.Windows.Threading;
using SecureProxy.App.Services;
using SecureProxy.App.ViewModels;
using SecureProxy.Core.Interception;
using SecureProxy.Core.Models;
using SecureProxy.Core.Security;

namespace SecureProxy.App.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly CredentialProtector _protector;
    private readonly TunnelCoordinator _coordinator;
    private readonly TrayNotificationService _tray;
    private readonly DispatcherTimer _statsTimer;
    private bool _isExplicitExit;
    private bool _minimizedTipShownOnce;

    public MainWindow(
        SecureConfigStore configStore,
        CredentialProtector protector,
        TunnelCoordinator coordinator,
        TrayNotificationService tray)
    {
        InitializeComponent();

        _protector = protector;
        _coordinator = coordinator;
        _tray = tray;
        _vm = new MainViewModel(configStore, protector, coordinator, Dispatcher);
        DataContext = _vm;

        LoadSettingsIntoControls();

        _tray.RestoreRequested += () => Dispatcher.Invoke(RestoreFromTray);
        _tray.ToggleTunnelRequested += () => Dispatcher.Invoke(() => ToggleTunnel_Click(this, new RoutedEventArgs()));
        _tray.LaunchAppRequested += () => Dispatcher.Invoke(() =>
        {
            RestoreFromTray();
            LaunchExecutable_Click(this, new RoutedEventArgs());
        });
        _tray.ExitRequested += () => Dispatcher.Invoke(() =>
        {
            _isExplicitExit = true;
            ((App)System.Windows.Application.Current).ExitApplication();
        });

        _statsTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _statsTimer.Tick += (_, _) =>
        {
            _vm.RefreshStats();
            RenderTrafficSparkline();
        };
        _statsTimer.Start();

        RulesGrid.CurrentCellChanged += (_, _) => _vm.SaveSettings();
        UpdateTrayAndButtonState();
    }

    private void LoadSettingsIntoControls()
    {
        ModeBox.ItemsSource = Enum.GetValues<TunnelMode>();
        ModeBox.SelectedItem = _vm.Settings.Mode;
        LocalPortBox.Text = _vm.Settings.LocalProxyPort.ToString();
        SysProxyBox.IsChecked = _vm.Settings.EnableSystemProxyRouting;
        WfpKillSwitchBox.IsChecked = _vm.Settings.EnableWfpKillSwitch;
        FailClosedBox.IsChecked = _vm.Settings.FailClosedKillSwitch;
        StrictAllowlistBox.IsChecked = _vm.Settings.StrictAllowlistMode;
        MinimizeToTrayBox.IsChecked = _vm.Settings.MinimizeToTray;
        MinimizeOnCloseBox.IsChecked = _vm.Settings.MinimizeToTrayOnClose;
        ShowNotificationsBox.IsChecked = _vm.Settings.ShowTrayNotifications;
    }

    protected override void OnStateChanged(EventArgs e)
    {
        base.OnStateChanged(e);
        if (WindowState == WindowState.Minimized && _vm.Settings.MinimizeToTray)
        {
            HideToTray();
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_isExplicitExit && _vm.Settings.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            HideToTray();
            return;
        }
        _statsTimer.Stop();
        base.OnClosing(e);
    }

    private void HideToTray()
    {
        ShowInTaskbar = false;
        Hide();

        if (_vm.Settings.ShowTrayNotifications)
        {
            var active = _vm.GetActiveProfile();
            var statusMsg = _vm.IsRunning && active != null
                ? $"Tunneling active via {active.Name}. Click this notification or the tray icon to open Proxy Tunnel."
                : "Running in background. Click this notification or the tray icon to open Proxy Tunnel.";
            _tray.ShowNotification("Proxy Tunnel Minimized", statusMsg, ToolTipIcon.Info, 4000);
            _minimizedTipShownOnce = true;
        }
    }

    public void RestoreFromTray()
    {
        Show();
        ShowInTaskbar = true;
        WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    private void UpdateTrayAndButtonState()
    {
        if (_vm.IsRunning)
        {
            ToggleTunnelBtn.Style = (Style)FindResource("DangerButton");
            var active = _vm.GetActiveProfile();
            _tray.UpdateState(TrayVisualState.Active, $"Active: {active?.Name ?? "Proxy"}", isRunning: true);
        }
        else
        {
            ToggleTunnelBtn.Style = (Style)FindResource("SuccessButton");
            _tray.UpdateState(TrayVisualState.Idle, "Idle", isRunning: false);
        }
    }

    private void ToggleTunnel_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_vm.IsRunning)
            {
                _vm.StopTunneling();
                if (_vm.Settings.ShowTrayNotifications && (!IsVisible || _minimizedTipShownOnce))
                {
                    _tray.ShowNotification("Proxy Tunnel Stopped", "Tunneling stopped and system proxy restored.", ToolTipIcon.Info);
                }
            }
            else
            {
                _vm.StartTunneling();
                if (_vm.Settings.ShowTrayNotifications && !IsVisible)
                {
                    _tray.ShowNotification("Proxy Tunnel Active", _vm.StatusTitle, ToolTipIcon.Info);
                }
            }
            UpdateTrayAndButtonState();
        }
        catch (Exception ex)
        {
            _tray.UpdateState(TrayVisualState.Error, "Error", _vm.IsRunning);
            System.Windows.MessageBox.Show(ex.Message, "Proxy Tunnel", MessageBoxButton.OK, MessageBoxImage.Warning);
            UpdateTrayAndButtonState();
        }
    }

    private void AddExecutable_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Target Executable",
            Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) != true) return;

        var normalized = InputValidator.NormalizeExecutablePath(dlg.FileName);
        if (string.IsNullOrEmpty(normalized)) return;

        _vm.AddRule(new TargetRule
        {
            Type = TargetRuleType.Executable,
            DisplayName = Path.GetFileNameWithoutExtension(normalized),
            ExecutablePath = normalized,
            ExecutableName = Path.GetFileName(normalized),
            Enabled = true
        });
    }

    private void LaunchExecutable_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Executable to Launch & Tunnel",
            Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) != true) return;

        try
        {
            int pid = _vm.LaunchAndTunnel(dlg.FileName);
            UpdateTrayAndButtonState();
            if (_vm.Settings.ShowTrayNotifications)
            {
                _tray.ShowNotification("App Tunneled", $"Launched {Path.GetFileName(dlg.FileName)} (PID {pid}) through proxy.", ToolTipIcon.Info);
            }
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show($"Failed to launch executable: {ex.Message}", "Launch Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void AttachProcess_Click(object sender, RoutedEventArgs e)
    {
        var picker = new ProcessPickerDialog(_coordinator.ProcessTracker) { Owner = this };
        if (picker.ShowDialog() != true || picker.SelectedProcess == null) return;

        var proc = picker.SelectedProcess;
        _vm.AddRule(new TargetRule
        {
            Type = TargetRuleType.RunningProcess,
            DisplayName = proc.ProcessName,
            ProcessId = proc.ProcessId,
            ExecutablePath = picker.MatchByExecutable ? proc.ExecutablePath : null,
            ExecutableName = picker.MatchByExecutable ? proc.ExecutableFileName : null,
            Enabled = true
        });
    }

    private void RemoveRule_Click(object sender, RoutedEventArgs e)
    {
        if (RulesGrid.SelectedItem is TargetRule rule)
        {
            _vm.RemoveRule(rule);
        }
    }

    private void AddProxy_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new ProxyEditorDialog(_protector) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            _vm.AddOrUpdateProfile(dlg.ResultProfile);
        }
    }

    private void DetectProxies_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new DetectedProxiesDialog(_coordinator.ProcessTracker, _vm.ActiveLocalProxyPort) { Owner = this };
        if (dlg.ShowDialog() != true || dlg.SelectedProxy == null) return;

        var profile = _vm.ImportDetectedProxy(dlg.SelectedProxy);
        if (dlg.SelectedProxy.RequiresAuth && !profile.HasStoredSecret)
        {
            var editor = new ProxyEditorDialog(_protector, profile) { Owner = this };
            if (editor.ShowDialog() == true)
            {
                _vm.AddOrUpdateProfile(editor.ResultProfile);
            }
        }
    }

    private async void DetectIps_Click(object sender, RoutedEventArgs e) => await _vm.DetectIpsAsync();

    private async void RunPing_Click(object sender, RoutedEventArgs e) => await _vm.RunPingAsync();

    private void ResetMeter_Click(object sender, RoutedEventArgs e)
    {
        _vm.ResetTrafficMeter();
        RenderTrafficSparkline();
    }

    private void TrafficCanvas_SizeChanged(object sender, SizeChangedEventArgs e) => RenderTrafficSparkline();

    private void RenderTrafficSparkline()
    {
        double w = TrafficCanvas.ActualWidth;
        double h = TrafficCanvas.ActualHeight;
        if (w <= 4 || h <= 4) return;

        var history = _vm.TrafficHistory;
        if (history.Count == 0)
        {
            UploadSparkline.Points = [];
            DownloadSparkline.Points = [];
            return;
        }

        double maxRate = 1024.0;
        foreach (var sample in history)
        {
            if (sample.UploadBytesPerSec > maxRate) maxRate = sample.UploadBytesPerSec;
            if (sample.DownloadBytesPerSec > maxRate) maxRate = sample.DownloadBytesPerSec;
        }

        var upPts = new PointCollection(history.Count);
        var downPts = new PointCollection(history.Count + 2);
        int maxSamples = Core.Services.TrafficMeterTracker.MaxHistorySamples;
        double stepX = maxSamples > 1 ? w / (maxSamples - 1) : w;
        int startIndex = maxSamples - history.Count;

        for (int i = 0; i < history.Count; i++)
        {
            double x = (startIndex + i) * stepX;
            double upY = h - Math.Clamp(history[i].UploadBytesPerSec / maxRate, 0, 1) * (h - 4) - 2;
            double downY = h - Math.Clamp(history[i].DownloadBytesPerSec / maxRate, 0, 1) * (h - 4) - 2;
            upPts.Add(new System.Windows.Point(x, upY));
            downPts.Add(new System.Windows.Point(x, downY));
        }

        UploadSparkline.Points = upPts;
        DownloadSparkline.Points = downPts;
    }

    private void EditProxy_Click(object sender, RoutedEventArgs e)
    {
        if (ProfilesGrid.SelectedItem is not ProxyProfile selected) return;
        var dlg = new ProxyEditorDialog(_protector, selected) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            _vm.AddOrUpdateProfile(dlg.ResultProfile);
        }
    }

    private void SetActiveProxy_Click(object sender, RoutedEventArgs e)
    {
        if (ProfilesGrid.SelectedItem is ProxyProfile selected)
        {
            _vm.SetActiveProfile(selected);
        }
    }

    private async void TestProxy_Click(object sender, RoutedEventArgs e)
    {
        if (ProfilesGrid.SelectedItem is not ProxyProfile selected)
        {
            System.Windows.MessageBox.Show("Select a proxy profile to test.", "Test Proxy", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var result = await _vm.TestProfileAsync(selected);
        System.Windows.MessageBox.Show(
            result.Message,
            result.Success ? "Proxy Connection OK" : "Proxy Connection Failed",
            MessageBoxButton.OK,
            result.Success ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void DeleteProxy_Click(object sender, RoutedEventArgs e)
    {
        if (ProfilesGrid.SelectedItem is ProxyProfile selected)
        {
            _vm.RemoveProfile(selected);
        }
    }

    private void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(LocalPortBox.Text.Trim(), out int localPort) || !InputValidator.IsValidPort(localPort))
        {
            System.Windows.MessageBox.Show("Local loopback port must be between 1 and 65535.", "Settings", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var chosenMode = ModeBox.SelectedItem is TunnelMode m ? m : TunnelMode.UserModeProxy;
        if (chosenMode == TunnelMode.WinDivertKernel && !_vm.CanUseWinDivert)
        {
            System.Windows.MessageBox.Show(
                "WinDivert binaries (WinDivert.dll + WinDivert64.sys) are not installed or verified in the application folder. Keeping Zero-Driver Secure Mode.",
                "Settings",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            chosenMode = TunnelMode.UserModeProxy;
            ModeBox.SelectedItem = chosenMode;
        }

        _vm.Settings.Mode = chosenMode;
        _vm.Settings.LocalProxyPort = localPort;
        _vm.Settings.EnableSystemProxyRouting = SysProxyBox.IsChecked == true;
        _vm.Settings.EnableWfpKillSwitch = WfpKillSwitchBox.IsChecked == true;
        _vm.Settings.FailClosedKillSwitch = FailClosedBox.IsChecked == true;
        _vm.Settings.StrictAllowlistMode = StrictAllowlistBox.IsChecked == true;
        _vm.Settings.MinimizeToTray = MinimizeToTrayBox.IsChecked == true;
        _vm.Settings.MinimizeToTrayOnClose = MinimizeOnCloseBox.IsChecked == true;
        _vm.Settings.ShowTrayNotifications = ShowNotificationsBox.IsChecked == true;

        _vm.SaveSettings();
        System.Windows.MessageBox.Show("Settings saved securely.", "Proxy Tunnel", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void RecheckIntegrity_Click(object sender, RoutedEventArgs e) => _vm.RefreshIntegrity();

    private void ClearLogs_Click(object sender, RoutedEventArgs e) => _vm.SecurityLogs.Clear();

    private void Elevate_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var exePath = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exePath)) return;

            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(psi);
            _isExplicitExit = true;
            ((App)System.Windows.Application.Current).ExitApplication();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show($"Elevation cancelled or failed: {ex.Message}", "Proxy Tunnel", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }
}
