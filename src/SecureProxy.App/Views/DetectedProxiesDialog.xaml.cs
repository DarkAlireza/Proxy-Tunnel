using System.Windows;
using System.Windows.Input;
using SecureProxy.Core.Interception;
using SecureProxy.Core.Services;

namespace SecureProxy.App.Views;

public partial class DetectedProxiesDialog : Window
{
    private readonly ProcessTracker _tracker;
    private readonly int? _excludePort;
    private readonly LocalProxyDetector _detector = new();

    public DetectedProxyInfo? SelectedProxy { get; private set; }

    public DetectedProxiesDialog(ProcessTracker tracker, int? excludePort = null)
    {
        InitializeComponent();
        _tracker = tracker;
        _excludePort = excludePort;
        Loaded += async (_, _) => await ScanAsync();
    }

    private async Task ScanAsync()
    {
        RescanBtn.IsEnabled = false;
        StatusText.Text = "Scanning local listening TCP ports and system proxy settings...";
        try
        {
            var found = await _detector.ScanAsync(_tracker, _excludePort);
            ProxiesGrid.ItemsSource = found;
            StatusText.Text = found.Count == 0
                ? "No running local SOCKS5 or HTTP proxies detected on this PC."
                : $"Detected {found.Count} running local proxy endpoint(s). Select one to import and activate.";
            if (found.Count > 0)
            {
                ProxiesGrid.SelectedIndex = 0;
            }
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Scan failed: {ex.Message}";
        }
        finally
        {
            RescanBtn.IsEnabled = true;
        }
    }

    private async void Rescan_Click(object sender, RoutedEventArgs e) => await ScanAsync();

    private void ProxiesGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (ProxiesGrid.SelectedItem is DetectedProxyInfo)
            ConfirmSelection();
    }

    private void Select_Click(object sender, RoutedEventArgs e) => ConfirmSelection();

    private void ConfirmSelection()
    {
        if (ProxiesGrid.SelectedItem is not DetectedProxyInfo selected)
        {
            System.Windows.MessageBox.Show("Select a detected proxy first.", "Detect Proxies", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        SelectedProxy = selected;
        DialogResult = true;
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
