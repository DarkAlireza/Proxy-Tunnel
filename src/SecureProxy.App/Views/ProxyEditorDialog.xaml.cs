using System.Windows;
using System.Windows.Controls;
using SecureProxy.Core.Models;
using SecureProxy.Core.Security;

namespace SecureProxy.App.Views;

public partial class ProxyEditorDialog : Window
{
    private readonly CredentialProtector _protector;
    private readonly ProxyProfile _editing;

    public ProxyProfile ResultProfile { get; private set; }

    public ProxyEditorDialog(CredentialProtector protector, ProxyProfile? existing = null)
    {
        InitializeComponent();
        _protector = protector;
        _editing = existing?.Clone() ?? new ProxyProfile();
        ResultProfile = _editing;

        ProtocolBox.ItemsSource = Enum.GetValues<ProxyProtocol>();
        CipherBox.ItemsSource = Enum.GetValues<ShadowsocksCipher>();

        NameBox.Text = _editing.Name;
        ProtocolBox.SelectedItem = _editing.Protocol;
        HostBox.Text = _editing.Host;
        PortBox.Text = _editing.Port.ToString();
        UsernameBox.Text = _editing.Username ?? string.Empty;
        CipherBox.SelectedItem = _editing.ShadowsocksCipher;
        StrictTlsBox.IsChecked = _editing.StrictTlsValidation;

        if (_editing.HasStoredSecret)
        {
            ExistingSecretHint.Visibility = Visibility.Visible;
        }

        UpdateProtocolFields();
    }

    private void ProtocolBox_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateProtocolFields();

    private void UpdateProtocolFields()
    {
        if (ProtocolBox.SelectedItem is not ProxyProtocol protocol) return;

        bool isSs = protocol == ProxyProtocol.Shadowsocks;
        bool isHttps = protocol == ProxyProtocol.Https;

        UsernamePanel.Visibility = isSs ? Visibility.Collapsed : Visibility.Visible;
        CipherPanel.Visibility = isSs ? Visibility.Visible : Visibility.Collapsed;
        StrictTlsBox.Visibility = isHttps ? Visibility.Visible : Visibility.Collapsed;
        PasswordLabel.Text = isSs
            ? "Shadowsocks Encryption Key / Password (DPAPI encrypted)"
            : "Password (optional, stored with Windows DPAPI)";
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        var name = NameBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(name))
        {
            System.Windows.MessageBox.Show("Profile name is required.", "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var host = HostBox.Text.Trim();
        if (!InputValidator.IsValidHost(host))
        {
            System.Windows.MessageBox.Show("Enter a valid proxy hostname or IP address.", "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(PortBox.Text.Trim(), out int port) || !InputValidator.IsValidPort(port))
        {
            System.Windows.MessageBox.Show("Port must be between 1 and 65535.", "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var protocol = (ProxyProtocol)ProtocolBox.SelectedItem;
        var enteredPassword = PasswordInput.Password;

        if (protocol == ProxyProtocol.Shadowsocks && string.IsNullOrEmpty(enteredPassword) && !_editing.HasStoredSecret)
        {
            System.Windows.MessageBox.Show("Shadowsocks requires an encryption password/key.", "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _editing.Name = name;
        _editing.Protocol = protocol;
        _editing.Host = host;
        _editing.Port = port;
        _editing.Username = protocol == ProxyProtocol.Shadowsocks || string.IsNullOrWhiteSpace(UsernameBox.Text)
            ? null
            : UsernameBox.Text.Trim();
        _editing.ShadowsocksCipher = CipherBox.SelectedItem is ShadowsocksCipher c ? c : ShadowsocksCipher.Aes256Gcm;
        _editing.StrictTlsValidation = StrictTlsBox.IsChecked == true;

        if (!string.IsNullOrEmpty(enteredPassword))
        {
            _editing.EncryptedPassword = _protector.Protect(enteredPassword);
        }

        ResultProfile = _editing;
        DialogResult = true;
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
