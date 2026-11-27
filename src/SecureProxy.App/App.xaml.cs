using System.Windows;
using SecureProxy.App.Services;
using SecureProxy.App.Views;
using SecureProxy.Core.Interception;
using SecureProxy.Core.Security;

namespace SecureProxy.App;

public partial class App : System.Windows.Application
{
    private const string SingleInstanceMutexName = @"Local\ProxyTunnel_SingleInstance_Mutex_v1";
    private const string RestoreEventName = @"Local\ProxyTunnel_RestoreWindow_Event_v1";

    private Mutex? _instanceMutex;
    private EventWaitHandle? _restoreEvent;
    private RegisteredWaitHandle? _registeredWait;

    private TrayNotificationService? _trayService;
    private TunnelCoordinator? _coordinator;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        DllHardening.Apply();
        base.OnStartup(e);

        _instanceMutex = new Mutex(true, SingleInstanceMutexName, out bool createdNew);
        if (!createdNew)
        {
            try
            {
                using var existingEvent = EventWaitHandle.OpenExisting(RestoreEventName);
                existingEvent.Set();
            }
            catch { }
            Shutdown(0);
            return;
        }

        _restoreEvent = new EventWaitHandle(false, EventResetMode.AutoReset, RestoreEventName);
        _registeredWait = ThreadPool.RegisterWaitForSingleObject(
            _restoreEvent,
            (_, _) => Dispatcher.Invoke(() => _mainWindow?.RestoreFromTray()),
            null,
            Timeout.Infinite,
            executeOnlyOnce: false);

        DispatcherUnhandledException += (_, args) =>
        {
            SafeCleanup();
            System.Windows.MessageBox.Show(
                $"Unexpected error: {args.Exception.Message}",
                "Proxy Tunnel",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            args.Handled = true;
            Shutdown(1);
        };

        AppDomain.CurrentDomain.UnhandledException += (_, _) => SafeCleanup();

        var configStore = new SecureConfigStore();
        var protector = new CredentialProtector();
        _coordinator = new TunnelCoordinator(protector);
        _trayService = new TrayNotificationService();

        _mainWindow = new MainWindow(configStore, protector, _coordinator, _trayService);
        MainWindow = _mainWindow;
        _mainWindow.Show();
    }

    public void ExitApplication()
    {
        SafeCleanup();
        Shutdown(0);
    }

    private void SafeCleanup()
    {
        try { _coordinator?.Dispose(); } catch { }
        try { _trayService?.Dispose(); } catch { }
        try { _registeredWait?.Unregister(null); } catch { }
        try { _restoreEvent?.Dispose(); } catch { }
        try { _instanceMutex?.ReleaseMutex(); } catch { }
        try { _instanceMutex?.Dispose(); } catch { }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SafeCleanup();
        base.OnExit(e);
    }
}
