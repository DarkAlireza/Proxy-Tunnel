using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SecureProxy.App.Services;

public enum TrayVisualState
{
    Idle,
    Active,
    Error
}

/// <summary>
/// Manages the Windows Notification Area (System Tray) icon, context menu,
/// and clickable Windows notifications that restore the app when minimized.
/// </summary>
public sealed class TrayNotificationService : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly ToolStripMenuItem _statusMenuItem;
    private readonly ToolStripMenuItem _toggleTunnelMenuItem;
    private readonly Icon _idleIcon;
    private readonly Icon _activeIcon;
    private readonly Icon _errorIcon;
    private bool _disposed;

    public event Action? RestoreRequested;
    public event Action? ToggleTunnelRequested;
    public event Action? LaunchAppRequested;
    public event Action? ExitRequested;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public TrayNotificationService()
    {
        _idleIcon = CreateShieldIcon(Color.FromArgb(148, 163, 184), Color.FromArgb(30, 41, 59));
        _activeIcon = CreateShieldIcon(Color.FromArgb(34, 197, 94), Color.FromArgb(20, 83, 45));
        _errorIcon = CreateShieldIcon(Color.FromArgb(239, 68, 68), Color.FromArgb(127, 29, 29));

        var menu = new ContextMenuStrip();

        var openItem = new ToolStripMenuItem("Open Proxy Tunnel") { Font = new Font("Segoe UI", 9F, FontStyle.Bold) };
        openItem.Click += (_, _) => RestoreRequested?.Invoke();

        _statusMenuItem = new ToolStripMenuItem("Status: Idle") { Enabled = false };

        _toggleTunnelMenuItem = new ToolStripMenuItem("Start Tunneling");
        _toggleTunnelMenuItem.Click += (_, _) => ToggleTunnelRequested?.Invoke();

        var launchItem = new ToolStripMenuItem("Launch Tunneled App...");
        launchItem.Click += (_, _) => LaunchAppRequested?.Invoke();

        var exitItem = new ToolStripMenuItem("Exit Proxy Tunnel");
        exitItem.Click += (_, _) => ExitRequested?.Invoke();

        menu.Items.Add(openItem);
        menu.Items.Add(_statusMenuItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_toggleTunnelMenuItem);
        menu.Items.Add(launchItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(exitItem);

        _notifyIcon = new NotifyIcon
        {
            Icon = _idleIcon,
            Text = "Proxy Tunnel — Idle",
            Visible = true,
            ContextMenuStrip = menu
        };

        _notifyIcon.DoubleClick += (_, _) => RestoreRequested?.Invoke();
        _notifyIcon.MouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left)
                RestoreRequested?.Invoke();
        };
        _notifyIcon.BalloonTipClicked += (_, _) => RestoreRequested?.Invoke();
    }

    public void UpdateState(TrayVisualState state, string statusSummary, bool isRunning)
    {
        if (_disposed) return;

        _notifyIcon.Icon = state switch
        {
            TrayVisualState.Active => _activeIcon,
            TrayVisualState.Error => _errorIcon,
            _ => _idleIcon
        };

        var safeTip = statusSummary.Length > 63 ? statusSummary[..63] : statusSummary;
        _notifyIcon.Text = safeTip;
        _statusMenuItem.Text = $"Status: {statusSummary}";
        _toggleTunnelMenuItem.Text = isRunning ? "Stop Tunneling" : "Start Tunneling";
    }

    public void ShowNotification(string title, string message, ToolTipIcon icon = ToolTipIcon.Info, int timeoutMs = 3500)
    {
        if (_disposed) return;
        _notifyIcon.ShowBalloonTip(timeoutMs, title, message, icon);
    }

    private static Icon CreateShieldIcon(Color fill, Color border)
    {
        using var bmp = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.Transparent);

        var shieldPoints = new[]
        {
            new PointF(16, 2),
            new PointF(28, 7),
            new PointF(27, 17),
            new PointF(16, 30),
            new PointF(5, 17),
            new PointF(4, 7)
        };

        using var fillBrush = new SolidBrush(fill);
        using var borderPen = new Pen(border, 2.2f);
        g.FillPolygon(fillBrush, shieldPoints);
        g.DrawPolygon(borderPen, shieldPoints);

        // Lock keyhole / check accent
        using var checkPen = new Pen(Color.White, 2.4f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        g.DrawLines(checkPen, [new PointF(10, 16), new PointF(14.5f, 20.5f), new PointF(22.5f, 11.5f)]);

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var tempIcon = Icon.FromHandle(hIcon);
            return (Icon)tempIcon.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _idleIcon.Dispose();
        _activeIcon.Dispose();
        _errorIcon.Dispose();
    }
}
