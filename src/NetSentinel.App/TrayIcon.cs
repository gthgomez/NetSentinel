using System.Drawing;
using System.Windows.Forms;
using NetSentinel.Core;

namespace NetSentinel.App;

/// <summary>
/// Notification-area icon and context menu (AW0 via NotifyIcon). Shows status glyph by icon and
/// text tooltip with freshness. Left click opens the dashboard; closing the dashboard keeps
/// monitoring in the tray. Exit ends monitoring.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _open;
    private readonly ToolStripMenuItem _checkNow;
    private readonly ToolStripMenuItem _incidents;
    private readonly ToolStripMenuItem _protect;
    private readonly ToolStripMenuItem _pauseActions;
    private readonly ToolStripMenuItem _pauseMonitoring;
    private readonly ToolStripMenuItem _exit;
    private System.Drawing.Icon? _ownedIcon;
    private UsabilityState _lastState = UsabilityState.Assessing;

    public TrayIcon(AppController controller, Action openDashboard, Action openIncidents, Action exitApplication)
    {
        var menu = new ContextMenuStrip();
        _open = new ToolStripMenuItem("Open dashboard", null, (_, _) => openDashboard()) { Font = new Font(menu.Font, System.Drawing.FontStyle.Bold) };
        _checkNow = new ToolStripMenuItem("Check now", null, (_, _) => controller.CheckNow());
        _incidents = new ToolStripMenuItem("Recent incidents", null, (_, _) => openIncidents());
        _protect = new ToolStripMenuItem("Protect work for 30 min", null, (_, _) => ToggleHold(controller));
        _pauseActions = new ToolStripMenuItem("Pause actions", null, (_, _) => TogglePauseActions(controller));
        _pauseMonitoring = new ToolStripMenuItem("Pause monitoring", null, (_, _) => TogglePauseMonitoring(controller));
        _exit = new ToolStripMenuItem("Exit", null, (_, _) => exitApplication());
        menu.Items.AddRange(new ToolStripItem[]
        {
            _open, new ToolStripSeparator(), _checkNow, _incidents, new ToolStripSeparator(), _protect, _pauseActions, _pauseMonitoring, new ToolStripSeparator(), _exit,
        });
        _icon = new NotifyIcon
        {
            Icon = SystemIcons.Information,
            Text = "NetSentinel: starting",
            Visible = true,
            ContextMenuStrip = menu,
        };
        _icon.MouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left) openDashboard();
        };
        _icon.DoubleClick += (_, _) => openDashboard();
    }

    private static void ToggleHold(AppController controller)
    {
        var snap = controller.GetSnapshot();
        if (snap.HoldActive) controller.ClearWorkHold();
        else controller.StartWorkHold(30);
    }

    private static void TogglePauseActions(AppController controller)
    {
        var snap = controller.GetSnapshot();
        if (snap.ActionsPaused) controller.ResumeActions();
        else controller.PauseActions(30 * 60_000L);
    }

    private static void TogglePauseMonitoring(AppController controller)
    {
        var snap = controller.GetSnapshot();
        if (snap.MonitoringPaused) controller.ResumeMonitoring();
        else controller.PauseMonitoring(null); // indefinite until resumed or timed pause set in dashboard
    }

    public void Update(UiSnapshot snap)
    {
        if (_lastState != snap.State || _ownedIcon is null)
        {
            _lastState = snap.State;
            var old = _ownedIcon;
            _ownedIcon = CreateIcon(snap.State);
            _icon.Icon = _ownedIcon ?? SystemIcons.Information;
            old?.Dispose();
        }

        var tooltip = $"NetSentinel: {snap.Headline} - {snap.FreshnessText}";
        _icon.Text = tooltip.Length > 62 ? tooltip[..62] : tooltip;
        _protect.Text = snap.HoldActive ? "End work protection" : "Protect work for 30 min";
        _protect.Enabled = true;
        _pauseActions.Text = snap.ActionsPaused ? "Resume actions" : "Pause actions";
        _pauseMonitoring.Text = snap.MonitoringPaused ? "Resume monitoring" : "Pause monitoring";
    }

    private static System.Drawing.Icon? CreateIcon(UsabilityState state)
    {
        try
        {
            using var bitmap = new Bitmap(32, 32);
            using (var g = Graphics.FromImage(bitmap))
            {
                g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                Color fill = state switch
                {
                    UsabilityState.Healthy => Color.FromArgb(0x1B, 0x6B, 0x3A),
                    UsabilityState.Offline => Color.FromArgb(0xA4, 0x26, 0x1C),
                    UsabilityState.Degraded or UsabilityState.SignInNeeded or UsabilityState.Suspect => Color.FromArgb(0x8A, 0x5A, 0x00),
                    _ => Color.FromArgb(0x4A, 0x55, 0x60),
                };
                using var brush = new SolidBrush(fill);
                g.FillEllipse(brush, 1, 1, 30, 30);
                string glyph = state switch
                {
                    UsabilityState.Healthy => "✓",
                    UsabilityState.Offline => "!",
                    _ => "·",
                };
                using var font = new Font("Segoe UI Symbol", 16, System.Drawing.FontStyle.Bold, GraphicsUnit.Pixel);
                using var format = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
                g.DrawString(glyph, font, Brushes.White, new RectangleF(0, 0, 32, 32), format);
            }
            var handle = bitmap.GetHicon();
            try
            {
                using var temp = System.Drawing.Icon.FromHandle(handle);
                return (System.Drawing.Icon)temp.Clone();
            }
            finally
            {
                DestroyIcon(handle);
            }
        }
        catch
        {
            return null;
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr handle);

    public void ShowNotification(NotificationInfo info)
    {
        try
        {
            var icon = info.Kind switch
            {
                NotificationKind.ConfirmedProblem => ToolTipIcon.Warning,
                NotificationKind.SustainedRecovery => ToolTipIcon.Info,
                _ => ToolTipIcon.Info,
            };
            // Keep lock-screen text generic: detailed findings stay inside the app.
            _icon.ShowBalloonTip(5000, info.Title.Length > 60 ? info.Title[..60] : info.Title, "Open NetSentinel for details.", icon);
        }
        catch { /* notifications are best effort */ }
    }

    public void Dispose()
    {
        try
        {
            _icon.Visible = false;
            _icon.Dispose();
        }
        catch { }
        _ownedIcon?.Dispose();
    }
}
