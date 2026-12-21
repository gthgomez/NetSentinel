using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using NetSentinel.Core;

namespace NetSentinel.App;

public sealed class MainWindow : Window
{
    private readonly AppController _controller;
    private readonly Dictionary<string, IRefreshableView> _views = new(StringComparer.Ordinal);
    private readonly ListBox _nav = new();
    private readonly ContentControl _content = new();
    private readonly TextBlock _topState = Ui.Text("", 14, true);
    private readonly TextBlock _topMode = Ui.Text("", 12, false, Ui.SubtleText);
    private readonly TextBlock _bannerText = Ui.Text("", 12);
    private readonly Border _banner;
    private readonly TextBlock _status = Ui.Text("", 11, false, Ui.SubtleText);
    private readonly DispatcherTimer _timer;
    private int _refreshQueued;
    private bool _reallyExit;
    private string _lastNotification = "";

    public TrayIcon Tray { get; }

    public MainWindow(AppController controller)
    {
        _controller = controller;
        Title = "NetSentinel";
        // Fit the work area for the current DPI scaling; the dashboard remains resizable.
        Width = Math.Min(1040, Math.Max(640, SystemParameters.WorkArea.Width - 24));
        Height = Math.Min(720, Math.Max(480, SystemParameters.WorkArea.Height - 12));
        MinWidth = Math.Min(820, Width);
        MinHeight = Math.Min(560, Height);
        Background = SystemColors.WindowBrush;
        FontFamily = new FontFamily("Segoe UI");
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        AutomationProperties.SetName(this, "NetSentinel dashboard");

        _views["Overview"] = new OverviewView(controller);
        _views["Incidents"] = new IncidentsView();
        _views["Trends"] = new TrendsView(controller);
        _views["Connections"] = new ConnectionsView(controller);
        _views["Settings"] = new SettingsView(controller);

        // Top bar.
        var top = new Grid { Margin = new Thickness(18, 12, 18, 8) };
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var topLeft = Ui.Stack(Ui.Text("NetSentinel", 20, true), Ui.Text("Local network reliability companion", 12, false, Ui.SubtleText));
        top.Children.Add(topLeft);
        var topRight = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        _topMode.TextAlignment = TextAlignment.Right;
        _topState.TextAlignment = TextAlignment.Right;
        topRight.Children.Add(_topState);
        topRight.Children.Add(_topMode);
        Grid.SetColumn(topRight, 1);
        top.Children.Add(topRight);

        _bannerText.TextWrapping = TextWrapping.Wrap;
        _banner = new Border
        {
            Background = new SolidColorBrush(Color.FromRgb(0xFF, 0xF4, 0xCE)),
            BorderBrush = new SolidColorBrush(Color.FromRgb(0xD4, 0xA0, 0x17)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(12, 7, 12, 7),
            Margin = new Thickness(18, 0, 18, 8),
            Visibility = Visibility.Collapsed,
            Child = _bannerText,
        };

        // Navigation.
        foreach (var name in _views.Keys) _nav.Items.Add(name);
        _nav.SelectedIndex = 0;
        _nav.Width = 168;
        _nav.BorderThickness = new Thickness(0, 0, 1, 0);
        _nav.BorderBrush = Ui.CardBorder;
        _nav.Background = SystemColors.ControlBrush;
        _nav.FontSize = 14;
        _nav.Padding = new Thickness(6);
        _nav.SelectionChanged += (_, _) =>
        {
            if (_nav.SelectedItem is string key && _views.TryGetValue(key, out var view))
            {
                _content.Content = view as UIElement;
                RefreshFromController();
            }
        };
        AutomationProperties.SetName(_nav, "Dashboard sections");

        var body = new Grid();
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(176) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        body.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        body.Children.Add(_nav);
        Grid.SetColumn(_content, 1);
        body.Children.Add(_content);
        Grid.SetRowSpan(_nav, 2);
        var statusBorder = new Border
        {
            BorderBrush = Ui.CardBorder,
            BorderThickness = new Thickness(0, 1, 0, 0),
            Padding = new Thickness(12, 5, 12, 5),
            Background = SystemColors.ControlBrush,
            Child = _status,
        };
        Grid.SetRow(statusBorder, 1);
        Grid.SetColumnSpan(statusBorder, 2);
        body.Children.Add(statusBorder);

        var root = new DockPanel();
        var topHost = new Grid();
        topHost.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        topHost.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        topHost.Children.Add(top);
        Grid.SetRow(_banner, 1);
        topHost.Children.Add(_banner);
        DockPanel.SetDock(topHost, Dock.Top);
        root.Children.Add(topHost);
        root.Children.Add(body);
        Content = root;

        _content.Content = _views["Overview"] as UIElement;
        Tray = new TrayIcon(controller, ShowDashboard, () => { ShowDashboard(); _nav.SelectedIndex = 1; }, ExitApplication);

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => RefreshFromController();

        Loaded += (_, _) =>
        {
            _controller.Changed += OnControllerChanged;
            _timer.Start();
            RefreshFromController();
        };
        Closing += (_, e) =>
        {
            if (_reallyExit) return;
            // Closing the dashboard keeps tray monitoring; Exit ends monitoring.
            e.Cancel = true;
            Hide();
        };
        Closed += (_, _) =>
        {
            _controller.Changed -= OnControllerChanged;
            _timer.Stop();
            Tray.Dispose();
        };
    }

    private void OnControllerChanged()
    {
        // Coalesce bursts of background updates into one dispatcher refresh.
        if (Interlocked.Exchange(ref _refreshQueued, 1) == 1) return;
        Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
        {
            Interlocked.Exchange(ref _refreshQueued, 0);
            RefreshFromController();
        }));
    }

    /// <summary>Smoke-check helper: selects a section so each view's Update path is exercised.</summary>
    public void SelectSection(int index)
    {
        if (index >= 0 && index < _nav.Items.Count) _nav.SelectedIndex = index;
    }

    public int SectionCount => _nav.Items.Count;

    public void ShowDashboard()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(ShowDashboard)); return; }
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    public void OnNotification(NotificationInfo info)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(() => OnNotification(info))); return; }
        _lastNotification = $"{info.Title}";
    }

    public void ExitApplication()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(ExitApplication)); return; }
        _reallyExit = true;
        Close();
        System.Windows.Application.Current.Shutdown();
    }

    public void RefreshFromController()
    {
        Diag.Log("Refresh enter");
        UiSnapshot snap;
        try { snap = _controller.GetSnapshot(); }
        catch (Exception ex)
        {
            _status.Text = "State read failed: " + ex.Message;
            return;
        }
        Diag.Log($"Refresh got snapshot state={snap.State}");

        _topState.Text = $"{Ui.StateGlyph(snap.State)} {snap.Headline} · {snap.FreshnessText}";
        _topState.Foreground = Ui.StateBrush(snap.State);
        _topMode.Text = $"{snap.ModeLabel} · {ViewHelpers.RoleWords(snap.Role)} · {snap.PrimaryAlias}";

        var warnings = new List<string>();
        if (!snap.JournalHealth.IsHealthy) warnings.Add("Local journal fault: changes and active work are inhibited. " + snap.JournalHealth.Message);
        if (snap.UnresolvedAction) warnings.Add("A previous action outcome is unresolved after restart. Observation continues; review it in Settings.");
        if (snap.ChangesSuspended) warnings.Add("Changes suspended after repeated failures (" + snap.SuspensionReason + "). Review required in Settings.");
        if (snap.HoldActive) warnings.Add("Work protected" + (snap.HoldExpiresUtc is { } h ? $" until {h:HH:mm}" : "") + ": app-initiated changes wait.");
        if (snap.ActionsPaused) warnings.Add("Actions are paused.");
        if (snap.MonitoringPaused) warnings.Add("Monitoring is paused: no probes are running. Resume from Overview.");
        else if (snap.State == UsabilityState.Gap) warnings.Add("Gap: monitoring was interrupted (sleep or pause). Resume or wait for reassessment.");
        if (!snap.Policy.ProbesAuthorized) warnings.Add("Passive observation only: active verification is not authorized (Settings).");
        _bannerText.Text = string.Join("   ·   ", warnings);
        _banner.Visibility = warnings.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

        if (_nav.SelectedItem is string key && _views.TryGetValue(key, out var view))
        {
            Diag.Log($"Refresh view.Update {key} enter");
            view.Update(snap);
            Diag.Log($"Refresh view.Update {key} exit");
        }
        Tray.Update(snap);
        Diag.Log("Refresh tray updated");
        _status.Text = $"{snap.CoverageNote}   ·   {snap.BudgetNote}" + (_lastNotification.Length > 0 ? $"   ·   Last notice: {_lastNotification}" : "");
        Diag.Log("Refresh exit");
    }
}
