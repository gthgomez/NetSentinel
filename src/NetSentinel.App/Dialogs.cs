using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using Microsoft.Win32;
using NetSentinel.Core;

namespace NetSentinel.App;

/// <summary>First-use consent: starts passive until probe consent; explains bytes, retention and no admin rights.</summary>
public sealed class OnboardingWindow : Window
{
    public bool ProbeConsent { get; private set; }
    public bool WlanConsent { get; private set; }
    public SentinelMode SelectedMode { get; private set; } = SentinelMode.Assist;

    public OnboardingWindow()
    {
        Title = "Welcome to NetSentinel";
        Width = 620;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        var panel = new StackPanel { Margin = new Thickness(22) };
        panel.Children.Add(Ui.Text("NetSentinel", 24, true));
        panel.Children.Add(Ui.Text("Can I keep working, and what evidence supports that answer?", 15, true));
        panel.Children.Add(Ui.Text("NetSentinel is a local, per-user companion. It watches connectivity, preserves a private evidence timeline and explains failures. It never asks for administrator rights and never changes network settings by default.", 13));
        panel.Children.Add(new Border { Height = 8 });

        panel.Children.Add(Ui.Card(Ui.Stack(
            Ui.Text("What tests send", 14, true),
            Ui.Text("Before you approve probes, monitoring is passive only (no network tests). If you allow checks later, a test sends a small HTTPS request to endpoints YOU add in Settings (about 8 KiB expected, response capped at 1 KiB and discarded), a controlled DNS query (~0.5 KiB) and an optional gateway echo (~0.25 KiB). There are no default public test endpoints. Reports use aliases only.", 12))));

        panel.Children.Add(Ui.Card(Ui.Stack(
            Ui.Text("Choose how to start", 14, true),
            ModeRadio("Observe - record and preserve evidence only, no recommendations or changes", SentinelMode.Observe, false),
            ModeRadio("Assist (recommended) - explain likely causes and suggest next safe steps; all network changes remain user-operated", SentinelMode.Assist, true))));

        var probeCheck = new CheckBox { Content = "Allow active verification checks to endpoints I explicitly approve later (recommended with Assist)", Margin = new Thickness(0, 2, 0, 8), IsChecked = false };
        var wlanCheck = new CheckBox { Content = "Allow Wi-Fi detail access (signal, band, opaque profile alias; Windows may require location permission)", Margin = new Thickness(0, 2, 0, 8), IsChecked = false };
        AutomationProperties.SetName(probeCheck, "Allow active verification checks");
        AutomationProperties.SetName(wlanCheck, "Allow Wi-Fi detail access");
        panel.Children.Add(probeCheck);
        panel.Children.Add(wlanCheck);
        panel.Children.Add(Ui.Text("Until endpoints are added in Settings, monitoring stays passive and shows reduced coverage. Windows connectivity hints are never treated as verified results. Local data stays in your user profile; routine raw data is kept 24 hours and summaries up to 12 months.", 12, false, Ui.SubtleText));

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 14, 0, 0) };
        var start = Ui.Button("Start monitoring", () =>
        {
            ProbeConsent = probeCheck.IsChecked == true;
            WlanConsent = wlanCheck.IsChecked == true;
            DialogResult = true;
            Close();
        }, primary: true);
        buttons.Children.Add(start);
        panel.Children.Add(buttons);

        Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Loaded += (_, _) => start.Focus();
    }

    private RadioButton ModeRadio(string text, SentinelMode mode, bool isChecked)
    {
        var radio = new RadioButton { Content = text, GroupName = "mode", Margin = new Thickness(0, 2, 0, 6), IsChecked = isChecked };
        radio.Checked += (_, _) => SelectedMode = mode;
        return radio;
    }
}

/// <summary>Dialog for adding one explicitly approved endpoint (validated by TargetValidator before use).</summary>
public sealed class AddTargetDialog : Window
{
    private readonly ComboBox _role = new() { SelectedIndex = 0 };
    private readonly TextBox _id = new() { Text = "web-alpha-1" };
    private readonly TextBox _group = new() { Text = "alpha" };
    private readonly TextBox _url = new() { Text = "https://" };
    private readonly TextBox _host = new();
    private readonly TextBox _address = new();
    private readonly TextBox _marker = new();
    private readonly ComboBox _families = new() { SelectedIndex = 0 };
    private readonly TextBox _interval = new() { Text = "10" };
    private readonly CheckBox _custom = new() { Content = "Custom target (never counts toward broad-failure or recovery votes)" };
    private readonly TextBlock _errors = new() { Foreground = Ui.DangerBrush, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
    public ApprovedTarget? Result { get; private set; }

    public AddTargetDialog()
    {
        Title = "Add approved endpoint";
        Width = 560;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        _role.Items.Add("Web marker (HTTPS GET + expected status/marker)");
        _role.Items.Add("Controlled DNS name (A/AAAA)");
        _role.Items.Add("Known-address transport (TCP 443 + TLS to pinned public IP)");
        _families.Items.Add("Dual stack (IPv4 and IPv6)");
        _families.Items.Add("IPv4 only");
        _families.Items.Add("IPv6 only");

        var grid = new Grid { Margin = new Thickness(18) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var row = 0;
        void AddRow(string label, FrameworkElement control)
        {
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var text = Ui.Text(label, 12);
            text.Margin = new Thickness(0, 4, 8, 6);
            Grid.SetRow(text, row); Grid.SetColumn(text, 0);
            control.Margin = new Thickness(0, 2, 0, 6);
            Grid.SetRow(control, row); Grid.SetColumn(control, 1);
            grid.Children.Add(text); grid.Children.Add(control);
            row++;
        }
        AddRow("Role", _role);
        AddRow("Alias id", _id);
        AddRow("Dependency group", _group);
        AddRow("HTTPS URL", _url);
        AddRow("Hostname (SNI/DNS)", _host);
        AddRow("Known public address", _address);
        AddRow("Expected marker", _marker);
        AddRow("Families", _families);
        AddRow("Approved interval (s)", _interval);
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetRow(_custom, row); Grid.SetColumnSpan(_custom, 2); grid.Children.Add(_custom); row++;
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetRow(_errors, row); Grid.SetColumnSpan(_errors, 2); grid.Children.Add(_errors); row++;
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 10, 0, 0) };
        var add = Ui.Button("Validate and add", OnAdd, primary: true);
        var cancel = Ui.Button("Cancel", () => { DialogResult = false; Close(); });
        buttons.Children.Add(add); buttons.Children.Add(cancel);
        Grid.SetRow(buttons, row); Grid.SetColumnSpan(buttons, 2); grid.Children.Add(buttons);

        Content = grid;
        Loaded += (_, _) => _id.Focus();
    }

    private void OnAdd()
    {
        var role = _role.SelectedIndex switch { 1 => TargetRole.DnsControlled, 2 => TargetRole.TransportKnownAddress, _ => TargetRole.WebMarker };
        var families = _families.SelectedIndex switch { 1 => IpFamily.V4, 2 => IpFamily.V6, _ => IpFamily.Dual };
        if (!int.TryParse(_interval.Text.Trim(), out var interval)) interval = 0;
        var target = new ApprovedTarget
        {
            Id = _id.Text.Trim(),
            Group = _group.Text.Trim(),
            Role = role,
            Enabled = true,
            Url = role == TargetRole.WebMarker ? _url.Text.Trim() : null,
            Host = role is TargetRole.DnsControlled or TargetRole.TransportKnownAddress ? _host.Text.Trim() : null,
            KnownAddress = role == TargetRole.TransportKnownAddress ? _address.Text.Trim() : null,
            ExpectedMarker = role == TargetRole.WebMarker ? _marker.Text : null,
            ExpectedStatus = 200,
            Families = families,
            ApprovedIntervalSeconds = interval,
            IsCustom = _custom.IsChecked == true,
        };
        var validation = TargetValidator.ValidateTarget(target);
        if (!validation.IsValid)
        {
            _errors.Text = string.Join(Environment.NewLine, validation.Errors);
            return;
        }
        Result = target;
        DialogResult = true;
        Close();
    }
}

/// <summary>Support report preview and export. Shows scope/precision/redaction before saving.</summary>
public sealed class ReportPreviewWindow : Window
{
    private readonly AppController _controller;
    private readonly TextBlock _status;

    public ReportPreviewWindow(AppController controller, Window owner)
    {
        _controller = controller;
        Owner = owner;
        Title = "Prepare support report";
        Width = 640;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        var snap = controller.GetSnapshot();
        var panel = new StackPanel { Margin = new Thickness(20) };
        panel.Children.Add(Ui.Text("Prepare a local support report", 19, true));
        panel.Children.Add(Ui.Text("Preview what will be exported before saving. Nothing is uploaded.", 13));
        panel.Children.Add(Ui.Card(Ui.Stack(
            Ui.Text($"Selected scope: last 24 hours ending {snap.NowUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} (local time, seconds precision)", 12),
            Ui.Text($"Connection aliases: {snap.PrimaryAlias}; {snap.BackupAlias}", 12),
            Ui.Text($"Incidents in this session: {snap.Incidents.Count}; recorded actions: {snap.Actions.Count}", 12),
            Ui.Text("Included: availability summary, incident timeline, gaps, actions, and static charts with tables. Excluded by allowlist: raw logs, addresses, SSIDs, identifiers, VPN product names, endpoint URLs/hosts, owner notes and account/location details.", 12))));
        panel.Children.Add(Ui.Text("The export is blocked automatically if any excluded private term or active content is detected in the rendered output. Clearing history or uninstalling does not remove copies you already exported.", 12, false, Ui.SubtleText));

        var buttons = new WrapPanel { Margin = new Thickness(0, 12, 0, 0) };
        buttons.Children.Add(Ui.Button("Save HTML (print-ready)...", () => Save(ReportFormat.Html, "HTML document|*.html", "html"), primary: true));
        buttons.Children.Add(Ui.Button("Save CSV (aggregate)...", () => Save(ReportFormat.Csv, "CSV file|*.csv", "csv")));
        buttons.Children.Add(Ui.Button("Save JSON (versioned)...", () => Save(ReportFormat.Json, "JSON file|*.json", "json")));
        buttons.Children.Add(Ui.Button("Close", Close));
        panel.Children.Add(buttons);
        _status = Ui.Text("", 12);
        _status.Margin = new Thickness(0, 8, 0, 0);
        panel.Children.Add(_status);
        Content = panel;
    }

    private void Save(ReportFormat format, string filter, string extension)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Save support report",
            Filter = filter,
            FileName = $"netsentinel-support-report-{DateTime.Now:yyyyMMdd-HHmm}.{extension}",
            AddExtension = true,
            OverwritePrompt = true,
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var path = _controller.ExportReport(format, dialog.FileName);
            _status.Foreground = Ui.SuccessBrush;
            _status.Text = $"Saved: {path}";
        }
        catch (ExportBlockedException ex)
        {
            _status.Foreground = Ui.DangerBrush;
            _status.Text = ex.Message;
        }
        catch (Exception ex)
        {
            _status.Foreground = Ui.DangerBrush;
            _status.Text = "Export failed: " + ex.Message;
        }
    }
}
