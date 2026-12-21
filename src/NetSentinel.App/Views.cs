using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using NetSentinel.Core;

namespace NetSentinel.App;

public interface IRefreshableView
{
    void Update(UiSnapshot snap);
}

internal static class ViewHelpers
{
    public static ScrollViewer Scroll(UIElement content) => new()
    {
        Content = content,
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        Padding = new Thickness(18, 14, 18, 18),
    };

    public static string RoleWords(PathRole role) => role switch
    {
        PathRole.OnPrimary => "Primary path",
        PathRole.BackupPending => "Switching to backup (awaiting evidence)",
        PathRole.OnBackup => "Using backup path",
        PathRole.ReturnNoticePending => "Return notice pending",
        PathRole.RestoringPrimary => "Verifying return to primary",
        PathRole.MonitoringPrimary => "Monitoring returned primary",
        PathRole.Stranded => "Control left with user",
        _ => role.ToString(),
    };
}

// ---------------------------------------------------------------- Overview
public sealed class OverviewView : UserControl, IRefreshableView
{
    private readonly AppController _controller;
    private readonly TextBlock _glyph = new() { FontSize = 38, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
    private readonly TextBlock _headline = Ui.Text("", 22, true);
    private readonly TextBlock _detail = Ui.Text("", 13);
    private readonly TextBlock _freshness = Ui.Text("", 12, false, Ui.SubtleText);
    private readonly TextBlock _roleLabel = Ui.Text("", 12, true, Ui.Accent);
    private readonly WrapPanel _buttons = new() { Margin = new Thickness(0, 8, 0, 0) };
    private readonly Border _returnBanner;
    private readonly TextBlock _returnText = Ui.Text("", 13, true);
    private readonly StackPanel _findingsPanel = new();
    private readonly StackPanel _missingPanel = new();
    private readonly TextBlock _pathsPrimary = Ui.Text("", 12);
    private readonly TextBlock _pathsBackup = Ui.Text("", 12);
    private readonly TextBlock _notes = Ui.Text("", 11, false, Ui.SubtleText);

    private string _lastSignature = "";

    public OverviewView(AppController controller)
    {
        _controller = controller;
        var root = new StackPanel();

        var statusGrid = new Grid();
        statusGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        statusGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        statusGrid.Children.Add(_glyph);
        var statusText = Ui.Stack(_roleLabel, _headline, _detail, _freshness);
        Grid.SetColumn(statusText, 1);
        statusGrid.Children.Add(statusText);
        var statusCard = Ui.Card(Ui.Stack(statusGrid, _buttons));
        root.Children.Add(statusCard);

        _returnText.TextWrapping = TextWrapping.Wrap;
        var cancel = Ui.Button("Cancel return", () => _controller.CancelReturn());
        _returnBanner = new Border
        {
            Background = Ui.AccentSoft,
            BorderBrush = Ui.Accent,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(12),
            Margin = new Thickness(0, 0, 0, 12),
            Visibility = Visibility.Collapsed,
            Child = Ui.Stack(_returnText, cancel),
        };
        root.Children.Add(_returnBanner);

        root.Children.Add(Ui.Card(Ui.Stack(Ui.Text("Why this conclusion?", 15, true), _findingsPanel, _missingPanel)));
        root.Children.Add(Ui.Card(Ui.Stack(
            Ui.Text("Connections", 15, true),
            Ui.Text("Primary", 12, true), _pathsPrimary,
            Ui.Text("Backup", 12, true), _pathsBackup)));
        root.Children.Add(_notes);
        Content = ViewHelpers.Scroll(root);
        BuildButtons(SyntheticDefaultSnapshot());
    }

    private static UiSnapshot SyntheticDefaultSnapshot() => new()
    {
        NowUtc = DateTimeOffset.UtcNow, State = UsabilityState.Assessing, Role = PathRole.OnPrimary, Headline = "", Detail = "", FreshnessText = "",
        ModeLabel = "", Findings = [], MissingEvidence = [], Incidents = [], Actions = [], Policy = new PolicyDocument(), Safety = SafetyState.Empty,
        MonitoringPaused = false, ActionsPaused = false, HoldActive = false, HoldExpiresUtc = null, PauseActionsExpiresUtc = null,
        ReturnNoticeActive = false, ReturnNoticeDeadlineUtc = null, Snapshot = null, Adapters = [], GatewayV4 = null,
        JournalHealth = new NetSentinel.Storage.JournalHealth(true, true, "", false, null, false), OnboardingCompleted = true, LastError = null,
        CoverageNote = "", BudgetNote = "", ProbesActive = false, EpochId = "", PathToken = "", PrimaryAlias = "Current connection", BackupAlias = "Not configured",
        DataDirectory = "", UnresolvedAction = false, ChangesSuspended = false, SuspensionReason = null, BackupVerifiedUsable = false, LastVerifiedText = "", SavedProfiles = [],
    };

    private void BuildButtons(UiSnapshot snap)
    {
        _buttons.Children.Clear();
        _buttons.Children.Add(Ui.Button("Check now", () => _controller.CheckNow(), primary: true));
        _buttons.Children.Add(Ui.Button(snap.HoldActive ? "End work protection" : "Protect work for 30 min", () =>
        {
            var s = _controller.GetSnapshot();
            if (s.HoldActive) _controller.ClearWorkHold(); else _controller.StartWorkHold(30);
        }));
        _buttons.Children.Add(Ui.Button(snap.ActionsPaused ? "Resume actions" : "Pause actions", () =>
        {
            var s = _controller.GetSnapshot();
            if (s.ActionsPaused) _controller.ResumeActions(); else _controller.PauseActions(30 * 60_000L);
        }));
        _buttons.Children.Add(Ui.Button(snap.MonitoringPaused ? "Resume monitoring" : "Pause monitoring", () =>
        {
            var s = _controller.GetSnapshot();
            if (s.MonitoringPaused) _controller.ResumeMonitoring(); else _controller.PauseMonitoring(null);
        }));
        _buttons.Children.Add(Ui.Button("Prepare report", () =>
        {
            var window = new ReportPreviewWindow(_controller, Window.GetWindow(this)) { Owner = Window.GetWindow(this) };
            window.ShowDialog();
        }));
    }

    public void Update(UiSnapshot snap)
    {
        _glyph.Text = Ui.StateGlyph(snap.State);
        _glyph.Foreground = Ui.StateBrush(snap.State);
        _roleLabel.Text = $"{Ui.StateWords(snap.State)} · {snap.ModeLabel} · {ViewHelpers.RoleWords(snap.Role)}";
        _headline.Text = snap.Headline;
        _detail.Text = snap.Detail;
        _freshness.Text = $"{snap.FreshnessText} · {snap.LastVerifiedText}";

        if (snap.ReturnNoticeActive)
        {
            _returnBanner.Visibility = Visibility.Visible;
            _returnText.Text = $"Primary path passed sustained return checks. Returning in {(Math.Max(0, (snap.ReturnNoticeDeadlineUtc ?? DateTimeOffset.Now).Subtract(DateTimeOffset.Now).TotalSeconds)):0} seconds unless you cancel. A work hold blocks automatic return.";
        }
        else
        {
            _returnBanner.Visibility = Visibility.Collapsed;
        }

        _notes.Text = $"{snap.CoverageNote}\n{snap.BudgetNote}\nJournal: {(snap.JournalHealth.IsHealthy ? "healthy" : "fault - " + snap.JournalHealth.Message)}"
                      + (snap.LastError is null ? "" : $"\nLast error: {snap.LastError}");

        var signature = string.Join("|", snap.State, snap.Role, snap.HoldActive, snap.ActionsPaused, snap.MonitoringPaused, snap.Policy.Revision,
            snap.Findings.Count, string.Join(";", snap.Findings.Select(f => $"{f.Code}:{f.Confidence}:{f.Explanation}")), string.Join(";", snap.MissingEvidence),
            snap.PrimaryAlias, snap.BackupAlias, snap.BackupVerifiedUsable, snap.Snapshot?.PathToken, snap.Snapshot?.Cost, snap.Snapshot?.GatewayFamilies, snap.Snapshot?.SignalQuality);
        if (signature == _lastSignature) return;
        _lastSignature = signature;
        BuildButtons(snap);

        _findingsPanel.Children.Clear();
        if (snap.Findings.Count == 0)
        {
            _findingsPanel.Children.Add(Ui.Text(snap.State == UsabilityState.Healthy ? "No findings: fresh verified checks passed." : "No findings yet for this connection.", 12, false, Ui.SubtleText));
        }
        foreach (var finding in snap.Findings)
        {
            var stack = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            stack.Children.Add(Ui.Text(finding.Title, 14, true));
            stack.Children.Add(Ui.Text($"{Ui.ConfidenceWords(finding.Confidence)}{(finding.Informational ? " · context label only" : "")} · Suggested step: {finding.SuggestedAction}", 11, false, Ui.SubtleText));
            stack.Children.Add(Ui.Text(finding.Explanation, 13));
            stack.Children.Add(Ui.Text("Next safe step: " + finding.NextStep, 12, true));
            if (!string.IsNullOrEmpty(finding.CompetingExplanation))
                stack.Children.Add(Ui.Text("Competing explanation: " + finding.CompetingExplanation, 12, false, Ui.SubtleText));
            foreach (var note in finding.EvidenceNotes) stack.Children.Add(Ui.Text("• " + note, 12, false, Ui.SubtleText));
            _findingsPanel.Children.Add(stack);
        }

        _missingPanel.Children.Clear();
        if (snap.MissingEvidence.Count > 0)
        {
            _missingPanel.Children.Add(Ui.Text("Missing evidence", 13, true));
            foreach (var item in snap.MissingEvidence) _missingPanel.Children.Add(Ui.Text("• " + item, 12));
        }

        var s = snap.Snapshot;
        _pathsPrimary.Text = s is null
            ? $"{snap.PrimaryAlias}: no snapshot yet."
            : $"{snap.PrimaryAlias} ({s.PathToken}): link {(s.LinkUp ? "up" : "down")}, usable families {s.UsableFamilies}, gateway families {s.GatewayFamilies}, signal {(s.SignalQuality is { } q ? q + "%" : "n/a")}, Wi-Fi detail {(s.WlanDetailAvailable ? "available" : "unavailable (permission or API)")}, cost {s.Cost}.";
        _pathsBackup.Text = snap.Policy.EnrolledBackups.Length == 0
            ? "No backup enrolled. Use Windows settings for USB tethering or another adapter; approve endpoints for testing in Settings. Automatic switching is not qualified on this installation."
            : string.Join(" ", snap.Policy.EnrolledBackups.Select(b => $"{b.Alias} ({b.PathToken}): qualified={b.Qualified}, preauthorized={b.PreauthorizedAutomatic}, cost={b.DeclaredCost}{(b.IsMobile ? ", owner-marked mobile" : "")}."))
              + $" Effective usability: {(snap.BackupVerifiedUsable ? "verified on backup" : (snap.Role is PathRole.OnBackup or PathRole.BackupPending ? "awaiting verification" : "unknown / not tested"))}.";
    }
}

// ---------------------------------------------------------------- Incidents
public sealed class IncidentsView : UserControl, IRefreshableView
{
    private readonly StackPanel _root = new();
    private string _lastSignature = "";

    public IncidentsView()
    {
        Content = ViewHelpers.Scroll(_root);
    }

    public void Update(UiSnapshot snap)
    {
        var signature = string.Join("|", snap.Incidents.Select(i => $"{i.Id}:{i.State}:{i.Finding}:{i.ProvisionalUsableAt?.MonotonicMs}:{i.VerifiedUsableAt?.MonotonicMs}:{i.Evidence.Count}"))
                        + "#" + string.Join("|", snap.Actions.Select(a => $"{a.ActionId}:{a.Outcome}"));
        if (signature == _lastSignature) return;
        _lastSignature = signature;
        _root.Children.Clear();
        _root.Children.Add(Ui.Text("Incidents", 20, true));
        _root.Children.Add(Ui.Text("Path incidents and effective-impact incidents are separate. Detection, provisional recovery and verification times are stored independently; durations exclude gaps.", 12, false, Ui.SubtleText));

        if (snap.Incidents.Count == 0)
        {
            _root.Children.Add(Ui.Card(Ui.Text("No incidents recorded in this session. When a failure is confirmed, its evidence and uncertainty are preserved here and in the local journal.", 13)));
        }
        foreach (var inc in snap.Incidents.OrderByDescending(i => i.ConfirmedAt.MonotonicMs))
        {
            var stack = new StackPanel();
            stack.Children.Add(Ui.Text($"{inc.Id} · {inc.Scope} incident · {FindingCatalog.Title(inc.Finding)}", 15, true));
            stack.Children.Add(Ui.Text($"State: {inc.State} · Connection: {inc.PathToken} · Epoch: {inc.EpochId}", 12, false, Ui.SubtleText));
            stack.Children.Add(Ui.Text($"First corroborated failed sample: {Ui.FormatLocal(inc.FirstBadAt.Utc)} · Confirmed: {Ui.FormatLocal(inc.ConfirmedAt.Utc)}", 12));
            stack.Children.Add(Ui.Text($"Provisional recovery: {Ui.FormatLocal(inc.ProvisionalUsableAt?.Utc)} · Verified recovery: {Ui.FormatLocal(inc.VerifiedUsableAt?.Utc)} · Closed: {Ui.FormatLocal(inc.ClosedAt?.Utc)} ({inc.CloseReason ?? "open"})", 12));
            if (inc.ObservedDuration is { } dur) stack.Children.Add(Ui.Text($"Confirmed observed interval: {dur.TotalSeconds:0} seconds. This is not a claim about time before first detection or gaps.", 12));
            if (inc.EpochBoundaries.Count > 0) stack.Children.Add(Ui.Text($"Epoch boundaries: {string.Join(", ", inc.EpochBoundaries.Select(b => b.Utc.ToLocalTime().ToString("HH:mm:ss")))}", 12, false, Ui.SubtleText));
            foreach (var note in inc.Evidence) stack.Children.Add(Ui.Text("• " + note, 12, false, Ui.SubtleText));
            _root.Children.Add(Ui.Card(stack));
        }

        _root.Children.Add(Ui.Text("Actions and transitions", 16, true));
        if (snap.Actions.Count == 0)
        {
            _root.Children.Add(Ui.Text("No app-initiated actions have been dispatched in this session. All network changes remain user-operated.", 12, false, Ui.SubtleText));
        }
        foreach (var act in snap.Actions.OrderByDescending(a => a.Created.MonotonicMs))
        {
            var text = $"{act.Created.Utc.ToLocalTime():HH:mm:ss} · {act.Kind} → {act.TargetPathToken ?? "-"} · consent {act.Consent} · outcome {act.Outcome} · trigger {act.Trigger}{(act.IsCompensation ? " · compensation" : "")}";
            _root.Children.Add(Ui.Text(text, 12));
        }
    }
}

// ---------------------------------------------------------------- Trends
public sealed class TrendsView : UserControl, IRefreshableView
{
    private readonly AppController _controller;
    private readonly ComboBox _period = new() { Width = 160, SelectedIndex = 0, Margin = new Thickness(0, 0, 10, 0) };
    private readonly TimelineChart _chart = new();
    private readonly TextBlock _summary = Ui.Text("", 12);
    private readonly TextBlock _table = Ui.Text("", 11, false, Ui.SubtleText);
    private DateTimeOffset _lastLoad = DateTimeOffset.MinValue;
    private string _lastState = "";

    public TrendsView(AppController controller)
    {
        _controller = controller;
        _period.Items.Add("Last hour");
        _period.Items.Add("Last 24 hours");
        _period.Items.Add("Last 7 days");
        _period.SelectionChanged += (_, _) => Reload(force: true);

        var root = new StackPanel();
        var header = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 10) };
        header.Children.Add(Ui.Text("Period", 13, true, null, wrap: false));
        ((FrameworkElement)header.Children[0]).Margin = new Thickness(0, 0, 8, 0);
        ((FrameworkElement)header.Children[0]).VerticalAlignment = VerticalAlignment.Center;
        header.Children.Add(_period);
        root.Children.Add(Ui.Text("Trends", 20, true));
        root.Children.Add(Ui.Text("Availability uses only like-outcome intervals between valid same-scope samples. Lines are never connected across gaps; unknown spans are shaded. Charts have a text equivalent below.", 12, false, Ui.SubtleText));
        root.Children.Add(header);
        root.Children.Add(Ui.Card(_chart, new Thickness(8)));
        root.Children.Add(Ui.Card(Ui.Stack(Ui.Text("Summary", 14, true), _summary, _table)));
        Content = ViewHelpers.Scroll(root);
    }

    public void Update(UiSnapshot snap)
    {
        var stateKey = $"{snap.State}:{snap.EpochId}";
        var due = (DateTimeOffset.UtcNow - _lastLoad).TotalSeconds >= 10 || stateKey != _lastState;
        if (!due) return;
        _lastState = stateKey;
        Reload(force: false);
    }

    private TimeSpan Period => _period.SelectedIndex switch { 1 => TimeSpan.FromDays(1), 2 => TimeSpan.FromDays(7), _ => TimeSpan.FromHours(1) };

    private void Reload(bool force)
    {
        _ = force;
        var now = DateTimeOffset.UtcNow;
        _lastLoad = now;
        var from = now - Period;
        var samples = _controller.GetCoverage(from, now);
        var gaps = _controller.GetGaps()
            .Where(g => g.EndUtc is { } end ? end > from : true)
            .Select(g => (g.StartUtc < from ? from : g.StartUtc, g.EndUtc is { } e && e > now ? now : g.EndUtc ?? now))
            .ToList();
        var points = samples.Select(s => new TimelineChart.TimelinePoint(s.AtUtc, s.Outcome == CoverageSampleOutcome.Mixed ? null : s.Outcome)).ToList();
        _chart.SetData(points, gaps, from, now);
        _summary.Text = _chart.SummaryText;
        var counts = samples.GroupBy(s => s.State).OrderByDescending(g => g.Count()).Select(g => $"{g.Key}: {g.Count()}");
        _table.Text = samples.Count == 0
            ? "No samples in this period."
            : $"Samples in period: {samples.Count} ({(samples.Count > 0 ? (samples[0].AtUtc.ToLocalTime().ToString("HH:mm") + " – " + samples[^1].AtUtc.ToLocalTime().ToString("HH:mm")) : "")}). State counts: {string.Join(", ", counts)}. Recurring patterns require at least three affected days over four weeks; not claimed here.";
    }
}

// ---------------------------------------------------------------- Connections
public sealed class ConnectionsView : UserControl, IRefreshableView
{
    private readonly AppController _controller;
    private readonly TextBlock _currentText = Ui.Text("", 12);
    private readonly TextBlock _wlanText = Ui.Text("", 12);
    private readonly TextBlock _reconnectText = Ui.Text("", 12, false, Ui.SubtleText);
    private readonly StackPanel _adaptersPanel = new();
    private readonly StackPanel _backupsPanel = new();
    private readonly TextBox _backupAlias = new() { Width = 180, Margin = new Thickness(0, 0, 8, 6) };
    private readonly TextBox _backupToken = new() { Width = 180, Margin = new Thickness(0, 0, 8, 6) };
    private readonly CheckBox _backupMobile = new() { Content = "Phone / mobile data (always treated as metered)", Margin = new Thickness(0, 0, 8, 6) };
    private readonly TextBlock _backupMessage = Ui.Text("", 12, false, Ui.SubtleText);
    private string _lastSignature = "";

    public ConnectionsView(AppController controller)
    {
        _controller = controller;
        var root = new StackPanel();
        root.Children.Add(Ui.Text("Connections", 20, true));
        root.Children.Add(Ui.Text("Connection names are local aliases. Raw SSIDs, addresses and profile XML are never stored in reports.", 12, false, Ui.SubtleText));

        root.Children.Add(Ui.Card(Ui.Stack(Ui.Text("Current path", 15, true), _currentText, _wlanText)));
        _backupAlias.ToolTip = "Local alias for the backup connection (e.g. Phone USB tether)";
        _backupToken.ToolTip = "Opaque local path token or adapter token used for this backup";
        AutomationProperties.SetName(_backupAlias, "Backup alias");
        AutomationProperties.SetName(_backupToken, "Backup path token");
        root.Children.Add(Ui.Card(Ui.Stack(
            Ui.Text("Primary path and reconnect", 15, true),
            Ui.Text("Reconnect eligibility requires a proven involuntary link loss, an enrolled secure Windows profile, radio on, Automatic mode and explicit opt-in in Settings. The profile reference is stored in the ACL-protected local alias registry only.", 12, false, Ui.SubtleText),
            Ui.Wrap(Ui.Button("Allow reconnect for current Wi-Fi profile", EnrollPrimary)),
            _reconnectText)));

        root.Children.Add(Ui.Card(Ui.Stack(Ui.Text("Adapter candidates", 15, true), _adaptersPanel)));

        var backupForm = new WrapPanel();
        backupForm.Children.Add(_backupAlias); backupForm.Children.Add(_backupToken); backupForm.Children.Add(_backupMobile);
        backupForm.Children.Add(Ui.Button("Enroll backup (advisory only)", EnrollBackup));
        root.Children.Add(Ui.Card(Ui.Stack(
            Ui.Text("Backup enrollment (advisory)", 15, true),
            Ui.Text("Enrolling records your intent and cost class only. Automatic switching (A5/A6) requires supervised lab qualification (T15–T23, T33/34) of the exact topology, including external egress receipts and cost guard; it is disabled on this installation. No network change is made here.", 12, false, Ui.SubtleText),
            backupForm, _backupMessage, _backupsPanel)));

        Content = ViewHelpers.Scroll(root);
    }

    private void EnrollPrimary()
    {
        var snap = _controller.GetSnapshot();
        if (snap.Snapshot?.ProfileToken is null)
        {
            _backupMessage.Text = "No Wi-Fi profile token is available. Wi-Fi detail access or location permission may be missing.";
            return;
        }
        _controller.EnrollCurrentPrimaryProfile();
    }

    private void EnrollBackup()
    {
        var alias = _backupAlias.Text.Trim();
        var token = _backupToken.Text.Trim();
        if (alias.Length == 0 || token.Length == 0)
        {
            _backupMessage.Text = "Enter a local alias and an opaque path/adapter token.";
            return;
        }
        _controller.EnrollBackup(alias, token, _backupMobile.IsChecked == true);
        _backupMessage.Text = "Backup recorded as advisory (qualified = No, preauthorized = No). Use Windows settings to enable USB tethering or a second adapter.";
    }

    public void Update(UiSnapshot snap)
    {
        var signature = string.Join("|", snap.PathToken, snap.EpochId, snap.PrimaryAlias, snap.Snapshot?.Cost, snap.Snapshot?.SignalQuality,
            snap.Policy.EnrolledPrimaries.Length, snap.Policy.EnrolledBackups.Length, snap.Policy.Revision, snap.Adapters.Count, snap.Role, snap.BackupVerifiedUsable, snap.Snapshot?.ProfileToken);
        if (signature == _lastSignature) return;
        _lastSignature = signature;

        var s = snap.Snapshot;
        _currentText.Text = s is null
            ? "Waiting for the first network snapshot."
            : $"{snap.PrimaryAlias} · token {s.PathToken} · kind {s.Kind} · link {(s.LinkUp ? "up" : "down")} · default route {(s.HasDefaultRoute ? "yes" : "no")} · families {s.UsableFamilies} · gateway families {s.GatewayFamilies} · cost {s.Cost}{(s.CostKnown ? "" : " (unknown)")} · power {(s.OnAcPower ? "AC" : "battery")} · proxy {(s.ProxyPresent ? "configured" : "none")} · VPN {s.VpnActive} · Windows hint {s.NcsiHint}.";
        _wlanText.Text = s is null ? "" : s.WlanDetailAvailable
            ? $"Wi-Fi detail: state {s.WlanState}, signal {(s.SignalQuality is { } q ? q + "%" : "n/a")}, band {(s.BandMhz is { } b ? b + " MHz" : "n/a")}, radio {(s.RadioOn ? "on" : "off")}, secondary STA interfaces exposed: {(s.SecondaryStaCount?.ToString(CultureInfo.InvariantCulture) ?? "n/a")} (dual-STA handoff is not assumed), profile alias {s.ProfileToken ?? "none"}."
            : "Wi-Fi detail unavailable (location permission denied or API unavailable). Basic interface, IP and effective checks continue where allowed.";

        var primary = snap.Policy.FindPrimary(snap.PathToken);
        _reconnectText.Text = primary is null
            ? "No enrolled primary profile yet. Reconnect stays manual/guided; nothing is changed automatically."
            : $"Enrolled primary: {primary.Alias} ({primary.PathToken}) · profile ref {(string.IsNullOrEmpty(primary.OsProfileToken) ? "missing" : "stored opaquely")} · qualified {primary.AutoReconnectQualified} · automatic reconnect {(snap.Policy.AutoReconnectOptIn && snap.Policy.Mode >= SentinelMode.Automatic ? "opted in" : "not enabled (needs Automatic mode + opt-in in Settings)")}.";

        _adaptersPanel.Children.Clear();
        if (snap.Adapters.Count == 0) _adaptersPanel.Children.Add(Ui.Text("No candidate adapters detected right now.", 12, false, Ui.SubtleText));
        foreach (var adapter in snap.Adapters)
        {
            var line = $"{adapter.Token} · {adapter.Alias} · kind {adapter.Kind} · {(adapter.IsUp ? "up" : "down")} · gateway {(adapter.HasGateway ? "present" : "none")}";
            var row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 4) };
            row.Children.Add(Ui.Text(line, 12, wrap: false));
            if (adapter.Token != snap.PathToken)
            {
                var token = adapter.Token;
                var button = Ui.Button("Use as backup token", () => { _backupToken.Text = token; _backupAlias.Text = adapter.Alias.Replace(" connection", "", StringComparison.Ordinal); });
                button.Margin = new Thickness(10, 0, 0, 0);
                button.Padding = new Thickness(8, 2, 8, 2);
                row.Children.Add(button);
            }
            _adaptersPanel.Children.Add(row);
        }
        if (_backupToken.Text.Length == 0)
            _backupToken.Text = snap.Adapters.FirstOrDefault(a => a.Token != snap.PathToken)?.Token ?? "usb-backup";

        // Cost marking for current path.
        var currentToken = snap.PathToken;
        var costRow = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
        costRow.Children.Add(Ui.Button("Mark this connection unmetered", () => SetCost(currentToken, CostClass.Unmetered)));
        costRow.Children.Add(Ui.Button("Mark this connection metered", () => SetCost(currentToken, CostClass.Metered)));
        costRow.Children.Add(Ui.Button("Mark cost unknown", () => SetCost(currentToken, CostClass.Unknown)));
        _adaptersPanel.Children.Add(Ui.Text("Cost marking for the current connection (mobile is always metered regardless of Windows):", 12, true));
        _adaptersPanel.Children.Add(costRow);

        _backupsPanel.Children.Clear();
        if (snap.Policy.EnrolledBackups.Length == 0)
        {
            _backupsPanel.Children.Add(Ui.Text("No backup enrolled (budget spent $0). USB tethering with an existing data cable is the first topology to test once supervised validation is available.", 12, false, Ui.SubtleText));
        }
        foreach (var backup in snap.Policy.EnrolledBackups)
        {
            _backupsPanel.Children.Add(Ui.Text($"• {backup.Alias} ({backup.PathToken}) · qualified={backup.Qualified} · preauthorized automatic={backup.PreauthorizedAutomatic} · compensation={backup.PreauthorizedCompensation} · cost={backup.DeclaredCost} · mobile={backup.IsMobile} · advisory allowance {backup.AdvisoryAllowanceMiB} MiB / {backup.MaxMinutes} min.", 12));
        }
    }

    private void SetCost(string pathToken, CostClass cost)
    {
        _controller.UpdatePolicy(p =>
        {
            var d = new Dictionary<string, CostClass>(p.PathCostOverrides, StringComparer.Ordinal) { [pathToken] = cost };
            return p with { PathCostOverrides = d };
        });
    }
}

// ---------------------------------------------------------------- Settings
public sealed class SettingsView : UserControl, IRefreshableView
{
    private readonly AppController _controller;
    private readonly ComboBox _mode = new() { Width = 320, Margin = new Thickness(0, 0, 0, 8) };
    private readonly CheckBox _probes = new() { Content = "Allow active verification checks to approved endpoints", Margin = new Thickness(0, 2, 0, 6) };
    private readonly CheckBox _wlan = new() { Content = "Allow Wi-Fi detail access (location permission may be required)", Margin = new Thickness(0, 2, 0, 6) };
    private readonly CheckBox _autoReconnect = new() { Content = "Opt in to one automatic reconnect for proven involuntary Wi-Fi link loss (Automatic mode)", Margin = new Thickness(0, 2, 0, 6) };
    private readonly CheckBox _gatewayEcho = new() { Content = "Allow optional gateway echo to the selected gateway", Margin = new Thickness(0, 2, 0, 6) };
    private readonly CheckBox _notifications = new() { Content = "Show Windows notifications (status stays visible in the tray when muted)", Margin = new Thickness(0, 2, 0, 6) };
    private readonly CheckBox _startup = new() { Content = "Launch NetSentinel at sign-in (per-user startup entry)", Margin = new Thickness(0, 2, 0, 6) };
    private readonly CheckBox _development = new() { Content = "Development preset (90 s grace before non-urgent changes; return during a hold needs acknowledgment)", Margin = new Thickness(0, 2, 0, 6) };
    private readonly CheckBox _vpnRequired = new() { Content = "This connection requires a VPN (never bypassed; protected state uncertainty inhibits recovery votes)", Margin = new Thickness(0, 2, 0, 6) };
    private readonly TextBlock _saveStatus = Ui.Text("", 12);
    private readonly StackPanel _targetsPanel = new();
    private readonly TextBlock _storageInfo = Ui.Text("", 12, false, Ui.SubtleText);
    private readonly TextBlock _safetyInfo = Ui.Text("", 12);
    private int _loadedRevision = -1;
    private string _targetsSignature = "";
    private bool _startupSaved;

    public SettingsView(AppController controller)
    {
        _controller = controller;
        _mode.Items.Add("Observe - evidence only, no recommendations");
        _mode.Items.Add("Assist - explain causes and suggest user actions (recommended)");
        _mode.Items.Add("Automatic - Assist plus at most one opt-in reconnect for proven involuntary link loss");
        AutomationProperties.SetName(_mode, "Operating mode");
        foreach (var box in new[] { _probes, _wlan, _autoReconnect, _gatewayEcho, _notifications, _startup, _development, _vpnRequired })
            AutomationProperties.SetName(box, box.Content?.ToString() ?? "setting");

        var root = new StackPanel();
        root.Children.Add(Ui.Text("Settings", 20, true));
        root.Children.Add(Ui.Text("Resilient mode (automatic backup switching) is not offered on this installation: A5/A6 require supervised qualification of the exact topology and executor. A higher mode never grants an action by itself.", 12, false, Ui.SubtleText));

        root.Children.Add(Ui.Card(Ui.Stack(Ui.Text("Mode, consent and privacy", 15, true), _mode, _probes, _wlan, _autoReconnect, _gatewayEcho, _notifications, _startup, _development, _vpnRequired,
            Ui.Wrap(Ui.Button("Save settings", Save, primary: true), Ui.Button("Reload stored settings", () => { _loadedRevision = -1; Update(_controller.GetSnapshot()); })), _saveStatus)));

        root.Children.Add(Ui.Card(Ui.Stack(
            Ui.Text("Approved endpoints", 15, true),
            Ui.Text("No default public probes are authorized. Add small endpoints you are permitted to test (ideally two independent operators with distinct DNS/hosting). Broad-failure voting needs two independent non-custom web groups with known-address transport targets; custom targets never cast recovery votes. Responses are capped at 1 KiB and discarded; expected bytes are accounted against a rolling 24 h budget (32 MiB AC, 12 MiB battery, 4 MiB metered).", 12, false, Ui.SubtleText),
            _targetsPanel,
            Ui.Button("Add approved endpoint...", AddTarget))));

        root.Children.Add(Ui.Card(Ui.Stack(Ui.Text("Storage, evidence and safety", 15, true), _storageInfo, _safetyInfo,
            Ui.Wrap(
                Ui.Button("Export support report...", () => new ReportPreviewWindow(_controller, Window.GetWindow(this)!).ShowDialog()),
                Ui.Button("Open data folder", OpenDataFolder),
                Ui.Button("Clear local history and backups...", ClearHistory),
                Ui.Button("Mark unresolved action reviewed", () => { _controller.ResolveUnresolvedActionAfterReview(); Update(_controller.GetSnapshot()); })))));

        Content = ViewHelpers.Scroll(root);
    }

    private void AddTarget()
    {
        var dialog = new AddTargetDialog { Owner = Window.GetWindow(this) };
        if (dialog.ShowDialog() != true || dialog.Result is null) return;
        var target = dialog.Result;
        var errors = _controller.UpdatePolicy(p => p with { Targets = [.. p.Targets, target] });
        _saveStatus.Foreground = errors.Count > 0 ? Ui.DangerBrush : Ui.SuccessBrush;
        _saveStatus.Text = errors.Count > 0 ? string.Join("; ", errors) : $"Endpoint '{target.Id}' added.";
        _loadedRevision = -1;
        Update(_controller.GetSnapshot());
    }

    private void Save()
    {
        var snap = _controller.GetSnapshot();
        var mode = _mode.SelectedIndex switch { 0 => SentinelMode.Observe, 2 => SentinelMode.Automatic, _ => SentinelMode.Assist };
        var errors = _controller.UpdatePolicy(p => p with
        {
            Mode = mode,
            ProbesAuthorized = _probes.IsChecked == true,
            WlanDetailConsent = _wlan.IsChecked == true,
            AutoReconnectOptIn = _autoReconnect.IsChecked == true,
            EnableGatewayEcho = _gatewayEcho.IsChecked == true,
            NotificationsEnabled = _notifications.IsChecked == true,
            LaunchAtSignIn = _startup.IsChecked == true,
            DevelopmentPreset = _development.IsChecked == true,
            VpnRequired = _vpnRequired.IsChecked == true,
        });
        if (errors.Count > 0)
        {
            _saveStatus.Foreground = Ui.DangerBrush;
            _saveStatus.Text = string.Join("; ", errors);
            return;
        }
        var startupChanged = _startup.IsChecked == true != snap.Policy.LaunchAtSignIn || !_startupSaved;
        if (startupChanged)
        {
            StartupRegistration.Apply(_startup.IsChecked == true);
            _startupSaved = true;
        }
        _saveStatus.Foreground = Ui.SuccessBrush;
        _saveStatus.Text = "Settings saved. Consent or target changes start a fresh assessment epoch.";
        _loadedRevision = -1;
        Update(_controller.GetSnapshot());
    }

    private void OpenDataFolder()
    {
        try
        {
            Directory.CreateDirectory(_controller.DataDirectory);
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{_controller.DataDirectory}\"") { UseShellExecute = true });
        }
        catch { /* opening explorer is best effort */ }
    }

    private void ClearHistory()
    {
        var answer = MessageBox.Show(Window.GetWindow(this)!,
            "Clear all local history and NetSentinel's local backups?\n\nThis removes observations, incidents, coverage samples and local backups. Exported report copies you saved elsewhere are NOT removed. Safety cooldowns, holds and pauses are preserved until they expire or are cleared explicitly.",
            "Clear local history", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        _controller.ClearHistory();
        _loadedRevision = -1;
        Update(_controller.GetSnapshot());
    }

    public void Update(UiSnapshot snap)
    {
        if (_loadedRevision != snap.Policy.Revision)
        {
            _loadedRevision = snap.Policy.Revision;
            var p = snap.Policy;
            _mode.SelectedIndex = p.Mode switch { SentinelMode.Observe => 0, SentinelMode.Automatic => 2, _ => 1 };
            _probes.IsChecked = p.ProbesAuthorized;
            _wlan.IsChecked = p.WlanDetailConsent;
            _autoReconnect.IsChecked = p.AutoReconnectOptIn;
            _gatewayEcho.IsChecked = p.EnableGatewayEcho;
            _notifications.IsChecked = p.NotificationsEnabled;
            _startup.IsChecked = p.LaunchAtSignIn;
            _development.IsChecked = p.DevelopmentPreset;
            _vpnRequired.IsChecked = p.VpnRequired;
            _startupSaved = true;
        }

        var targetsSig = string.Join("|", snap.Policy.Targets.Select(t => $"{t.Id}:{t.Group}:{t.Role}:{t.Enabled}:{t.Url}:{t.Host}:{t.KnownAddress}:{t.IsCustom}"));
        if (targetsSig != _targetsSignature)
        {
            _targetsSignature = targetsSig;
            _targetsPanel.Children.Clear();
            if (snap.Policy.Targets.Length == 0)
            {
                _targetsPanel.Children.Add(Ui.Text("No endpoints approved yet - monitoring is passive only (no active tests).", 12, false, Ui.SubtleText));
            }
            foreach (var t in snap.Policy.Targets)
            {
                var row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 4) };
                var detail = t.Role switch
                {
                    TargetRole.WebMarker => $"{t.Id} · web marker · group {t.Group} · {t.Url} · expected {t.ExpectedStatus} + marker · {t.Families} · every {t.ApprovedIntervalSeconds}s",
                    TargetRole.DnsControlled => $"{t.Id} · controlled DNS · {t.Host} · {t.Families} · every {t.ApprovedIntervalSeconds}s",
                    _ => $"{t.Id} · known-address transport · {t.Host} @ {t.KnownAddress} · {t.Families} · every {t.ApprovedIntervalSeconds}s",
                };
                if (t.IsCustom) detail += " · CUSTOM (no voting)";
                row.Children.Add(Ui.Text(detail, 12, wrap: false));
                var id = t.Id;
                var remove = Ui.Button("Remove", () => RemoveTarget(id));
                remove.Padding = new Thickness(8, 2, 8, 2);
                remove.Margin = new Thickness(10, 0, 0, 0);
                row.Children.Add(remove);
                _targetsPanel.Children.Add(row);
            }
        }

        var r = snap.Policy.Retention;
        _storageInfo.Text = $"Data folder: {snap.DataDirectory}\nJournal: {(snap.JournalHealth.IsHealthy ? "healthy" : "fault: " + snap.JournalHealth.Message)}" +
                            (snap.JournalHealth.RecoveredFromBackup ? " (recovered from validated backup; explicit gap recorded)" : "") +
                            $"\nRetention: routine raw data {r.RawHours} h; incident detail {r.IncidentDetailDays} days; minute bins {r.MinuteBinsDays} days; hourly bins {r.HourlyBinsDays} days; daily and incident summaries {r.SummariesDays} days. Clearing history also clears local backups and keeps safety cooldowns.";
        var safety = new List<string>
        {
            $"Changes suspended: {(snap.ChangesSuspended ? "YES - " + snap.SuspensionReason : "no")}",
            $"Unresolved action after restart: {(snap.UnresolvedAction ? "YES - observe only until reviewed" : "no")}",
            $"Actions paused: {(snap.ActionsPaused ? "yes" : "no")} · work hold: {(snap.HoldActive ? "active until " + Ui.FormatLocal(snap.HoldExpiresUtc) : "no")}",
            $"Ledger history entries (session): {snap.Actions.Count}",
        };
        _safetyInfo.Text = string.Join("\n", safety);
    }

    private void RemoveTarget(string id)
    {
        var errors = _controller.UpdatePolicy(p => p with { Targets = p.Targets.Where(t => t.Id != id).ToArray() });
        _saveStatus.Foreground = errors.Count > 0 ? Ui.DangerBrush : Ui.SuccessBrush;
        _saveStatus.Text = errors.Count > 0 ? string.Join("; ", errors) : $"Endpoint '{id}' removed.";
        _loadedRevision = -1;
    }
}
