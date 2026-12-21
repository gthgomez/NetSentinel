using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using NetSentinel.Core;
using NetSentinel.Probes;
using NetSentinel.Storage;
using NetSentinel.Windows;

namespace NetSentinel.App;

public sealed record NotificationInfo(string Title, string Body, NotificationKind Kind, string? IncidentId, bool IsToast);

public sealed record UiSnapshot
{
    public required DateTimeOffset NowUtc { get; init; }
    public required UsabilityState State { get; init; }
    public required PathRole Role { get; init; }
    public required string Headline { get; init; }
    public required string Detail { get; init; }
    public required string FreshnessText { get; init; }
    public required string ModeLabel { get; init; }
    public required IReadOnlyList<Finding> Findings { get; init; }
    public required IReadOnlyList<string> MissingEvidence { get; init; }
    public required IReadOnlyList<Incident> Incidents { get; init; }
    public required IReadOnlyList<DispatchedAction> Actions { get; init; }
    public required PolicyDocument Policy { get; init; }
    public required SafetyState Safety { get; init; }
    public required bool MonitoringPaused { get; init; }
    public required bool ActionsPaused { get; init; }
    public required bool HoldActive { get; init; }
    public required DateTimeOffset? HoldExpiresUtc { get; init; }
    public required DateTimeOffset? PauseActionsExpiresUtc { get; init; }
    public required bool ReturnNoticeActive { get; init; }
    public required DateTimeOffset? ReturnNoticeDeadlineUtc { get; init; }
    public required PathSnapshot? Snapshot { get; init; }
    public required IReadOnlyList<AdapterInfo> Adapters { get; init; }
    public required string? GatewayV4 { get; init; }
    public required JournalHealth JournalHealth { get; init; }
    public required bool OnboardingCompleted { get; init; }
    public required string? LastError { get; init; }
    public required string CoverageNote { get; init; }
    public required string BudgetNote { get; init; }
    public required bool ProbesActive { get; init; }
    public required string EpochId { get; init; }
    public required string PathToken { get; init; }
    public required string PrimaryAlias { get; init; }
    public required string BackupAlias { get; init; }
    public required string DataDirectory { get; init; }
    public required bool UnresolvedAction { get; init; }
    public required bool ChangesSuspended { get; init; }
    public required string? SuspensionReason { get; init; }
    public required bool BackupVerifiedUsable { get; init; }
    public required string LastVerifiedText { get; init; }
    public required IReadOnlyList<(string Token, string Profile)> SavedProfiles { get; init; }
}

/// <summary>
/// Owns the monitor: single reducer, snapshots, scheduler, budgets, probes, journal, typed
/// executor and report export. UI threads only read immutable UiSnapshot projections and post
/// commands; network callbacks enqueue hints and return immediately.
/// </summary>
public sealed class AppController : IDisposable
{
    private readonly object _sync = new();
    private readonly string _dataDir;
    private readonly string _bootId = "boot-" + Guid.NewGuid().ToString("N")[..8];
    private readonly JournalStore _store;
    private readonly WlanObserver _wlan;
    private readonly ProfileAliasRegistry _profiles;
    private readonly SnapshotCollector _collector;
    private readonly LiveProbeExecutor _probes;
    private readonly ProbeRoundRunner _runner;
    private readonly WlanReconnectExecutor _reconnect;
    private readonly SentinelEngine _engine;
    private readonly NetworkChangeNotifier _notifier;
    private readonly AdaptiveScheduler _scheduler = new();
    private readonly ProbeBudget _acBudget;
    private readonly ProbeBudget _batteryBudget;
    private readonly ProbeBudget _meteredBudget;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentQueue<NotificationInfo> _pendingNotifications = new();
    private Task? _loop;
    private Task<RoundExecutionResult>? _roundTask;
    private RoundRequest? _roundRequest;
    private bool _roundInFlight;

    private PolicyDocument _policy;
    private CollectedSnapshot? _collected;
    private long _lastCollectMonoMs;
    private volatile bool _hintSeen;
    private long _hintFirstSeenMs;
    private long _roundCounter = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000;
    private string? _lastProbedEpoch;
    private string? _lastPersistedEpochId;
    private int _routineCounter;
    private bool _slowSkip;
    private long _lastCoverageMonoMs;
    private long _lastMaintenanceMonoMs;
    private long _lastHeartbeatMonoMs;
    private string? _lastError;
    private long _lastUiNotifyMonoMs;
    private bool _disposed;
    private bool _started;

    public event Action? Changed;
    public event Action<NotificationInfo>? Notification;

    public string DataDirectory => _dataDir;
    public JournalHealth JournalHealth { get { lock (_sync) return _store.Health; } }
    public PolicyDocument Policy { get { lock (_sync) return _policy; } }

    public AppController(string? dataDirectory = null)
    {
        _dataDir = dataDirectory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetSentinel");
        Directory.CreateDirectory(_dataDir);

        _store = JournalStore.Open(Path.Combine(_dataDir, "journal.db"));
        _wlan = new WlanObserver(new ProfileAliasRegistry(Path.Combine(_dataDir, "profile-aliases.json")));
        _profiles = _wlan.Profiles;
        _collector = new SnapshotCollector(_wlan);
        _probes = new LiveProbeExecutor();
        _runner = new ProbeRoundRunner(_probes);
        _reconnect = new WlanReconnectExecutor(_wlan, pathToken => _policy!.FindPrimary(pathToken)?.OsProfileToken);
        _acBudget = ProbeBudget.For(ScheduleContext.HealthyAc, ProbeBudgets.Default);
        _batteryBudget = ProbeBudget.For(ScheduleContext.HealthyBattery, ProbeBudgets.Default);
        _meteredBudget = ProbeBudget.For(ScheduleContext.MeteredOrUnknownCost, ProbeBudgets.Default);

        var loaded = _store.LoadPolicyAndSafety();
        var policy = loaded?.Policy ?? new PolicyDocument();
        var safety = loaded?.Safety ?? SafetyState.Empty;
        policy = SanitizePolicy(policy);

        var launched = Now();
        _policy = policy;
        _engine = new SentinelEngine(policy, _bootId, launched, safety);
        ReconcileStartupState(launched);
        _notifier = new NetworkChangeNotifier(OnNetworkHint);
    }

    private static SampleTime Now() => new(Environment.TickCount64, DateTimeOffset.UtcNow);

    /// <summary>
    /// This installation has no qualified backup-transition executor (A5/A6 need supervised lab
    /// proof of topology control and external egress receipts). Resilient mode is therefore
    /// clamped to Automatic; Observe/Assist/Automatic remain available.
    /// </summary>
    public static PolicyDocument SanitizePolicy(PolicyDocument policy)
    {
        return policy with
        {
            Mode = policy.Mode > SentinelMode.Automatic ? SentinelMode.Automatic : policy.Mode,
            IntegrationEnabled = false,
        };
    }

    private void ReconcileStartupState(SampleTime launched)
    {
        try
        {
            // Unclean launch: record explicit gap since the last defensible sample; reconcile unfinished actions read-only.
            var heartbeat = _store.GetLastHeartbeat();
            if (heartbeat is { } hb && (hb.BootId is null || hb.BootId != _bootId))
            {
                var since = launched.Utc - hb.Utc;
                if (since > TimeSpan.FromSeconds(60))
                {
                    if (string.Equals(hb.BootId, "shutdown", StringComparison.Ordinal))
                        _store.RecordGap(GapReason.Shutdown, hb.Utc, launched.Utc, "Application was closed normally; monitoring was not running between the last heartbeat and launch.");
                    else
                        _store.RecordGap(GapReason.HeartbeatMissing, hb.Utc, launched.Utc, "Application did not shut down cleanly; observations between the last heartbeat and launch are missing.");
                }
            }

            var safety = _engine.Safety;
            var unresolved = safety.Ledger.History.LastOrDefault(a => a.Outcome == ActionOutcomeKind.Dispatched);
            if (unresolved is not null)
            {
                safety = safety with { Ledger = safety.Ledger with { UnresolvedActionId = unresolved.ActionId } };
                _engine.RestoreSafety(safety);
            }
            if (safety.PauseMonitoring is not null && safety.PauseMonitoring.IsActive(launched, _bootId))
            {
                // Paused monitoring survives restart: do not start active observation until resumed.
                _engine.Post(new PauseMonitoringEvent(launched, safety.PauseMonitoring.DurationMs is { } d && safety.PauseMonitoring.BootId == _bootId ? Math.Max(0, d - (launched.MonotonicMs - safety.PauseMonitoring.StartedMonotonicMs)) : null));
            }
        }
        catch (Exception ex)
        {
            _lastError = "Startup reconciliation failed: " + ex.Message;
        }
    }

    public void Start()
    {
        if (_started) return;
        _started = true;
        _loop = Task.Run(LoopAsync);
        _store.SavePolicyAndSafety(_policy, _engine.Safety, DateTimeOffset.UtcNow);
    }

    private void OnNetworkHint()
    {
        // Callback runs on a system thread and only sets a coalescing hint; it returns immediately.
        if (!_hintSeen) _hintFirstSeenMs = Environment.TickCount64;
        _hintSeen = true;
    }

    // ---------------------------------------------------------------- main loop
    private async Task LoopAsync()
    {
        var token = _cts.Token;
        while (!token.IsCancellationRequested)
        {
            try
            {
                await IterateAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                lock (_sync) _lastError = ex.Message;
            }
            try { await Task.Delay(200, token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task IterateAsync(CancellationToken token)
    {
        Diag.Log("Iter enter");
        var now = Now();
        var collectNow = false;
        PolicyDocument policy;
        lock (_sync)
        {
            policy = _policy;
            var sinceMono = now.MonotonicMs - _lastCollectMonoMs;
            var hintDue = _hintSeen && (now.MonotonicMs - _lastCollectMonoMs >= 500 || (_hintFirstSeenMs > 0 && now.MonotonicMs - (_hintFirstSeenMs - StartMonoOffset()) >= 2000));
            if (_collected is null || sinceMono >= 300_000 || hintDue)
            {
                collectNow = true;
                _hintSeen = false;
            }
        }
        if (collectNow)
        {
            var collected = _collector.Collect(now, policy);
            List<Effect> effects;
            lock (_sync)
            {
                // A queued monitoring pause may have been processed while collecting: never post
                // snapshots while paused so the engine stays in Gap and the epoch is not reset.
                if (IsMonitoringPausedLocked(now))
                {
                    _collected = collected;
                    _lastCollectMonoMs = now.MonotonicMs;
                }
                else
                {
                    _collected = collected;
                    _lastCollectMonoMs = now.MonotonicMs;
                    effects = [.. _engine.Post(new SnapshotEvent(collected.Path))];
                    effects.AddRange(_engine.Tick(now));
                    HandleEffectsLocked(effects, now, token);
                }
            }
        }

        // Advance engine timers even without a new snapshot; persist every new epoch once.
        lock (_sync)
        {
            var effects = _engine.Tick(now);
            if (effects.Count > 0) HandleEffectsLocked(effects, now, token);
            if (_lastPersistedEpochId != _engine.CurrentEpochId)
            {
                try { _store.RecordEpoch(_engine.CurrentEpoch); }
                catch (JournalException ex) { _lastError = ex.Message; }
                _lastPersistedEpochId = _engine.CurrentEpochId;
            }
        }

        // Poll in-flight round completion.
        await PollRoundAsync(token).ConfigureAwait(false);

        // Maybe start a probe round.
        await MaybeStartRoundAsync(now, token).ConfigureAwait(false);

        // Periodic heartbeat, coverage sample and maintenance.
        List<Effect>? periodicEffects = null;
        lock (_sync)
        {
            if (now.MonotonicMs - _lastHeartbeatMonoMs >= 1000)
            {
                _lastHeartbeatMonoMs = now.MonotonicMs;
                try { _store.RecordHeartbeat(now, _bootId); } catch (JournalException ex) { _lastError = ex.Message; }
            }
            Diag.Log("Iter in periodic lock");
            if (now.MonotonicMs - _lastCoverageMonoMs >= 30_000 && _collected is not null)
            {
                _lastCoverageMonoMs = now.MonotonicMs;
                RecordCoverageLocked(now);
            }
            if (_lastMaintenanceMonoMs == 0 || now.MonotonicMs - _lastMaintenanceMonoMs >= 6 * 60 * 60 * 1000L)
            {
                _lastMaintenanceMonoMs = now.MonotonicMs;
                try
                {
                    _store.RollupAndPrune(_policy.Retention, now.Utc);
                    var lastBackup = _store.GetMeta("last_backup_utc");
                    if (lastBackup is null || DateTimeOffset.TryParse(lastBackup, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var lb) && now.Utc - lb > TimeSpan.FromHours(24))
                    {
                        _store.CreateBackup("daily");
                        _store.SetMeta("last_backup_utc", now.Utc.ToString("O", CultureInfo.InvariantCulture));
                    }
                }
                catch (Exception ex) { _lastError = "Maintenance: " + ex.Message; }
            }
        }
        _ = periodicEffects;

        Diag.Log("Iter after round/tick steps");
        while (_pendingNotifications.TryDequeue(out var notification))
        {
            try { Notification?.Invoke(notification); }
            catch { /* UI notification handlers must never fault the monitor loop */ }
        }

        // Notify UI at most twice per second when things change.
        lock (_sync)
        {
            if (now.MonotonicMs - _lastUiNotifyMonoMs >= 500)
            {
                _lastUiNotifyMonoMs = now.MonotonicMs;
            }
        }
        Diag.Log("Iter invoking Changed");
        Changed?.Invoke();
        Diag.Log("Iter exit");
    }

    private long StartMonoOffset() => 0;

    private bool IsMonitoringPausedLocked(SampleTime now)
    {
        var pause = _engine.Safety.PauseMonitoring;
        return pause is not null && pause.IsActive(now, _bootId);
    }

    private async Task MaybeStartRoundAsync(SampleTime now, CancellationToken token)
    {
        RoundRequest? request = null;
        lock (_sync)
        {
            if (_roundInFlight || _roundTask is not null) return;
            if (_collected is null) return;
            var policy = _policy;
            if (!policy.ProbesAuthorized) return;
            var enabled = policy.Targets.Where(t => t.Enabled).ToList();
            if (enabled.Count == 0) return;
            if (_store.Health.CanMutate == false) return; // journal unhealthy: inhibit mutations and active work
            if (IsMonitoringPausedLocked(now)) return;
            if (_engine.Safety.PauseMonitoring is { } mp && mp.IsActive(now, _bootId)) return;
            if (_engine.State == UsabilityState.Gap) return;
            if (_engine.State == UsabilityState.Offline && _engine.OfflineFromLinkLoss) return;

            var snapshot = _collected.Path;
            var cost = snapshot.Cost;
            var context = AdaptiveScheduler.SelectContext(_engine.State, snapshot.OnAcPower, cost, meteredConsent: policy.ProbesAuthorized, monitoringPaused: false, linkAbsent: !snapshot.HasUsablePath);
            _scheduler.SyncFromEngine(_engine.State, now, snapshot.OnAcPower, cost, meteredConsent: policy.ProbesAuthorized, monitoringPaused: false, linkAbsent: !snapshot.HasUsablePath);
            var newEpoch = _lastProbedEpoch != _engine.CurrentEpochId;
            var due = newEpoch || _scheduler.IsDue(now);
            if (!due) return;

            var budget = context == ScheduleContext.MeteredOrUnknownCost ? _meteredBudget : context == ScheduleContext.HealthyBattery ? _batteryBudget : _acBudget;
            var status = budget.Status(now);
            var confirmationState = _engine.State is UsabilityState.Suspect or UsabilityState.Degraded or UsabilityState.SignInNeeded or UsabilityState.Recovering or UsabilityState.Offline or UsabilityState.Assessing or UsabilityState.Unknown;
            var fullRound = confirmationState || newEpoch;
            var estimated = fullRound ? Math.Max(8192, enabled.Count * 14_000L) : 12_000L;
            if (status.Mode == BudgetMode.Exhausted || !budget.CanSpend(now, estimated))
            {
                // Exhaustion stops active probes; coverage loss is shown instead of spending past the budget.
                _slowSkip = false;
                return;
            }
            if (status.Mode == BudgetMode.SlowCadence && !fullRound)
            {
                _slowSkip = !_slowSkip;
                if (_slowSkip)
                {
                    _scheduler.OnRoundCompleted(now);
                    return;
                }
            }
            if (status.Mode == BudgetMode.SlowCadence && fullRound)
            {
                // Even confirmation rounds obey the hard budget: only run if they still fit.
                if (!budget.CanSpend(now, estimated)) return;
            }

            var families = new List<IpFamily>();
            if (snapshot.UsableFamilies.HasFlag(IpFamily.V4) && snapshot.GatewayFamilies.HasFlag(IpFamily.V4)) families.Add(IpFamily.V4);
            if (snapshot.UsableFamilies.HasFlag(IpFamily.V6)) families.Add(IpFamily.V6);
            if (families.Count == 0 && snapshot.UsableFamilies != IpFamily.None)
            {
                if (snapshot.UsableFamilies.HasFlag(IpFamily.V4)) families.Add(IpFamily.V4);
                if (snapshot.UsableFamilies.HasFlag(IpFamily.V6)) families.Add(IpFamily.V6);
            }
            if (families.Count == 0) return;

            var purpose = _engine.State switch
            {
                UsabilityState.Assessing => RoundPurpose.Initial,
                UsabilityState.Suspect => RoundPurpose.Confirmation,
                UsabilityState.Recovering => RoundPurpose.Recovery,
                UsabilityState.Degraded or UsabilityState.SignInNeeded => RoundPurpose.Confirmation,
                UsabilityState.Offline => RoundPurpose.BackupCheck,
                _ => RoundPurpose.Routine,
            };
            var includeDns = fullRound || (_routineCounter % 4 == 0);
            _routineCounter++;
            var requestId = Interlocked.Increment(ref _roundCounter);
            request = new RoundRequest
            {
                RoundId = requestId,
                EpochId = _engine.CurrentEpochId,
                ForPathToken = snapshot.PathToken,
                ObservedEgressPathToken = snapshot.PathToken,
                AttributionChecked = true,
                Purpose = purpose,
                Targets = enabled,
                UsableFamilies = families,
                GatewayAddressV4 = snapshot.Kind == PathKind.Wlan || snapshot.Kind == PathKind.Ethernet || snapshot.Kind == PathKind.UsbTether ? _collected.Targets.GatewayV4 : null,
                AllowGatewayEcho = policy.EnableGatewayEcho && snapshot.GatewayFamilies.HasFlag(IpFamily.V4) && _collected.Targets.GatewayV4 is not null,
                ConfirmationFresh = fullRound,
                FullRound = fullRound,
                RotationIndex = _routineCounter,
                IncludeDns = includeDns,
                PolicyRevision = policy.Revision,
            };
            _roundRequest = request;
            _roundInFlight = true;
            _roundTask = _runner.RunAsync(request, token);
        }
        _ = request;
    }

    private async Task PollRoundAsync(CancellationToken token)
    {
        Task<RoundExecutionResult>? task;
        RoundRequest? request;
        lock (_sync)
        {
            task = _roundTask;
            request = _roundRequest;
        }
        if (task is null || request is null) return;
        if (!task.IsCompleted) return;

        RoundExecutionResult? result = null;
        try { result = await task.ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (Exception ex) { lock (_sync) _lastError = "Probe round failed: " + ex.Message; }

        lock (_sync)
        {
            _roundTask = null;
            _roundRequest = null;
            _roundInFlight = false;
            if (result is null) return;
            var now = Now();
            var round = result.Round;
            var budget = SelectBudgetLocked(now);
            budget.RecordSpend(round.Completed, result.BytesEstimated);

            // Stale rounds from an old epoch are ignored by the engine; they still spent probe bytes.
            if (!string.Equals(round.EpochId, _engine.CurrentEpochId, StringComparison.Ordinal)) return;
            try { _store.RecordRound(round); }
            catch (JournalException ex) { _lastError = ex.Message; }
            if (round.Observations.Any(o => o.Outcome == Outcome.Canceled && result.OverallDeadlineHit)) return; // epoch change/overall cancel: do not count as evidence
            _lastProbedEpoch = round.EpochId;
            var effects = _engine.Post(new RoundEvent(round));
            HandleEffectsLocked(effects, now, token);
            _scheduler.OnRoundCompleted(round.Completed);
        }
    }

    private ProbeBudget SelectBudgetLocked(SampleTime now)
    {
        var snapshot = _collected?.Path;
        if (snapshot is null) return _acBudget;
        var context = AdaptiveScheduler.SelectContext(_engine.State, snapshot.OnAcPower, snapshot.Cost, _policy.ProbesAuthorized, false, !snapshot.HasUsablePath);
        return context == ScheduleContext.MeteredOrUnknownCost ? _meteredBudget : context == ScheduleContext.HealthyBattery ? _batteryBudget : _acBudget;
    }

    // ---------------------------------------------------------------- effects
    private void HandleEffectsLocked(IReadOnlyList<Effect> effects, SampleTime now, CancellationToken token)
    {
        foreach (var effect in effects)
        {
            try
            {
                switch (effect)
                {
                    case StateTransitionEffect st:
                        PersistMeta("last_state", st.To.ToString());
                        _ = st;
                        break;
                    case IncidentEffect ie:
                        _store.UpsertIncident(ie.Incident, ie.Change, now.Utc);
                        break;
                    case CoverageGapEffect gap:
                        _store.RecordGap(gap.Reason, gap.GapStart.Utc, gap.At.Utc, gap.Detail);
                        break;
                    case ActionIntentEffect ai:
                        _store.RecordActionIntent(ai.Intent, _bootId);
                        _ = Task.Run(() => ExecuteIntentAsync(ai.Intent, token), token);
                        break;
                    case NotificationEffect n:
                        RaiseNotificationLocked(new NotificationInfo(n.Title, n.Body, n.Kind, n.IncidentId, IsToast: true));
                        break;
                    case ReturnNoticeEffect rn:
                        RaiseNotificationLocked(new NotificationInfo("Return to primary available", rn.Summary, NotificationKind.ReturnNotice, rn.IncidentId, IsToast: true));
                        break;
                    case ActionBlockedEffect blocked:
                        PersistMeta("last_blocked", $"{blocked.Kind}:{blocked.ReasonCode}");
                        break;
                }
            }
            catch (JournalException ex)
            {
                _lastError = "Journal unavailable: " + ex.Message;
            }
        }
        if (effects.Count > 0)
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
    }

    private void RaiseNotificationLocked(NotificationInfo info)
    {
        if (!_policy.NotificationsEnabled) return;
        // Queued while the reducer lock is held; delivered on the loop thread after the lock is released
        // so UI callbacks can never deadlock against GetSnapshot or block the reducer.
        _pendingNotifications.Enqueue(info);
    }

    private void PersistMeta(string key, string value)
    {
        try { _store.SetMeta(key, value); } catch { /* metadata is best effort */ }
    }

    private async Task ExecuteIntentAsync(ActionIntent intent, CancellationToken token)
    {
        // Only typed, supported operations are ever executed; everything else stays observe-only.
        ActionOutcomeKind outcome;
        string detail;
        if (!_reconnect.Supports(intent.Kind))
        {
            outcome = ActionOutcomeKind.Suppressed;
            detail = "NoQualifiedExecutorForAction";
        }
        else
        {
            try
            {
                var result = await _reconnect.ExecuteAsync(intent, token).ConfigureAwait(false);
                outcome = result.Accepted ? ActionOutcomeKind.Succeeded : ActionOutcomeKind.Failed;
                detail = result.DetailCode;
            }
            catch (OperationCanceledException)
            {
                outcome = ActionOutcomeKind.Canceled;
                detail = "Canceled";
            }
            catch (Exception ex)
            {
                outcome = ActionOutcomeKind.Failed;
                detail = ex.GetType().Name;
            }
        }
        await Task.Delay(250, token).ConfigureAwait(false);
        lock (_sync)
        {
            var now = Now();
            try { _store.UpdateActionOutcome(intent.ActionId, outcome, now, detail); }
            catch (JournalException ex) { _lastError = ex.Message; }
            var effects = _engine.Post(new ActionOutcomeEvent(now, intent.ActionId, outcome, detail));
            HandleEffectsLocked(effects, now, token);
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
        }
        Changed?.Invoke();
    }

    private void RecordCoverageLocked(SampleTime now)
    {
        var collected = _collected;
        if (collected is null) return;
        var outcome = _engine.State switch
        {
            UsabilityState.Healthy => CoverageSampleOutcome.Good,
            UsabilityState.Degraded or UsabilityState.SignInNeeded => CoverageSampleOutcome.Degraded,
            UsabilityState.Offline => CoverageSampleOutcome.Bad,
            UsabilityState.Gap => (CoverageSampleOutcome?)null,
            _ => CoverageSampleOutcome.Mixed,
        };
        if (outcome is null) return;
        try
        {
            _store.RecordCoverageSample(now, _bootId, collected.Path.PathToken, _engine.CurrentEpochId, outcome.Value, _engine.State.ToString());
        }
        catch (JournalException ex) { _lastError = ex.Message; }
    }

    // ---------------------------------------------------------------- UI projection
    public UiSnapshot GetSnapshot()
    {
        lock (_sync)
        {
            var now = Now();
            var policy = _policy;
            var safety = _engine.Safety;
            var pauseMonitoring = safety.PauseMonitoring is not null && safety.PauseMonitoring.IsActive(now, _bootId);
            var pauseActions = safety.PauseActions is not null && safety.PauseActions.IsActive(now, _bootId);
            var holdActive = safety.Hold is not null && RecoveryPolicy.IsHoldActive(safety.Hold, now, _bootId);
            var snapshot = _collected?.Path;
            var context = snapshot is null ? ScheduleContext.SleepPauseOrRevoked : AdaptiveScheduler.SelectContext(_engine.State, snapshot.OnAcPower, snapshot.Cost, policy.ProbesAuthorized, pauseMonitoring, !snapshot.HasUsablePath);
            var budget = context == ScheduleContext.MeteredOrUnknownCost ? _meteredBudget : context == ScheduleContext.HealthyBattery ? _batteryBudget : _acBudget;
            var budgetStatus = budget.Status(now);
            var coverageNote = policy.PassiveOnly
                ? "Passive observation only: no active probes authorized (verification unavailable)."
                : _engine.Coverage.LimitedCoverage
                    ? "Limited coverage: fewer than two independent voting groups; broad-failure voting and switching are disabled."
                    : "Coverage: verified checks enabled with independent groups.";
            var budgetNote = budgetStatus.Mode switch
            {
                BudgetMode.Exhausted => "Probe budget exhausted: active checks paused until the rolling 24 h window frees capacity.",
                BudgetMode.SlowCadence => "Probe budget above 80%: routine checks are slowed.",
                _ => $"Probe budget: {budgetStatus.UsedBytes / 1024.0 / 1024.0:0.00} of {budgetStatus.BudgetBytes / 1024 / 1024} MiB used today.",
            };
            var primaryAlias = policy.FindPrimary(_engine.PrimaryPathToken)?.Alias ?? snapshot?.Alias ?? "Current connection";
            var backupAlias = _engine.BackupPathToken is not null ? policy.FindBackup(_engine.BackupPathToken)?.Alias ?? "Backup" : policy.EnrolledBackups.FirstOrDefault()?.Alias ?? "Not configured";
            var text = UiText.Describe(_engine, now, _collected, _store.Health);
            var onboarding = _store.GetMeta("onboarding_completed") == "1";
            return new UiSnapshot
            {
                NowUtc = now.Utc,
                State = _engine.State,
                Role = _engine.Role,
                Headline = text.Headline,
                Detail = text.Detail,
                FreshnessText = text.Freshness,
                ModeLabel = ModeLabel(policy.Mode),
                Findings = _engine.Findings.ToList(),
                MissingEvidence = _engine.MissingEvidence.ToList(),
                Incidents = _engine.Incidents.ToList(),
                Actions = safety.Ledger.History.ToList(),
                Policy = policy,
                Safety = safety,
                MonitoringPaused = pauseMonitoring,
                ActionsPaused = pauseActions,
                HoldActive = holdActive,
                HoldExpiresUtc = holdActive ? ExpireUtc(safety.Hold!.Expires, now) : null,
                PauseActionsExpiresUtc = safety.PauseActions?.ExpiresUtc is { } pe && pauseActions ? pe.ToLocalTime() : null,
                ReturnNoticeActive = _engine.Role == PathRole.ReturnNoticePending && _engine.ReturnNoticeDeadline is not null,
                ReturnNoticeDeadlineUtc = _engine.ReturnNoticeDeadline?.Utc.ToLocalTime(),
                Snapshot = snapshot,
                Adapters = _collected?.Adapters ?? [],
                GatewayV4 = _collected?.Targets.GatewayV4,
                JournalHealth = _store.Health,
                OnboardingCompleted = onboarding,
                LastError = _lastError,
                CoverageNote = coverageNote,
                BudgetNote = budgetNote,
                ProbesActive = !policy.PassiveOnly && !pauseMonitoring,
                EpochId = _engine.CurrentEpochId,
                PathToken = _engine.CurrentPathToken,
                PrimaryAlias = primaryAlias,
                BackupAlias = backupAlias,
                DataDirectory = _dataDir,
                UnresolvedAction = safety.Ledger.UnresolvedActionId is not null,
                ChangesSuspended = safety.Ledger.ChangesSuspended,
                SuspensionReason = safety.Ledger.SuspensionReason,
                BackupVerifiedUsable = _engine.BackupVerifiedAt is not null,
                LastVerifiedText = text.LastVerified,
                SavedProfiles = _profiles.Snapshot(),
            };
        }
    }

    private static DateTimeOffset? ExpireUtc(LedgerStamp stamp, SampleTime now)
    {
        if (stamp.BootId == null) return null;
        // Show local wall expiry when the stamp was made on this boot; otherwise UTC estimate.
        return DateTimeOffset.TryParse(stamp.Utc.ToString("O", CultureInfo.InvariantCulture), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var utc)
            ? utc.ToLocalTime()
            : null;
    }

    private static string ModeLabel(SentinelMode mode) => mode switch
    {
        SentinelMode.Observe => "Observe",
        SentinelMode.Assist => "Assist",
        SentinelMode.Automatic => "Automatic (reconnect only)",
        _ => "Resilient",
    };

    // ---------------------------------------------------------------- commands (UI -> controller)
    public void CompleteOnboarding(bool probeConsent, bool wlanConsent, SentinelMode mode)
    {
        lock (_sync)
        {
            var now = Now();
            var updated = _policy with
            {
                Revision = _policy.Revision + 1,
                ProbesAuthorized = probeConsent,
                WlanDetailConsent = wlanConsent,
                Mode = mode > SentinelMode.Automatic ? SentinelMode.Automatic : mode,
            };
            ApplyPolicyLocked(updated, now);
            try { _store.SetMeta("onboarding_completed", "1"); } catch { }
        }
        Changed?.Invoke();
    }

    public void CheckNow()
    {
        lock (_sync)
        {
            _hintSeen = true;
            _hintFirstSeenMs = Environment.TickCount64;
            // Observe again: reset cadence so the next loop iteration runs an immediate round when allowed.
            _scheduler.Reset(AdaptiveScheduler.SelectContext(_engine.State, _collected?.Path.OnAcPower ?? true, _collected?.Path.Cost ?? CostClass.Unmetered, _policy.ProbesAuthorized, IsMonitoringPausedLocked(Now()), !(_collected?.Path.HasUsablePath ?? false)), Now());
            _lastProbedEpoch = null;
        }
        Changed?.Invoke();
    }

    public IReadOnlyList<string> UpdatePolicy(Func<PolicyDocument, PolicyDocument> mutate)
    {
        lock (_sync)
        {
            var candidate = mutate(_policy);
            candidate = SanitizePolicy(candidate);
            var issues = TargetValidator.ValidatePolicy(candidate);
            var errors = issues.Where(i => i.IsError).Select(i => $"{i.Code}: {i.Message}").ToList();
            if (errors.Count > 0) return errors;
            candidate = candidate with { Revision = _policy.Revision + 1 };
            ApplyPolicyLocked(candidate, Now());
            _store.SavePolicyAndSafety(_policy, _engine.Safety, DateTimeOffset.UtcNow);
        }
        Changed?.Invoke();
        return [];
    }

    private void ApplyPolicyLocked(PolicyDocument updated, SampleTime now)
    {
        _policy = updated;
        var effects = _engine.Post(new PolicyUpdatedEvent(now, updated));
        HandleEffectsLocked(effects, now, _cts.Token);
        _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
    }

    public void PauseMonitoring(long? durationMs)
    {
        lock (_sync)
        {
            var now = Now();
            if (IsMonitoringPausedLocked(now)) return;
            var effects = _engine.Post(new PauseMonitoringEvent(now, durationMs));
            HandleEffectsLocked(effects, now, _cts.Token);
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
        }
        Changed?.Invoke();
    }

    public void ResumeMonitoring()
    {
        lock (_sync)
        {
            var now = Now();
            var effects = _engine.Post(new ResumeEvent(now, true));
            HandleEffectsLocked(effects, now, _cts.Token);
            _lastProbedEpoch = null;
            _collected = null; // re-enumerate immediately on resume
            _lastCollectMonoMs = 0;
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
        }
        Changed?.Invoke();
    }

    public void PauseActions(long? durationMs)
    {
        lock (_sync)
        {
            var now = Now();
            var effects = _engine.Post(new PauseActionsEvent(now, durationMs));
            HandleEffectsLocked(effects, now, _cts.Token);
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
        }
        Changed?.Invoke();
    }

    public void ResumeActions()
    {
        lock (_sync)
        {
            var now = Now();
            var effects = _engine.Post(new ClearPauseActionsEvent(now));
            HandleEffectsLocked(effects, now, _cts.Token);
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
        }
        Changed?.Invoke();
    }

    public void StartWorkHold(int minutes)
    {
        lock (_sync)
        {
            var now = Now();
            var effects = _engine.Post(new WorkHoldEvent(now, minutes * 60_000L, false));
            HandleEffectsLocked(effects, now, _cts.Token);
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
        }
        Changed?.Invoke();
    }

    public void ClearWorkHold()
    {
        lock (_sync)
        {
            var now = Now();
            var effects = _engine.Post(new ClearWorkHoldEvent(now));
            HandleEffectsLocked(effects, now, _cts.Token);
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
        }
        Changed?.Invoke();
    }

    public void CancelReturn()
    {
        lock (_sync)
        {
            var now = Now();
            var effects = _engine.Post(new CancelPendingReturnEvent(now));
            HandleEffectsLocked(effects, now, _cts.Token);
        }
        Changed?.Invoke();
    }

    public void ResolveUnresolvedActionAfterReview()
    {
        lock (_sync)
        {
            var now = Now();
            var safety = _engine.Safety;
            if (safety.Ledger.UnresolvedActionId is null) return;
            var ledger = safety.Ledger;
            var unresolved = ledger.Find(ledger.UnresolvedActionId);
            if (unresolved is not null)
                ledger = ledger.WithOutcome(unresolved.ActionId, ActionOutcomeKind.Canceled, now, "Reconciled read-only after restart; not re-dispatched.", _bootId);
            ledger = ledger with { UnresolvedActionId = null };
            _engine.RestoreSafety(safety with { Ledger = ledger });
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
        }
        Changed?.Invoke();
    }

    public void EnrollCurrentPrimaryProfile()
    {
        lock (_sync)
        {
            if (_collected is null || _collected.Path.ProfileToken is null) return;
            var snapshot = _collected.Path;
            var now = Now();
            var list = _policy.EnrolledPrimaries.Where(p => p.PathToken != snapshot.PathToken).ToList();
            list.Add(new EnrolledPrimaryPath
            {
                PathToken = snapshot.PathToken,
                Alias = snapshot.Alias == "Wi-Fi connection" && _policy.FindPrimary(snapshot.PathToken) is null ? "Home Wi-Fi" : _policy.FindPrimary(snapshot.PathToken)?.Alias ?? snapshot.Alias,
                Kind = snapshot.Kind,
                OsProfileToken = snapshot.ProfileToken,
                BindingFingerprint = snapshot.AssociationFingerprint,
                AutoReconnectQualified = true,
                Enabled = true,
            });
            var updated = _policy with { EnrolledPrimaries = list.ToArray(), Revision = _policy.Revision + 1 };
            ApplyPolicyLocked(updated, now);
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
        }
        Changed?.Invoke();
    }

    public void EnrollBackup(string alias, string backupPathToken, bool mobile)
    {
        lock (_sync)
        {
            if (string.IsNullOrWhiteSpace(alias) || string.IsNullOrWhiteSpace(backupPathToken)) return;
            var list = _policy.EnrolledBackups.Where(b => b.PathToken != backupPathToken).ToList();
            list.Add(new EnrolledBackup
            {
                PathToken = backupPathToken,
                Alias = alias.Trim(),
                Kind = PathKind.UsbTether,
                IsMobile = mobile,
                DeclaredCost = mobile ? CostClass.Metered : CostClass.Unknown,
                Qualified = false,
                PreauthorizedAutomatic = false,
                PreauthorizedCompensation = false,
                BindingFingerprint = "",
            });
            var updated = _policy with { EnrolledBackups = list.ToArray(), Revision = _policy.Revision + 1 };
            ApplyPolicyLocked(updated, Now());
            _store.SavePolicyAndSafety(_policy, _engine.Safety, DateTimeOffset.UtcNow);
        }
        Changed?.Invoke();
    }

    public void ClearHistory()
    {
        lock (_sync)
        {
            _store.ClearHistory();
            _engine.ClearIncidentHistory();
            _store.SavePolicyAndSafety(_policy, _engine.Safety, DateTimeOffset.UtcNow);
        }
        Changed?.Invoke();
    }

    public IReadOnlyList<StoredCoverageSample> GetCoverage(DateTimeOffset fromUtc, DateTimeOffset toUtc)
    {
        lock (_sync)
        {
            try { return _store.GetCoverageSamples(fromUtc, toUtc); }
            catch { return []; }
        }
    }

    public IReadOnlyList<StoredGap> GetGaps()
    {
        lock (_sync)
        {
            try { return _store.GetGaps(); }
            catch { return []; }
        }
    }

    public string ExportReport(ReportFormat format, string path)
    {
        SupportReportInput input;
        List<string> forbidden;
        lock (_sync)
        {
            var now = Now();
            var policy = _policy;
            var safety = _engine.Safety;
            var localOffset = TimeZoneInfo.Local.GetUtcOffset(now.Utc);
            var offset = localOffset;
            string Local(DateTimeOffset utc) => utc.ToOffset(offset).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            var incidents = new List<ReportIncidentRow>();
            var primaryAlias = policy.FindPrimary(_engine.PrimaryPathToken)?.Alias ?? "Primary connection";
            var backupAlias = policy.EnrolledBackups.FirstOrDefault()?.Alias ?? "Backup connection";
            foreach (var inc in _engine.Incidents.OrderBy(i => i.ConfirmedAt.MonotonicMs))
            {
                var duration = inc.State == IncidentState.ClosedResolved && inc.VerifiedUsableAt is { } v
                    ? $"Confirmed interval {(v.MonotonicMs - inc.ConfirmedAt.MonotonicMs) / 1000.0:0}s; provisional impact end at first usable sample."
                    : inc.ClosedAt is { } c ? $"Closed without verification ({(c.MonotonicMs - inc.ConfirmedAt.MonotonicMs) / 1000.0:0}s observed); resolution unknown." : "Unresolved at export time; duration is observed-so-far only.";
                incidents.Add(new ReportIncidentRow(
                    inc.Id,
                    inc.Scope.ToString(),
                    inc.Scope == IncidentScope.Effective ? "Effective path" : inc.PathToken == _engine.PrimaryPathToken ? primaryAlias : backupAlias,
                    FindingCatalog.Title(inc.Finding),
                    "Medium",
                    Local(inc.FirstBadAt.Utc),
                    Local(inc.ConfirmedAt.Utc),
                    inc.ProvisionalUsableAt is { } pu ? Local(pu.Utc) : null,
                    inc.VerifiedUsableAt is { } vu ? Local(vu.Utc) : null,
                    inc.State.ToString(),
                    duration,
                    inc.Evidence.ToList()));
            }
            var actions = safety.Ledger.History.Select(a => new ReportActionRow(
                Local(a.Created.Utc),
                a.Kind.ToString(),
                a.TargetPathToken == null ? "-" : a.TargetPathToken == _engine.PrimaryPathToken ? primaryAlias : backupAlias,
                a.Consent.ToString(),
                $"{a.Outcome} ({a.Trigger})")).ToList();

            var gaps = _store.GetGaps().Select(g => new ReportGapRow(Local(g.StartUtc), g.EndUtc is { } e ? Local(e) : "open", g.Reason.ToString())).ToList();
            var from = now.Utc.AddHours(-24);
            var coverage = _store.GetCoverageSamples(from, now.Utc);
            var samples = coverage.Select(c => new CoverageSample(c.AtUtc.ToUnixTimeMilliseconds(), c.PathToken, c.EpochId, c.Outcome, 30_000)).ToList();
            var report = AvailabilityCalculator.Compute(from.ToUnixTimeMilliseconds(), now.Utc.ToUnixTimeMilliseconds(), samples,
                gaps: _store.GetGaps().Select(g => new CoverageGap(g.StartUtc.ToUnixTimeMilliseconds(), (g.EndUtc ?? now.Utc).ToUnixTimeMilliseconds(), g.Reason)).ToList());
            string Pct(double? v) => v is { } x ? $"{x * 100:0.0}%" : "unknown";
            string Dur(long ms) => ms == 0 ? "0 s" : TimeSpan.FromMilliseconds(ms).ToString(@"hh\:mm\:ss", CultureInfo.InvariantCulture);
            var avail = new AvailabilitySummary(
                Pct(report.MonitoredCoverage),
                Pct(report.GoodRatio),
                report.VerifiedFailureSamples.ToString(CultureInfo.InvariantCulture),
                report.BadSpans.Count == 0 ? "none" : $"{report.BadSpans.Count} span(s), longest {Dur(report.BadSpans.Max(s => s.SpanMs))}",
                Dur(report.UncertainMs),
                Dur(report.GapMs),
                report.GoodRatio is null ? "Denominator zero: availability unknown, not estimated." : $"Denominator: good {Dur(report.GoodMs)} + bad {Dur(report.BadMs)} like-outcome intervals; coverage {Dur(report.MonitoredMs)} of 24 h selected window.");
            var chartPoints = new List<ReportChartPoint>();
            if (coverage.Count > 0)
            {
                var startMs = coverage[0].AtUtc.ToUnixTimeMilliseconds();
                foreach (var c in coverage)
                {
                    double? y = c.Outcome switch
                    {
                        CoverageSampleOutcome.Good => 100,
                        CoverageSampleOutcome.Degraded => 50,
                        CoverageSampleOutcome.Bad => 0,
                        _ => null,
                    };
                    chartPoints.Add(new ReportChartPoint((c.AtUtc.ToUnixTimeMilliseconds() - startMs) / 1000.0, y));
                }
            }
            var charts = chartPoints.Count > 0
                ? new List<ReportChartSeries> { new("Observed connectivity state (100 good, 50 degraded, 0 bad; gaps not connected)", "%", "seconds", chartPoints) }
                : [];
            var text = UiText.Describe(_engine, now, _collected, _store.Health);
            input = new SupportReportInput
            {
                GeneratedAtUtc = now.Utc,
                FromUtc = from,
                ToUtc = now.Utc,
                LocalOffset = offset,
                Title = "NetSentinel connection support report",
                PreparedFor = "Technical support",
                PrimaryAlias = primaryAlias,
                BackupAlias = backupAlias,
                SelectedScope = $"{text.Headline}; selected window last 24 hours",
                Assessment = text.Detail,
                RequestText = "Please review the recorded observations and uncertainty labels for this window.",
                TimePrecision = "seconds",
                Incidents = incidents,
                Metrics = [],
                Gaps = gaps,
                Actions = actions,
                Availability = avail,
                Charts = charts,
                IncludeOwnerNotes = false,
            };
            forbidden = _profiles.Snapshot().Select(p => p.Profile)
                .Concat(policy.Targets.SelectMany(t => new[] { t.Url, t.Host, t.KnownAddress, t.ExpectedMarker, t.OperatorLabel }))
                .Where(s => !string.IsNullOrEmpty(s))
                .Select(s => s!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            forbidden.AddRange([_collected?.Targets.GatewayV4 ?? "", _collected?.Targets.GatewayV6 ?? ""]);
        }

        var content = ReportRenderer.Render(input, format, forbidden.Where(s => !string.IsNullOrWhiteSpace(s)));
        File.WriteAllText(path, content);
        return path;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _cts.Cancel(); } catch { }
        try { _loop?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        try { _notifier.Dispose(); } catch { }
        try { _probes.Dispose(); } catch { }
        try
        {
            var now = Now();
            _store.SavePolicyAndSafety(_policy, _engine.Safety, now.Utc);
            _store.RecordHeartbeat(now, "shutdown");
        }
        catch { }
        try { _store.Dispose(); } catch { }
        _cts.Dispose();
    }
}

public static class UiText
{
    public sealed record Description(string Headline, string Detail, string Freshness, string LastVerified);

    public static Description Describe(SentinelEngine engine, SampleTime now, CollectedSnapshot? collected, JournalHealth health)
    {
        var snapshot = collected?.Path;
        var primary = engine.PrimaryPathToken;
        var state = engine.State;
        var primaryFinding = engine.Findings.FirstOrDefault(f => !f.Informational);
        var gateway = collected?.Targets.GatewayV4 is not null;
        var detail = primaryFinding?.Explanation ?? state switch
        {
            UsabilityState.Healthy => "Fresh verified checks passed on the effective path.",
            UsabilityState.Assessing => "Checking this connection; waiting for valid tests.",
            UsabilityState.Suspect => "A weak hint was recorded silently; confirmation checks are in progress.",
            UsabilityState.Unknown => "Not enough valid evidence to classify this connection.",
            UsabilityState.Gap => "Monitoring is paused or the machine was asleep; no tests are running.",
            _ => "Observing.",
        };

        var headline = engine.Role switch
        {
            PathRole.BackupPending => "Switching to backup...",
            PathRole.OnBackup when state == UsabilityState.Healthy => "Using backup connection",
            PathRole.ReturnNoticePending => "Return to primary available",
            PathRole.RestoringPrimary => "Verifying return to primary",
            _ => state switch
            {
                UsabilityState.Healthy => $"Online via {snapshot?.Alias ?? "current connection"}",
                UsabilityState.Degraded => primaryFinding?.Code switch
                {
                    FindingCode.Ipv4Impaired => "Web works. IPv4 tests are failing",
                    FindingCode.Ipv6Impaired => "Web works. IPv6 tests are failing",
                    FindingCode.ResolverFailure => "Name resolution is failing for tested names",
                    FindingCode.CaptivePortal => "This network may require sign-in",
                    FindingCode.SingleService => "Online. One test service is failing",
                    _ => "Connection is degraded",
                },
                UsabilityState.SignInNeeded => "This network may require sign-in",
                UsabilityState.Offline => primaryFinding?.Code switch
                {
                    FindingCode.BeyondReachableGateway => "Internet unavailable beyond the gateway",
                    FindingCode.GatewayPathIssue => "Gateway stopped responding; internet unavailable",
                    FindingCode.AssociationLost => "Wi-Fi connection lost",
                    FindingCode.RadioOff => "Wi-Fi radio is off",
                    FindingCode.LocalLinkDownManual => "Connection is turned off",
                    FindingCode.UnknownCause => "Internet unavailable",
                    _ => "Internet unavailable",
                },
                UsabilityState.Recovering => "Access is back. Recovery checks are in progress",
                UsabilityState.Unknown => "Connection status unverified",
                UsabilityState.Suspect => "Possible connection problem - checking",
                UsabilityState.Gap => "Monitoring paused",
                _ => "Checking this connection",
            },
        };

        string freshness;
        if (engine.LastValidRoundAt is { } valid)
        {
            var age = Math.Max(0, (now.MonotonicMs - valid.MonotonicMs) / 1000.0);
            freshness = age < 1.5 ? "Checked just now" : $"Last checked {age:0} seconds ago";
        }
        else
        {
            freshness = "No verified check yet";
        }
        var lastVerified = engine.LastSuccessAt is { } s
            ? $"Last verified {Math.Max(0, (now.MonotonicMs - s.MonotonicMs) / 1000.0):0} seconds ago"
            : "No verified success observed yet";
        if (!health.IsHealthy) freshness += " - journal fault, changes inhibited";

        return new Description(headline, detail, freshness, lastVerified);
    }
}
