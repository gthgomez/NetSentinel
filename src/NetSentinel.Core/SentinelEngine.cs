namespace NetSentinel.Core;

public abstract record EngineEvent(SampleTime At);
public sealed record SnapshotEvent(PathSnapshot Snapshot) : EngineEvent(Snapshot.Taken);
public sealed record RoundEvent(ProbeRound Round) : EngineEvent(Round.Completed);
public sealed record NcsiHintEvent(SampleTime Time, NcsiHint Hint, bool CaptivePortal) : EngineEvent(Time);
public sealed record PolicyUpdatedEvent(SampleTime Time, PolicyDocument Policy) : EngineEvent(Time);
public sealed record WorkHoldEvent(SampleTime Time, long? DurationMs, bool AcknowledgeReturn = false) : EngineEvent(Time);
public sealed record ClearWorkHoldEvent(SampleTime Time) : EngineEvent(Time);
public sealed record PauseActionsEvent(SampleTime Time, long? DurationMs) : EngineEvent(Time);
public sealed record ClearPauseActionsEvent(SampleTime Time) : EngineEvent(Time);
public sealed record PauseMonitoringEvent(SampleTime Time, long? DurationMs) : EngineEvent(Time);
public sealed record GapEvent(SampleTime Time, GapReason Reason, string Detail) : EngineEvent(Time);
public sealed record ResumeEvent(SampleTime Time, bool ClearMonitoringPause = true) : EngineEvent(Time);
public sealed record CancelPendingReturnEvent(SampleTime Time) : EngineEvent(Time);
public sealed record ActionOutcomeEvent(SampleTime Time, string ActionId, ActionOutcomeKind Outcome, string? Detail = null) : EngineEvent(Time);

/// <summary>
/// Single serial reducer per monitor. Pure with respect to the outside world: no OS calls, no I/O,
/// no wall clock. Every transition is driven by events and Tick(now). The same engine runs in the
/// tray process and in virtual-clock replays.
/// </summary>
public sealed class SentinelEngine
{
    private sealed record FVote(long RoundId, SampleTime Started, SampleTime Completed);

    private const long AssessingDeadlineMs = 15_000;
    private const long SuspectAmbiguousMs = 30_000;
    private const long VoteExpiryMs = 30_000;
    private const long VoteSeparationMs = 10_000;
    private const long CleanDismissMs = 10_000;
    private const long RoamAllowanceMs = 10_000;
    private const long LinkSnapshotSeparationMs = 5_000;
    private const long DisconnectedSustainedMs = 30_000;
    private const long BackupVerifySeparationMs = 10_000;
    private const long RecoveryTotalSpanMs = 60_000;
    private const long ReturnPrimarySpanMs = 120_000;
    private const long ReturnEvidenceFreshMs = 90_000;
    private const long FiftyMinutesMs = 15 * 60_000;

    private readonly EpochTracker _epochs = new();
    private readonly string _bootId;
    private readonly List<Incident> _incidents = [];
    private readonly Dictionary<string, IpFamily> _pathFamiliesKnown = new(StringComparer.Ordinal);
    private readonly List<SampleTime> _confirmationVotesTimes = [];
    private readonly List<SampleTime> _recoverySuccesses = [];
    private readonly List<SampleTime> _primaryReturnSuccesses = [];
    private readonly List<SampleTime> _downSnapshots = [];
    private readonly HashSet<string> _notifiedUnresolved = [];
    private readonly HashSet<string> _notifiedConfirmed = [];
    private readonly HashSet<string> _notifiedDegraded = [];
    private readonly HashSet<string> _notifiedRecovery = [];

    private PolicyDocument _policy;
    private SafetyState _safety;
    private CoverageContext _coverage;
    private PathSnapshot? _snapshot;
    private EpochInfo _epoch;
    private SampleTime _now;

    // Effective diagnosis.
    private UsabilityState _state;
    private UsabilityState? _relapseFallback;
    private SampleTime? _assessingStarted;
    private bool _epochValidRoundSeen;
    private SampleTime? _suspectStarted;
    private int _consecutiveFRounds;
    private List<FVote> _confirmationVotes = [];
    private SampleTime? _lastCleanAt;
    private ScopedIssueKind _lastScopedIssue;
    private int _scopedStreak;
    private int _portalStreak;
    private SampleTime? _recoveringSince;
    private SampleTime? _recoveryFirstGoodAt;
    private int _partialScopedStreak;
    private SampleTime? _lastSuccessAt;
    private SampleTime? _lastValidRoundAt;
    private SampleTime? _lastGatewaySuccessAt;
    private int _gatewayLossStreak;
    private List<Finding> _findings = [];
    private List<string> _missingEvidence = [];
    private bool _singleServiceFindingActive;
    private Finding? _familyLimitationFinding;

    // Snapshot-derived streak tracking.
    private SampleTime? _linkDownSince;
    private int _authFailureSnapshots;
    private string? _authFailureFingerprint;
    private int _dhcpIssueSnapshots;
    private int _ipConfigIssueSnapshots;
    private int _adapterErrorSnapshots;
    private int _vpnIssueSnapshots;
    private int _routeConflictSnapshots;
    private SampleTime? _offlineDetectedAt;
    private bool _offlineFromLinkLoss;
    private bool _linkLossInvoluntary;
    private string? _offlineFindingCode;

    // Incidents.
    private int _incidentCounter;
    private string? _lastBlockedSignature;

    // Actions and roles.
    private int _actionCounter;
    private PathRole _role = PathRole.OnPrimary;
    private string? _primaryPathToken;
    private string? _backupPathToken;
    private SampleTime? _backupDispatchAt;
    private SampleTime? _backupVerifiedAt;
    private SampleTime? _backupSustainedAt;
    private bool _backupActivationNotified;
    private List<SampleTime> _primaryReturnSuccessesRef => _primaryReturnSuccesses;
    private SampleTime? _lastPrimaryCheckAt;
    private bool _returnArmed = true;
    private SampleTime? _returnNoticeStartedAt;
    private SampleTime? _returnNoticeDeadline;
    private IpFamily _primaryWorkingFamiliesBeforeOutage;
    private SampleTime? _lastReturnDispatchedAt;
    private bool _returnNoticeActive;

    public SentinelEngine(PolicyDocument policy, string bootId, SampleTime launchedAt, SafetyState? safety = null)
    {
        _policy = policy;
        _safety = safety ?? SafetyState.Empty;
        _bootId = bootId;
        _coverage = PolicyProjection.BuildCoverage(policy);
        _now = launchedAt;
        _state = UsabilityState.Assessing;
        _assessingStarted = launchedAt;
        _epoch = new EpochInfo
        {
            EpochId = "e0",
            PathToken = "primary",
            StartedAt = launchedAt,
            GenerationReasons = ["Launch"],
        };
    }

    // ---------------------------------------------------------------- public state
    public PolicyDocument Policy => _policy;
    public SafetyState Safety => _safety;
    public string BootId => _bootId;
    public EpochInfo CurrentEpoch => _epoch;
    public string CurrentEpochId => _epoch.EpochId;
    public PathSnapshot? LatestSnapshot => _snapshot;
    public UsabilityState State => _state;
    public PathRole Role => _role;
    public IReadOnlyList<Finding> Findings => _findings;
    public IReadOnlyList<string> MissingEvidence => _missingEvidence;
    public IReadOnlyList<Incident> Incidents => _incidents;
    public CoverageContext Coverage => _coverage;
    public string CurrentPathToken => _epoch.PathToken;
    public string PrimaryPathToken => _primaryPathToken ?? _epoch.PathToken;
    public string? BackupPathToken => _backupPathToken;
    public SampleTime? BackupVerifiedAt => _backupVerifiedAt;
    public SampleTime? BackupSustainedAt => _backupSustainedAt;
    public SampleTime? OfflineDetectedAt => _offlineDetectedAt;
    public SampleTime? SuspectStartedAt => _suspectStarted;
    public SampleTime? AssessingStartedAt => _assessingStarted;
    public SampleTime? ReturnNoticeDeadline => _returnNoticeDeadline;
    public SampleTime? ReturnNoticeStartedAt => _returnNoticeStartedAt;
    public SampleTime? RecoveringSince => _recoveringSince;
    public SampleTime? FirstGoodAfterImpairment => _recoveryFirstGoodAt;
    public int ConsecutiveFRounds => _consecutiveFRounds;
    public int ConfirmationVotes => _confirmationVotes.Count;
    public SampleTime? LastSuccessAt => _lastSuccessAt;
    public SampleTime? LastValidRoundAt => _lastValidRoundAt;
    public SampleTime? LastGatewaySuccessAt => _lastGatewaySuccessAt;
    public SampleTime? LastPrimaryCheckAt => _lastPrimaryCheckAt;
    public bool SingleServiceFindingActive => _singleServiceFindingActive;
    public bool OfflineFromLinkLoss => _offlineFromLinkLoss;
    public IReadOnlyList<SampleTime> RecoverySuccesses => _recoverySuccesses;
    public IReadOnlyList<SampleTime> PrimaryReturnSuccesses => _primaryReturnSuccesses;
    public SampleTime Now => _now;

    public Incident? ActiveEffectiveIncident => _incidents.LastOrDefault(i => i.Scope == IncidentScope.Effective && i.State is IncidentState.Open or IncidentState.Recovering);
    public Incident? ActivePathIncident => _incidents.LastOrDefault(i => i.Scope == IncidentScope.Path && string.Equals(i.PathToken, _epoch.PathToken, StringComparison.Ordinal) && i.State is IncidentState.Open or IncidentState.Recovering);
    public Incident? OpenPrimaryIncident => _incidents.LastOrDefault(i => i.Scope == IncidentScope.Path && string.Equals(i.PathToken, PrimaryPathToken, StringComparison.Ordinal) && i.State is IncidentState.Open or IncidentState.Recovering);

    public IReadOnlyList<Effect> Post(EngineEvent evt)
    {
        var effects = new List<Effect>();
        if (evt.At.MonotonicMs < _now.MonotonicMs)
            return effects; // never process time-travelling events; callers must order input
        _now = evt.At;
        switch (evt)
        {
            case SnapshotEvent s: OnSnapshot(s.Snapshot, effects); break;
            case RoundEvent r: OnRound(r.Round, effects); break;
            case NcsiHintEvent n: OnNcsiHint(n, effects); break;
            case PolicyUpdatedEvent p: OnPolicyUpdated(p, effects); break;
            case WorkHoldEvent w: OnWorkHold(w, effects); break;
            case ClearWorkHoldEvent c: _safety = _safety with { Hold = null }; _lastBlockedSignature = null; _ = c; break;
            case PauseActionsEvent pa: _safety = _safety with { PauseActions = pa.DurationMs is { } d ? TimedPause.For(pa.At, d, _bootId) : TimedPause.Indefinite(pa.At, _bootId) }; _lastBlockedSignature = null; break;
            case ClearPauseActionsEvent: _safety = _safety with { PauseActions = null }; _lastBlockedSignature = null; break;
            case PauseMonitoringEvent pm: OnPauseMonitoring(pm, effects); break;
            case GapEvent g: EnterGap(g.At, g.Reason, g.Detail, effects); break;
            case ResumeEvent re: OnResume(re, effects); break;
            case CancelPendingReturnEvent cr: OnCancelPendingReturn(cr.At, effects); break;
            case ActionOutcomeEvent ao: OnActionOutcome(ao, effects); break;
        }
        if (evt is SnapshotEvent) TryPlanActions(evt.At, effects);
        return effects;
    }

    /// <summary>
    /// Removes incident history from the in-memory view after the owner clears local history.
    /// Current state, findings, safety counters, holds and cooldowns are preserved.
    /// </summary>
    public void ClearIncidentHistory()
    {
        _incidents.Clear();
    }

    /// <summary>Replaces the runtime safety state (hold, pauses, action ledger) after reconciliation.</summary>
    public void RestoreSafety(SafetyState safety)
    {
        _safety = safety;
        _lastBlockedSignature = null;
    }

    public IReadOnlyList<Effect> Tick(SampleTime now)
    {
        var effects = new List<Effect>();
        if (now.MonotonicMs < _now.MonotonicMs) return effects;
        _now = now;

        if (_state == UsabilityState.Gap) return effects;

        if (_state == UsabilityState.Assessing && _assessingStarted is { } aStart &&
            now.MonotonicMs - aStart.MonotonicMs >= AssessingDeadlineMs && !_epochValidRoundSeen)
        {
            GoUnknown(now, "NoValidTests", BuildNoValidTestsExplanation(), effects);
        }

        if (_state == UsabilityState.Suspect && _suspectStarted is { } sStart &&
            now.MonotonicMs - sStart.MonotonicMs >= SuspectAmbiguousMs)
        {
            GoUnknown(now, "AmbiguousAfter30s", "Evidence stayed ambiguous for 30 seconds. Last known observations are preserved as context.", effects);
        }

        if (_returnNoticeActive && _returnNoticeDeadline is { } dl && now.MonotonicMs >= dl.MonotonicMs)
        {
            TryDispatchReturn(now, effects);
        }

        TryPlanActions(now, effects);
        NotifyUnresolvedIfDue(now, effects);
        return effects;
    }

    // ---------------------------------------------------------------- event handlers
    private void OnNcsiHint(NcsiHintEvent evt, List<Effect> effects)
    {
        if (_state == UsabilityState.Gap) return;
        if (_snapshot is not null)
            _snapshot = _snapshot with { NcsiHint = evt.Hint, NcsiCaptivePortalHint = evt.CaptivePortal };
        if (evt.CaptivePortal && _state is UsabilityState.Healthy or UsabilityState.Suspect or UsabilityState.Assessing)
            _portalStreak += 1;

        // NCSI alone never promotes beyond suspicion and never clears an impairment.
        if (evt.Hint is NcsiHint.None or NcsiHint.Local && _state == UsabilityState.Healthy)
        {
            BeginSuspectAt(evt.Time, "NcsiHint", [Finding.Informational_(FindingCode.NcsiDisagrees, FindingCatalog.Title(FindingCode.NcsiDisagrees), "Windows reports limited connectivity, but no verified test has failed yet.")], effects);
        }
    }

    private void OnPolicyUpdated(PolicyUpdatedEvent evt, List<Effect> effects)
    {
        var material = _policy.MateriallyDiffers(evt.Policy);
        _policy = evt.Policy;
        _coverage = PolicyProjection.BuildCoverage(evt.Policy);
        if (!material) return;
        var path = _epoch.PathToken;
        var (epoch, reasons) = _epochs.Invalidate("Policy", path, evt.Time, _snapshot?.OnAcPower ?? true);
        ResetForGenerationChange(epoch, evt.Time, effects, "PolicyChanged", reasons);
    }

    private void OnWorkHold(WorkHoldEvent evt, List<Effect> effects)
    {
        var duration = evt.DurationMs ?? _policy.WorkHoldDefaultMinutes * 60_000L;
        var started = LedgerStamp.From(evt.At, _bootId);
        var expires = new LedgerStamp(_bootId, evt.At.MonotonicMs + duration, evt.At.Utc.AddMilliseconds(duration));
        _safety = _safety with { Hold = new WorkHold { Started = started, Expires = expires, Reason = "protect-work", AcknowledgedReturn = evt.AcknowledgeReturn } };
        _lastBlockedSignature = null;
        if (_returnNoticeActive && !evt.AcknowledgeReturn)
            CancelReturnNotice(evt.At, "WorkHold", effects);
    }

    private void OnPauseMonitoring(PauseMonitoringEvent evt, List<Effect> effects)
    {
        var pause = evt.DurationMs is { } d ? TimedPause.For(evt.At, d, _bootId) : TimedPause.Indefinite(evt.At, _bootId);
        _safety = _safety with { PauseMonitoring = pause };
        EnterGap(evt.At, GapReason.UserPausedMonitoring, "Monitoring paused by the owner.", effects);
    }

    private void OnResume(ResumeEvent evt, List<Effect> effects)
    {
        if (evt.ClearMonitoringPause) _safety = _safety with { PauseMonitoring = null };
        if (_returnNoticeActive) CancelReturnNotice(evt.At, "Gap", effects);
        var path = _epoch.PathToken;
        var (epoch, reasons) = _epochs.Invalidate("Resume", path, evt.Time, _snapshot?.OnAcPower ?? true);
        ResetForGenerationChange(epoch, evt.Time, effects, "MonitoringResumed", reasons);
        if (_state == UsabilityState.Gap) SetState(UsabilityState.Assessing, evt.Time, "MonitoringResumed", effects);
    }

    private void OnCancelPendingReturn(SampleTime at, List<Effect> effects)
    {
        if (!_returnNoticeActive) return;
        CancelReturnNotice(at, "UserCanceled", effects);
        _returnArmed = false; // re-armed by the next clean attributable primary check
    }

    private void CancelReturnNotice(SampleTime at, string reason, List<Effect> effects)
    {
        if (!_returnNoticeActive) return;
        _returnNoticeActive = false;
        _returnNoticeDeadline = null;
        _returnNoticeStartedAt = null;
        var prev = _role;
        _role = PathRole.OnBackup;
        var incident = OpenPrimaryIncident ?? ActiveEffectiveIncident;
        effects.Add(new ReturnNoticeCanceledEffect(at, incident?.Id ?? "", reason));
        effects.Add(new RoleChangedEffect(at, prev, _role, "ReturnNoticeCanceled:" + reason));
    }

    private void OnActionOutcome(ActionOutcomeEvent evt, List<Effect> effects)
    {
        var ledger = _safety.Ledger;
        var action = ledger.Find(evt.ActionId);
        if (action is null) return;
        var updated = ledger.WithOutcome(evt.ActionId, evt.Outcome, evt.At, evt.Detail, _bootId);
        if (evt.Outcome is ActionOutcomeKind.Failed or ActionOutcomeKind.TimedOut &&
            updated.FailedMutationsWithin(30 * 60_000L, evt.At, _bootId) >= 2)
        {
            updated = updated with { ChangesSuspended = true, SuspensionReason = "TwoFailedMutationsIn30Minutes" };
        }
        _safety = _safety with { Ledger = updated };
        _lastBlockedSignature = null;

        if (evt.Outcome is not (ActionOutcomeKind.Failed or ActionOutcomeKind.TimedOut)) return;

        if (action.Kind == ActionKind.A1_Reconnect)
        {
            // Failed reconnect: remain offline, stop pending ownership, never force disconnect on late success.
            return;
        }

        if (action.Kind == ActionKind.A5_BackupHandoff && !action.IsCompensation)
        {
            if (_role == PathRole.BackupPending)
            {
                // Handoff failed before any backup evidence arrived: return control to the original path.
                var prev = _role;
                _role = PathRole.OnPrimary;
                _backupPathToken = null;
                var (epoch, reasons) = _epochs.Invalidate("HandoffFailed", PrimaryPathToken, evt.At, _snapshot?.OnAcPower ?? true);
                ResetForGenerationChange(epoch, evt.At, effects, "HandoffFailed", reasons);
                effects.Add(new RoleChangedEffect(evt.At, prev, _role, "HandoffFailed"));
            }
            return; // Verified evidence always wins over a late API result.
        }

        if (action.Kind == ActionKind.A6_Restore && _role is PathRole.RestoringPrimary or PathRole.OnPrimary or PathRole.MonitoringPrimary)
        {
            TryCompensateReturn(evt.At, effects);
        }
    }

    private void OnSnapshot(PathSnapshot s, List<Effect> effects)
    {
        // Paused or gap state: keep tracking the latest redacted snapshot without leaving the gap or probing.
        if (_state == UsabilityState.Gap) { _snapshot = s; return; }

        var (epoch, changed, reasons) = _epochs.Reconcile(s, _policy.Revision, false);
        _snapshot = s;
        if (changed)
        {
            ResetForGenerationChange(epoch, s.Taken, effects, "GenerationChanged", reasons, emitTransitionForSameAssessing: true);
        }
        else if (_epoch.EpochId != epoch.EpochId)
        {
            _epoch = epoch;
        }

        if (_state == UsabilityState.Gap) return;

        // Explicit WLAN authentication failure: distinct stage finding; never retried with credentials.
        if (s.WlanAuthFailed)
        {
            if (!string.Equals(_authFailureFingerprint, s.AssociationFingerprint, StringComparison.Ordinal))
            {
                _authFailureFingerprint = s.AssociationFingerprint;
                _authFailureSnapshots = 0;
            }
            _authFailureSnapshots++;
            if (_authFailureSnapshots == 1)
            {
                if (_state is UsabilityState.Healthy or UsabilityState.Assessing or UsabilityState.Unknown)
                    BeginSuspectAt(s.Taken, "AuthFailureHint", [], effects);
            }
            else
            {
                var finding = FindingCatalog.Make(FindingCode.AuthenticationFailed, Confidence.High,
                    "Wi-Fi authentication failed repeatedly for the selected profile. Credentials are never retried automatically.",
                    notes: ["Explicit WLAN authentication failure on selected profile"], scope: "WLAN stage");
                GoDegradedWithFindings(s.Taken, [finding], FindingCode.AuthenticationFailed, "AuthFailure", effects);
            }
            return;
        }
        _authFailureSnapshots = 0;
        _authFailureFingerprint = null;

        var hardDown = !s.LinkUp || s.WlanAssociationLost;
        if (hardDown)
        {
            HandleLinkDownSnapshot(s, effects);
            return;
        }

        // Link is up: reset link-loss trackers.
        if (_linkDownSince is not null)
        {
            _linkDownSince = null;
            _downSnapshots.Clear();
        }

        ApplySnapshotHints(s, effects);
    }

    private void HandleLinkDownSnapshot(PathSnapshot s, List<Effect> effects)
    {
        var wasDown = _linkDownSince is not null;
        if (!wasDown)
        {
            _linkDownSince = s.Taken;
            _downSnapshots.Clear();
        }
        if (_downSnapshots.Count == 0 || _downSnapshots[^1].MonotonicMs != s.Taken.MonotonicMs)
            _downSnapshots.Add(s.Taken);

        var since = _linkDownSince!.Value;
        var eligible = _downSnapshots.Where(t => t.MonotonicMs >= since.MonotonicMs + RoamAllowanceMs).ToList();
        var confirmed = eligible.Count >= 2 && eligible[^1].MonotonicMs - eligible[0].MonotonicMs >= LinkSnapshotSeparationMs;

        if (!confirmed)
        {
            if (_state is UsabilityState.Healthy or UsabilityState.Assessing or UsabilityState.Unknown)
                BeginSuspectAt(since, "LinkDownHint", [], effects);
            return;
        }

        var alreadyOfflineLink = _state == UsabilityState.Offline && _offlineFromLinkLoss;
        if (alreadyOfflineLink) return;

        if (s.UserIntentOff)
        {
            GoOfflineManualOff(s, effects);
            return;
        }

        GoOfflineFromLink(s, effects);
    }

    private void ApplySnapshotHints(PathSnapshot s, List<Effect> effects)
    {
        if (_state is UsabilityState.Offline or UsabilityState.Recovering or UsabilityState.Gap) return;
        if (_role is PathRole.BackupPending or PathRole.OnBackup or PathRole.ReturnNoticePending or PathRole.RestoringPrimary) return;

        // NCSI hint alone: suspicion only.
        if (s.NcsiHint is NcsiHint.None or NcsiHint.Local && _state == UsabilityState.Healthy)
            BeginSuspectAt(s.Taken, "NcsiHint", [Finding.Informational_(FindingCode.NcsiDisagrees, FindingCatalog.Title(FindingCode.NcsiDisagrees), "Windows reports limited connectivity, but no verified test has failed yet.")], effects);

        var dhcpIssue = s.DhcpStalled || (s.DhcpV4Enabled && !s.HasV4Lease && s.LinkLocalOnly);
        _dhcpIssueSnapshots = dhcpIssue ? _dhcpIssueSnapshots + 1 : 0;
        _ipConfigIssueSnapshots = s.IpConfigInvalid ? _ipConfigIssueSnapshots + 1 : 0;
        _adapterErrorSnapshots = s.AdapterError ? _adapterErrorSnapshots + 1 : 0;
        _vpnIssueSnapshots = s is { VpnExpected: true, VpnActive: false } ? _vpnIssueSnapshots + 1 : 0;
        _routeConflictSnapshots = s.RouteConflict ? _routeConflictSnapshots + 1 : 0;

        var anyNewIssue = dhcpIssue || s.IpConfigInvalid || s.AdapterError || s.RouteConflict || s is { VpnExpected: true, VpnActive: false };
        if (anyNewIssue && _state is UsabilityState.Healthy or UsabilityState.Assessing or UsabilityState.Unknown)
            BeginSuspectAt(s.Taken, "SnapshotHint", [], effects);

        if (_state is UsabilityState.Offline or UsabilityState.Recovering) return;

        if (_dhcpIssueSnapshots >= 2)
        {
            var finding = FindingCatalog.Make(FindingCode.DhcpV4Failure, Confidence.Medium,
                "DHCP is enabled but no IPv4 lease arrived after the grace period (or only a link-local address remains). A static profile or working IPv6 may explain it.",
                competing: "Static profile, slow association or an IPv6-only design", scope: "IPv4 configuration");
            GoDegradedWithFindings(s.Taken, [finding], FindingCode.DhcpV4Failure, "DhcpIssue", effects);
            return;
        }
        if (_ipConfigIssueSnapshots >= 2)
        {
            var finding = FindingCatalog.Make(FindingCode.IpConfigurationIssue, Confidence.Medium,
                "Link is present but a usable source address or required prefix/route is missing.",
                competing: "Intentional isolated LAN or IPv6-only design", scope: "IP configuration");
            GoDegradedWithFindings(s.Taken, [finding], FindingCode.IpConfigurationIssue, "IpConfigIssue", effects);
            return;
        }
        if (_vpnIssueSnapshots >= 2)
        {
            var finding = FindingCatalog.Make(FindingCode.VpnPathSuspected, Confidence.Medium,
                "A VPN tunnel is required for this connection but is not active. NetSentinel does not bypass protection to test or switch.",
                competing: "VPN software restarting or intentionally disconnected by the owner", scope: "Protected path");
            GoDegradedWithFindings(s.Taken, [finding], FindingCode.VpnPathSuspected, "VpnTunnelMissing", effects);
            return;
        }
        if (_adapterErrorSnapshots >= 2)
        {
            var finding = FindingCatalog.Make(FindingCode.AdapterFault, Confidence.Medium,
                "The adapter reports an error while the radio was intended to stay on.",
                competing: "User disable, sleep or OS update", scope: "Adapter");
            GoDegradedWithFindings(s.Taken, [finding], FindingCode.AdapterFault, "AdapterFault", effects);
            return;
        }
        if (_routeConflictSnapshots >= 2)
        {
            var finding = FindingCatalog.Make(FindingCode.RouteConflict, Confidence.Medium,
                "The selected route or source changed unexpectedly after an interface event.",
                competing: "Intended split route, proxy or overlapping addresses", scope: "Routing");
            GoDegradedWithFindings(s.Taken, [finding], FindingCode.RouteConflict, "RouteConflict", effects);
        }
    }

    private void OnRound(ProbeRound round, List<Effect> effects)
    {
        if (_state == UsabilityState.Gap) return;
        if (!string.Equals(round.EpochId, _epoch.EpochId, StringComparison.Ordinal))
            return; // stale completion rejected even if cancellation failed

        var onBackupSide = _role is PathRole.BackupPending or PathRole.OnBackup or PathRole.ReturnNoticePending;
        if (onBackupSide)
        {
            if (_role == PathRole.BackupPending && round.ForPathToken == _backupPathToken && round.AttributionVerified)
            {
                var prev = _role;
                _role = PathRole.OnBackup;
                effects.Add(new RoleChangedEffect(round.Completed, prev, _role, "FirstBackupEvidence"));
            }

            if (round.ForPathToken == _backupPathToken)
            {
                if (!round.AttributionVerified) { RecordAttributionUnverified(round, effects); return; }
                ProcessEffectiveRound(round, effects);
                return;
            }
            if (round.ForPathToken == PrimaryPathToken && _role is PathRole.OnBackup or PathRole.ReturnNoticePending)
            {
                if (!round.AttributionVerified) { RecordAttributionUnverified(round, effects); return; }
                ProcessPrimaryReturnCheck(round, effects);
                return;
            }
            return;
        }

        // On-primary roles.
        if (round.ForPathToken == _epoch.PathToken)
        {
            if (!round.AttributionVerified) { RecordAttributionUnverified(round, effects); return; }
            ProcessEffectiveRound(round, effects);
        }
        // Late backup rounds after return are ignored: evidence belongs to the old effective path.
    }

    private void RecordAttributionUnverified(ProbeRound round, List<Effect> effects)
    {
        // Path attribution could not be proven: never counts as path-specific proof or return evidence.
        if (_findings.All(f => f.Code != FindingCode.PathAttributionUnverified))
        {
            var note = Finding.Informational_(FindingCode.PathAttributionUnverified, FindingCatalog.Title(FindingCode.PathAttributionUnverified),
                "A probe result could not be attributed to the intended path (for example receipts arrived on another egress). It was excluded from path-specific votes.");
            _findings = _findings.Append(note).ToList();
        }
    }

    // ---------------------------------------------------------------- effective round processing
    private void ProcessEffectiveRound(ProbeRound round, List<Effect> effects)
    {
        var a = RoundAssessor.Assess(round, _coverage, _snapshot);
        var pathToken = _epoch.PathToken;
        var previouslyWorking = _pathFamiliesKnown.GetValueOrDefault(pathToken);

        if (a.HasDecisiveData)
        {
            _lastValidRoundAt = round.Completed;
            _epochValidRoundSeen = true;
        }
        if (a.IsUsable)
        {
            _lastSuccessAt = round.Completed;
            var known = previouslyWorking;
            if (a.V4Usable) known |= IpFamily.V4;
            if (a.V6Usable) known |= IpFamily.V6;
            _pathFamiliesKnown[pathToken] = known;
        }
        if (a.GatewayPositive) { _lastGatewaySuccessAt = round.Completed; _gatewayLossStreak = 0; }
        else if (a.GatewayNegative) { _gatewayLossStreak++; }

        var offlineConfirmedNow = false;
        if (a.IsF)
        {
            _consecutiveFRounds++;
            offlineConfirmedNow = RegisterConfirmationVote(round);
        }
        else if (a.IsUsable)
        {
            _confirmationVotes.Clear();
            _confirmationVotesTimes.Clear();
            _consecutiveFRounds = 0;
        }

        if (a.PortalPattern) _portalStreak += 1;
        else if (a.IsUsable && !a.AnyWebNegative) _portalStreak = 0;

        var rawScoped = a.PrimaryScopedIssue;
        var familyNotYetWorking = (rawScoped == ScopedIssueKind.Ipv4Impaired && !previouslyWorking.HasFlag(IpFamily.V4)) ||
                                  (rawScoped == ScopedIssueKind.Ipv6Impaired && !previouslyWorking.HasFlag(IpFamily.V6));
        var scoped = familyNotYetWorking ? ScopedIssueKind.None : rawScoped;
        _familyLimitationFinding = familyNotYetWorking ? BuildFamilyLimitationFinding(rawScoped) : null;

        var fullPositive = a.IsW || (_coverage.LimitedCoverage && a.IsUsable);
        var cleanRound = a.IsUsable && !a.DnsD && scoped == ScopedIssueKind.None &&
                         (familyNotYetWorking || (!a.AnyWebNegative && !a.AnyTransportNegative));
        var portalEscalation = a.PortalPattern && (_portalStreak >= 2 || round.NcsiCaptivePortalHint);
        var negativeEvidence = HasNegativeEvidence(a);

        switch (_state)
        {
            case UsabilityState.Assessing:
                if (offlineConfirmedNow) { GoOfflineFromRound(round, a, effects); break; }
                if (portalEscalation) { GoSignIn(round, a, effects); break; }
                if (a.IsUsable && cleanRound)
                {
                    if (HasOpenIncidentForCurrentPath()) AdvanceRecoveryWithSuccess(round, a, effects, inherited: true);
                    else GoHealthy(round.Completed, "InitialUsable", "Verified web checks succeeded on a fresh epoch.", effects);
                    break;
                }
                if (scoped != ScopedIssueKind.None) { BeginSuspectWithScoped(round, scoped, effects); break; }
                if (a.IsUsable) { BeginSuspect(round, "PartialEvidence", [], effects); break; }
                if (a.IsF) { BeginSuspect(round, "FailureHint", [], effects); break; }
                if (negativeEvidence) { BeginSuspect(round, "NegativeEvidence", [], effects); break; }
                break;

            case UsabilityState.Healthy:
                if (offlineConfirmedNow) { GoOfflineFromRound(round, a, effects); break; }
                if (portalEscalation) { GoSignIn(round, a, effects); break; }
                if (a.IsUsable && cleanRound)
                {
                    if (_singleServiceFindingActive) { _singleServiceFindingActive = false; _findings = []; }
                    if (_familyLimitationFinding is not null) _findings = [_familyLimitationFinding];
                    else if (!_singleServiceFindingActive) _findings = [];
                    break;
                }
                if (a.IsUsable && scoped == ScopedIssueKind.SingleService && fullPositive)
                {
                    BeginSuspectWithScoped(round, scoped, effects);
                    break;
                }
                if (scoped != ScopedIssueKind.None) { BeginSuspectWithScoped(round, scoped, effects); break; }
                if (a.IsF || negativeEvidence || (a.HasDecisiveWebData && !a.IsUsable))
                {
                    BeginSuspect(round, "FailureHint", [], effects);
                }
                break;

            case UsabilityState.Suspect:
                if (offlineConfirmedNow) { GoOfflineFromRound(round, a, effects); break; }
                if (portalEscalation) { GoSignIn(round, a, effects); break; }
                if (fullPositive && cleanRound)
                {
                    _lastScopedIssue = ScopedIssueKind.None;
                    _scopedStreak = 0;
                    if (_lastCleanAt is null)
                    {
                        _lastCleanAt = round.Completed;
                    }
                    else if (round.Completed.MonotonicMs - _lastCleanAt.Value.MonotonicMs >= CleanDismissMs)
                    {
                        GoHealthy(round.Completed, "CleanRoundsDismissed", "Two clean rounds at least 10 seconds apart dismissed the unconfirmed hint.", effects);
                    }
                    break;
                }
                if (a.IsUsable && scoped == ScopedIssueKind.SingleService && fullPositive)
                {
                    if (_lastScopedIssue == ScopedIssueKind.SingleService) _scopedStreak++;
                    else { _lastScopedIssue = ScopedIssueKind.SingleService; _scopedStreak = 1; }
                    if (_scopedStreak >= 2)
                    {
                        var finding = BuildSingleServiceFinding(a);
                        _singleServiceFindingActive = true;
                        GoHealthy(round.Completed, "SingleServiceScoped", "Usable web access continues while one service target repeatedly fails.", effects, persistentFinding: finding);
                    }
                    break;
                }
                if (scoped != ScopedIssueKind.None)
                {
                    if (scoped == _lastScopedIssue) _scopedStreak++;
                    else { _lastScopedIssue = scoped; _scopedStreak = 1; }
                    if (_scopedStreak >= 2)
                    {
                        GoDegradedFromRound(round, a, scoped, effects);
                    }
                    break;
                }
                if (!a.IsF && _suspectStarted is { } st && round.Completed.MonotonicMs - st.MonotonicMs >= SuspectAmbiguousMs)
                {
                    GoUnknown(round.Completed, "AmbiguousAfter30s", "Evidence stayed ambiguous for 30 seconds. Last known observations are preserved as context.", effects);
                }
                break;

            case UsabilityState.Degraded:
                if (offlineConfirmedNow) { GoOfflineFromRound(round, a, effects); break; }
                if (portalEscalation) { GoSignIn(round, a, effects); break; }
                if (a.IsUsable && cleanRound) { AdvanceRecoveryWithSuccess(round, a, effects); break; }
                if (a.IsUsable && scoped != ScopedIssueKind.None) { RefreshDegradedFindings(round, a, scoped, effects); }
                break;

            case UsabilityState.SignInNeeded:
                if (offlineConfirmedNow) { GoOfflineFromRound(round, a, effects); break; }
                if (a.IsUsable && cleanRound && !a.PortalPattern) { AdvanceRecoveryWithSuccess(round, a, effects); break; }
                // Portal takes precedence over switching while portal evidence persists.
                break;

            case UsabilityState.Unknown:
                if (offlineConfirmedNow) { GoOfflineFromRound(round, a, effects); break; }
                if (portalEscalation) { GoSignIn(round, a, effects); break; }
                if (a.IsUsable && cleanRound)
                {
                    if (HasOpenIncidentForCurrentPath()) AdvanceRecoveryWithSuccess(round, a, effects, inherited: true);
                    else GoHealthy(round.Completed, "FreshEvidenceUsable", "Fresh verified checks reclassified the connection as usable.", effects);
                    break;
                }
                if (scoped != ScopedIssueKind.None) { BeginSuspectWithScoped(round, scoped, effects); break; }
                if (a.IsF || negativeEvidence) { BeginSuspect(round, "FreshNegativeEvidence", [], effects); }
                break;

            case UsabilityState.Recovering:
                if (a.IsUsable && cleanRound) { AdvanceRecoveryWithSuccess(round, a, effects); break; }
                HandleRecoveryFailureOrPartial(round, a, scoped, negativeEvidence, effects);
                break;

            case UsabilityState.Offline:
                if (a.IsUsable) { AdvanceRecoveryWithSuccess(round, a, effects); break; }
                if (a.IsF || negativeEvidence || portalEscalation)
                {
                    if (a.IsF) RegisterNewOfflineEpisodeIfNeeded(round, a, effects);
                    UpdateOfflineFindings(round, a, effects);
                }
                break;
        }

        TryPlanActions(round.Completed, effects);
    }

    private bool RegisterConfirmationVote(ProbeRound round)
    {
        var t = round.Completed;
        _confirmationVotes.RemoveAll(v => t.MonotonicMs - v.Completed.MonotonicMs > VoteExpiryMs);
        var confirmed = _confirmationVotes.Any(v => v.RoundId != round.RoundId &&
                                                     t.MonotonicMs - v.Completed.MonotonicMs >= VoteSeparationMs);
        if (_confirmationVotes.All(v => v.RoundId != round.RoundId))
            _confirmationVotes.Add(new FVote(round.RoundId, round.Started, t));
        return confirmed;
    }

    private static bool HasNegativeEvidence(RoundAssessment a) =>
        a.AnyWebNegative || a.AnyTransportNegative || a.DnsD || a.IsF || a.PortalPattern || a.ProxyAuthObserved || a.CertificateObserved;

    private static Finding BuildSingleServiceFinding(RoundAssessment a)
    {
        var targets = string.Join(", ", a.FailedSingleTargets.OrderBy(x => x, StringComparer.Ordinal));
        return new Finding
        {
            Code = FindingCode.SingleService,
            Confidence = Confidence.Medium,
            Title = FindingCatalog.Title(FindingCode.SingleService),
            Explanation = $"Target {targets} failed while verified web checks passed elsewhere. This target is excluded from global failure votes.",
            NextStep = FindingCatalog.NextStep(FindingCode.SingleService),
            SuggestedAction = ActionKind.A0_ObserveAgain,
            EvidenceIds = a.SupportingObservationIds,
            CompetingExplanation = "Target maintenance, a shared CDN or local filtering can produce a single-target failure.",
            Scope = "Single target",
        };
    }

    private static Finding BuildFamilyLimitationFinding(ScopedIssueKind kind)
    {
        var code = kind == ScopedIssueKind.Ipv6Impaired ? FindingCode.Ipv6Impaired : FindingCode.Ipv4Impaired;
        return new Finding
        {
            Code = code,
            Confidence = Confidence.Low,
            Informational = true,
            Title = FindingCatalog.Title(code),
            Explanation = "Tests for this family failed, but it has not worked on this connection yet. This may be an intentionally single-family network, so it is not treated as an impairment.",
            NextStep = "No action needed; family-specific results are shown separately.",
            SuggestedAction = ActionKind.A0_ObserveAgain,
            Scope = "Address family",
        };
    }

    // ---------------------------------------------------------------- transitions
    private void SetState(UsabilityState next, SampleTime at, string reason, List<Effect> effects, string? summary = null)
    {
        if (_state == next) return;
        var prev = _state;
        _state = next;
        effects.Add(new StateTransitionEffect(at, prev, next, reason, summary ?? $"{prev} -> {next}: {reason}"));
    }

    private void GoHealthy(SampleTime at, string reason, string summary, List<Effect> effects, Finding? persistentFinding = null)
    {
        var prev = _state;
        _state = UsabilityState.Healthy;
        _relapseFallback = null;
        _suspectStarted = null;
        _lastCleanAt = null;
        _lastScopedIssue = ScopedIssueKind.None;
        _scopedStreak = 0;
        _portalStreak = 0;
        _partialScopedStreak = 0;
        _recoverySuccesses.Clear();
        _recoveringSince = null;
        _recoveryFirstGoodAt = null;
        _confirmationVotes.Clear();
        _confirmationVotesTimes.Clear();
        _consecutiveFRounds = 0;
        _offlineDetectedAt = null;
        _offlineFromLinkLoss = false;
        _linkLossInvoluntary = false;
        _offlineFindingCode = null;
        _missingEvidence = [];
        if (persistentFinding is not null) _findings = [persistentFinding];
        else if (_singleServiceFindingActive) { /* keep single service finding */ }
        else _findings = _familyLimitationFinding is not null ? [_familyLimitationFinding] : [];
        if (prev != UsabilityState.Healthy)
        {
            effects.Add(new StateTransitionEffect(at, prev, UsabilityState.Healthy, reason, summary));
            _lastBlockedSignature = null;
        }
    }

    private void BeginSuspect(ProbeRound round, string reason, List<Finding> trustFindings, List<Effect> effects)
        => BeginSuspectAt(round.Started, reason, trustFindings, effects);

    private void BeginSuspectAt(SampleTime startedAt, string reason, List<Finding> trustFindings, List<Effect> effects)
    {
        if (_state == UsabilityState.Suspect)
        {
            if (trustFindings.Count > 0 && _findings.Count == 0) _findings = trustFindings;
            return;
        }
        if (_state is UsabilityState.Offline or UsabilityState.Recovering) return;
        var prev = _state;
        _state = UsabilityState.Suspect;
        _relapseFallback = null;
        _suspectStarted = startedAt;
        _lastCleanAt = null;
        _lastScopedIssue = ScopedIssueKind.None;
        _scopedStreak = 0;
        _findings = trustFindings;
        _missingEvidence = [];
        _recoverySuccesses.Clear();
        _recoveringSince = null;
        effects.Add(new StateTransitionEffect(startedAt, prev, UsabilityState.Suspect, reason,
            "A weak hint was recorded silently; confirmation checks are triggered."));
    }

    private void BeginSuspectWithScoped(ProbeRound round, ScopedIssueKind scoped, List<Effect> effects)
    {
        if (_state == UsabilityState.Suspect)
        {
            if (scoped == _lastScopedIssue) _scopedStreak++;
            else { _lastScopedIssue = scoped; _scopedStreak = 1; }
            if (_scopedStreak >= 2 && _lastScopedIssue != ScopedIssueKind.SingleService)
            {
                // handled by caller state-specific logic next round; keep consistent
            }
            return;
        }
        BeginSuspect(round, "ScopedHint", [], effects);
        _lastScopedIssue = scoped;
        _scopedStreak = 1;
    }

    private List<Finding> BuildScopedFindings(ScopedIssueKind scoped, RoundAssessment a)
    {
        var list = new List<Finding>();
        switch (scoped)
        {
            case ScopedIssueKind.Ipv4Impaired:
                list.Add(FindingCatalog.Make(FindingCode.Ipv4Impaired, Confidence.Medium,
                    "IPv4 tests failed from two independent groups while IPv6 web checks worked. IPv4 previously worked on this connection.",
                    competing: "IPv4-specific policy or a v4-only service", evidenceIds: a.SupportingObservationIds, scope: "IPv4"));
                break;
            case ScopedIssueKind.Ipv6Impaired:
                list.Add(FindingCatalog.Make(FindingCode.Ipv6Impaired, Confidence.Medium,
                    "IPv6 tests failed from two independent groups while IPv4 web checks worked. IPv6 previously worked on this connection.",
                    competing: "Missing AAAA at one site or VPN policy", evidenceIds: a.SupportingObservationIds, scope: "IPv6"));
                break;
            case ScopedIssueKind.DnsResolver:
                list.Add(FindingCatalog.Make(FindingCode.ResolverFailure, Confidence.High,
                    "Two controlled names failed normal resolution while known-address transport succeeded. Evidence covers the tested names only.",
                    competing: "Split DNS, stale addresses or portal interception", evidenceIds: a.SupportingObservationIds,
                    notes: [.. a.FailedDnsNames.OrderBy(x => x, StringComparer.Ordinal).Select(n => $"Failed name: {n}")], scope: "Tested names"));
                break;
            case ScopedIssueKind.WebAccessOnly:
                list.Add(FindingCatalog.Make(FindingCode.WebAccessImpaired, Confidence.Medium,
                    "Web checks failed from two independent groups while direct known-address transport succeeded. The web layer, proxy, DNS or filtering may be involved.",
                    competing: "Proxy policy, local filtering or shared web dependency", evidenceIds: a.SupportingObservationIds, scope: "Web checks"));
                break;
            case ScopedIssueKind.ProxyAuth:
                list.Add(FindingCatalog.Make(FindingCode.ProxyAuthenticationRequired, Confidence.Medium,
                    "The configured proxy required authentication. NetSentinel never supplies credentials or follows redirects.",
                    evidenceIds: a.SupportingObservationIds, scope: "Web checks"));
                break;
            case ScopedIssueKind.Certificate:
                list.Add(FindingCatalog.Make(FindingCode.CertificateProblem, Confidence.Medium,
                    "TLS certificate validation failed. NetSentinel never bypasses certificate checks; check the clock and interception policy.",
                    competing: "Wrong system clock or TLS interception", evidenceIds: a.SupportingObservationIds, scope: "TLS"));
                break;
            case ScopedIssueKind.Portal:
                list.Add(FindingCatalog.Make(FindingCode.CaptivePortal, Confidence.Medium,
                    "Unexpected redirects or markers were observed repeatedly. This network may require sign-in.",
                    evidenceIds: a.SupportingObservationIds, scope: "Web checks"));
                break;
            case ScopedIssueKind.SingleService:
                list.Add(BuildSingleServiceFinding(a));
                break;
        }
        return list;
    }

    private void GoDegradedFromRound(ProbeRound round, RoundAssessment a, ScopedIssueKind scoped, List<Effect> effects)
    {
        var findings = BuildScopedFindings(scoped, a);
        var code = scoped switch
        {
            ScopedIssueKind.Ipv4Impaired => FindingCode.Ipv4Impaired,
            ScopedIssueKind.Ipv6Impaired => FindingCode.Ipv6Impaired,
            ScopedIssueKind.DnsResolver => FindingCode.ResolverFailure,
            ScopedIssueKind.WebAccessOnly => FindingCode.WebAccessImpaired,
            ScopedIssueKind.ProxyAuth => FindingCode.ProxyAuthenticationRequired,
            ScopedIssueKind.Certificate => FindingCode.CertificateProblem,
            ScopedIssueKind.Portal => FindingCode.CaptivePortal,
            ScopedIssueKind.SingleService => FindingCode.SingleService,
            _ => FindingCode.UnknownCause,
        };
        GoDegradedCore(round.Completed, findings, code, "ScopedFailuresConfirmed", _suspectStarted ?? round.Started, effects);
    }

    private void GoDegradedWithFindings(SampleTime at, List<Finding> findings, FindingCode code, string reason, List<Effect> effects)
    {
        if (_state == UsabilityState.Degraded)
        {
            _findings = MergeFindings(_findings, findings);
            return;
        }
        if (_state is UsabilityState.Offline or UsabilityState.Recovering) return;
        GoDegradedCore(at, findings, code, reason, _suspectStarted ?? at, effects);
    }

    private void GoDegradedCore(SampleTime at, List<Finding> findings, FindingCode code, string reason, SampleTime firstBadHint, List<Effect> effects)
    {
        var prev = _state;
        _state = UsabilityState.Degraded;
        _relapseFallback = null;
        _findings = findings;
        _missingEvidence = [];
        _singleServiceFindingActive = false;
        UpsertPathIncident(code, firstBadHint, at, findings, effects, "Degraded");
        effects.Add(new StateTransitionEffect(at, prev, UsabilityState.Degraded, reason, DescribeFindings(findings)));
        EmitConfirmedNotification(code, at, effects);
    }

    private void RefreshDegradedFindings(ProbeRound round, RoundAssessment a, ScopedIssueKind scoped, List<Effect> effects)
    {
        var findings = BuildScopedFindings(scoped, a);
        _findings = MergeFindings(_findings, findings);
        var code = scoped switch
        {
            ScopedIssueKind.Ipv4Impaired => FindingCode.Ipv4Impaired,
            ScopedIssueKind.Ipv6Impaired => FindingCode.Ipv6Impaired,
            ScopedIssueKind.DnsResolver => FindingCode.ResolverFailure,
            ScopedIssueKind.WebAccessOnly => FindingCode.WebAccessImpaired,
            ScopedIssueKind.ProxyAuth => FindingCode.ProxyAuthenticationRequired,
            ScopedIssueKind.Certificate => FindingCode.CertificateProblem,
            _ => (FindingCode?)null,
        };
        if (code is null) return;
        var inc = ActivePathIncident;
        if (inc is not null && inc.Finding != code)
        {
            var updated = inc with { Finding = code.Value, Evidence = AppendEvidence(inc.Evidence, DescribeFindings(findings)) };
            ReplaceIncident(updated);
            effects.Add(new IncidentEffect(round.Completed, updated, "Updated"));
        }
    }

    private void GoSignIn(ProbeRound round, RoundAssessment a, List<Effect> effects)
    {
        if (_state == UsabilityState.SignInNeeded) return;
        var finding = FindingCatalog.Make(FindingCode.CaptivePortal, Confidence.Medium,
            "Repeated unexpected redirects or portal markers indicate this network may require sign-in. No redirects were followed and no sign-in was automated.",
            competing: "TLS clock error, proxy authentication or filtering", evidenceIds: a.SupportingObservationIds,
            notes: [$"Portal pattern observed in {_portalStreak} round(s)"], scope: "Sign-in");
        var prev = _state;
        _state = UsabilityState.SignInNeeded;
        _relapseFallback = null;
        _findings = [finding, Finding.Informational_(FindingCode.CaptivePortal, "Sign-in may be required", "Open Windows network controls to sign in. NetSentinel never automates sign-in.")];
        _findings = _findings.DistinctBy(f => (f.Code, f.Informational)).ToList();
        UpsertPathIncident(FindingCode.CaptivePortal, _suspectStarted ?? round.Started, round.Completed, _findings, effects, "SignInNeeded");
        effects.Add(new StateTransitionEffect(round.Completed, prev, UsabilityState.SignInNeeded, "PortalPattern", "This network may require sign-in."));
        EmitConfirmedNotification(FindingCode.CaptivePortal, round.Completed, effects);
    }

    private void GoUnknown(SampleTime at, string reason, string explanation, List<Effect> effects)
    {
        if (_state is UsabilityState.Unknown or UsabilityState.Offline or UsabilityState.Recovering or UsabilityState.Gap) return;
        if (_state == UsabilityState.SignInNeeded) return;
        var prev = _state;
        _state = UsabilityState.Unknown;
        _relapseFallback = null;
        _findings =
        [
            FindingCatalog.Make(FindingCode.UnknownCause, Confidence.Low, explanation,
                competing: "Competing independent causes remain possible", scope: "Assessment"),
        ];
        _missingEvidence = BuildMissingEvidence();
        _suspectStarted = null;
        _confirmationVotes.Clear();
        _lastScopedIssue = ScopedIssueKind.None;
        _scopedStreak = 0;
        effects.Add(new StateTransitionEffect(at, prev, UsabilityState.Unknown, reason, explanation));
    }

    private List<Finding> BuildOfflineFindings(SampleTime at, RoundAssessment? a, PathSnapshot? s)
    {
        var list = new List<Finding>();
        var gatewayLostRepeatedly = _lastGatewaySuccessAt is not null && _gatewayLossStreak >= 2;
        var gatewayReplied = (a?.GatewayPositive ?? false) ||
                             (_lastGatewaySuccessAt is not null && _gatewayLossStreak == 0 && a is not null &&
                              at.MonotonicMs - _lastGatewaySuccessAt.Value.MonotonicMs <= 120_000);
        var evidence = a?.SupportingObservationIds;
        var notes = new List<string>();
        if (a is not null)
        {
            notes.Add($"Two independent web groups and known-address transports failed in fresh confirmation rounds.");
            if (a.GatewayPositive) notes.Add("Gateway echo received in the confirming round.");
        }

        if (gatewayReplied)
        {
            list.Add(Finding.Informational_(FindingCode.GatewayReachable, FindingCatalog.Title(FindingCode.GatewayReachable),
                "The local gateway replied while internet checks failed."));
            list.Add(FindingCatalog.Make(FindingCode.BeyondReachableGateway, Confidence.Medium,
                "Internet tests failed beyond the gateway. The local link and gateway responded, so the cause lies beyond them; gateway forwarding, modem synchronization or provider disruption remain possible and cannot be distinguished from host probes alone.",
                competing: "Gateway forwarding, modem synchronization or provider disruption", evidenceIds: evidence, notes: notes, scope: "Beyond gateway"));
            _offlineFindingCode = nameof(FindingCode.BeyondReachableGateway);
        }
        else if (gatewayLostRepeatedly)
        {
            list.Add(FindingCatalog.Make(FindingCode.GatewayPathIssue, Confidence.Medium,
                "The gateway stopped replying repeatedly after previously responding, and independent internet checks also failed.",
                competing: "ICMP filtering or wrong next hop", evidenceIds: evidence, notes: notes, scope: "Gateway path"));
            _offlineFindingCode = nameof(FindingCode.GatewayPathIssue);
        }
        else
        {
            list.Add(FindingCatalog.Make(FindingCode.UpstreamUnavailableUnlocalized, Confidence.Medium,
                "Independent internet checks failed. The gateway state could not be established (an absent echo alone is not proof of failure).",
                competing: "Gateway echo filtering, gateway fault or provider disruption", evidenceIds: evidence, notes: notes, scope: "Upstream"));
            _offlineFindingCode = nameof(FindingCode.UpstreamUnavailableUnlocalized);
        }

        if (s is { VpnExpected: true, VpnActive: false })
        {
            list.Add(FindingCatalog.Make(FindingCode.VpnPathSuspected, Confidence.Medium,
                "A required VPN tunnel is not active. Protections were not bypassed to test or recover.",
                competing: "VPN software restarting or intentionally disconnected",
                scope: "Protected path"));
        }
        return list;
    }

    private void GoOfflineFromRound(ProbeRound round, RoundAssessment a, List<Effect> effects)
    {
        var firstBad = _confirmationVotes.Count > 0 ? _confirmationVotes[0].Started : round.Started;
        if (ActiveEffectiveIncident is { } eff && eff.State is IncidentState.Open or IncidentState.Recovering && _epoch.PathToken == eff.PathToken)
            firstBad = eff.FirstBadAt;
        if (ActivePathIncident is { } pathInc && _epoch.PathToken == pathInc.PathToken)
            firstBad = pathInc.FirstBadAt;

        var alreadyOffline = _state == UsabilityState.Offline;
        var prev = _state;
        var findings = BuildOfflineFindings(round.Completed, a, _snapshot);
        _findings = findings;
        _missingEvidence = [];
        var primaryCode = Enum.Parse<FindingCode>(_offlineFindingCode ?? nameof(FindingCode.BeyondReachableGateway));

        UpsertPathIncident(primaryCode, firstBad, round.Completed, findings, effects, "Offline");
        UpsertEffectiveIncident(primaryCode, firstBad, round.Completed, findings, effects);

        _state = UsabilityState.Offline;
        _relapseFallback = null;
        _recoverySuccesses.Clear();
        _recoveringSince = null;
        _recoveryFirstGoodAt = null;
        _partialScopedStreak = 0;
        _singleServiceFindingActive = false;
        _offlineDetectedAt = round.Completed;
        _offlineFromLinkLoss = false;
        _linkLossInvoluntary = false;
        _portalStreak = 0;
        _missingEvidence = [];
        if (!alreadyOffline)
        {
            effects.Add(new StateTransitionEffect(round.Completed, prev, UsabilityState.Offline, "ConfirmedBroadLoss",
                "Two independent web groups and known-address transports failed in fresh rounds at least 10 seconds apart."));
            EmitConfirmedNotification(primaryCode, round.Completed, effects);
        }
        _lastBlockedSignature = null;
    }

    private void RegisterNewOfflineEpisodeIfNeeded(ProbeRound round, RoundAssessment a, List<Effect> effects)
    {
        // Offline already; ensure incidents exist for this episode if a prior gap/epoch left none open.
        if (ActivePathIncident is null || ActiveEffectiveIncident is null)
            GoOfflineFromRound(round, a, effects);
    }

    private void UpdateOfflineFindings(ProbeRound round, RoundAssessment a, List<Effect> effects)
    {
        if (_state != UsabilityState.Offline || _offlineFromLinkLoss) return;
        var findings = BuildOfflineFindings(round.Completed, a, _snapshot);
        _findings = findings;
        var code = Enum.Parse<FindingCode>(_offlineFindingCode ?? nameof(FindingCode.BeyondReachableGateway));
        var pathInc = ActivePathIncident;
        if (pathInc is not null && pathInc.Finding != code)
        {
            var updated = pathInc with { Finding = code };
            ReplaceIncident(updated);
            effects.Add(new IncidentEffect(round.Completed, updated, "Updated"));
        }
    }

    private void GoOfflineFromLink(PathSnapshot s, List<Effect> effects)
    {
        var firstBad = _linkDownSince ?? s.Taken;
        var prev = _state;
        var adapterFinding = s.AdapterError;
        var code = adapterFinding ? FindingCode.AdapterFault : FindingCode.AssociationLost;
        var finding = adapterFinding
            ? FindingCatalog.Make(FindingCode.AdapterFault, Confidence.Medium,
                "The adapter reported an error and the link was lost involuntarily for at least two matching snapshots after the roam allowance.",
                competing: "Sleep, OS update or user disable", scope: "Adapter")
            : FindingCatalog.Make(FindingCode.AssociationLost, Confidence.High,
                "The wireless association was lost involuntarily. Two matching disconnected snapshots were observed after the roam allowance.",
                competing: "Roam, sleep or manual disconnect", scope: "Local link");
        var findings = new List<Finding> { finding };
        if (s.RadioOn == false) findings.Add(FindingCatalog.Make(FindingCode.RadioOff, Confidence.High, "The Wi-Fi radio is off.", scope: "Local link"));

        _findings = findings;
        _missingEvidence = [];
        UpsertPathIncident(code, firstBad, s.Taken, findings, effects, "Offline");
        UpsertEffectiveIncident(code, firstBad, s.Taken, findings, effects);

        _state = UsabilityState.Offline;
        _relapseFallback = null;
        _recoverySuccesses.Clear();
        _recoveringSince = null;
        _recoveryFirstGoodAt = null;
        _partialScopedStreak = 0;
        _singleServiceFindingActive = false;
        _offlineDetectedAt = s.Taken;
        _offlineFromLinkLoss = true;
        _linkLossInvoluntary = true;
        _offlineFindingCode = code.ToString();
        _portalStreak = 0;
        _confirmationVotes.Clear();
        _confirmationVotesTimes.Clear();
        _consecutiveFRounds = 0;
        if (prev != UsabilityState.Offline)
        {
            effects.Add(new StateTransitionEffect(s.Taken, prev, UsabilityState.Offline, "HardLinkLossConfirmed",
                "Two matching disconnected snapshots at least 5 seconds apart after a 10 second roam allowance confirmed local link loss."));
            EmitConfirmedNotification(code, s.Taken, effects);
        }
        _lastBlockedSignature = null;
    }

    private void GoOfflineManualOff(PathSnapshot s, List<Effect> effects)
    {
        var prev = _state;
        var radioIssue = s.AirplaneMode || s.RadioOn == false || s.UserDisabledAdapter;
        var code = radioIssue ? FindingCode.RadioOff : FindingCode.LocalLinkDownManual;
        var finding = FindingCatalog.Make(code, Confidence.High,
            radioIssue
                ? "The radio is off or the adapter was disabled by the user. No automatic action is taken."
                : "The connection was disconnected deliberately. No automatic action is taken.",
            scope: "Local link");
        _findings = [finding];
        _missingEvidence = [];
        _state = UsabilityState.Offline;
        _relapseFallback = null;
        _recoverySuccesses.Clear();
        _recoveringSince = null;
        _recoveryFirstGoodAt = null;
        _singleServiceFindingActive = false;
        _offlineDetectedAt = s.Taken;
        _offlineFromLinkLoss = true;
        _linkLossInvoluntary = false;
        _offlineFindingCode = code.ToString();
        _portalStreak = 0;
        _confirmationVotes.Clear();
        _confirmationVotesTimes.Clear();
        _consecutiveFRounds = 0;
        if (prev != UsabilityState.Offline)
            effects.Add(new StateTransitionEffect(s.Taken, prev, UsabilityState.Offline, "UserIntentLinkOff",
                "Link is off by explicit user intent; automatic actions are suppressed."));
        _lastBlockedSignature = null;
    }

    // ---------------------------------------------------------------- recovery
    private bool HasOpenIncidentForCurrentPath()
    {
        return _incidents.Any(i => i.State is IncidentState.Open or IncidentState.Recovering &&
                                   (i.Scope == IncidentScope.Effective ||
                                    (i.Scope is IncidentScope.Path or IncidentScope.Scoped && string.Equals(i.PathToken, _epoch.PathToken, StringComparison.Ordinal))));
    }

    private void AdvanceRecoveryWithSuccess(ProbeRound round, RoundAssessment a, List<Effect> effects, bool inherited = false)
    {
        var cleanSuccess = a.IsUsable && !a.DnsD && !a.AnyWebNegative && !a.AnyTransportNegative && a.PrimaryScopedIssue == ScopedIssueKind.None;
        if (_state != UsabilityState.Recovering)
        {
            var fallback = _state is UsabilityState.Degraded or UsabilityState.SignInNeeded ? _state : UsabilityState.Offline;
            if (inherited && _state == UsabilityState.Assessing) fallback = UsabilityState.Offline;
            GoRecovering(round, fallback, cleanSuccess, effects);
        }
        else if (cleanSuccess)
        {
            AppendRecoverySuccess(round.Completed);
        }

        if (cleanSuccess) EvaluateRecoveryProgress(round, effects);
        else HandlePartialInRecovery(round, a, effects);
    }

    private void GoRecovering(ProbeRound round, UsabilityState fallback, bool addSuccess, List<Effect> effects)
    {
        var prev = _state;
        _state = UsabilityState.Recovering;
        _relapseFallback = fallback;
        _recoveringSince = round.Completed;
        _recoveryFirstGoodAt = round.Completed;
        _recoverySuccesses.Clear();
        _partialScopedStreak = 0;
        if (addSuccess) _recoverySuccesses.Add(round.Completed);

        var onBackupEffective = _role is PathRole.BackupPending or PathRole.OnBackup or PathRole.ReturnNoticePending;
        for (var i = 0; i < _incidents.Count; i++)
        {
            var inc = _incidents[i];
            if (inc.State is not (IncidentState.Open or IncidentState.Recovering)) continue;
            var applies = inc.Scope == IncidentScope.Effective
                || (!onBackupEffective && inc.Scope is IncidentScope.Path or IncidentScope.Scoped && string.Equals(inc.PathToken, _epoch.PathToken, StringComparison.Ordinal));
            if (!applies) continue;
            var updated = inc with
            {
                State = IncidentState.Recovering,
                ProvisionalUsableAt = inc.ProvisionalUsableAt ?? round.Completed,
            };
            _incidents[i] = updated;
            effects.Add(new IncidentEffect(round.Completed, updated, "Recovering"));
        }

        _findings = _findings.Count > 0 ? _findings : [];
        _missingEvidence = [];
        effects.Add(new StateTransitionEffect(round.Completed, prev, UsabilityState.Recovering, "FirstUsableSample",
            "Access returned provisionally; sustained recovery checks are in progress."));
    }

    private void AppendRecoverySuccess(SampleTime at)
    {
        if (_recoverySuccesses.Count == 0 || _recoverySuccesses[^1].MonotonicMs != at.MonotonicMs)
            _recoverySuccesses.Add(at);
        _recoveryFirstGoodAt ??= _recoverySuccesses[0];
    }

    private void EvaluateRecoveryProgress(ProbeRound round, List<Effect> effects)
    {
        if (_recoverySuccesses.Count == 0) return;
        var first = _recoverySuccesses[0];
        var last = _recoverySuccesses[^1];
        var span = last.MonotonicMs - first.MonotonicMs;

        if (_role == PathRole.OnBackup && _backupVerifiedAt is null && _recoverySuccesses.Count >= 2 && span >= BackupVerifySeparationMs)
        {
            _backupVerifiedAt = round.Completed;
            var eff = ActiveEffectiveIncident;
            effects.Add(new BackupActivatedEffect(round.Completed, eff?.Id, eff?.ProvisionalUsableAt ?? first, _backupVerifiedAt.Value));
            if (!_backupActivationNotified)
            {
                _backupActivationNotified = true;
                effects.Add(new NotificationEffect(round.Completed, NotificationKind.BackupActivated, $"backup:{eff?.Id ?? _epoch.EpochId}",
                    "Using backup connection", "Backup checks passed twice, 10 seconds apart. The primary path remains under observation.", eff?.Id));
            }
        }

        if (_role == PathRole.RestoringPrimary && _recoverySuccesses.Count >= 2 && span >= BackupVerifySeparationMs)
        {
            var prev = _role;
            _role = PathRole.OnPrimary;
            effects.Add(new RoleChangedEffect(round.Completed, prev, _role, "PrimarySelectionVerified"));
        }

        if (_recoverySuccesses.Count >= 3 && span >= RecoveryTotalSpanMs)
        {
            if (_role == PathRole.OnBackup) _backupSustainedAt = round.Completed;
            if (_role == PathRole.RestoringPrimary)
            {
                var p = _role;
                _role = PathRole.OnPrimary;
                effects.Add(new RoleChangedEffect(round.Completed, p, _role, "PrimaryRecovered"));
            }
            var closed = CloseIncidentsOnRecovery(round.Completed, effects);
            foreach (var finding in _findings.Where(f => !f.Informational))
                break;
            GoHealthy(round.Completed, "RecoveryConfirmed", "Three verified checks over at least 60 seconds confirmed recovery.", effects);
            if (closed.Count > 0)
            {
                foreach (var id in closed)
                {
                    if (_notifiedRecovery.Add(id))
                        effects.Add(new NotificationEffect(round.Completed, NotificationKind.SustainedRecovery, $"recovered:{id}", "Connection recovered",
                            "Sustained verified checks confirmed recovery.", id));
                }
            }
        }
    }

    private void HandleRecoveryFailureOrPartial(ProbeRound round, RoundAssessment a, ScopedIssueKind scoped, bool negativeEvidence, List<Effect> effects)
    {
        if (!negativeEvidence && scoped == ScopedIssueKind.None && !a.IsF && a.IsUsable)
            return; // neutral round without decisive data: streak unchanged

        _recoverySuccesses.Clear();
        _partialScopedStreak++;

        if (a.IsF)
        {
            RelapseToOffline(round, a, effects);
            return;
        }

        if (scoped == ScopedIssueKind.Portal || (_relapseFallback == UsabilityState.SignInNeeded && a.PortalPattern))
        {
            if (_relapseFallback == UsabilityState.SignInNeeded) { RelapseToFallback(round, a, UsabilityState.SignInNeeded, scoped, effects); return; }
            if (_portalStreak >= 2 || round.NcsiCaptivePortalHint) { GoSignIn(round, a, effects); return; }
        }

        if (scoped != ScopedIssueKind.None)
        {
            if (_relapseFallback == UsabilityState.Degraded)
            {
                RelapseToFallback(round, a, UsabilityState.Degraded, scoped, effects);
                return;
            }
            if (a.IsUsable && _partialScopedStreak < 2)
            {
                // Partial access persists: provisional impact end stays, wait one more round before Degraded.
                var eff = ActiveEffectiveIncident;
                if (eff is not null && eff.ProvisionalUsableAt is null)
                {
                    var updated = eff with { ProvisionalUsableAt = round.Completed, State = IncidentState.Recovering };
                    ReplaceIncident(updated);
                    effects.Add(new IncidentEffect(round.Completed, updated, "Recovering"));
                }
                return;
            }
            GoDegradedFromRound(round, a, scoped, effects);
            return;
        }

        if (!a.IsUsable && (negativeEvidence || a.HasDecisiveWebData))
        {
            if (_relapseFallback == UsabilityState.Offline)
            {
                RelapseToOffline(round, a, effects);
                return;
            }
            if (_relapseFallback == UsabilityState.Degraded)
            {
                RelapseToFallback(round, a, UsabilityState.Degraded, scoped, effects);
                return;
            }
        }

        if (a.IsUsable && negativeEvidence && _relapseFallback == UsabilityState.Degraded)
            RelapseToFallback(round, a, UsabilityState.Degraded, scoped, effects);
    }

    private void RelapseToOffline(ProbeRound round, RoundAssessment a, List<Effect> effects)
    {
        var prev = _state;
        var findings = BuildOfflineFindings(round.Completed, a, _snapshot);
        _findings = findings;
        var primaryCode = Enum.Parse<FindingCode>(_offlineFindingCode ?? nameof(FindingCode.BeyondReachableGateway));

        // Restore open incidents to impaired state; provisional recovery is invalidated.
        for (var i = 0; i < _incidents.Count; i++)
        {
            var inc = _incidents[i];
            if (inc.State is not (IncidentState.Open or IncidentState.Recovering)) continue;
            var applies = inc.Scope == IncidentScope.Effective || string.Equals(inc.PathToken, _epoch.PathToken, StringComparison.Ordinal);
            if (!applies) continue;
            var updated = inc with { State = IncidentState.Open, ProvisionalUsableAt = null, Finding = inc.Finding };
            _incidents[i] = updated;
            effects.Add(new IncidentEffect(round.Completed, updated, "Relapsed"));
        }
        if (_incidents.All(i => i.Scope != IncidentScope.Effective || i.State is IncidentState.ClosedResolved or IncidentState.ClosedUnresolved))
            UpsertEffectiveIncident(primaryCode, _suspectStarted ?? round.Started, round.Completed, findings, effects);

        _state = UsabilityState.Offline;
        _relapseFallback = null;
        _recoverySuccesses.Clear();
        _recoveringSince = null;
        _recoveryFirstGoodAt = null;
        _partialScopedStreak = 0;
        _offlineDetectedAt = round.Completed;
        _offlineFromLinkLoss = false;
        _lastBlockedSignature = null;
        effects.Add(new StateTransitionEffect(round.Completed, prev, UsabilityState.Offline, "Relapse",
            "Failed recovery checks restored the prior impairment immediately; the existing action budget is preserved."));
    }

    private void RelapseToFallback(ProbeRound round, RoundAssessment a, UsabilityState target, ScopedIssueKind scoped, List<Effect> effects)
    {
        var prev = _state;
        var findings = scoped != ScopedIssueKind.None ? BuildScopedFindings(scoped, a) : _findings;
        _findings = findings.Count > 0 ? findings : _findings;
        for (var i = 0; i < _incidents.Count; i++)
        {
            var inc = _incidents[i];
            if (inc.State is not (IncidentState.Open or IncidentState.Recovering)) continue;
            if (inc.Scope != IncidentScope.Effective && !string.Equals(inc.PathToken, _epoch.PathToken, StringComparison.Ordinal)) continue;
            var updated = inc with { State = IncidentState.Open, ProvisionalUsableAt = null };
            _incidents[i] = updated;
            effects.Add(new IncidentEffect(round.Completed, updated, "Relapsed"));
        }
        _state = target;
        _relapseFallback = null;
        _recoverySuccesses.Clear();
        _recoveringSince = null;
        _recoveryFirstGoodAt = null;
        _partialScopedStreak = 0;
        _lastBlockedSignature = null;
        effects.Add(new StateTransitionEffect(round.Completed, prev, target, "Relapse", "Failed recovery checks restored the prior impairment immediately."));
    }

    private void HandlePartialInRecovery(ProbeRound round, RoundAssessment a, List<Effect> effects)
    {
        _recoverySuccesses.Clear();
        _partialScopedStreak++;
        if (a.IsUsable && _partialScopedStreak < 2)
        {
            var eff = ActiveEffectiveIncident;
            if (eff is not null && eff.ProvisionalUsableAt is null)
            {
                var updated = eff with { ProvisionalUsableAt = round.Completed, State = IncidentState.Recovering };
                ReplaceIncident(updated);
                effects.Add(new IncidentEffect(round.Completed, updated, "Recovering"));
            }
            return;
        }
        var scoped = a.PrimaryScopedIssue;
        if (scoped == ScopedIssueKind.None && a.IsUsable) scoped = ScopedIssueKind.WebAccessOnly;
        GoDegradedFromRound(round, a, scoped, effects);
    }

    private List<string> CloseIncidentsOnRecovery(SampleTime at, List<Effect> effects)
    {
        var closed = new List<string>();
        var onBackupEffective = _role is PathRole.OnBackup or PathRole.ReturnNoticePending or PathRole.BackupPending;
        for (var i = 0; i < _incidents.Count; i++)
        {
            var inc = _incidents[i];
            if (inc.State is not (IncidentState.Open or IncidentState.Recovering)) continue;
            if (onBackupEffective && inc.Scope is IncidentScope.Path or IncidentScope.Scoped && !string.Equals(inc.PathToken, _epoch.PathToken, StringComparison.Ordinal))
                continue; // preserve primary path incident while backup carries traffic

            var updated = inc with
            {
                State = IncidentState.ClosedResolved,
                ProvisionalUsableAt = inc.ProvisionalUsableAt ?? _recoveryFirstGoodAt ?? at,
                VerifiedUsableAt = at,
                ClosedAt = at,
                CloseReason = "RecoveryConfirmed",
            };
            _incidents[i] = updated;
            closed.Add(updated.Id);
            effects.Add(new IncidentEffect(at, updated, "ClosedResolved"));
        }
        return closed;
    }

    // ---------------------------------------------------------------- primary return checks while on backup
    private void ProcessPrimaryReturnCheck(ProbeRound round, List<Effect> effects)
    {
        if (_role is not (PathRole.OnBackup or PathRole.ReturnNoticePending)) return;
        _lastPrimaryCheckAt = round.Completed;

        var a = RoundAssessor.Assess(round, _coverage, _snapshot);
        var prevWorking = _primaryWorkingFamiliesBeforeOutage;
        var familiesRestored = (!prevWorking.HasFlag(IpFamily.V4) || a.V4Usable) &&
                               (!prevWorking.HasFlag(IpFamily.V6) || a.V6Usable);
        var clean = a.IsUsable && !a.AnyWebNegative && !a.AnyTransportNegative && !a.DnsD &&
                    a.PrimaryScopedIssue == ScopedIssueKind.None && familiesRestored;

        if (clean)
        {
            _primaryReturnSuccesses.Add(round.Completed);
            if (_role == PathRole.OnBackup) _returnArmed = true;
        }
        else if (a.HasDecisiveWebData || a.AnyTransportNegative || a.DnsD || a.PortalPattern || a.PrimaryScopedIssue != ScopedIssueKind.None)
        {
            _primaryReturnSuccesses.Clear();
        }

        var span = _primaryReturnSuccesses.Count >= 2 ? _primaryReturnSuccesses[^1].MonotonicMs - _primaryReturnSuccesses[0].MonotonicMs : 0;
        var evidenceReady = _primaryReturnSuccesses.Count >= 3 && span >= ReturnPrimarySpanMs;

        if (_role == PathRole.OnBackup && evidenceReady && _returnArmed && _backupVerifiedAt is not null &&
            round.Completed.MonotonicMs - _backupVerifiedAt.Value.MonotonicMs >= _policy.BackupDwellSeconds * 1000L &&
            _policy.Mode == SentinelMode.Resilient &&
            !(_safety.PauseActions is not null && _safety.PauseActions.IsActive(round.Completed, _bootId)) &&
            !(_safety.Hold is not null && RecoveryPolicy.IsHoldActive(_safety.Hold, round.Completed, _bootId)) &&
            _safety.Ledger.UnresolvedActionId is null && !_safety.Ledger.ChangesSuspended)
        {
            var pathInc = OpenPrimaryIncident ?? ActiveEffectiveIncident;
            StartReturnNotice(round.Completed, pathInc?.Id ?? "", effects);
        }
    }

    private void StartReturnNotice(SampleTime at, string incidentId, List<Effect> effects)
    {
        _returnNoticeActive = true;
        _returnNoticeStartedAt = at;
        _returnNoticeDeadline = new SampleTime(at.MonotonicMs + _policy.ReturnNoticeSeconds * 1000L, at.Utc.AddSeconds(_policy.ReturnNoticeSeconds));
        _returnArmed = false;
        var prev = _role;
        _role = PathRole.ReturnNoticePending;
        var primaryAlias = _policy.FindPrimary(PrimaryPathToken)?.Alias ?? PrimaryPathToken;
        var backupAlias = _policy.FindBackup(_backupPathToken ?? "")?.Alias ?? _backupPathToken ?? "backup";
        effects.Add(new ReturnNoticeEffect(at, incidentId, _returnNoticeDeadline.Value, PrimaryPathToken, _backupPathToken ?? "", "Primary path passed sustained return checks."));
        effects.Add(new RoleChangedEffect(at, prev, _role, "ReturnNoticeStarted"));
        effects.Add(new NotificationEffect(at, NotificationKind.ReturnNotice, $"return:{incidentId}:{at.MonotonicMs}", "Return to primary available",
            $"Returning from {backupAlias} to {primaryAlias} in {_policy.ReturnNoticeSeconds} seconds unless canceled.", incidentId));
    }

    private void TryDispatchReturn(SampleTime now, List<Effect> effects)
    {
        if (!_returnNoticeActive) return;
        var backup = _backupPathToken is null ? null : _policy.FindBackup(_backupPathToken);
        var pathInc = OpenPrimaryIncident;
        var incidentId = pathInc?.Id ?? "";

        var span = _primaryReturnSuccesses.Count >= 2 ? _primaryReturnSuccesses[^1].MonotonicMs - _primaryReturnSuccesses[0].MonotonicMs : 0;
        var evidenceReady = _primaryReturnSuccesses.Count >= 3 && span >= ReturnPrimarySpanMs;
        var fresh = _lastPrimaryCheckAt is not null && now.MonotonicMs - _lastPrimaryCheckAt.Value.MonotonicMs <= ReturnEvidenceFreshMs;
        var blockers = new List<string>();
        if (!evidenceReady) blockers.Add("ReturnEvidenceIncomplete");
        if (!fresh) blockers.Add("ReturnEvidenceStale");

        var req = new ActionRequest
        {
            Kind = ActionKind.A6_Restore,
            IncidentId = incidentId,
            EpochId = _epoch.EpochId,
            TargetPathToken = PrimaryPathToken,
            PriorPathToken = _backupPathToken,
            Now = now,
            PolicyRevision = _policy.Revision,
            DomainPreconditionsMet = blockers.Count == 0,
            DomainBlockers = blockers,
            Trigger = "SustainedPrimaryRecovery",
            Reason = "Attributable primary checks succeeded three times over 120 seconds with original families restored.",
            Backup = backup,
        };
        var decision = RecoveryPolicy.Decide(req, _policy, _safety, _safety.Ledger, _bootId);
        if (!decision.Allowed)
        {
            RecordBlocked(ActionKind.A6_Restore, decision, now, effects);
            CancelReturnNotice(now, decision.ReasonCode, effects);
            _returnArmed = false;
            return;
        }

        DispatchA6(req, decision, now, effects);
    }

    private void DispatchA6(ActionRequest req, ActionDecision decision, SampleTime now, List<Effect> effects)
    {
        var intent = CreateIntent(req.Kind, req.IncidentId ?? "", _epoch.EpochId, now, req.Trigger, decision.Explanation,
            PrimaryPathToken, _backupPathToken, req.IsCompensation, decision.Consent, _policy.TransactionDeadlineSeconds);
        AddIntentToLedger(intent, now);
        var prevRole = _role;
        _returnNoticeActive = false;
        _returnNoticeDeadline = null;
        _returnNoticeStartedAt = null;
        _role = PathRole.RestoringPrimary;
        _lastReturnDispatchedAt = now;
        _backupActivationNotified = false;

        var (epoch, reasons) = _epochs.Invalidate("ReturnToPrimary", PrimaryPathToken, now, _snapshot?.OnAcPower ?? true);
        effects.Add(new ActionIntentEffect(now, intent));
        ResetForGenerationChange(epoch, now, effects, "ReturnDispatched", reasons, emitTransitionForSameAssessing: true);
        effects.Add(new RoleChangedEffect(now, prevRole, _role, "ReturnDispatched"));
    }

    // ---------------------------------------------------------------- action planning
    private string EffectivePathToken => _role switch
    {
        PathRole.BackupPending or PathRole.OnBackup or PathRole.ReturnNoticePending => _backupPathToken ?? _epoch.PathToken,
        _ => _epoch.PathToken,
    };

    private void TryPlanActions(SampleTime now, List<Effect> effects)
    {
        if (_state == UsabilityState.Gap) return;
        if (_safety.PauseMonitoring is not null && _safety.PauseMonitoring.IsActive(now, _bootId)) return;
        if (_safety.Ledger.UnresolvedActionId is not null) return;

        if (_role == PathRole.OnPrimary) TryPlanReconnect(now, effects);
        if (_role == PathRole.OnPrimary) TryPlanBackupHandoff(now, effects);
    }

    private void TryPlanReconnect(SampleTime now, List<Effect> effects)
    {
        if (_state != UsabilityState.Offline || !_offlineFromLinkLoss || !_linkLossInvoluntary) return;
        if (_snapshot is null || _snapshot.HasUsablePath || _snapshot.UserIntentOff) return;
        if (_policy.Mode < SentinelMode.Automatic) return;

        var enrolled = _policy.FindPrimary(_epoch.PathToken);
        var blockers = new List<string>();
        if (enrolled is null) blockers.Add("PrimaryNotEnrolled");
        else
        {
            if (!enrolled.Enabled) blockers.Add("EnrolledProfileDisabled");
            if (!enrolled.AutoReconnectQualified) blockers.Add("ReconnectNotQualified");
            if (string.IsNullOrEmpty(enrolled.OsProfileToken)) blockers.Add("NoEnrolledProfileReference");
        }
        if (!_snapshot.RadioOn) blockers.Add("RadioOff");
        if (_snapshot.WlanAuthFailed) blockers.Add("AuthenticationFailed");
        var incident = ActivePathIncident;
        if (incident is null) blockers.Add("NoIncident");
        if (_backupPathToken is not null && _policy.FindBackup(_backupPathToken) is { } backup && _backupVerifiedAt is not null)
            blockers.Add("FunctioningAlternateAtRisk");

        var req = new ActionRequest
        {
            Kind = ActionKind.A1_Reconnect,
            IncidentId = incident?.Id,
            EpochId = _epoch.EpochId,
            TargetPathToken = _epoch.PathToken,
            PriorPathToken = _epoch.PathToken,
            Now = now,
            PolicyRevision = _policy.Revision,
            DomainPreconditionsMet = blockers.Count == 0,
            DomainBlockers = blockers,
            Trigger = "InvoluntaryLinkLoss",
            Reason = "Proven involuntary link loss on an enrolled secure profile; one reconnect is eligible.",
        };
        var decision = RecoveryPolicy.Decide(req, _policy, _safety, _safety.Ledger, _bootId);
        if (!decision.Allowed)
        {
            // Do not spam blocked records for missing enrollment/qualification; surface only active policy blocks.
            if (decision.ReasonCode is "WorkHold" or "Paused" or "ChangesSuspendedUntilReview" or "ReconnectCooldown" or "ReconnectAlreadyUsedForIncident" or "ReconnectNotOptedIn" or "ModeDoesNotAllowAutomaticReconnect" or "TwoFailedMutationsIn30Minutes")
                RecordBlocked(ActionKind.A1_Reconnect, decision, now, effects);
            return;
        }

        var intent = CreateIntent(req.Kind, req.IncidentId!, _epoch.EpochId, now, req.Trigger, decision.Explanation,
            _epoch.PathToken, _epoch.PathToken, false, decision.Consent, 35);
        intent = intent with { DeadlineSeconds = 35 }; // 20 s association + 15 s configuration
        AddIntentToLedger(intent, now);
        effects.Add(new ActionIntentEffect(now, intent));
    }

    private void TryPlanBackupHandoff(SampleTime now, List<Effect> effects)
    {
        if (_policy.Mode != SentinelMode.Resilient) return;
        if (_state != UsabilityState.Offline) return;

        var upstreamLoss = !_offlineFromLinkLoss;
        var soleLinkDisconnected = _offlineFromLinkLoss && _linkLossInvoluntary && IsDisconnectedSoleLinkSustained(now);
        if (!upstreamLoss && !soleLinkDisconnected) return;
        if (_portalStreak > 0) { /* portal precedence blocks below */ }

        if (upstreamLoss)
        {
            var suspicion = _suspectStarted ?? now;
            var continuousOk = now.MonotonicMs - suspicion.MonotonicMs >= 30_000;
            var thirdFOk = _consecutiveFRounds >= 3;
            if (!continuousOk || !thirdFOk) return; // timing precondition not yet reached; not a policy block
        }

        var backup = SelectBackupForHandoff();
        if (backup is null) return;
        var effectiveIncident = ActiveEffectiveIncident;
        var incidentId = effectiveIncident?.Id ?? ActivePathIncident?.Id;
        if (incidentId is null) return;

        var blockers = new List<string>();
        if (_portalStreak > 0 || _state == UsabilityState.SignInNeeded) blockers.Add("PortalActive");
        if (_snapshot is { VpnExpected: true } && (_snapshot.ProtectionUncertain || !_snapshot.VpnActive)) blockers.Add("ProtectionUncertain");
        if (backup.PathToken == _epoch.PathToken) blockers.Add("BackupPathNotDistinct");
        if (!backup.BindingFingerprint.Equals(_snapshot?.AssociationFingerprint ?? backup.BindingFingerprint, StringComparison.Ordinal) && !string.IsNullOrEmpty(backup.BindingFingerprint))
            blockers.Add("BackupBindingMismatch");
        var automaticCostAllowed = !backup.IsMobile && backup.DeclaredCost == CostClass.Unmetered;
        if (!automaticCostAllowed) blockers.Add(backup.DeclaredCost == CostClass.Unknown || backup.IsMobile ? "MeteredRequiresExplicitConfirmation" : "MeteredRequiresExplicitConfirmation");
        if (_policy.DevelopmentPreset && _policy.NonUrgentGraceSeconds > 0 && _suspectStarted is { } s &&
            now.MonotonicMs - s.MonotonicMs < _policy.NonUrgentGraceSeconds * 1000L)
            blockers.Add("DevelopmentGracePeriod");

        var req = new ActionRequest
        {
            Kind = ActionKind.A5_BackupHandoff,
            IncidentId = incidentId,
            EpochId = _epoch.EpochId,
            TargetPathToken = backup.PathToken,
            PriorPathToken = _epoch.PathToken,
            Now = now,
            PolicyRevision = _policy.Revision,
            DomainPreconditionsMet = blockers.Count == 0,
            DomainBlockers = blockers,
            Trigger = soleLinkDisconnected ? "DisconnectedSoleLinkSustained" : "UpstreamLossConfirmed",
            Reason = soleLinkDisconnected
                ? "Sole link involuntarily disconnected for 30 seconds after the roam allowance and any attempted reconnect."
                : "Upstream loss confirmed by two fresh F rounds, a third F round, and at least 30 seconds of continuous suspicion.",
            Backup = backup,
        };
        var decision = RecoveryPolicy.Decide(req, _policy, _safety, _safety.Ledger, _bootId);
        if (!decision.Allowed)
        {
            RecordBlocked(ActionKind.A5_BackupHandoff, decision, now, effects);
            return;
        }

        DispatchA5(req, backup, decision, now, effects, isCompensation: false);
    }

    private EnrolledBackup? SelectBackupForHandoff()
    {
        var candidates = _policy.EnrolledBackups
            .Where(b => b.Qualified && b.PreauthorizedAutomatic && !string.Equals(b.PathToken, _epoch.PathToken, StringComparison.Ordinal))
            .OrderByDescending(b => !b.IsMobile && b.DeclaredCost == CostClass.Unmetered)
            .ToList();
        return candidates.FirstOrDefault();
    }

    private bool IsDisconnectedSoleLinkSustained(SampleTime now)
    {
        if (_snapshot is null || _snapshot.HasUsablePath || _snapshot.UserIntentOff) return false;
        if (_linkDownSince is null) return false;
        if (now.MonotonicMs - _linkDownSince.Value.MonotonicMs < RoamAllowanceMs + DisconnectedSustainedMs) return false;
        var lastA1 = _safety.Ledger.LastOfKind(ActionKind.A1_Reconnect);
        if (lastA1 is not null && lastA1.Created.BootId == _bootId && now.MonotonicMs - lastA1.Created.MonotonicMs < DisconnectedSustainedMs) return false;
        return true;
    }

    private void DispatchA5(ActionRequest req, EnrolledBackup backup, ActionDecision decision, SampleTime now, List<Effect> effects, bool isCompensation)
    {
        var currentPath = _epoch.PathToken;
        var intent = CreateIntent(req.Kind, req.IncidentId!, _epoch.EpochId, now, req.Trigger, decision.Explanation,
            currentPath, backup.PathToken, isCompensation, decision.Consent, _policy.TransactionDeadlineSeconds);
        AddIntentToLedger(intent, now);

        var prevRole = _role;
        if (!isCompensation)
        {
            _primaryPathToken = currentPath;
            _primaryWorkingFamiliesBeforeOutage = _pathFamiliesKnown.GetValueOrDefault(currentPath);
        }
        _backupPathToken = backup.PathToken;
        _backupDispatchAt = now;
        _backupVerifiedAt = null;
        _backupSustainedAt = null;
        _backupActivationNotified = false;
        _primaryReturnSuccesses.Clear();
        _lastPrimaryCheckAt = null;
        _returnArmed = true;
        _returnNoticeActive = false;
        _returnNoticeDeadline = null;
        _returnNoticeStartedAt = null;
        _role = PathRole.BackupPending;

        var (epoch, reasons) = _epochs.Invalidate(isCompensation ? "CompensationToBackup" : "BackupSwitch", backup.PathToken, now, _snapshot?.OnAcPower ?? true);
        effects.Add(new ActionIntentEffect(now, intent));
        ResetForGenerationChange(epoch, now, effects, isCompensation ? "CompensationDispatched" : "BackupDispatched", reasons, emitTransitionForSameAssessing: true, skipRoleReset: true);
        effects.Add(new RoleChangedEffect(now, prevRole, _role, isCompensation ? "CompensationDispatched" : "HandoffDispatched"));
    }

    private ActionIntent CreateIntent(ActionKind kind, string incidentId, string epochId, SampleTime now, string trigger, string reason,
        string? priorPath, string? targetPath, bool isCompensation, ConsentType consent, int deadlineSeconds)
    {
        _actionCounter++;
        return new ActionIntent
        {
            ActionId = $"act-{_actionCounter}",
            Kind = kind,
            IncidentId = incidentId,
            EpochId = epochId,
            PolicyRevision = _policy.Revision,
            CreatedAt = now,
            ExpiresUtc = now.Utc.AddSeconds(deadlineSeconds),
            Trigger = trigger,
            Reason = reason,
            PriorPathToken = priorPath,
            TargetPathToken = targetPath,
            Consent = consent,
            IsCompensation = isCompensation,
            DeadlineSeconds = deadlineSeconds,
        };
    }

    private void AddIntentToLedger(ActionIntent intent, SampleTime now)
    {
        var action = new DispatchedAction
        {
            ActionId = intent.ActionId,
            Kind = intent.Kind,
            IncidentId = intent.IncidentId,
            EpochId = intent.EpochId,
            PolicyRevision = intent.PolicyRevision,
            Created = LedgerStamp.From(now, _bootId),
            ExpiresUtc = intent.ExpiresUtc,
            Trigger = intent.Trigger,
            Reason = intent.Reason,
            PriorPathToken = intent.PriorPathToken,
            TargetPathToken = intent.TargetPathToken,
            Consent = intent.Consent,
            IsCompensation = intent.IsCompensation,
            Outcome = ActionOutcomeKind.Dispatched,
        };
        _safety = _safety with { Ledger = _safety.Ledger.Add(action) };
        _lastBlockedSignature = null;
    }

    private void TryCompensateReturn(SampleTime now, List<Effect> effects)
    {
        var backup = _backupPathToken is null ? null : _policy.FindBackup(_backupPathToken);
        var pathInc = OpenPrimaryIncident;
        var effective = ActiveEffectiveIncident;
        if (backup is null) { EnterStranded(now, "Return failed and no authorized backup remains; local control is with the user.", effects); return; }

        // Reopen an effective incident for the failed return if none is open.
        if (effective is null)
        {
            var reopened = new Incident
            {
                Id = NextIncidentId(),
                Scope = IncidentScope.Effective,
                State = IncidentState.Open,
                PathToken = PrimaryPathToken,
                EpochId = _epoch.EpochId,
                Finding = pathInc?.Finding ?? FindingCode.BeyondReachableGateway,
                FirstBadAt = now,
                ConfirmedAt = now,
                BackupPathToken = backup.PathToken,
                Evidence = ["Return to primary failed verification; compensating handoff requested."],
            };
            _incidents.Add(reopened);
            effects.Add(new IncidentEffect(now, reopened, "Opened"));
            effective = reopened;
        }

        var blockers = new List<string>();
        if (!backup.IsMobile && backup.DeclaredCost == CostClass.Unmetered) { }
        else blockers.Add("MeteredRequiresExplicitConfirmation");
        if (_snapshot is { VpnExpected: true } && (_snapshot.ProtectionUncertain || !_snapshot.VpnActive)) blockers.Add("ProtectionUncertain");

        var req = new ActionRequest
        {
            Kind = ActionKind.A5_BackupHandoff,
            IncidentId = effective.Id,
            EpochId = _epoch.EpochId,
            TargetPathToken = backup.PathToken,
            PriorPathToken = _epoch.PathToken,
            Now = now,
            PolicyRevision = _policy.Revision,
            DomainPreconditionsMet = blockers.Count == 0,
            DomainBlockers = blockers,
            Trigger = "FailedReturnCompensation",
            Reason = "Return failed; one preauthorized compensating transition back to the qualified backup.",
            IsCompensation = true,
            Backup = backup,
        };

        // Compensation counts against the primary path incident's budget; temporarily pass the incident id of the effective incident for lookup.
        var decision = RecoveryPolicy.Decide(req, _policy, _safety, _safety.Ledger, _bootId);
        if (!decision.Allowed)
        {
            RecordBlocked(ActionKind.A5_BackupHandoff, decision, now, effects);
            EnterStranded(now, $"Return failed and compensation was blocked ({decision.ReasonCode}); local steps are shown.", effects);
            return;
        }
        DispatchA5(req, backup, decision, now, effects, isCompensation: true);
    }

    private void EnterStranded(SampleTime now, string explanation, List<Effect> effects)
    {
        var prev = _role;
        _role = PathRole.Stranded;
        _findings = [Finding.Informational_(FindingCode.BackupUnverified, "Control left with the user", explanation)];
        effects.Add(new StrandedEffect(now, explanation));
        effects.Add(new RoleChangedEffect(now, prev, _role, "Stranded"));
    }

    private void RecordBlocked(ActionKind kind, ActionDecision decision, SampleTime now, List<Effect> effects)
    {
        var signature = $"{kind}:{decision.ReasonCode}";
        if (_lastBlockedSignature == signature) return;
        _lastBlockedSignature = signature;
        effects.Add(new ActionBlockedEffect(now, kind, decision.ReasonCode, decision.Explanation));
    }

    private void NotifyUnresolvedIfDue(SampleTime now, List<Effect> effects)
    {
        if (_state is not (UsabilityState.Offline or UsabilityState.Degraded or UsabilityState.SignInNeeded)) return;
        var inc = ActiveEffectiveIncident ?? ActivePathIncident;
        if (inc is null) return;
        if (now.MonotonicMs - inc.ConfirmedAt.MonotonicMs < FiftyMinutesMs) return;
        if (!_notifiedUnresolved.Add(inc.Id)) return;
        effects.Add(new NotificationEffect(now, NotificationKind.Unresolved15Minutes, $"unresolved:{inc.Id}", "Problem still unresolved",
            "The issue has been unresolved for 15 minutes. Review evidence and available next steps.", inc.Id));
    }

    private void EmitConfirmedNotification(FindingCode code, SampleTime at, List<Effect> effects)
    {
        var inc = ActiveEffectiveIncident ?? ActivePathIncident;
        var key = $"{inc?.Id ?? _epoch.EpochId}:{code}";
        if (!_notifiedConfirmed.Add(key)) return;
        effects.Add(new NotificationEffect(at, NotificationKind.ConfirmedProblem, key, FindingCatalog.Title(code), DescribeFindings(_findings), inc?.Id));
    }

    // ---------------------------------------------------------------- gap / generation reset
    private void EnterGap(SampleTime at, GapReason reason, string detail, List<Effect> effects)
    {
        if (_state == UsabilityState.Gap) return;
        if (_returnNoticeActive) CancelReturnNotice(at, "Gap", effects);
        var prev = _state;

        // Observed segments close; resolution is unknown.
        for (var i = 0; i < _incidents.Count; i++)
        {
            var inc = _incidents[i];
            if (inc.State is IncidentState.Open or IncidentState.Recovering)
            {
                var updated = inc with
                {
                    State = IncidentState.ClosedUnresolved,
                    ClosedAt = at,
                    CloseReason = $"Gap:{reason}",
                };
                _incidents[i] = updated;
                effects.Add(new IncidentEffect(at, updated, "ClosedUnresolved"));
            }
        }

        _state = UsabilityState.Gap;
        _findings = [];
        _missingEvidence = ["Monitoring gap; observations resume after assessment."];
        _suspectStarted = null;
        _confirmationVotes.Clear();
        _confirmationVotesTimes.Clear();
        _consecutiveFRounds = 0;
        _recoverySuccesses.Clear();
        _scopedStreak = 0;
        _lastScopedIssue = ScopedIssueKind.None;
        _portalStreak = 0;
        _relapseFallback = null;
        _recoveringSince = null;
        _recoveryFirstGoodAt = null;
        _linkDownSince = null;
        _downSnapshots.Clear();
        _singleServiceFindingActive = false;
        _lastBlockedSignature = null;

        effects.Add(new StateTransitionEffect(at, prev, UsabilityState.Gap, reason.ToString(), detail));
        effects.Add(new CoverageGapEffect(at, reason, at, detail));
    }

    private void ResetForGenerationChange(EpochInfo epoch, SampleTime at, List<Effect> effects, string reason, IReadOnlyList<string> details, bool emitTransitionForSameAssessing = false, bool skipRoleReset = false)
    {
        var prev = _state;
        var wasBackupRole = _role is PathRole.BackupPending or PathRole.OnBackup or PathRole.ReturnNoticePending;
        _epoch = epoch;
        if (_role == PathRole.OnPrimary) _primaryPathToken = epoch.PathToken;

        _assessingStarted = at;
        _epochValidRoundSeen = false;
        _suspectStarted = null;
        _confirmationVotes.Clear();
        _confirmationVotesTimes.Clear();
        _consecutiveFRounds = 0;
        _lastCleanAt = null;
        _lastScopedIssue = ScopedIssueKind.None;
        _scopedStreak = 0;
        _portalStreak = 0;
        _recoverySuccesses.Clear();
        _recoveringSince = null;
        _recoveryFirstGoodAt = null;
        _partialScopedStreak = 0;
        _relapseFallback = null;
        _linkDownSince = null;
        _downSnapshots.Clear();
        _authFailureSnapshots = 0;
        _dhcpIssueSnapshots = 0;
        _ipConfigIssueSnapshots = 0;
        _adapterErrorSnapshots = 0;
        _vpnIssueSnapshots = 0;
        _routeConflictSnapshots = 0;
        _singleServiceFindingActive = false;
        _familyLimitationFinding = null;
        _findings = [];
        _missingEvidence = [];
        _offlineDetectedAt = null;
        _offlineFromLinkLoss = false;
        _linkLossInvoluntary = false;
        _offlineFindingCode = null;
        _confirmationVotes = [];
        _lastBlockedSignature = null;
        _backupActivationNotified = false;
        if (wasBackupRole && !skipRoleReset)
        {
            // A snapshot describing a path change while on backup keeps the backup role, but evidence restarts.
        }

        // Preserve incidents; record the epoch boundary on open ones.
        for (var i = 0; i < _incidents.Count; i++)
        {
            var inc = _incidents[i];
            if (inc.State is not (IncidentState.Open or IncidentState.Recovering)) continue;
            if (inc.EpochBoundaries.Any(b => b.MonotonicMs == at.MonotonicMs)) continue;
            _incidents[i] = inc with { EpochBoundaries = [.. inc.EpochBoundaries, at] };
        }

        _state = UsabilityState.Assessing;
        if (prev != UsabilityState.Assessing || emitTransitionForSameAssessing)
        {
            effects.Add(new StateTransitionEffect(at, prev, UsabilityState.Assessing, reason,
                $"New path epoch {epoch.EpochId} ({string.Join(", ", details)}); streaks cleared, incidents and action budget preserved."));
        }
    }

    // ---------------------------------------------------------------- incident helpers
    private string NextIncidentId()
    {
        _incidentCounter++;
        return $"inc-{_incidentCounter}";
    }

    private void ReplaceIncident(Incident updated)
    {
        for (var i = 0; i < _incidents.Count; i++)
        {
            if (_incidents[i].Id == updated.Id) { _incidents[i] = updated; return; }
        }
        _incidents.Add(updated);
    }

    private Incident UpsertPathIncident(FindingCode code, SampleTime firstBad, SampleTime confirmed, List<Finding> findings, List<Effect> effects, string change)
    {
        var existing = ActivePathIncident;
        if (existing is not null)
        {
            var updated = existing with
            {
                Finding = code,
                Evidence = AppendEvidence(existing.Evidence, DescribeFindings(findings)),
            };
            if (!ReferenceEquals(updated, existing) && updated != existing)
            {
                ReplaceIncident(updated);
                effects.Add(new IncidentEffect(confirmed, updated, "Updated"));
            }
            return updated;
        }
        var incident = new Incident
        {
            Id = NextIncidentId(),
            Scope = IncidentScope.Path,
            State = IncidentState.Open,
            PathToken = _epoch.PathToken,
            EpochId = _epoch.EpochId,
            Finding = code,
            FirstBadAt = firstBad,
            ConfirmedAt = confirmed,
            Evidence = [DescribeFindings(findings)],
            BackupPathToken = _role is PathRole.BackupPending or PathRole.OnBackup or PathRole.ReturnNoticePending ? _backupPathToken : null,
        };
        _incidents.Add(incident);
        effects.Add(new IncidentEffect(confirmed, incident, change == "Degraded" || change == "SignInNeeded" ? "Opened" : "Opened"));
        return incident;
    }

    private Incident UpsertEffectiveIncident(FindingCode code, SampleTime firstBad, SampleTime confirmed, List<Finding> findings, List<Effect> effects)
    {
        var existing = _incidents.LastOrDefault(i => i.Scope == IncidentScope.Effective && i.State is IncidentState.Open or IncidentState.Recovering);
        if (existing is not null)
        {
            var updated = existing with
            {
                Finding = code,
                Evidence = AppendEvidence(existing.Evidence, DescribeFindings(findings)),
            };
            if (updated != existing)
            {
                ReplaceIncident(updated);
                effects.Add(new IncidentEffect(confirmed, updated, "Updated"));
            }
            return updated;
        }
        var incident = new Incident
        {
            Id = NextIncidentId(),
            Scope = IncidentScope.Effective,
            State = IncidentState.Open,
            PathToken = _epoch.PathToken,
            EpochId = _epoch.EpochId,
            Finding = code,
            FirstBadAt = firstBad,
            ConfirmedAt = confirmed,
            Evidence = [DescribeFindings(findings)],
            BackupPathToken = _backupPathToken,
        };
        _incidents.Add(incident);
        effects.Add(new IncidentEffect(confirmed, incident, "Opened"));
        return incident;
    }

    private static IReadOnlyList<string> AppendEvidence(IReadOnlyList<string> existing, string note)
    {
        if (existing.Contains(note, StringComparer.Ordinal)) return existing;
        var list = existing.ToList();
        list.Add(note);
        if (list.Count > 20) list.RemoveRange(0, list.Count - 20);
        return list;
    }

    private static string DescribeFindings(IReadOnlyList<Finding> findings)
    {
        var primary = findings.FirstOrDefault(f => !f.Informational) ?? findings.FirstOrDefault();
        return primary is null ? "No finding" : $"{primary.Code} ({primary.Confidence}): {primary.Explanation}";
    }

    private static List<Finding> MergeFindings(List<Finding> existing, List<Finding> incoming)
    {
        var result = new List<Finding>(existing);
        foreach (var finding in incoming)
        {
            if (result.All(f => f.Code != finding.Code || f.Confidence != finding.Confidence))
                result.Add(finding);
        }
        return result;
    }

    private string DescribeState() => $"{_state} on {_epoch.PathToken}";

    private string BuildNoValidTestsExplanation()
    {
        if (_policy.PassiveOnly)
            return "Passive observation only: no active probes are authorized, so usability cannot be verified.";
        return "No decisive test result arrived within 15 seconds of assessing this connection.";
    }

    private List<string> BuildMissingEvidence()
    {
        var list = new List<string>();
        if (_policy.PassiveOnly) list.Add("Probe consent or approved endpoints are missing (passive-only mode).");
        if (_coverage.LimitedCoverage) list.Add("Fewer than two independent voting groups are configured; broad-failure voting is disabled.");
        if (_snapshot is { ProxyPresent: true }) list.Add("A proxy is configured; direct transport evidence is limited.");
        if (_snapshot is { ProtectionUncertain: true }) list.Add("VPN protection state is uncertain; recovery votes are inhibited.");
        if (_snapshot is { VpnExpected: true, VpnActive: false }) list.Add("Required VPN tunnel is not active.");
        if (list.Count == 0) list.Add("Fresh web, transport and DNS checks are needed.");
        return list;
    }
}
