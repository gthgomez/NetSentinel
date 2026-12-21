namespace NetSentinel.Core;

/// <summary>Durable intent written before any operation is attempted or dispatched.</summary>
public sealed record ActionIntent
{
    public required string ActionId { get; init; }
    public required ActionKind Kind { get; init; }
    public required string IncidentId { get; init; }
    public required string EpochId { get; init; }
    public int PolicyRevision { get; init; }
    public required SampleTime CreatedAt { get; init; }
    public required DateTimeOffset ExpiresUtc { get; init; }
    public string Trigger { get; init; } = "";
    public string Reason { get; init; } = "";
    public string? PriorPathToken { get; init; }
    public string? TargetPathToken { get; init; }
    public ConsentType Consent { get; init; } = ConsentType.Automatic;
    public bool IsCompensation { get; init; }
    public int DeadlineSeconds { get; init; } = 60;
}

/// <summary>History row; also the source of truth for budgets, cooldowns and suspension.</summary>
public sealed record DispatchedAction
{
    public required string ActionId { get; init; }
    public required ActionKind Kind { get; init; }
    public string? IncidentId { get; init; }
    public string? EpochId { get; init; }
    public int PolicyRevision { get; init; }
    public required LedgerStamp Created { get; init; }
    public DateTimeOffset ExpiresUtc { get; init; }
    public string Trigger { get; init; } = "";
    public string Reason { get; init; } = "";
    public string? PriorPathToken { get; init; }
    public string? TargetPathToken { get; init; }
    public ConsentType Consent { get; init; }
    public bool IsCompensation { get; init; }
    public ActionOutcomeKind Outcome { get; init; } = ActionOutcomeKind.Dispatched;
    public LedgerStamp? OutcomeStamp { get; init; }
    public string? OutcomeDetail { get; init; }
}

public sealed record ActionLedger
{
    public static ActionLedger Empty { get; } = new();
    public IReadOnlyList<DispatchedAction> History { get; init; } = [];
    public bool ChangesSuspended { get; init; }
    public string? SuspensionReason { get; init; }
    /// <summary>Action awaiting reconcile after an unclean shutdown; never re-dispatched blindly.</summary>
    public string? UnresolvedActionId { get; init; }

    public int CountForIncident(string? incidentId, ActionKind kind, bool compensationOnly = false, bool excludeCompensation = false)
    {
        if (incidentId is null) return 0;
        return History.Count(a => a.IncidentId == incidentId && a.Kind == kind &&
                                  (!compensationOnly || a.IsCompensation) && (!excludeCompensation || !a.IsCompensation));
    }

    public int CountWithin(ActionKind kind, long windowMs, SampleTime now, string bootId, bool excludeCompensation = false, bool compensationOnly = false)
    {
        return History.Count(a => a.Kind == kind && (!excludeCompensation || !a.IsCompensation) && (!compensationOnly || a.IsCompensation) &&
                                  a.Created.IsWithin(windowMs, now, bootId));
    }

    public int FailedMutationsWithin(long windowMs, SampleTime now, string bootId)
    {
        return History.Count(a => a.Outcome is ActionOutcomeKind.Failed or ActionOutcomeKind.TimedOut &&
                                  (a.OutcomeStamp ?? a.Created).IsWithin(windowMs, now, bootId));
    }

    public DispatchedAction? LastOfKind(ActionKind kind) => History.LastOrDefault(a => a.Kind == kind);
    public DispatchedAction? Find(string actionId) => History.FirstOrDefault(a => a.ActionId == actionId);

    public ActionLedger Add(DispatchedAction action, int maxHistory = 200)
    {
        var list = History.ToList();
        list.Add(action);
        if (list.Count > maxHistory) list.RemoveRange(0, list.Count - maxHistory);
        return this with { History = list };
    }

    public ActionLedger WithOutcome(string actionId, ActionOutcomeKind outcome, SampleTime at, string? detail = null, string? bootId = null)
    {
        var list = History.Select(a => a.ActionId == actionId
            ? a with { Outcome = outcome, OutcomeStamp = new LedgerStamp(bootId ?? "boot", at.MonotonicMs, at.Utc), OutcomeDetail = detail }
            : a).ToList();
        return this with { History = list, UnresolvedActionId = UnresolvedActionId == actionId ? null : UnresolvedActionId };
    }
}

public sealed record ActionRequest
{
    public required ActionKind Kind { get; init; }
    public string? IncidentId { get; init; }
    public required string EpochId { get; init; }
    public string? TargetPathToken { get; init; }
    public string? PriorPathToken { get; init; }
    public required SampleTime Now { get; init; }
    public int PolicyRevision { get; init; }
    /// <summary>Specific evidence/cost/identity preconditions verified by the caller.</summary>
    public bool DomainPreconditionsMet { get; init; } = true;
    public IReadOnlyList<string> DomainBlockers { get; init; } = [];
    /// <summary>Owner's explicit per-action override while a work hold is active.</summary>
    public bool ExplicitOverrideHold { get; init; }
    /// <summary>Required acknowledgment for an automatic return during a work hold.</summary>
    public bool ExplicitReturnAcknowledgement { get; init; }
    public string Trigger { get; init; } = "";
    public string Reason { get; init; } = "";
    public bool IsCompensation { get; init; }
    public EnrolledBackup? Backup { get; init; }
}

public sealed record ActionDecision
{
    public required ActionKind Kind { get; init; }
    public required bool Allowed { get; init; }
    public required ConsentType Consent { get; init; }
    public required string ReasonCode { get; init; }
    public required string Explanation { get; init; }
    public IReadOnlyList<string> Blockers { get; init; } = [];
}

/// <summary>
/// Pure policy gate for app-initiated network changes (A1, A5, A6). Guided/manual operations are
/// never dispatched by this class; they surface as suggestions only.
/// </summary>
public static class RecoveryPolicy
{
    private const long HourMs = 60 * 60 * 1000;
    private const long ThirtyMinutesMs = 30 * 60 * 1000;

    public static ActionDecision Decide(
        ActionRequest request, PolicyDocument policy, SafetyState safety, ActionLedger ledger,
        string bootId)
    {
        var now = request.Now;
        var blockers = new List<string>();

        // Guided-only operations are never executed automatically by NetSentinel.
        if (request.Kind is ActionKind.A2_RefreshProbes or ActionKind.A3_RenewDhcp or ActionKind.A4_AdapterRepair
            or ActionKind.A7_HardwareIspAssistance or ActionKind.A8_PrepareTether)
        {
            return new ActionDecision
            {
                Kind = request.Kind,
                Allowed = false,
                Consent = request.Kind == ActionKind.A2_RefreshProbes ? ConsentType.Automatic : ConsentType.ManualGuidance,
                ReasonCode = "ManualGuidanceOnly",
                Explanation = "This step is user-operated through Windows or vendor controls; NetSentinel only explains it.",
            };
        }

        // 1. Pause, work hold, suspension.
        if (safety.PauseActions is not null && safety.PauseActions.IsActive(now, bootId))
        {
            blockers.Add("Paused");
        }

        var holdActive = safety.Hold is not null && IsHoldActive(safety.Hold, now, bootId);
        if (holdActive)
        {
            var overrideOk = request.Kind == ActionKind.A6_Restore
                ? safety.Hold!.AcknowledgedReturn && request.ExplicitReturnAcknowledgement
                : request.ExplicitOverrideHold;
            if (!overrideOk) blockers.Add("WorkHold");
        }

        if (ledger.ChangesSuspended)
            blockers.Add("ChangesSuspendedUntilReview");

        if (ledger.UnresolvedActionId is not null)
            blockers.Add("UnreconciledAction");

        // 2. Mode gates.
        switch (request.Kind)
        {
            case ActionKind.A1_Reconnect:
                if (policy.Mode < SentinelMode.Automatic) blockers.Add("ModeDoesNotAllowAutomaticReconnect");
                if (!policy.AutoReconnectOptIn) blockers.Add("ReconnectNotOptedIn");
                break;
            case ActionKind.A5_BackupHandoff:
            case ActionKind.A6_Restore:
                if (policy.Mode != SentinelMode.Resilient) blockers.Add("ModeNotResilient");
                var backup = request.Backup;
                if (backup is null)
                {
                    blockers.Add("NoEnrolledBackup");
                }
                else
                {
                    if (!backup.Qualified) blockers.Add("BackupNotQualified");
                    if (request.IsCompensation)
                    {
                        if (!backup.PreauthorizedCompensation) blockers.Add("CompensationNotPreauthorized");
                    }
                    else if (!backup.PreauthorizedAutomatic)
                    {
                        blockers.Add("BackupNotPreauthorized");
                    }
                }
                break;
        }

        // 3. Authority-specific preconditions computed by the engine.
        if (!request.DomainPreconditionsMet)
            blockers.AddRange(request.DomainBlockers.Count > 0 ? request.DomainBlockers : ["PreconditionsNotMet"]);

        // 4. Budgets and cooldowns.
        if (ledger.FailedMutationsWithin(ThirtyMinutesMs, now, bootId) >= 2)
            blockers.Add("TwoFailedMutationsIn30Minutes");

        switch (request.Kind)
        {
            case ActionKind.A1_Reconnect:
                if (ledger.CountForIncident(request.IncidentId, ActionKind.A1_Reconnect) > 0)
                    blockers.Add("ReconnectAlreadyUsedForIncident");
                if (ledger.LastOfKind(ActionKind.A1_Reconnect) is { } lastA1 &&
                    lastA1.Created.IsWithin(policy.ReconnectCooldownMinutes * 60_000L, now, bootId))
                    blockers.Add("ReconnectCooldown");
                break;

            case ActionKind.A5_BackupHandoff when request.IsCompensation:
                if (ledger.CountForIncident(request.IncidentId, ActionKind.A5_BackupHandoff, compensationOnly: true) > 0)
                    blockers.Add("CompensationAlreadyUsedForIncident");
                if (ledger.LastOfKind(ActionKind.A5_BackupHandoff) is { } lastComp &&
                    lastComp.Created.IsWithin(policy.HandoffCooldownMinutes * 60_000L, now, bootId))
                    blockers.Add("HandoffCooldown");
                break;

            case ActionKind.A5_BackupHandoff:
                if (ledger.CountForIncident(request.IncidentId, ActionKind.A5_BackupHandoff, excludeCompensation: true) > 0)
                    blockers.Add("HandoffAlreadyUsedForIncident");
                if (ledger.CountWithin(ActionKind.A5_BackupHandoff, HourMs, now, bootId, excludeCompensation: true) >= 2)
                    blockers.Add("HourlyHandoffLimit");
                if (ledger.LastOfKind(ActionKind.A5_BackupHandoff) is { } lastA5 &&
                    lastA5.Created.IsWithin(policy.HandoffCooldownMinutes * 60_000L, now, bootId))
                    blockers.Add("HandoffCooldown");
                break;

            case ActionKind.A6_Restore:
                if (ledger.CountForIncident(request.IncidentId, ActionKind.A6_Restore) > 0)
                    blockers.Add("ReturnAlreadyUsedForIncident");
                if (ledger.LastOfKind(ActionKind.A6_Restore) is { } lastA6 &&
                    lastA6.Created.IsWithin(policy.HandoffCooldownMinutes * 60_000L, now, bootId))
                    blockers.Add("ReturnCooldown");
                break;
        }

        if (blockers.Count > 0)
        {
            return new ActionDecision
            {
                Kind = request.Kind,
                Allowed = false,
                Consent = ConsentType.None,
                ReasonCode = blockers[0],
                Explanation = Explain(blockers[0]),
                Blockers = blockers.Distinct(StringComparer.Ordinal).ToList(),
            };
        }

        var consent = request.Kind switch
        {
            ActionKind.A1_Reconnect => ConsentType.Automatic,
            ActionKind.A5_BackupHandoff or ActionKind.A6_Restore => ConsentType.Automatic,
            _ => ConsentType.None,
        };
        return new ActionDecision
        {
            Kind = request.Kind,
            Allowed = true,
            Consent = consent,
            ReasonCode = "Allowed",
            Explanation = request.Reason.Length > 0 ? request.Reason : "Policy and evidence gates satisfied.",
        };
    }

    public static bool IsHoldActive(WorkHold hold, SampleTime now, string bootId)
    {
        if (string.Equals(hold.Expires.BootId, bootId, StringComparison.Ordinal))
        {
            // A monotonic clock behind the hold start is ambiguous; fail closed.
            if (now.MonotonicMs < hold.Started.MonotonicMs) return true;
            return now.MonotonicMs < hold.Expires.MonotonicMs;
        }
        // Different boot: monotonic values are incomparable; wall clock behind start fails closed.
        if (now.Utc < hold.Started.Utc) return true;
        return now.Utc < hold.Expires.Utc;
    }

    private static string Explain(string code) => code switch
    {
        "Paused" => "Actions are paused. Resume actions to allow changes.",
        "WorkHold" => "Work protection is active; app-initiated changes wait until the hold expires or the owner overrides for this action.",
        "ChangesSuspendedUntilReview" => "Two recent changes failed; review is required before more changes.",
        "UnreconciledAction" => "A previous action outcome is unresolved after restart; observe only until reconciled.",
        "ModeDoesNotAllowAutomaticReconnect" => "Automatic reconnect requires Automatic or Resilient mode.",
        "ReconnectNotOptedIn" => "Automatic reconnect is not opted in.",
        "ModeNotResilient" => "Backup transitions require Resilient mode.",
        "NoEnrolledBackup" => "No backup is enrolled for this path.",
        "BackupNotQualified" => "This backup topology has not passed qualification.",
        "BackupNotPreauthorized" => "Automatic use of this backup is not preauthorized.",
        "CompensationNotPreauthorized" => "Compensating return to backup is not preauthorized.",
        "TwoFailedMutationsIn30Minutes" => "Two mutations failed in the last 30 minutes; changes are suspended until review.",
        "ReconnectAlreadyUsedForIncident" => "The one reconnect for this incident was already used.",
        "ReconnectCooldown" => "Reconnect cooldown is still active.",
        "HandoffAlreadyUsedForIncident" => "The one outbound handoff for this incident was already used.",
        "CompensationAlreadyUsedForIncident" => "The one compensating transition for this incident was already used.",
        "HourlyHandoffLimit" => "At most two outbound handoffs per rolling hour are allowed.",
        "HandoffCooldown" => "Backup transition cooldown is still active.",
        "ReturnAlreadyUsedForIncident" => "The one automatic return for this incident was already used.",
        "ReturnCooldown" => "Return cooldown is still active.",
        _ => $"Blocked by policy ({code}).",
    };
}

/// <summary>Result of one typed executor call. API acceptance is never treated as connectivity success.</summary>
public sealed record ActionExecutionResult(bool Accepted, string DetailCode);

/// <summary>
/// Typed executor boundary for app-initiated network operations. Implementations must only
/// support actions they can execute through documented mechanisms; verification of effective
/// access always happens through fresh probe rounds, never through API return values.
/// </summary>
public interface IActionExecutor
{
    bool Supports(ActionKind kind);
    Task<ActionExecutionResult> ExecuteAsync(ActionIntent intent, CancellationToken ct);
}

/// <summary>Runtime safety state persisted alongside the policy revision.</summary>
public sealed record SafetyState
{
    public WorkHold? Hold { get; init; }
    public TimedPause? PauseActions { get; init; }
    public TimedPause? PauseMonitoring { get; init; }
    public ActionLedger Ledger { get; init; } = ActionLedger.Empty;

    public static SafetyState Empty { get; } = new();
}
