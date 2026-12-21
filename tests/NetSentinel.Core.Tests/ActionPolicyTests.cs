using NetSentinel.Core;
using Xunit;

namespace NetSentinel.Core.Tests;

public class ActionPolicyTests
{
    private const string Boot = "boot-1";

    private static ActionRequest Request(ActionKind kind, double atSeconds, string incidentId = "inc-1", bool domainOk = true,
        bool overrideHold = false, bool returnAck = false, bool compensation = false, EnrolledBackup? backup = null,
        PolicyDocument? policy = null)
    {
        var p = policy ?? SyntheticPolicies.ResilientUnmetered();
        return new ActionRequest
        {
            Kind = kind,
            IncidentId = incidentId,
            EpochId = "e1",
            TargetPathToken = kind == ActionKind.A1_Reconnect ? "home" : "phone",
            PriorPathToken = "home",
            Now = Kit.T(atSeconds),
            PolicyRevision = p.Revision,
            DomainPreconditionsMet = domainOk,
            DomainBlockers = domainOk ? [] : ["DomainBlocker"],
            ExplicitOverrideHold = overrideHold,
            ExplicitReturnAcknowledgement = returnAck,
            IsCompensation = compensation,
            Backup = backup ?? p.EnrolledBackups.FirstOrDefault(),
        };
    }

    private static DispatchedAction Action(string id, ActionKind kind, string incidentId, double atSeconds, ActionOutcomeKind outcome = ActionOutcomeKind.Dispatched, bool compensation = false, string bootId = Boot)
    {
        return new DispatchedAction
        {
            ActionId = id,
            Kind = kind,
            IncidentId = incidentId,
            EpochId = "e1",
            PolicyRevision = 1,
            Created = new LedgerStamp(bootId, (long)(atSeconds * 1000), Kit.T(atSeconds).Utc),
            ExpiresUtc = Kit.T(atSeconds + 60).Utc,
            Outcome = outcome,
            OutcomeStamp = outcome is ActionOutcomeKind.Failed or ActionOutcomeKind.TimedOut ? new LedgerStamp(bootId, (long)(atSeconds * 1000), Kit.T(atSeconds).Utc) : null,
            IsCompensation = compensation,
        };
    }

    [Theory]
    [InlineData(SentinelMode.Observe, true, "ModeDoesNotAllowAutomaticReconnect")]
    [InlineData(SentinelMode.Assist, true, "ModeDoesNotAllowAutomaticReconnect")]
    [InlineData(SentinelMode.Automatic, false, "ReconnectNotOptedIn")]
    public void A1_RequiresAutomaticOrResilientModeAndOptIn(SentinelMode mode, bool optIn, string expectedReason)
    {
        var policy = SyntheticPolicies.ResilientUnmetered() with { Mode = mode, AutoReconnectOptIn = optIn };
        var decision = RecoveryPolicy.Decide(Request(ActionKind.A1_Reconnect, 10, policy: policy), policy, SafetyState.Empty, ActionLedger.Empty, Boot);
        Assert.False(decision.Allowed);
        Assert.Equal(expectedReason, decision.ReasonCode);
    }

    [Fact]
    public void A1_AllowedInAutomaticMode_OncePerIncident_WithFifteenMinuteCooldown()
    {
        var policy = SyntheticPolicies.Automatic();
        var first = RecoveryPolicy.Decide(Request(ActionKind.A1_Reconnect, 10, policy: policy), policy, SafetyState.Empty, ActionLedger.Empty, Boot);
        Assert.True(first.Allowed);
        Assert.Equal(ConsentType.Automatic, first.Consent);

        var ledger = new ActionLedger().Add(Action("act-1", ActionKind.A1_Reconnect, "inc-1", 10));
        var twice = RecoveryPolicy.Decide(Request(ActionKind.A1_Reconnect, 20, policy: policy), policy, SafetyState.Empty, ledger, Boot);
        Assert.False(twice.Allowed);
        Assert.Contains("ReconnectAlreadyUsedForIncident", twice.Blockers);

        var newIncidentTooSoon = RecoveryPolicy.Decide(Request(ActionKind.A1_Reconnect, 10 + 14 * 60, "inc-2", policy: policy), policy, SafetyState.Empty, ledger, Boot);
        Assert.False(newIncidentTooSoon.Allowed);
        Assert.Contains("ReconnectCooldown", newIncidentTooSoon.Blockers);

        var afterCooldown = RecoveryPolicy.Decide(Request(ActionKind.A1_Reconnect, 10 + 15 * 60, "inc-2", policy: policy), policy, SafetyState.Empty, ledger, Boot);
        Assert.True(afterCooldown.Allowed);
    }

    [Fact]
    public void A1_RebootMakesCooldownConservative_UncertainHistoryExtendsHold()
    {
        var policy = SyntheticPolicies.Automatic();
        // Action happened at UTC 12:00:10 in the previous boot.
        var created = new LedgerStamp("boot-1", 10_000, Kit.T(10).Utc);
        var ledger = new ActionLedger().Add(new DispatchedAction
        {
            ActionId = "act-1",
            Kind = ActionKind.A1_Reconnect,
            IncidentId = "inc-0",
            Created = created,
            Outcome = ActionOutcomeKind.Succeeded,
            PolicyRevision = 1,
        });

        // 10 minutes after restart (wall clock) with 5 minute reboot margin: 10 < 15 + 5 => still blocked.
        var tooSoon = RecoveryPolicy.Decide(Request(ActionKind.A1_Reconnect, 10 + 600, "inc-2", policy: policy), policy, SafetyState.Empty, ledger, "boot-2");
        Assert.False(tooSoon.Allowed);
        Assert.Contains("ReconnectCooldown", tooSoon.Blockers);

        // 21 minutes after: outside inflated window.
        var later = RecoveryPolicy.Decide(Request(ActionKind.A1_Reconnect, 10 + 21 * 60, "inc-2", policy: policy), policy, SafetyState.Empty, ledger, "boot-2");
        Assert.True(later.Allowed);
    }

    [Fact]
    public void A5_RequiresResilientModeQualifiedPreauthorizedUnmeteredBackup()
    {
        var assist = SyntheticPolicies.Assist();
        var blockedMode = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 34, policy: assist), assist, SafetyState.Empty, ActionLedger.Empty, Boot);
        Assert.False(blockedMode.Allowed);
        Assert.Contains("ModeNotResilient", blockedMode.Blockers);

        var policy = SyntheticPolicies.ResilientUnmetered();
        var backup = policy.EnrolledBackups[0];
        var unqualified = backup with { Qualified = false };
        var notQualified = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 34, backup: unqualified, policy: policy), policy, SafetyState.Empty, ActionLedger.Empty, Boot);
        Assert.False(notQualified.Allowed);
        Assert.Contains("BackupNotQualified", notQualified.Blockers);

        var notPreauth = backup with { PreauthorizedAutomatic = false };
        var noPreauth = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 34, backup: notPreauth, policy: policy), policy, SafetyState.Empty, ActionLedger.Empty, Boot);
        Assert.False(noPreauth.Allowed);
        Assert.Contains("BackupNotPreauthorized", noPreauth.Blockers);

        var allowed = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 34, policy: policy), policy, SafetyState.Empty, ActionLedger.Empty, Boot);
        Assert.True(allowed.Allowed);
        Assert.Equal(ConsentType.Automatic, allowed.Consent);
    }

    [Fact]
    public void A5_MeteredOrUnconfirmedCost_IsRejectedByDomainPreconditions()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        var req = Request(ActionKind.A5_BackupHandoff, 34, policy: policy) with
        {
            DomainPreconditionsMet = false,
            DomainBlockers = ["MeteredRequiresExplicitConfirmation"],
        };
        var decision = RecoveryPolicy.Decide(req, policy, SafetyState.Empty, ActionLedger.Empty, Boot);
        Assert.False(decision.Allowed);
        Assert.Contains("MeteredRequiresExplicitConfirmation", decision.Blockers);
    }

    [Fact]
    public void A5_Budget_OnePerIncident_TwoPerRollingHour_CompensationSeparateAndPreauthorized()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        var backup = policy.EnrolledBackups[0];
        var ledger = new ActionLedger()
            .Add(Action("act-1", ActionKind.A5_BackupHandoff, "inc-1", 100))
            .Add(Action("act-2", ActionKind.A5_BackupHandoff, "inc-2", 400));

        // Same incident again: blocked by per-incident limit.
        var sameIncident = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 500, "inc-1", policy: policy), policy, SafetyState.Empty, ledger, Boot);
        Assert.False(sameIncident.Allowed);
        Assert.Contains("HandoffAlreadyUsedForIncident", sameIncident.Blockers);

        // Third incident inside rolling hour (dispatches at 100 and 400 are within 3600 s): hourly cap.
        var third = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 700, "inc-3", policy: policy), policy, SafetyState.Empty, ledger, Boot);
        Assert.False(third.Allowed);
        Assert.Contains("HourlyHandoffLimit", third.Blockers);

        // After the first leaves the rolling hour, one is allowed again (but cooldown from 400 is 30 min).
        var after = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 3701, "inc-3", policy: policy), policy, SafetyState.Empty, ledger, Boot);
        Assert.True(after.Allowed);

        // Compensation has its own per-incident budget and needs preauthorization.
        var compLedger = new ActionLedger().Add(Action("act-1", ActionKind.A5_BackupHandoff, "inc-9", 100, compensation: true));
        var comp = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 200, "inc-9", compensation: true, policy: policy), policy, SafetyState.Empty, compLedger, Boot);
        Assert.False(comp.Allowed);
        Assert.Contains("CompensationAlreadyUsedForIncident", comp.Blockers);

        var noCompPreauth = backup with { PreauthorizedCompensation = false };
        var blockedComp = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 200, "inc-10", compensation: true, backup: noCompPreauth, policy: policy), policy, SafetyState.Empty, ActionLedger.Empty, Boot);
        Assert.False(blockedComp.Allowed);
        Assert.Contains("CompensationNotPreauthorized", blockedComp.Blockers);
    }

    [Fact]
    public void A6_OncePerIncident_CooldownAndHoldRequiresAcknowledgedReturn()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        var ledger = new ActionLedger().Add(Action("act-1", ActionKind.A6_Restore, "inc-1", 510));

        var sameIncident = RecoveryPolicy.Decide(Request(ActionKind.A6_Restore, 900, "inc-1", policy: policy), policy, SafetyState.Empty, ledger, Boot);
        Assert.False(sameIncident.Allowed);
        Assert.Contains("ReturnAlreadyUsedForIncident", sameIncident.Blockers);

        var cooldown = RecoveryPolicy.Decide(Request(ActionKind.A6_Restore, 510 + 600, "inc-2", policy: policy), policy, SafetyState.Empty, ledger, Boot);
        Assert.False(cooldown.Allowed);
        Assert.Contains("ReturnCooldown", cooldown.Blockers);

        var hold = new WorkHold
        {
            Started = new LedgerStamp(Boot, 500_000, Kit.T(500).Utc),
            Expires = new LedgerStamp(Boot, 2_300_000, Kit.T(2300).Utc),
        };
        var safety = SafetyState.Empty with { Hold = hold };
        var blocked = RecoveryPolicy.Decide(Request(ActionKind.A6_Restore, 520, "inc-3", policy: policy), policy, safety, ActionLedger.Empty, Boot);
        Assert.False(blocked.Allowed);
        Assert.Contains("WorkHold", blocked.Blockers);

        var ackWithoutHoldAck = RecoveryPolicy.Decide(Request(ActionKind.A6_Restore, 520, "inc-3", returnAck: true, policy: policy), policy, safety, ActionLedger.Empty, Boot);
        Assert.False(ackWithoutHoldAck.Allowed);

        var ackSafety = safety with { Hold = hold with { AcknowledgedReturn = true } };
        var ackOk = RecoveryPolicy.Decide(Request(ActionKind.A6_Restore, 520, "inc-3", returnAck: true, policy: policy), policy, ackSafety, ActionLedger.Empty, Boot);
        Assert.True(ackOk.Allowed);
    }

    [Fact]
    public void WorkHold_BlocksAppInitiatedChanges_OverrideOnlyPerAction_ExpiryAndClockRule()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        var hold = new WorkHold
        {
            Started = new LedgerStamp(Boot, 100_000, Kit.T(100).Utc),
            Expires = new LedgerStamp(Boot, 100_000 + 30 * 60_000, Kit.T(100).Utc.AddMinutes(30)),
        };
        var safety = SafetyState.Empty with { Hold = hold };

        var blocked = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 200, policy: policy), policy, safety, ActionLedger.Empty, Boot);
        Assert.False(blocked.Allowed);
        Assert.Equal("WorkHold", blocked.ReasonCode);
        Assert.Contains("Work protection is active", blocked.Explanation, StringComparison.OrdinalIgnoreCase);

        var overridden = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 200, overrideHold: true, policy: policy), policy, safety, ActionLedger.Empty, Boot);
        Assert.True(overridden.Allowed);

        var afterExpiry = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 100 + 1800, policy: policy), policy, safety, ActionLedger.Empty, Boot);
        Assert.True(afterExpiry.Allowed);

        // Clock reset on same boot: monotonic behind start => fails closed (still active).
        Assert.True(RecoveryPolicy.IsHoldActive(hold, new SampleTime(50_000, Kit.T(50).Utc), Boot));
        // Different boot, wall clock behind start => fails closed.
        Assert.True(RecoveryPolicy.IsHoldActive(hold, new SampleTime(0, Kit.T(50).Utc), "boot-2"));
        // Different boot, wall clock before expiry => active.
        Assert.True(RecoveryPolicy.IsHoldActive(hold, new SampleTime(0, Kit.T(100).Utc.AddMinutes(10)), "boot-2"));
        // Different boot, wall clock after expiry => expired.
        Assert.False(RecoveryPolicy.IsHoldActive(hold, new SampleTime(0, Kit.T(100).Utc.AddMinutes(31)), "boot-2"));
    }

    [Fact]
    public void PauseActions_BlocksChanges_ExpiresWithMonotonicClock_ClockAmbiguityFailsClosed()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        var pause = TimedPause.For(Kit.T(100), 60_000, Boot);
        var safety = SafetyState.Empty with { PauseActions = pause };

        var active = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 130, policy: policy), policy, safety, ActionLedger.Empty, Boot);
        Assert.False(active.Allowed);
        Assert.Equal("Paused", active.ReasonCode);

        var expired = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 160.001, policy: policy), policy, safety, ActionLedger.Empty, Boot);
        Assert.True(expired.Allowed);

        // Same boot, monotonic clock went backwards: ambiguous, remains paused (fail closed).
        Assert.True(pause.IsActive(new SampleTime(50_000, Kit.T(50).Utc), Boot));
        // Different boot, wall clock before expiry: active.
        Assert.True(pause.IsActive(new SampleTime(0, Kit.T(120).Utc), "boot-2"));
        // Different boot, wall clock after expiry: expired.
        Assert.False(pause.IsActive(new SampleTime(0, Kit.T(200).Utc), "boot-2"));
        // Explicitly ambiguous pause never expires without user resume.
        Assert.True((pause with { Ambiguous = true }).IsActive(new SampleTime(0, Kit.T(10_000).Utc), "boot-2"));
        // Indefinite pause remains active.
        var indefinite = TimedPause.Indefinite(Kit.T(100), Boot);
        Assert.True(indefinite.IsActive(Kit.T(100_000), Boot));
    }

    [Fact]
    public void FailedMutations_TwoInThirtyMinutes_BlockAndSuspend()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        var ledger = new ActionLedger()
            .Add(Action("act-1", ActionKind.A1_Reconnect, "inc-0", 100, ActionOutcomeKind.Failed))
            .Add(Action("act-2", ActionKind.A5_BackupHandoff, "inc-0", 200, ActionOutcomeKind.TimedOut));
        var safety = SafetyState.Empty with { Ledger = ledger };

        var blocked = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 400, "inc-9", policy: policy), policy, safety, ledger, Boot);
        Assert.Contains("TwoFailedMutationsIn30Minutes", blocked.Blockers);

        var afterWindow = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 200 + 1801, "inc-9", policy: policy), policy, safety, ledger, Boot);
        Assert.True(afterWindow.Allowed);

        var suspended = safety with { Ledger = ledger with { ChangesSuspended = true } };
        var blockedBySuspension = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 200 + 1801, "inc-9", policy: policy), policy, suspended, suspended.Ledger, Boot);
        Assert.False(blockedBySuspension.Allowed);
        Assert.Contains("ChangesSuspendedUntilReview", blockedBySuspension.Blockers);
    }

    [Fact]
    public void Engine_ActionOutcomes_TwoFailuresInThirtyMinutes_SuspendChanges()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        var ledger = new ActionLedger()
            .Add(Action("act-1", ActionKind.A1_Reconnect, "inc-0", 10))
            .Add(Action("act-2", ActionKind.A5_BackupHandoff, "inc-0", 340));
        var engine = new SentinelEngine(policy, Boot, Kit.T(0), SafetyState.Empty with { Ledger = ledger });
        engine.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0)));

        engine.Post(new ActionOutcomeEvent(Kit.T(31), "act-1", ActionOutcomeKind.Failed, "test"));
        Assert.False(engine.Safety.Ledger.ChangesSuspended);
        engine.Post(new ActionOutcomeEvent(Kit.T(401), "act-2", ActionOutcomeKind.Failed, "test"));
        Assert.True(engine.Safety.Ledger.ChangesSuspended);
        Assert.Equal("TwoFailedMutationsIn30Minutes", engine.Safety.Ledger.SuspensionReason);

        var decision = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 2000, "inc-9", policy: policy), policy, engine.Safety, engine.Safety.Ledger, Boot);
        Assert.False(decision.Allowed);
        Assert.Contains("ChangesSuspendedUntilReview", decision.Blockers);
    }

    [Fact]
    public void GuidedOperations_AreNeverDispatchedByPolicy()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        foreach (var kind in new[] { ActionKind.A2_RefreshProbes, ActionKind.A3_RenewDhcp, ActionKind.A4_AdapterRepair, ActionKind.A7_HardwareIspAssistance, ActionKind.A8_PrepareTether })
        {
            var decision = RecoveryPolicy.Decide(Request(kind, 100, policy: policy), policy, SafetyState.Empty, ActionLedger.Empty, Boot);
            Assert.False(decision.Allowed);
            Assert.Equal("ManualGuidanceOnly", decision.ReasonCode);
        }
        Assert.Equal(ConsentType.Automatic, RecoveryPolicy.Decide(Request(ActionKind.A2_RefreshProbes, 100, policy: policy), policy, SafetyState.Empty, ActionLedger.Empty, Boot).Consent);
        Assert.Equal(ConsentType.ManualGuidance, RecoveryPolicy.Decide(Request(ActionKind.A3_RenewDhcp, 100, policy: policy), policy, SafetyState.Empty, ActionLedger.Empty, Boot).Consent);
    }

    [Fact]
    public void PauseActions_OverridesNothingEvenWithHoldOverride()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        var safety = SafetyState.Empty with { PauseActions = TimedPause.For(Kit.T(100), 60_000, Boot) };
        var decision = RecoveryPolicy.Decide(Request(ActionKind.A5_BackupHandoff, 130, overrideHold: true, policy: policy), policy, safety, ActionLedger.Empty, Boot);
        Assert.False(decision.Allowed);
        Assert.Equal("Paused", decision.ReasonCode);
    }
}
