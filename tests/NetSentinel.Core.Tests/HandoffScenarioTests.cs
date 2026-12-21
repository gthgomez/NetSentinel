using NetSentinel.Core;
using Xunit;

namespace NetSentinel.Core.Tests;

public class HandoffScenarioTests
{
    [Fact]
    public void T34_Normal_SatisfiesQualificationHandoffExample()
    {
        var run = HandoffScenario.Run(HandoffVariant.Normal);
        var e = run.Engine;
        var effects = run.Effects;

        // Suspicion recorded at virtual second 4 from the first failing round (round started at 4).
        Assert.Contains(effects.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Suspect && t.At.MonotonicMs == 4000);

        // Offline confirmed at 22 by the second F vote (no intervening success).
        var offlineTransition = effects.OfType<StateTransitionEffect>().Single(t => t.To == UsabilityState.Offline);
        Assert.Equal(22_000, offlineTransition.At.MonotonicMs);

        var pathIncident = e.Incidents.Single(i => i.Scope == IncidentScope.Path);
        var effectiveIncident = e.Incidents.Single(i => i.Scope == IncidentScope.Effective);
        Assert.Equal(FindingCode.BeyondReachableGateway, pathIncident.Finding);
        Assert.Equal(4_000, pathIncident.FirstBadAt.MonotonicMs); // first corroborated failed sample
        Assert.Equal(22_000, pathIncident.ConfirmedAt.MonotonicMs);
        Assert.Equal(4_000, effectiveIncident.FirstBadAt.MonotonicMs);
        Assert.Equal(22_000, effectiveIncident.ConfirmedAt.MonotonicMs);

        // Exactly two actions over the whole trace: one A5 at 34, one A6 at 510.
        var actions = run.Actions;
        Assert.Equal(2, actions.Count);
        Assert.Equal(ActionKind.A5_BackupHandoff, actions[0].Kind);
        Assert.Equal(34_000, effects.OfType<ActionIntentEffect>().First().At.MonotonicMs);
        Assert.Equal(ActionKind.A6_Restore, actions[1].Kind);
        Assert.Equal(510_000, effects.OfType<ActionIntentEffect>().Last().At.MonotonicMs);
        Assert.Equal(1, actions.Count(a => a.Kind == ActionKind.A5_BackupHandoff));
        Assert.Equal(1, actions.Count(a => a.Kind == ActionKind.A6_Restore));

        // Effective impact ends provisionally at 50 and is confirmed at 110.
        Assert.Equal(50_000, effectiveIncident.ProvisionalUsableAt!.Value.MonotonicMs);
        Assert.Equal(110_000, effectiveIncident.VerifiedUsableAt!.Value.MonotonicMs);
        Assert.Equal(110_000, effectiveIncident.ClosedAt!.Value.MonotonicMs);
        Assert.Equal(IncidentState.ClosedResolved, effectiveIncident.State);
        Assert.Equal(60_000, e.BackupVerifiedAt!.Value.MonotonicMs);
        Assert.Equal(110_000, e.BackupSustainedAt!.Value.MonotonicMs);

        // Primary path incident is preserved while the backup is in use.
        var pathEffects = effects.OfType<IncidentEffect>().Where(i => i.Incident.Id == pathIncident.Id).ToList();
        Assert.Contains(pathEffects, i => i.Change == "Opened");
        Assert.DoesNotContain(pathEffects, i => i.Change is "ClosedResolved" or "ClosedUnresolved" && i.At.MonotonicMs <= 110_000);

        // Return notice at 480 with a 30 s cancel window; dispatch at 510.
        var notice = Assert.Single(run.ReturnNotices);
        Assert.Equal(480_000, notice.At.MonotonicMs);
        Assert.Equal(510_000, notice.Deadline.MonotonicMs);

        // Primary verification: two effective W rounds 10 s apart and sustained R.
        Assert.Contains(effects.OfType<RoleChangedEffect>(), r => r.To == PathRole.OnPrimary && r.Reason == "PrimarySelectionVerified" && r.At.MonotonicMs == 530_000);
        var finalPath = e.Incidents.Single(i => i.Id == pathIncident.Id);
        Assert.Equal(IncidentState.ClosedResolved, finalPath.State);
        Assert.Equal(520_000, finalPath.ProvisionalUsableAt!.Value.MonotonicMs);
        Assert.Equal(580_000, finalPath.VerifiedUsableAt!.Value.MonotonicMs);
        Assert.Equal(580_000, finalPath.ClosedAt!.Value.MonotonicMs);
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.Equal(PathRole.OnPrimary, e.Role);
        Assert.DoesNotContain(e.Incidents, i => i.State is IncidentState.Open or IncidentState.Recovering);
        Assert.Contains(effects.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Recovering && t.At.MonotonicMs == 520_000);
    }

    [Fact]
    public void T34_HoldAt33_EmitsZeroActions()
    {
        var run = HandoffScenario.Run(HandoffVariant.HoldAt33);
        var e = run.Engine;

        Assert.Empty(run.Actions);
        Assert.DoesNotContain(run.Effects, x => x is ActionIntentEffect);
        Assert.Contains(run.Blocked, b => b.Kind == ActionKind.A5_BackupHandoff && b.ReasonCode == "WorkHold");
        Assert.Equal(UsabilityState.Offline, e.State);
        Assert.Equal(PathRole.OnPrimary, e.Role);
        Assert.Empty(e.Safety.Ledger.History);
        // Primary still carries both open incidents; backup never became effective.
        Assert.NotNull(e.ActiveEffectiveIncident);
        Assert.NotNull(e.ActivePathIncident);
        // Even after ten minutes no automatic action bypasses the hold.
        Assert.DoesNotContain(run.Effects.OfType<ActionIntentEffect>(), a => a.Intent.Kind == ActionKind.A5_BackupHandoff);
    }

    [Fact]
    public void T34_WrongPrimaryEgress_RequiresZeroReturnIntents()
    {
        var run = HandoffScenario.Run(HandoffVariant.WrongPrimaryEgress);
        var e = run.Engine;

        Assert.Single(run.Actions);
        Assert.Equal(ActionKind.A5_BackupHandoff, run.Actions[0].Kind);
        Assert.DoesNotContain(run.Actions, a => a.Kind == ActionKind.A6_Restore);
        Assert.Empty(run.ReturnNotices);
        Assert.Empty(e.PrimaryReturnSuccesses);
        Assert.Null(e.ReturnNoticeDeadline);
        Assert.Equal(PathRole.OnBackup, e.Role);
        Assert.Equal(UsabilityState.Healthy, e.State);
        // Attribution failure is surfaced as an informational finding, never as primary recovery.
        Assert.Contains(e.Findings, f => f.Code == FindingCode.PathAttributionUnverified);
        // Primary path incident remains open: primary was never independently resolved.
        Assert.NotNull(e.OpenPrimaryIncident);
    }

    [Theory]
    [InlineData(HandoffVariant.CancelAt505)]
    [InlineData(HandoffVariant.CancelAt510)]
    public void T34_CancelThroughSecond510_PreventsReturn(HandoffVariant variant)
    {
        var run = HandoffScenario.Run(variant);
        var e = run.Engine;

        Assert.Single(run.ReturnNotices);
        Assert.Contains(run.Effects.OfType<ReturnNoticeCanceledEffect>(), c => c.Reason == "UserCanceled");
        Assert.Single(run.Actions);
        Assert.Equal(ActionKind.A5_BackupHandoff, run.Actions[0].Kind);
        Assert.DoesNotContain(run.Actions, a => a.Kind == ActionKind.A6_Restore);
        Assert.Equal(PathRole.OnBackup, e.Role);
        Assert.Null(e.ReturnNoticeDeadline);
    }
}
