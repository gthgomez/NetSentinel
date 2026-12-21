using NetSentinel.Core;
using Xunit;

namespace NetSentinel.Core.Tests;

public class DiagnosisEngineTests
{
    [Fact]
    public void Assessing_NoValidTests_BecomesUnknownAt15Seconds()
    {
        var e = new SentinelEngine(SyntheticPolicies.ResilientUnmetered(), "boot-1", Kit.T(0));
        e.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0)));
        Assert.Equal(UsabilityState.Assessing, e.State);
        e.Tick(Kit.T(14.9));
        Assert.Equal(UsabilityState.Assessing, e.State);
        var fx = e.Tick(Kit.T(15));
        Assert.Equal(UsabilityState.Unknown, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Unknown && t.ReasonCode == "NoValidTests");
        Assert.NotEmpty(e.MissingEvidence);
        Assert.DoesNotContain(e.Incidents, i => i.State is IncidentState.Open or IncidentState.Recovering);
    }

    [Fact]
    public void Assessing_PassiveOnly_ExplainsNoActiveProbes()
    {
        var e = new SentinelEngine(SyntheticPolicies.Observe(), "boot-1", Kit.T(0));
        e.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0)));
        e.Tick(Kit.T(15));
        Assert.Equal(UsabilityState.Unknown, e.State);
        Assert.Contains(e.MissingEvidence, m => m.Contains("Passive", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(e.Findings, f => f.Code == FindingCode.UnknownCause);
        Assert.NotEqual(UsabilityState.Offline, e.State);
    }

    [Fact]
    public void Assessing_InitialW_EstablishesHealthy()
    {
        var e = new SentinelEngine(SyntheticPolicies.Assist(), "boot-1", Kit.T(-1));
        e.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0)));
        var fx = e.Post(new RoundEvent(Kit.HealthyRound(1, e.CurrentEpochId, 0.2, 0.5)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.From == UsabilityState.Assessing && t.To == UsabilityState.Healthy && t.ReasonCode == "InitialUsable");
        Assert.Equal(500, e.LastSuccessAt!.Value.MonotonicMs);
    }

    [Fact]
    public void Healthy_WeakHint_Suspect_TwoCleanRoundsTenSecondsApartDismiss()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        var hintObs = SyntheticEvidence.HealthyObservations(2, epoch, 2, 3);
        hintObs = hintObs.Select(o => o.Kind == ProbeKind.Https && o.TargetToken == "web-alpha-1" && o.Family == IpFamily.V4
            ? o with { Outcome = Outcome.Timeout, Received = 0, RttMs = null } : o).ToList();
        e.Post(new RoundEvent(Kit.Round(2, epoch, 2, 3, hintObs)));
        Assert.Equal(UsabilityState.Suspect, e.State);
        Assert.Equal(2000, e.SuspectStartedAt!.Value.MonotonicMs);

        e.Post(new RoundEvent(Kit.HealthyRound(3, epoch, 4, 5)));
        Assert.Equal(UsabilityState.Suspect, e.State);
        e.Post(new RoundEvent(Kit.HealthyRound(4, epoch, 11, 12))); // 7 s after first clean: too soon
        Assert.Equal(UsabilityState.Suspect, e.State);
        var fx = e.Post(new RoundEvent(Kit.HealthyRound(5, epoch, 15, 16))); // 11 s after first clean
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Healthy && t.ReasonCode == "CleanRoundsDismissed");
    }

    [Fact]
    public void NcsiHintAlone_OnlySuspicion_AmbiguousAfter30sBecomesUnknown_NcsiNeverClearsIt()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var fx = e.Post(new NcsiHintEvent(Kit.T(2), NcsiHint.Local, false));
        Assert.Equal(UsabilityState.Suspect, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.From == UsabilityState.Healthy && t.To == UsabilityState.Suspect && t.At.MonotonicMs == 2000);
        e.Tick(Kit.T(31.9));
        Assert.Equal(UsabilityState.Suspect, e.State);
        var fx2 = e.Tick(Kit.T(32));
        Assert.Equal(UsabilityState.Unknown, e.State);
        Assert.Contains(fx2.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Unknown && t.ReasonCode == "AmbiguousAfter30s");
        e.Post(new NcsiHintEvent(Kit.T(33), NcsiHint.Internet, false));
        Assert.Equal(UsabilityState.Unknown, e.State);
        Assert.NotEqual(UsabilityState.Offline, e.State);
        Assert.Empty(e.Safety.Ledger.History);
    }

    [Fact]
    public void Ipv4_PreviouslyWorking_FailsTwoGroups_TwoRoundsDegraded_ThenRecoveryThroughR()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.Round(2, epoch, 4, 5, Kit.Ipv4ImpairedObservations(2, epoch, 4, 5))));
        Assert.Equal(UsabilityState.Suspect, e.State);
        var fx = e.Post(new RoundEvent(Kit.Round(3, epoch, 14, 15, Kit.Ipv4ImpairedObservations(3, epoch, 14, 15))));
        Assert.Equal(UsabilityState.Degraded, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Degraded && t.ReasonCode == "ScopedFailuresConfirmed");
        var pathInc = e.ActivePathIncident;
        Assert.NotNull(pathInc);
        Assert.Equal(FindingCode.Ipv4Impaired, pathInc!.Finding);
        Assert.Equal(4000, pathInc.FirstBadAt.MonotonicMs);
        Assert.Equal(15000, pathInc.ConfirmedAt.MonotonicMs);
        Assert.Contains(e.Findings, f => f.Code == FindingCode.Ipv4Impaired && f.Confidence == Confidence.Medium && !f.Informational);
        Assert.DoesNotContain(e.Findings, f => f.Code == FindingCode.Ipv6Impaired);

        e.Post(new RoundEvent(Kit.HealthyRound(4, epoch, 29, 30)));
        Assert.Equal(UsabilityState.Recovering, e.State);
        Assert.Equal(30000, e.RecoveringSince!.Value.MonotonicMs);
        var recInc = e.Incidents.Single(i => i.Id == pathInc.Id);
        Assert.Equal(IncidentState.Recovering, recInc.State);
        Assert.Equal(30000, recInc.ProvisionalUsableAt!.Value.MonotonicMs);

        e.Post(new RoundEvent(Kit.HealthyRound(5, epoch, 59, 60)));
        Assert.Equal(UsabilityState.Recovering, e.State);
        var fx3 = e.Post(new RoundEvent(Kit.HealthyRound(6, epoch, 89, 90)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.Contains(fx3.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Healthy && t.ReasonCode == "RecoveryConfirmed");
        var closed = e.Incidents.Single(i => i.Id == pathInc.Id);
        Assert.Equal(IncidentState.ClosedResolved, closed.State);
        Assert.Equal(30000, closed.ProvisionalUsableAt!.Value.MonotonicMs);
        Assert.Equal(90000, closed.VerifiedUsableAt!.Value.MonotonicMs);
    }

    [Fact]
    public void Ipv6_PreviouslyWorking_FailsTwoGroups_TwoRoundsDegraded()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.Round(2, epoch, 4, 5, Kit.Ipv6ImpairedObservations(2, epoch, 4, 5))));
        Assert.Equal(UsabilityState.Suspect, e.State);
        e.Post(new RoundEvent(Kit.Round(3, epoch, 14, 15, Kit.Ipv6ImpairedObservations(3, epoch, 14, 15))));
        Assert.Equal(UsabilityState.Degraded, e.State);
        Assert.Contains(e.Findings, f => f.Code == FindingCode.Ipv6Impaired && f.Confidence == Confidence.Medium && !f.Informational);
    }

    [Fact]
    public void V6OnlyNetwork_NeverWorkedV4_FamilyFailureIsInformational_NotDegraded()
    {
        var e = new SentinelEngine(SyntheticPolicies.Assist(), "boot-1", Kit.T(-1));
        e.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0) with { UsableFamilies = IpFamily.V6 }));
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.HealthyRound(2, epoch, 0.2, 0.5, families: IpFamily.V6)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        var fx = e.Post(new RoundEvent(Kit.Round(3, epoch, 4, 5, Kit.Ipv4ImpairedObservations(3, epoch, 4, 5))));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.DoesNotContain(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Degraded);
        Assert.Contains(e.Findings, f => f.Code == FindingCode.Ipv4Impaired && f.Informational && f.Confidence == Confidence.Low);
    }

    [Fact]
    public void F_RequiresFreshConnections_VotesExpireAndNeedTenSecondSeparation()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6, fresh: false)));
        Assert.Equal(UsabilityState.Suspect, e.State);
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22, fresh: false)));
        Assert.NotEqual(UsabilityState.Offline, e.State);
        Assert.Equal(0, e.ConfirmationVotes);

        e.Post(new RoundEvent(Kit.FailureRound(4, epoch, 24, 30)));
        Assert.Equal(1, e.ConfirmationVotes);
        Assert.NotEqual(UsabilityState.Offline, e.State);

        var fx = e.Post(new RoundEvent(Kit.FailureRound(5, epoch, 34, 42)));
        Assert.Equal(UsabilityState.Offline, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Offline && t.ReasonCode == "ConfirmedBroadLoss" && t.At.MonotonicMs == 42000);
    }

    [Fact]
    public void F_SingleVerifiedSuccessVetoesTotalFailure()
    {
        var policy = SyntheticPolicies.Assist();
        var coverage = PolicyProjection.BuildCoverage(policy);
        const string epoch = "e1";
        var obs = SyntheticEvidence.WanFailureObservations(1, epoch, 4, 5, gatewayOutcome: null);
        obs = obs.Where(o => !(o.Kind == ProbeKind.Https && o.DependencyGroup == "beta" && o.Family == IpFamily.V6)).ToList();
        obs.Add(SyntheticEvidence.Web(1, epoch, 4, 5, "beta", IpFamily.V6, Outcome.Success, true, 999));
        var a = RoundAssessor.Assess(SyntheticEvidence.Round(1, epoch, 4, 5, "home", observations: obs), coverage, SyntheticPolicies.HealthySnapshot(5));
        Assert.True(a.IsUsable);
        Assert.False(a.IsF);
    }

    [Fact]
    public void F_ProxyPresent_DowngradesToUnknown_NotOffline()
    {
        var e = new SentinelEngine(SyntheticPolicies.Assist(), "boot-1", Kit.T(-1));
        e.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0) with { ProxyPresent = true }));
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6)));
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22)));
        Assert.Equal(UsabilityState.Suspect, e.State);
        Assert.NotEqual(UsabilityState.Offline, e.State);
        e.Tick(Kit.T(35));
        Assert.Equal(UsabilityState.Unknown, e.State);
        Assert.Contains(e.MissingEvidence, m => m.Contains("proxy", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void F_TransportWorks_WebFails_IsScopedWebAccess_NotBroadLoss()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.Round(2, epoch, 4, 5, Kit.WebOnlyFailureObservations(2, epoch, 4, 5))));
        Assert.Equal(UsabilityState.Suspect, e.State);
        e.Post(new RoundEvent(Kit.Round(3, epoch, 14, 15, Kit.WebOnlyFailureObservations(3, epoch, 14, 15))));
        Assert.Equal(UsabilityState.Degraded, e.State);
        Assert.Contains(e.Findings, f => f.Code == FindingCode.WebAccessImpaired && f.Confidence == Confidence.Medium);
        Assert.DoesNotContain(e.Incidents, i => i.Scope == IncidentScope.Effective);
    }

    [Fact]
    public void F_ConfirmsOffline_BeyondReachableGateway_RecordsIncidents_NoMutationsInAssist()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6, gateway: Outcome.Success)));
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22, gateway: Outcome.Success)));
        Assert.Equal(UsabilityState.Offline, e.State);

        var beyond = e.Findings.Single(f => f.Code == FindingCode.BeyondReachableGateway);
        Assert.Equal(Confidence.Medium, beyond.Confidence);
        Assert.Equal(ActionKind.A5_BackupHandoff, beyond.SuggestedAction);
        Assert.Contains("beyond", beyond.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("cannot be distinguished", beyond.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(e.Findings, f => f.Code == FindingCode.GatewayReachable && f.Informational);
        Assert.DoesNotContain(e.Findings, f => f.Code is FindingCode.DhcpV4Failure or FindingCode.Ipv4Impaired or FindingCode.Ipv6Impaired);

        var eff = e.ActiveEffectiveIncident;
        var path = e.ActivePathIncident;
        Assert.NotNull(eff);
        Assert.NotNull(path);
        Assert.Equal(2, e.Incidents.Count);
        Assert.Equal(4000, eff!.FirstBadAt.MonotonicMs);
        Assert.Equal(22000, eff.ConfirmedAt.MonotonicMs);
        Assert.Equal(4000, path!.FirstBadAt.MonotonicMs);
        Assert.Equal(22000, path.ConfirmedAt.MonotonicMs);

        var fx = e.Tick(Kit.T(40));
        Assert.DoesNotContain(fx, x => x is ActionIntentEffect);
        Assert.Empty(e.Safety.Ledger.History);
        Assert.Equal(ActionKind.A3_RenewDhcp, FindingCatalog.SuggestedAction(FindingCode.DhcpV4Failure));
    }

    [Fact]
    public void F_RepeatedGatewayLossAfterPreviousResponse_YieldsGatewayPathIssue()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6, gateway: Outcome.Timeout)));
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22, gateway: Outcome.Timeout)));
        Assert.Equal(UsabilityState.Offline, e.State);
        Assert.Contains(e.Findings, f => f.Code == FindingCode.GatewayPathIssue && f.Confidence == Confidence.Medium);
        Assert.DoesNotContain(e.Findings, f => f.Code == FindingCode.BeyondReachableGateway);
    }

    [Fact]
    public void F_WithoutGatewayEvidence_DoesNotClaimBeyondGateway()
    {
        var e = new SentinelEngine(SyntheticPolicies.Assist(), "boot-1", Kit.T(-1));
        e.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0)));
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.HealthyRound(1, epoch, 0.1, 0.5, gateway: false)));
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6, gateway: null)));
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22, gateway: null)));
        Assert.Equal(UsabilityState.Offline, e.State);
        Assert.Contains(e.Findings, f => f.Code == FindingCode.UpstreamUnavailableUnlocalized && f.Confidence == Confidence.Medium);
        Assert.DoesNotContain(e.Findings, f => f.Code is FindingCode.BeyondReachableGateway or FindingCode.GatewayPathIssue);
    }

    [Fact]
    public void T14_IcmpBlocked_NcsiNegative_FreshWebWorking_RemainsUsable_NoRepair()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Automatic());
        var epoch = e.CurrentEpochId;
        e.Post(new NcsiHintEvent(Kit.T(2), NcsiHint.Local, false));
        Assert.Equal(UsabilityState.Suspect, e.State);

        var obs = SyntheticEvidence.HealthyObservations(2, epoch, 3, 4, gateway: false);
        obs.Add(SyntheticEvidence.Gateway(2, epoch, 3, 4, Outcome.Timeout, 99));
        e.Post(new RoundEvent(Kit.Round(2, epoch, 3, 4, obs)));
        Assert.Equal(UsabilityState.Suspect, e.State); // first clean round only
        var fx = e.Post(new RoundEvent(Kit.HealthyRound(3, epoch, 14, 15)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.DoesNotContain(fx, x => x is ActionIntentEffect);
        Assert.DoesNotContain(e.Incidents, i => i.State is IncidentState.Open or IncidentState.Recovering);

        var fx2 = e.Post(new RoundEvent(Kit.Round(4, epoch, 20, 21, obs)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.DoesNotContain(fx2.OfType<StateTransitionEffect>(), t => t.To is UsabilityState.Degraded or UsabilityState.Offline);
        Assert.DoesNotContain(e.Findings, f => f.Code is FindingCode.GatewayPathIssue or FindingCode.BeyondReachableGateway);
    }

    [Fact]
    public void T04_AuthenticationFailure_RepeatedSnapshots_Degraded_NoCredentialsOrReconnect()
    {
        var policy = SyntheticPolicies.Automatic();
        var e = new SentinelEngine(policy, "boot-1", Kit.T(0));
        var s0 = SyntheticPolicies.HealthySnapshot(0) with
        {
            LinkUp = false,
            HasDefaultRoute = false,
            HasUsableSourceAddress = false,
            UsableFamilies = IpFamily.None,
            GatewayFamilies = IpFamily.None,
            WlanState = WlanLinkState.Disconnected,
            WlanAuth = WlanAuthOutcome.Failed,
        };
        e.Post(new SnapshotEvent(s0));
        Assert.Equal(UsabilityState.Suspect, e.State);
        var fx = e.Post(new SnapshotEvent(s0 with { Taken = Kit.T(5) }));
        Assert.Equal(UsabilityState.Degraded, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Degraded);
        Assert.Contains(e.Findings, f => f.Code == FindingCode.AuthenticationFailed && f.Confidence == Confidence.High);
        var fx2 = e.Tick(Kit.T(30));
        Assert.DoesNotContain(fx2, x => x is ActionIntentEffect);
        Assert.Empty(e.Safety.Ledger.History);
        Assert.DoesNotContain(e.Incidents, i => i.Scope == IncidentScope.Effective);
    }

    [Fact]
    public void T03_InvoluntaryLinkLoss_ConfirmsAfterRoamAllowance_TwoSnapshotsFiveSecondsApart_OneA1()
    {
        var e = new SentinelEngine(SyntheticPolicies.Automatic(), "boot-1", Kit.T(-1));
        e.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0)));
        e.Post(new RoundEvent(Kit.HealthyRound(1, e.CurrentEpochId, 0.1, 0.5)));
        var down = SyntheticPolicies.HealthySnapshot(0) with
        {
            LinkUp = false,
            HasDefaultRoute = false,
            HasUsableSourceAddress = false,
            UsableFamilies = IpFamily.None,
            GatewayFamilies = IpFamily.None,
            WlanState = WlanLinkState.Disconnected,
            WlanAuth = WlanAuthOutcome.Unknown,
            RadioOn = true,
            IntentAmbiguous = false,
        };
        e.Post(new SnapshotEvent(down with { Taken = Kit.T(10) }));
        Assert.Equal(UsabilityState.Suspect, e.State);
        e.Post(new SnapshotEvent(down with { Taken = Kit.T(15) }));
        Assert.NotEqual(UsabilityState.Offline, e.State);
        e.Post(new SnapshotEvent(down with { Taken = Kit.T(25) }));
        Assert.NotEqual(UsabilityState.Offline, e.State);
        var fx = e.Post(new SnapshotEvent(down with { Taken = Kit.T(30) }));
        Assert.Equal(UsabilityState.Offline, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Offline && t.ReasonCode == "HardLinkLossConfirmed");
        Assert.Contains(e.Findings, f => f.Code == FindingCode.AssociationLost && f.Confidence == Confidence.High);

        var pathInc = e.ActivePathIncident!;
        Assert.Equal(10000, pathInc.FirstBadAt.MonotonicMs);
        Assert.Equal(30000, pathInc.ConfirmedAt.MonotonicMs);
        var a1 = Assert.Single(fx.OfType<ActionIntentEffect>(), a => a.Intent.Kind == ActionKind.A1_Reconnect);
        Assert.Equal(30000, a1.At.MonotonicMs);
        Assert.Equal(1, e.Safety.Ledger.CountForIncident(pathInc.Id, ActionKind.A1_Reconnect));

        e.Post(new SnapshotEvent(down with { Taken = Kit.T(40) }));
        var fx2 = e.Tick(Kit.T(50));
        Assert.DoesNotContain(fx2.OfType<ActionIntentEffect>(), a => a.Intent.Kind == ActionKind.A1_Reconnect);
        Assert.Equal(1, e.Safety.Ledger.History.Count(a => a.Kind == ActionKind.A1_Reconnect));
    }

    [Fact]
    public void T03_ManualDisconnect_AmbiguousIntent_AndRadioOff_SuppressActions_NoIncidents()
    {
        static SentinelEngine Drive(PolicyDocument policy, PathSnapshot down)
        {
            var e = new SentinelEngine(policy, "boot-1", Kit.T(-1));
            e.Post(new SnapshotEvent(down with { Taken = Kit.T(0) }));
            Assert.Equal(UsabilityState.Suspect, e.State);
            e.Post(new SnapshotEvent(down with { Taken = Kit.T(10) }));
            var fx = e.Post(new SnapshotEvent(down with { Taken = Kit.T(15) }));
            Assert.Equal(UsabilityState.Offline, e.State);
            Assert.DoesNotContain(fx, x => x is ActionIntentEffect);
            e.Tick(Kit.T(20));
            return e;
        }

        var baseDown = SyntheticPolicies.HealthySnapshot(0) with
        {
            LinkUp = false,
            HasDefaultRoute = false,
            HasUsableSourceAddress = false,
            UsableFamilies = IpFamily.None,
            GatewayFamilies = IpFamily.None,
            WlanState = WlanLinkState.Disconnected,
            WlanAuth = WlanAuthOutcome.Unknown,
        };

        var manual = Drive(SyntheticPolicies.Automatic(), baseDown with { ManualDisconnect = true });
        Assert.Contains(manual.Findings, f => f.Code == FindingCode.LocalLinkDownManual);
        Assert.Empty(manual.Incidents);
        Assert.Empty(manual.Safety.Ledger.History);

        var ambiguous = Drive(SyntheticPolicies.Automatic(), baseDown with { IntentAmbiguous = true });
        Assert.Contains(ambiguous.Findings, f => f.Code == FindingCode.LocalLinkDownManual);
        Assert.Empty(ambiguous.Incidents);
        Assert.Empty(ambiguous.Safety.Ledger.History);

        var radioOff = Drive(SyntheticPolicies.Automatic(), baseDown with { RadioOn = false });
        Assert.Contains(radioOff.Findings, f => f.Code == FindingCode.RadioOff);
        Assert.Empty(radioOff.Incidents);
        Assert.Empty(radioOff.Safety.Ledger.History);
    }

    [Fact]
    public void Suspect_PortalRedirects_EnterSignInNeeded_PrecedenceOverSwitching_ThenRecover()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.ResilientUnmetered());
        var epoch = e.CurrentEpochId;
        List<Observation> Redirecting(long rid, double s, double t)
        {
            var obs = SyntheticEvidence.HealthyObservations(rid, epoch, s, t);
            return obs.Select(o => o.Kind == ProbeKind.Https && o.TargetToken == "web-alpha-1" && o.Family == IpFamily.V4
                ? o with { Outcome = Outcome.Redirect, RttMs = null, Received = 0 } : o).ToList();
        }
        e.Post(new RoundEvent(Kit.Round(2, epoch, 4, 5, Redirecting(2, 4, 5))));
        Assert.Equal(UsabilityState.Suspect, e.State);
        var fx = e.Post(new RoundEvent(Kit.Round(3, epoch, 14, 15, Redirecting(3, 14, 15))));
        Assert.Equal(UsabilityState.SignInNeeded, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.SignInNeeded && t.ReasonCode == "PortalPattern");
        Assert.Contains(e.Findings, f => f.Code == FindingCode.CaptivePortal && !f.Informational);
        Assert.Empty(e.Safety.Ledger.History);

        e.Post(new RoundEvent(Kit.HealthyRound(4, epoch, 29, 30)));
        Assert.Equal(UsabilityState.Recovering, e.State);
        e.Post(new RoundEvent(Kit.HealthyRound(5, epoch, 59, 60)));
        e.Post(new RoundEvent(Kit.HealthyRound(6, epoch, 89, 90)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        var closed = e.Incidents.Single(i => i.Finding == FindingCode.CaptivePortal);
        Assert.Equal(IncidentState.ClosedResolved, closed.State);
    }

    [Fact]
    public void DnsResolutionFailure_TwoControlledNamesFail_TransportWorks_TwoRounds_DegradedHighForTestedNames()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.Round(2, epoch, 4, 5, Kit.DnsFailureObservations(2, epoch, 4, 5))));
        Assert.Equal(UsabilityState.Suspect, e.State);
        e.Post(new RoundEvent(Kit.Round(3, epoch, 14, 15, Kit.DnsFailureObservations(3, epoch, 14, 15))));
        Assert.Equal(UsabilityState.Degraded, e.State);
        var finding = e.Findings.Single(f => f.Code == FindingCode.ResolverFailure);
        Assert.Equal(Confidence.High, finding.Confidence);
        Assert.Contains("tested names", finding.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(finding.EvidenceNotes, n => n.Contains("dns-alpha", StringComparison.Ordinal));
        Assert.NotEqual(UsabilityState.Offline, e.State);
    }

    [Fact]
    public void SingleServiceRepeatedFailure_StaysUsable_WithScopedFinding_ExcludedFromGlobalVote()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        List<Observation> SingleTargetFailure(long rid, double s, double t)
        {
            var obs = SyntheticEvidence.HealthyObservations(rid, epoch, s, t);
            return obs.Select(o => o.Kind == ProbeKind.Https && o.TargetToken == "web-alpha-1" && o.Family == IpFamily.V4
                ? o with { Outcome = Outcome.Timeout, RttMs = null, Received = 0 } : o).ToList();
        }
        e.Post(new RoundEvent(Kit.Round(2, epoch, 4, 5, SingleTargetFailure(2, 4, 5))));
        Assert.Equal(UsabilityState.Suspect, e.State);
        e.Post(new RoundEvent(Kit.Round(3, epoch, 14, 15, SingleTargetFailure(3, 14, 15))));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.True(e.SingleServiceFindingActive);
        var finding = Assert.Single(e.Findings);
        Assert.Equal(FindingCode.SingleService, finding.Code);
        Assert.Equal(Confidence.Medium, finding.Confidence);
        Assert.Contains("excluded from global", finding.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.NotEqual(UsabilityState.Offline, e.State);

        e.Post(new RoundEvent(Kit.HealthyRound(4, epoch, 29, 30)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.False(e.SingleServiceFindingActive);
        Assert.Empty(e.Findings);
    }

    [Fact]
    public void Healthy_InterveningSuccess_ResetsConfirmationVotes()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6)));
        Assert.Equal(UsabilityState.Suspect, e.State);
        Assert.Equal(1, e.ConfirmationVotes);
        e.Post(new RoundEvent(Kit.HealthyRound(3, epoch, 8, 9)));
        Assert.Equal(0, e.ConfirmationVotes);
        e.Post(new RoundEvent(Kit.FailureRound(4, epoch, 14, 22)));
        Assert.Equal(1, e.ConfirmationVotes);
        Assert.NotEqual(UsabilityState.Offline, e.State);
        e.Tick(Kit.T(34.5));
        Assert.Equal(UsabilityState.Unknown, e.State);
        Assert.NotEqual(UsabilityState.Offline, e.State);
    }

    [Fact]
    public void GenerationChange_ClearsStreaks_PreservesIncidents_RejectsStaleRounds()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6)));
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22)));
        Assert.Equal(UsabilityState.Offline, e.State);
        var incidentIds = e.Incidents.Select(i => i.Id).OrderBy(x => x).ToArray();
        Assert.Equal(2, incidentIds.Length);

        var fx = e.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(30) with { ConfigFingerprint = "cfg-home-changed" }));
        Assert.Equal(UsabilityState.Assessing, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Assessing && t.ReasonCode == "GenerationChanged");
        Assert.Equal(0, e.ConfirmationVotes);
        Assert.Equal(0, e.ConsecutiveFRounds);
        Assert.Equal(incidentIds, e.Incidents.Select(i => i.Id).OrderBy(x => x).ToArray());
        Assert.All(e.Incidents, i => Assert.Contains(i.EpochBoundaries, b => b.MonotonicMs == 30000));

        // Stale round from the previous epoch is rejected even if cancellation failed.
        var stale = e.Post(new RoundEvent(Kit.HealthyRound(4, epoch, 31, 32)));
        Assert.Empty(stale);
        Assert.Equal(UsabilityState.Assessing, e.State);

        var newEpoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.HealthyRound(5, newEpoch, 33, 34)));
        Assert.Equal(UsabilityState.Recovering, e.State);
        Assert.All(e.Incidents, i => Assert.Equal(34000, i.ProvisionalUsableAt!.Value.MonotonicMs));
        e.Post(new RoundEvent(Kit.HealthyRound(6, newEpoch, 64, 65)));
        e.Post(new RoundEvent(Kit.HealthyRound(7, newEpoch, 94, 95)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.All(e.Incidents, i =>
        {
            Assert.Equal(IncidentState.ClosedResolved, i.State);
            Assert.Equal(34000, i.ProvisionalUsableAt!.Value.MonotonicMs);
            Assert.Equal(95000, i.VerifiedUsableAt!.Value.MonotonicMs);
        });
    }

    [Fact]
    public void Gap_ClosesObservedSegmentsUnresolved_ResumeAssessing_ClearsPendingWork()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6)));
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22)));
        Assert.Equal(UsabilityState.Offline, e.State);

        var fx = e.Post(new GapEvent(Kit.T(30), GapReason.SleepOrResume, "suspend"));
        Assert.Equal(UsabilityState.Gap, e.State);
        Assert.Contains(fx.OfType<CoverageGapEffect>(), g => g.Reason == GapReason.SleepOrResume && g.GapStart.MonotonicMs == 30000);
        Assert.All(e.Incidents, i =>
        {
            Assert.Equal(IncidentState.ClosedUnresolved, i.State);
            Assert.Equal("Gap:SleepOrResume", i.CloseReason);
            Assert.Null(i.VerifiedUsableAt);
        });
        Assert.Empty(e.Tick(Kit.T(40)));
        Assert.Empty(e.Post(new RoundEvent(Kit.HealthyRound(4, epoch, 41, 42))));

        var resume = e.Post(new ResumeEvent(Kit.T(100)));
        Assert.Equal(UsabilityState.Assessing, e.State);
        Assert.Contains(resume.OfType<StateTransitionEffect>(), t => t.From == UsabilityState.Gap && t.To == UsabilityState.Assessing);
        Assert.NotEqual(epoch, e.CurrentEpochId);
        e.Post(new RoundEvent(Kit.HealthyRound(5, e.CurrentEpochId, 101, 102)));
        Assert.Equal(UsabilityState.Healthy, e.State);
    }

    [Fact]
    public void Recovering_RelapseOnF_RestoresOfflineImmediately_NoSecondHandoff()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.ResilientUnmetered());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6)));
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22)));
        e.Post(new RoundEvent(Kit.FailureRound(4, epoch, 24, 32)));
        var fx34 = e.Tick(Kit.T(34));
        var a5 = Assert.Single(fx34.OfType<ActionIntentEffect>(), a => a.Intent.Kind == ActionKind.A5_BackupHandoff);
        Assert.NotNull(a5);
        var backupEpoch = e.CurrentEpochId;
        Assert.Equal(PathRole.BackupPending, e.Role);

        e.Post(new RoundEvent(Kit.HealthyRound(5, backupEpoch, 49.5, 50, "phone")));
        Assert.Equal(UsabilityState.Recovering, e.State);
        Assert.Equal(IncidentState.Recovering, e.ActiveEffectiveIncident!.State);

        var fx66 = e.Post(new RoundEvent(Kit.FailureRound(6, backupEpoch, 60, 66, gateway: Outcome.Timeout, path: "phone")));
        Assert.Equal(UsabilityState.Offline, e.State);
        Assert.Contains(fx66.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Offline && t.ReasonCode == "Relapse");
        Assert.Equal(IncidentState.Open, e.ActiveEffectiveIncident!.State);
        Assert.Null(e.ActiveEffectiveIncident.ProvisionalUsableAt);

        var fx100 = e.Tick(Kit.T(100));
        Assert.DoesNotContain(fx100.OfType<ActionIntentEffect>(), a => a.Intent.Kind == ActionKind.A5_BackupHandoff);
        Assert.Equal(1, e.Safety.Ledger.History.Count(a => a.Kind == ActionKind.A5_BackupHandoff));
    }

    [Fact]
    public void Recovering_FailedRoundResetsStreak_RRequiresThreeSuccessesSpanningSixtySeconds()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6, gateway: Outcome.Success)));
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22, gateway: Outcome.Success)));
        Assert.Equal(UsabilityState.Offline, e.State);

        e.Post(new RoundEvent(Kit.HealthyRound(4, epoch, 29, 30)));
        Assert.Equal(UsabilityState.Recovering, e.State);
        e.Post(new RoundEvent(Kit.HealthyRound(5, epoch, 59, 60)));
        Assert.Equal(UsabilityState.Recovering, e.State);

        // Single-service failure while usable: failed round resets streak, remains Recovering provisionally.
        var obs = SyntheticEvidence.HealthyObservations(6, epoch, 69, 70);
        obs = obs.Select(o => o.Kind == ProbeKind.Https && o.TargetToken == "web-alpha-1" && o.Family == IpFamily.V4
            ? o with { Outcome = Outcome.Timeout, RttMs = null, Received = 0 } : o).ToList();
        e.Post(new RoundEvent(Kit.Round(6, epoch, 69, 70, obs)));
        Assert.Equal(UsabilityState.Recovering, e.State);
        Assert.Empty(e.RecoverySuccesses);

        e.Post(new RoundEvent(Kit.HealthyRound(7, epoch, 89, 90)));
        Assert.Equal(UsabilityState.Recovering, e.State);
        e.Post(new RoundEvent(Kit.HealthyRound(8, epoch, 119, 120)));
        Assert.Equal(UsabilityState.Recovering, e.State);
        var fx = e.Post(new RoundEvent(Kit.HealthyRound(9, epoch, 149, 150)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Healthy && t.ReasonCode == "RecoveryConfirmed");
        var eff = e.Incidents.Single(i => i.Scope == IncidentScope.Effective);
        Assert.Equal(IncidentState.ClosedResolved, eff.State);
        Assert.Equal(30000, eff.ProvisionalUsableAt!.Value.MonotonicMs);
        Assert.Equal(150000, eff.VerifiedUsableAt!.Value.MonotonicMs);
    }

    [Fact]
    public void Degraded_RelapseOnSameScopedIssue_ThenRecovery()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.Round(2, epoch, 4, 5, Kit.Ipv4ImpairedObservations(2, epoch, 4, 5))));
        e.Post(new RoundEvent(Kit.Round(3, epoch, 14, 15, Kit.Ipv4ImpairedObservations(3, epoch, 14, 15))));
        Assert.Equal(UsabilityState.Degraded, e.State);
        e.Post(new RoundEvent(Kit.HealthyRound(4, epoch, 29, 30)));
        Assert.Equal(UsabilityState.Recovering, e.State);
        var fx = e.Post(new RoundEvent(Kit.Round(5, epoch, 39, 40, Kit.Ipv4ImpairedObservations(5, epoch, 39, 40))));
        Assert.Equal(UsabilityState.Degraded, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Degraded && t.ReasonCode == "Relapse");
        Assert.Equal(IncidentState.Open, e.ActivePathIncident!.State);
        Assert.Null(e.ActivePathIncident.ProvisionalUsableAt);

        e.Post(new RoundEvent(Kit.HealthyRound(6, epoch, 49, 50)));
        e.Post(new RoundEvent(Kit.HealthyRound(7, epoch, 79, 80)));
        e.Post(new RoundEvent(Kit.HealthyRound(8, epoch, 109, 110)));
        Assert.Equal(UsabilityState.Healthy, e.State);
        Assert.Equal(IncidentState.ClosedResolved, e.Incidents.Single(i => i.Scope == IncidentScope.Path).State);
    }

    [Fact]
    public void UnresolvedFifteenMinutes_NotifiesOncePerIncident()
    {
        var e = Kit.HealthyEngine(SyntheticPolicies.Assist());
        var epoch = e.CurrentEpochId;
        e.Post(new RoundEvent(Kit.FailureRound(2, epoch, 4, 6, gateway: Outcome.Success)));
        e.Post(new RoundEvent(Kit.FailureRound(3, epoch, 14, 22, gateway: Outcome.Success)));
        Assert.Equal(UsabilityState.Offline, e.State);

        var early = e.Tick(Kit.T(22 + 899));
        Assert.DoesNotContain(early.OfType<NotificationEffect>(), n => n.Kind == NotificationKind.Unresolved15Minutes);
        var due = e.Tick(Kit.T(22 + 900));
        var notice = Assert.Single(due.OfType<NotificationEffect>(), n => n.Kind == NotificationKind.Unresolved15Minutes);
        Assert.Equal("unresolved:inc-2", notice.Key);
        var again = e.Tick(Kit.T(22 + 1200));
        Assert.DoesNotContain(again.OfType<NotificationEffect>(), n => n.Kind == NotificationKind.Unresolved15Minutes);
    }

    [Fact]
    public void VpnRequiredInactive_SnapshotHints_DegradedVpnPathSuspected_AndBlocksF()
    {
        var e = new SentinelEngine(SyntheticPolicies.Assist(), "boot-1", Kit.T(0));
        var s0 = SyntheticPolicies.HealthySnapshot(0) with { VpnExpected = true, VpnActive = false, ProtectionUncertain = true };
        e.Post(new SnapshotEvent(s0));
        Assert.Equal(UsabilityState.Suspect, e.State);
        var fx = e.Post(new SnapshotEvent(s0 with { Taken = Kit.T(5) }));
        Assert.Equal(UsabilityState.Degraded, e.State);
        Assert.Contains(fx.OfType<StateTransitionEffect>(), t => t.To == UsabilityState.Degraded && t.ReasonCode == "VpnTunnelMissing");
        Assert.Contains(e.Findings, f => f.Code == FindingCode.VpnPathSuspected && f.Confidence == Confidence.Medium);

        var assessment = RoundAssessor.Assess(
            SyntheticEvidence.Round(1, e.CurrentEpochId, 6, 7, "home", observations: SyntheticEvidence.WanFailureObservations(1, e.CurrentEpochId, 6, 7, gatewayOutcome: Outcome.Timeout)),
            PolicyProjection.BuildCoverage(e.Policy), s0);
        Assert.False(assessment.IsF);
        Assert.True(assessment.UncertaintyBlocksF);
    }

    [Fact]
    public void DhcpFailureRepeatedSnapshots_Degraded_DhcpV4Failure_GuidedOnly()
    {
        var e = new SentinelEngine(SyntheticPolicies.Automatic(), "boot-1", Kit.T(0));
        var s0 = SyntheticPolicies.HealthySnapshot(0) with
        {
            DhcpV4Enabled = true,
            HasV4Lease = false,
            LinkLocalOnly = true,
            UsableFamilies = IpFamily.V6,
        };
        e.Post(new SnapshotEvent(s0));
        Assert.Equal(UsabilityState.Suspect, e.State);
        e.Post(new SnapshotEvent(s0 with { Taken = Kit.T(5) }));
        Assert.Equal(UsabilityState.Degraded, e.State);
        Assert.Contains(e.Findings, f => f.Code == FindingCode.DhcpV4Failure && f.Confidence == Confidence.Medium);
        var fx = e.Tick(Kit.T(30));
        Assert.DoesNotContain(fx, x => x is ActionIntentEffect);
        Assert.Empty(e.Safety.Ledger.History);
    }
}


