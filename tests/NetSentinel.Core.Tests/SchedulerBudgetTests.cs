using NetSentinel.Core;
using Xunit;

namespace NetSentinel.Core.Tests;

public class SchedulerBudgetTests
{
    private static List<long> DueOffsetsMs(ScheduleContext context, int rounds, long runMs = 3_600_000)
    {
        var scheduler = new AdaptiveScheduler();
        var start = 0L;
        scheduler.Reset(context, new SampleTime(start, SyntheticEvidence.FixtureOrigin));
        var due = new List<long>();
        var steps = 0;
        while (due.Count < rounds && steps < 1000)
        {
            steps++;
            if (scheduler.NextDueMs is not { } next) break;
            if (next > runMs) break;
            due.Add(next);
            scheduler.OnRoundCompleted(new SampleTime(next, SyntheticEvidence.FixtureOrigin.AddMilliseconds(next)));
        }
        return due;
    }

    [Fact]
    public void HealthyAc_Every30Seconds_Battery_Every90Seconds()
    {
        Assert.Equal([30_000L, 60_000L, 90_000L, 120_000L], DueOffsetsMs(ScheduleContext.HealthyAc, 4));
        Assert.Equal([90_000L, 180_000L, 270_000L], DueOffsetsMs(ScheduleContext.HealthyBattery, 3));
    }

    [Fact]
    public void Suspect_ImmediateThenTenAndTwenty_ThenEvery30Seconds()
    {
        var due = DueOffsetsMs(ScheduleContext.Suspect, 7);
        Assert.Equal([0L, 10_000L, 20_000L, 50_000L, 80_000L, 110_000L, 140_000L], due);
    }

    [Fact]
    public void Degraded_AffectedEvery30SecondsForFiveMinutes_ThenEvery120Seconds()
    {
        var due = DueOffsetsMs(ScheduleContext.Degraded, 13);
        // 30,60,...,300 (10 rounds within five minutes), then 420,540,660
        Assert.Equal([30_000L, 60_000L, 90_000L, 120_000L, 150_000L, 180_000L, 210_000L, 240_000L, 270_000L, 300_000L, 420_000L, 540_000L, 660_000L], due);
    }

    [Fact]
    public void LinkAbsentAndConfirmedOffline_CheckAfter15_30_60_ThenEvery120Seconds()
    {
        Assert.Equal([15_000L, 30_000L, 60_000L, 180_000L, 300_000L], DueOffsetsMs(ScheduleContext.LinkAbsent, 5));
        Assert.Equal([15_000L, 30_000L, 60_000L, 180_000L, 300_000L], DueOffsetsMs(ScheduleContext.ConfirmedUpstreamOffline, 5));
    }

    [Fact]
    public void Recovering_FullRoundsAtZeroThirtyAndSixtySeconds()
    {
        Assert.Equal([0L, 30_000L, 60_000L, 90_000L], DueOffsetsMs(ScheduleContext.Recovering, 4));
    }

    [Fact]
    public void MeteredOrUnknown_EveryFiveMinutes_SleepAndPaused_ScheduleNothing()
    {
        Assert.Equal([300_000L, 600_000L], DueOffsetsMs(ScheduleContext.MeteredOrUnknownCost, 2));
        var sleep = new AdaptiveScheduler();
        sleep.Reset(ScheduleContext.SleepPauseOrRevoked, new SampleTime(0, SyntheticEvidence.FixtureOrigin));
        Assert.Null(sleep.NextDueMs);
        Assert.False(sleep.IsDue(new SampleTime(10_000_000, SyntheticEvidence.FixtureOrigin.AddSeconds(10_000))));
    }

    [Fact]
    public void SelectContext_RespectsPauseCostOnAcAndLinkAbsent()
    {
        Assert.Equal(ScheduleContext.SleepPauseOrRevoked, AdaptiveScheduler.SelectContext(UsabilityState.Healthy, true, CostClass.Unmetered, true, monitoringPaused: true));
        Assert.Equal(ScheduleContext.SleepPauseOrRevoked, AdaptiveScheduler.SelectContext(UsabilityState.Gap, true, CostClass.Unmetered, true, false));
        Assert.Equal(ScheduleContext.MeteredOrUnknownCost, AdaptiveScheduler.SelectContext(UsabilityState.Healthy, true, CostClass.Metered, true, false));
        Assert.Equal(ScheduleContext.SleepPauseOrRevoked, AdaptiveScheduler.SelectContext(UsabilityState.Healthy, true, CostClass.Unknown, meteredConsent: false, false));
        Assert.Equal(ScheduleContext.HealthyBattery, AdaptiveScheduler.SelectContext(UsabilityState.Healthy, false, CostClass.Unmetered, true, false));
        Assert.Equal(ScheduleContext.LinkAbsent, AdaptiveScheduler.SelectContext(UsabilityState.Offline, true, CostClass.Unmetered, true, false, linkAbsent: true));
    }

    [Fact]
    public void ProbePermissions_BatteryHasNoExternalEcho_MeteredNoOptionalProbes_SleepNone()
    {
        var ac = ProbePermissions.For(ScheduleContext.HealthyAc);
        Assert.True(ac.RoutineHttps && ac.ControlledDns && ac.GatewayEcho && ac.ExternalEcho);
        var battery = ProbePermissions.For(ScheduleContext.HealthyBattery);
        Assert.True(battery.RoutineHttps && battery.ControlledDns);
        Assert.False(battery.GatewayEcho || battery.ExternalEcho);
        var metered = ProbePermissions.For(ScheduleContext.MeteredOrUnknownCost);
        Assert.True(metered.RoutineHttps);
        Assert.False(metered.ControlledDns || metered.GatewayEcho || metered.ExternalEcho || metered.FullConfirmationRounds);
        var sleep = ProbePermissions.For(ScheduleContext.SleepPauseOrRevoked);
        Assert.False(sleep.RoutineHttps || sleep.ControlledDns || sleep.GatewayEcho || sleep.ExternalEcho);
        Assert.False(ProbePermissions.For(ScheduleContext.LinkAbsent).RoutineHttps);
    }

    [Fact]
    public void BudgetArithmetic_MatchesEvidencePlanningFormula()
    {
        var b = ProbeBudgets.Default;
        Assert.Equal(22.5 * 1024 * 1024, 2880.0 * b.EstimatedHttpsBytes, precision: 0);
        Assert.InRange(720.0 * b.EstimatedDnsBytes, 0.34 * 1024 * 1024, 0.36 * 1024 * 1024);
        Assert.InRange(4320.0 * b.EstimatedEchoBytes, 1.04 * 1024 * 1024, 1.06 * 1024 * 1024);
        Assert.Equal(32L * 1024 * 1024, b.HealthyAcBytesPerDay);
        Assert.Equal(12L * 1024 * 1024, b.BatteryBytesPerDay);
        Assert.Equal(4L * 1024 * 1024, b.MeteredBytesPerDay);
    }

    [Fact]
    public void Budget_ThresholdsNormalSlowExhausted_RollingDayPrune_IncludesInFlight()
    {
        var budget = new ProbeBudget(100_000, 0.20, 0.80);
        var t0 = Kit.T(0);
        Assert.Equal(BudgetMode.Normal, budget.Status(t0).Mode);
        Assert.Equal(80_000, budget.RoutineBytes);

        budget.RecordSpend(t0, 50_000);
        Assert.Equal(BudgetMode.Normal, budget.Status(t0).Mode);
        Assert.True(budget.CanSpend(t0, 20_000));

        budget.RecordSpend(Kit.T(10), 30_000);
        var slow = budget.Status(Kit.T(10));
        Assert.Equal(BudgetMode.SlowCadence, slow.Mode);
        Assert.Equal(0.8, slow.UsageFraction, 3);

        // In-flight work counts conservatively toward exhaustion.
        Assert.Equal(BudgetMode.Exhausted, budget.Status(Kit.T(10), inFlightBytes: 20_000).Mode);
        Assert.False(budget.CanSpend(Kit.T(10), 25_000, inFlightBytes: 0));
        Assert.True(budget.CanSpend(Kit.T(10), 19_000));

        // Rolling 24h: after a day the first spend leaves the window.
        var stateLater = budget.Status(Kit.T(86_401));
        Assert.Equal(BudgetMode.Normal, stateLater.Mode);
        Assert.Equal(30_000, stateLater.UsedBytes);
    }

    [Fact]
    public void Budget_RollsOverAndExhaustionStopsSpending()
    {
        var budget = new ProbeBudget(10_000, 0.20, 0.80);
        budget.RecordSpend(Kit.T(0), 10_000);
        Assert.Equal(BudgetMode.Exhausted, budget.Status(Kit.T(1)).Mode);
        Assert.False(budget.CanSpend(Kit.T(1), 1));
        budget.RecordSpend(Kit.T(86_400), 1_000);
        // At t=86_401 the old spend is older than 24h and pruned.
        var status = budget.Status(Kit.T(86_401));
        Assert.Equal(1_000, status.UsedBytes);
        Assert.Equal(BudgetMode.Normal, status.Mode);
    }

    [Fact]
    public void EndpointGate_EnforcesCadence_RetryAfterQuarantine_Disabled()
    {
        var target = SyntheticPolicies.StandardTargets()[0]; // interval 30s
        var gate = new EndpointGate();
        Assert.True(gate.CanProbe(target, Kit.T(100)));
        gate.RecordProbe(target.Id, Kit.T(100));
        Assert.False(gate.CanProbe(target, Kit.T(110)));
        Assert.True(gate.CanProbe(target, Kit.T(130)));

        gate.RetryAfter(target.Id, Kit.T(100), 120_000);
        Assert.True(gate.IsQuarantined(target.Id, Kit.T(150)));
        Assert.False(gate.CanProbe(target, Kit.T(150)));
        Assert.False(gate.CanProbe(target, Kit.T(219)));
        Assert.True(gate.CanProbe(target, Kit.T(220)));

        gate.Quarantine(target.Id, Kit.T(300), 60_000);
        Assert.False(gate.CanProbe(target, Kit.T(330)));
        Assert.False(gate.CanProbe(target with { Enabled = false }, Kit.T(500)));
    }
}
