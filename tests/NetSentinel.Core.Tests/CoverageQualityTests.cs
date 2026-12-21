using NetSentinel.Core;
using Xunit;

namespace NetSentinel.Core.Tests;

public class CoverageQualityTests
{
    private static CoverageSample S(long atSeconds, CoverageSampleOutcome outcome, string path = "home", string epoch = "e1", bool gapBefore = false, long stale = 30_000)
        => new((long)(atSeconds * 1000), path, epoch, outcome, stale, gapBefore);

    [Fact]
    public void LikeOutcomeIntervals_AccrueGoodTime_GoodRatioAndCoverage()
    {
        var samples = Enumerable.Range(0, 11).Select(i => S(i * 30, CoverageSampleOutcome.Good)).ToList();
        var report = AvailabilityCalculator.Compute(0, 300_000, samples);
        Assert.Equal(300_000, report.GoodMs);
        Assert.Equal(0, report.BadMs);
        Assert.Equal(0, report.UncertainMs);
        Assert.Equal(300_000, report.MonitoredMs);
        Assert.Equal(1.0, report.GoodRatio);
        Assert.Equal(1.0, report.MonitoredCoverage);
        Assert.Equal(11, report.ValidSamples);
        Assert.Empty(report.BadSpans);
    }

    [Fact]
    public void IsolatedFailure_HasZeroMeasuredDuration_ButCountsVerifiedFailureSampleAndSpan()
    {
        var samples = new[]
        {
            S(0, CoverageSampleOutcome.Good), S(30, CoverageSampleOutcome.Good), S(60, CoverageSampleOutcome.Good),
            S(90, CoverageSampleOutcome.Bad),
            S(120, CoverageSampleOutcome.Good), S(150, CoverageSampleOutcome.Good),
        };
        var report = AvailabilityCalculator.Compute(0, 150_000, samples);
        Assert.Equal(90_000, report.GoodMs); // 0-30, 30-60, 120-150
        Assert.Equal(0, report.BadMs);
        Assert.Equal(60_000, report.UncertainMs); // edges good<->bad
        Assert.Equal(1, report.VerifiedFailureSamples);
        var span = Assert.Single(report.BadSpans);
        Assert.Equal(90_000, span.FirstBadMs);
        Assert.Equal(90_000, span.LastBadMs);
        Assert.Equal(0, span.SpanMs);
        Assert.Equal(1, span.BadSamples);
        Assert.Equal(1, report.EpisodeCount);
        Assert.Equal(1, report.UnresolvedEpisodeCount);
        Assert.Equal(1.0, report.GoodRatio); // good/(good+bad) with zero bad time
    }

    [Fact]
    public void TwoConsecutiveBadSamples_AccrueBoundedBadSpan()
    {
        var samples = new[]
        {
            S(0, CoverageSampleOutcome.Good), S(30, CoverageSampleOutcome.Bad), S(60, CoverageSampleOutcome.Bad), S(90, CoverageSampleOutcome.Good),
        };
        var report = AvailabilityCalculator.Compute(0, 90_000, samples);
        Assert.Equal(30_000, report.BadMs);
        Assert.Equal(0, report.GoodMs);
        Assert.Equal(60_000, report.UncertainMs);
        var span = Assert.Single(report.BadSpans);
        Assert.Equal(30_000, span.FirstBadMs);
        Assert.Equal(60_000, span.LastBadMs);
        Assert.Equal(30_000, span.SpanMs);
        Assert.Equal(2, span.BadSamples);
        Assert.Equal(0.0, report.GoodRatio);
    }

    [Fact]
    public void StaleEpochPathAndGapBreaks_DropIntervals_NoExtrapolation()
    {
        // 50 s spacing exceeds 1.5 x 30 s stale threshold: no interval credited.
        var stale = AvailabilityCalculator.Compute(0, 50_000, [S(0, CoverageSampleOutcome.Good), S(50, CoverageSampleOutcome.Good)]);
        Assert.Equal(0, stale.MonitoredMs);
        Assert.Null(stale.GoodRatio);
        Assert.Contains(stale.Notes, n => n.Contains("unknown", StringComparison.OrdinalIgnoreCase));

        // Different epoch or path: no interval.
        var crossEpoch = AvailabilityCalculator.Compute(0, 60_000, [S(0, CoverageSampleOutcome.Good, epoch: "e1"), S(30, CoverageSampleOutcome.Good, epoch: "e2")]);
        Assert.Equal(0, crossEpoch.MonitoredMs);
        var crossPath = AvailabilityCalculator.Compute(0, 60_000, [S(0, CoverageSampleOutcome.Good, path: "a"), S(30, CoverageSampleOutcome.Good, path: "b")]);
        Assert.Equal(0, crossPath.MonitoredMs);

        // Gap overlapping an interval excludes it and is reported separately.
        var samples = new[] { S(0, CoverageSampleOutcome.Good), S(30, CoverageSampleOutcome.Good), S(60, CoverageSampleOutcome.Good), S(90, CoverageSampleOutcome.Good) };
        var report = AvailabilityCalculator.Compute(0, 90_000, samples, gaps: [new CoverageGap(25_000, 50_000, GapReason.SleepOrResume)]);
        Assert.Equal(30_000, report.GoodMs); // only the 60-90 interval does not overlap the gap
        Assert.Equal(25_000, report.GapMs);
        Assert.Equal(60_000, report.UnmonitoredMs);
        Assert.Equal(1.0 / 3.0, report.MonitoredCoverage!.Value, 3);
        Assert.NotEmpty(report.Notes);
    }

    [Fact]
    public void EpisodesSplitOnlyByConfirmedRecovery_UnresolvedSplitsFlagged()
    {
        var samples = new[]
        {
            S(0, CoverageSampleOutcome.Good), S(30, CoverageSampleOutcome.Bad), S(60, CoverageSampleOutcome.Good),
            S(90, CoverageSampleOutcome.Bad), S(120, CoverageSampleOutcome.Good),
        };
        var merged = AvailabilityCalculator.Compute(0, 120_000, samples);
        Assert.Equal(1, merged.EpisodeCount);
        Assert.Equal(2, merged.BadSpans.Count);

        var split = AvailabilityCalculator.Compute(0, 120_000, samples, recoveryConfirmedMs: [75_000]);
        Assert.Equal(2, split.EpisodeCount);
        Assert.Equal(1, split.UnresolvedEpisodeCount);
        Assert.True(split.BadSpans[0].FollowedByVerifiedRecovery);
        Assert.False(split.BadSpans[1].FollowedByVerifiedRecovery);
    }

    [Fact]
    public void DegradedUsableTime_IsSeparateFromGoodAndBad()
    {
        var samples = new[]
        {
            S(0, CoverageSampleOutcome.Good), S(30, CoverageSampleOutcome.Good),
            S(60, CoverageSampleOutcome.Degraded), S(90, CoverageSampleOutcome.Degraded), S(120, CoverageSampleOutcome.Degraded),
        };
        var report = AvailabilityCalculator.Compute(0, 120_000, samples);
        Assert.Equal(30_000, report.GoodMs);
        Assert.Equal(60_000, report.DegradedUsableMs);
        Assert.Equal(30_000, report.UncertainMs);
        Assert.Equal(0, report.BadMs);
    }

    [Fact]
    public void BackupCoveredTime_IsIntersectionOfPrimaryImpairmentAndVerifiedBackupGoodTime()
    {
        long intersection = AvailabilityCalculator.IntersectionMs([(0, 100_000)], [(50_000, 150_000)], 0, 200_000);
        Assert.Equal(50_000, intersection);
        long complex = AvailabilityCalculator.IntersectionMs([(0, 40_000), (60_000, 100_000)], [(20_000, 80_000)], 0, 200_000);
        Assert.Equal(40_000, complex);
        var report = AvailabilityCalculator.Compute(0, 200_000, [S(0, CoverageSampleOutcome.Good), S(30, CoverageSampleOutcome.Good)],
            primaryImpairedIntervals: [(0, 100_000)], backupGoodIntervals: [(50_000, 150_000)]);
        Assert.Equal(50_000, report.BackupCoveredMs);
        Assert.Contains(report.Notes, n => n.Contains("intersection", StringComparison.OrdinalIgnoreCase));
    }

    // ---------------------------------------------------------------- Quality
    private static QualityBaseline ReadyBaseline()
    {
        var samples = new List<(long, double)>();
        for (var day = 0; day < 4; day++)
            for (var i = 0; i < 30; i++)
                samples.Add((day, 20.0 + (i % 5) * 0.5)); // median 21, MAD ~1
        return QualityBaselineCalculator.Build("wifi/v4/alpha", samples);
    }

    private static QualityGroupWindow Group(string name, int sent, int completed, double rtt, bool webFailure = false, double spread = 0)
    {
        var rtts = Enumerable.Range(0, completed).Select(i => rtt + (i % 2 == 0 ? 0 : spread)).ToList();
        return new QualityGroupWindow(name, sent, completed, rtts, webFailure);
    }

    [Fact]
    public void Baseline_Requires100SuccessesAcross3Days()
    {
        var ready = ReadyBaseline();
        Assert.True(ready.Ready);
        Assert.Equal(120, ready.SuccessCount);
        Assert.Equal(4, ready.DistinctDays);
        Assert.InRange(ready.MedianRttMs, 20.5, 22.0);
        Assert.True(ready.MadMs > 0);

        var tooFew = QualityBaselineCalculator.Build("x", Enumerable.Range(0, 99).Select(i => ((long)(i % 5), 20.0)).ToList());
        Assert.False(tooFew.Ready);
        var tooFewDays = QualityBaselineCalculator.Build("x", Enumerable.Range(0, 200).Select(i => ((long)(i % 2), 20.0)).ToList());
        Assert.False(tooFewDays.Ready);
    }

    [Fact]
    public void QualityWindow_Requires20SamplesPerGroupAcrossTwoGroups_AndThresholds()
    {
        var baseline = ReadyBaseline();
        // Baseline median ~21, MAD small => threshold max(40, 4*MAD) => high median threshold ~61; 1.5x=31.5 => 62.
        var high = new QualityWindow("w1", [Group("alpha", 20, 20, 100), Group("beta", 20, 20, 100)]);
        var result = QualityEvaluator.EvaluateWindow(high, baseline);
        Assert.True(result.HasEnoughSamples);
        Assert.True(result.Qualifying);
        Assert.Equal(2, result.LatencyHighGroups.Count);

        var lowSamples = new QualityWindow("w1", [Group("alpha", 12, 12, 100), Group("beta", 20, 20, 100)]);
        var inconclusive = QualityEvaluator.EvaluateWindow(lowSamples, baseline);
        Assert.False(inconclusive.HasEnoughSamples);
        Assert.False(inconclusive.Qualifying);

        var moderateBelow = new QualityWindow("w1", [Group("alpha", 25, 25, 40), Group("beta", 25, 25, 40)]);
        Assert.False(QualityEvaluator.EvaluateWindow(moderateBelow, baseline).Qualifying); // 1.5x baseline check fails (40 < 1.5*~21? 31.5.. 40>31.5 actually; threshold max(61,31.5)=61 → below)

        var loss = new QualityWindow("w1", [Group("alpha", 20, 17, 21, webFailure: true), Group("beta", 20, 17, 21, webFailure: true)]);
        var lossResult = QualityEvaluator.EvaluateWindow(loss, baseline);
        Assert.True(lossResult.Qualifying);
        Assert.Equal(2, lossResult.LossHighGroups.Count);

        var lossNoWeb = new QualityWindow("w1", [Group("alpha", 20, 15, 21, webFailure: false), Group("beta", 20, 15, 21, webFailure: false)]);
        Assert.False(QualityEvaluator.EvaluateWindow(lossNoWeb, baseline).Qualifying);
    }

    [Fact]
    public void QualityMonitor_ColdStartWarningAlertLowSampleInconclusiveClearanceNeedsTwoWindows()
    {
        var cold = new QualityMonitor(QualityBaselineCalculator.Build("x", [(0, 20.0)]));
        Assert.Equal(QualityState.ColdStart, cold.State);
        var coldDecision = cold.OnWindow(new QualityWindow("w", [Group("alpha", 25, 25, 100), Group("beta", 25, 25, 100)]));
        Assert.False(coldDecision.AlertRaised);
        Assert.Equal(QualityState.ColdStart, cold.State);

        var baseline = ReadyBaseline();
        var monitor = new QualityMonitor(baseline);
        var highWindow = new QualityWindow("high", [Group("alpha", 25, 25, 110), Group("beta", 25, 25, 110)]);
        var lowWindow = new QualityWindow("low", [Group("alpha", 25, 25, 22), Group("beta", 25, 25, 22)]);

        var d1 = monitor.OnWindow(highWindow);
        Assert.Equal(QualityState.Warning, d1.State);
        Assert.False(d1.AlertRaised);
        var d2 = monitor.OnWindow(highWindow);
        Assert.Equal(QualityState.Alert, d2.State);
        Assert.True(d2.AlertRaised);

        // Low sample count is inconclusive: alert stays, no clear.
        var d3 = monitor.OnWindow(new QualityWindow("low-sample", [Group("alpha", 10, 10, 22), Group("beta", 10, 10, 22)]));
        Assert.Equal(QualityState.Alert, d3.State);
        Assert.False(d3.AlertCleared);

        // First below-clearance window: Clearing; second clears.
        var d4 = monitor.OnWindow(lowWindow);
        Assert.Equal(QualityState.Clearing, d4.State);
        Assert.False(d4.AlertCleared);
        var d5 = monitor.OnWindow(lowWindow);
        Assert.Equal(QualityState.Normal, d5.State);
        Assert.True(d5.AlertCleared);
    }

    [Fact]
    public void QualityMonitor_LossAlert_AndMixedGroupsBetweenWindowsDoNotRaise()
    {
        var baseline = ReadyBaseline();
        var monitor = new QualityMonitor(baseline);
        var w1 = new QualityWindow("w1", [Group("alpha", 20, 18, 21, webFailure: true), Group("beta", 20, 20, 21)]);
        Assert.False(QualityEvaluator.EvaluateWindow(w1, baseline).Qualifying); // only one group lossy
        var d1 = monitor.OnWindow(w1);
        Assert.Equal(QualityState.Warning, d1.State);

        var w2 = new QualityWindow("w2", [Group("alpha", 25, 25, 110), Group("beta", 25, 25, 110)]);
        Assert.Equal(QualityState.Warning, monitor.OnWindow(w2).State);
        var w3 = new QualityWindow("w3", [Group("gamma", 25, 25, 110), Group("delta", 25, 25, 110)]);
        var d3 = monitor.OnWindow(w3);
        Assert.Equal(QualityState.Warning, d3.State);
        Assert.False(d3.AlertRaised);
    }
}
