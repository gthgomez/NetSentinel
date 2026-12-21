namespace NetSentinel.Core;

public enum CoverageSampleOutcome
{
    Good = 0,
    Degraded = 1,
    Bad = 2,
    Mixed = 3,
}

public sealed record CoverageSample(long AtMs, string PathToken, string EpochId, CoverageSampleOutcome Outcome, long StaleAfterMs = 30_000, bool GapBefore = false);

public sealed record CoverageGap(long StartMs, long EndMs, GapReason Reason = GapReason.None);

public sealed record BadSpan(long FirstBadMs, long LastBadMs, int BadSamples, bool FollowedByVerifiedRecovery)
{
    public long SpanMs => Math.Max(0, LastBadMs - FirstBadMs);
}

public sealed record AvailabilityReport
{
    public long WindowStartMs { get; init; }
    public long WindowEndMs { get; init; }
    public long WindowMs => Math.Max(0, WindowEndMs - WindowStartMs);
    public long MonitoredMs { get; init; }
    public long GoodMs { get; init; }
    public long BadMs { get; init; }
    public long DegradedUsableMs { get; init; }
    public long UncertainMs { get; init; }
    public long UnmonitoredMs { get; init; }
    public long GapMs { get; init; }
    public int ValidSamples { get; init; }
    public int VerifiedFailureSamples { get; init; }
    public int EpisodeCount { get; init; }
    public int UnresolvedEpisodeCount { get; init; }
    public long BackupCoveredMs { get; init; }
    /// <summary>good / (good + bad); null when the denominator is zero (shown as unknown).</summary>
    public double? GoodRatio { get; init; }
    /// <summary>Monitored time relative to selected wall time; null when the window is empty.</summary>
    public double? MonitoredCoverage { get; init; }
    public IReadOnlyList<BadSpan> BadSpans { get; init; } = [];
    public IReadOnlyList<string> Notes { get; init; } = [];
}

/// <summary>
/// Availability mathematics from Evidence.md. Samples are partitioned into intervals only when they
/// are adjacent valid same-scope samples within 1.5x the scheduled interval with no gap or epoch
/// break. Isolated failures have zero measured duration. No extrapolation across disconnects, no
/// counterfactual savings claims.
/// </summary>
public static class AvailabilityCalculator
{
    public static AvailabilityReport Compute(
        long windowStartMs,
        long windowEndMs,
        IReadOnlyList<CoverageSample> samples,
        IReadOnlyList<CoverageGap>? gaps = null,
        IReadOnlyList<long>? recoveryConfirmedMs = null,
        IReadOnlyList<(long StartMs, long EndMs)>? primaryImpairedIntervals = null,
        IReadOnlyList<(long StartMs, long EndMs)>? backupGoodIntervals = null)
    {
        var ordered = samples.Where(s => s.AtMs >= windowStartMs && s.AtMs <= windowEndMs).OrderBy(s => s.AtMs).ToList();
        var gapList = (gaps ?? []).Where(g => g.EndMs > windowStartMs && g.StartMs < windowEndMs).ToList();
        var notes = new List<string>();

        long good = 0, bad = 0, degraded = 0, uncertain = 0, monitored = 0;
        var badSpans = new List<BadSpan>();
        var badSamples = ordered.Where(s => s.Outcome == CoverageSampleOutcome.Bad).ToList();

        for (var i = 0; i + 1 < ordered.Count; i++)
        {
            var a = ordered[i];
            var b = ordered[i + 1];
            if (!string.Equals(a.PathToken, b.PathToken, StringComparison.Ordinal)) continue;
            if (!string.Equals(a.EpochId, b.EpochId, StringComparison.Ordinal)) continue;
            if (b.AtMs <= a.AtMs) continue;
            if (!WithinStale(a, b)) continue;
            if (a.GapBefore || b.GapBefore) continue;
            if (OverlapsAny(a.AtMs, b.AtMs, gapList.Select(g => (g.StartMs, g.EndMs)))) continue;

            var start = Math.Max(a.AtMs, windowStartMs);
            var end = Math.Min(b.AtMs, windowEndMs);
            if (end <= start) continue;
            var duration = end - start;
            monitored += duration;

            if (a.Outcome == CoverageSampleOutcome.Good && b.Outcome == CoverageSampleOutcome.Good) good += duration;
            else if (a.Outcome == CoverageSampleOutcome.Bad && b.Outcome == CoverageSampleOutcome.Bad) bad += duration;
            else if (a.Outcome == CoverageSampleOutcome.Degraded && b.Outcome == CoverageSampleOutcome.Degraded) degraded += duration;
            else uncertain += duration;
        }

        // Bad runs / episodes.
        var recoveryTimes = (recoveryConfirmedMs ?? []).OrderBy(x => x).ToList();
        var runs = new List<List<CoverageSample>>();
        foreach (var sample in badSamples)
        {
            if (runs.Count == 0) { runs.Add([sample]); continue; }
            var lastRun = runs[^1];
            var lastBad = lastRun[^1];
            // Consecutive bad samples (no good sample in between) stay in the same run.
            var between = ordered.Where(s => s.AtMs > lastBad.AtMs && s.AtMs < sample.AtMs && s.Outcome != CoverageSampleOutcome.Bad).ToList();
            if (between.Count == 0) lastRun.Add(sample);
            else runs.Add([sample]);
        }

        // Split runs into episodes only when recovery was confirmed between them.
        var episodes = new List<List<CoverageSample>>();
        foreach (var run in runs)
        {
            if (episodes.Count == 0) { episodes.Add([.. run]); continue; }
            var previousEnd = episodes[^1][^1].AtMs;
            var currentStart = run[0].AtMs;
            var recoveredBetween = recoveryTimes.Any(r => r > previousEnd && r < currentStart);
            if (recoveredBetween) episodes.Add([.. run]);
            else episodes[^1].AddRange(run);
        }

        var unresolved = 0;
        foreach (var episode in episodes)
        {
            // Split episode into contiguous spans of bad samples within the same run structure.
            var spanFirst = episode[0];
            var spanLast = spanFirst;
            var spanCount = 1;
            var episodeSpans = new List<(CoverageSample First, CoverageSample Last, int Count)>();
            for (var i = 1; i < episode.Count; i++)
            {
                var current = episode[i];
                var anyGoodBetween = ordered.Any(s => s.AtMs > spanLast.AtMs && s.AtMs < current.AtMs && s.Outcome is CoverageSampleOutcome.Good or CoverageSampleOutcome.Degraded);
                if (anyGoodBetween)
                {
                    episodeSpans.Add((spanFirst, spanLast, spanCount));
                    spanFirst = current;
                    spanCount = 0;
                }
                spanLast = current;
                spanCount++;
            }
            episodeSpans.Add((spanFirst, spanLast, spanCount));

            var finalBad = episode[^1].AtMs;
            var followedByRecovery = recoveryTimes.Any(r => r > finalBad && r <= windowEndMs);
            if (!followedByRecovery) unresolved++;
            foreach (var (first, last, count) in episodeSpans)
                badSpans.Add(new BadSpan(first.AtMs, last.AtMs, count, followedByRecovery));
        }

        var gapMs = MergeOverlaps(gapList.Select(g => (Math.Max(g.StartMs, windowStartMs), Math.Min(g.EndMs, windowEndMs))));
        var unmonitored = Math.Max(0, (windowEndMs - windowStartMs) - monitored);
        var denominator = good + bad;
        double? goodRatio = denominator > 0 ? (double)good / denominator : null;
        double? coverage = windowEndMs > windowStartMs ? (double)monitored / (windowEndMs - windowStartMs) : null;

        long backupCovered = 0;
        if (primaryImpairedIntervals is not null && backupGoodIntervals is not null)
            backupCovered = IntersectionMs(primaryImpairedIntervals, backupGoodIntervals, windowStartMs, windowEndMs);

        if (denominator == 0) notes.Add("No like-outcome interval denominator: availability ratio is unknown.");
        if (unresolved > 0) notes.Add($"{unresolved} episode(s) end without verified recovery confirmation.");
        if (gapMs > 0) notes.Add("Gaps are reported separately and never extrapolated.");
        if (backupCovered > 0) notes.Add("Backup-covered time is the intersection of independent primary impairment and verified backup good time.");

        return new AvailabilityReport
        {
            WindowStartMs = windowStartMs,
            WindowEndMs = windowEndMs,
            MonitoredMs = monitored,
            GoodMs = good,
            BadMs = bad,
            DegradedUsableMs = degraded,
            UncertainMs = uncertain,
            UnmonitoredMs = unmonitored,
            GapMs = gapMs,
            ValidSamples = ordered.Count,
            VerifiedFailureSamples = badSamples.Count,
            EpisodeCount = episodes.Count,
            UnresolvedEpisodeCount = unresolved,
            BackupCoveredMs = backupCovered,
            GoodRatio = goodRatio,
            MonitoredCoverage = coverage,
            BadSpans = badSpans,
            Notes = notes,
        };
    }

    private static bool WithinStale(CoverageSample a, CoverageSample b)
    {
        var limit = Math.Max(a.StaleAfterMs, 1) * 3 / 2;
        return b.AtMs - a.AtMs <= limit;
    }

    private static bool OverlapsAny(long start, long end, IEnumerable<(long Start, long End)> intervals)
    {
        foreach (var (s, e) in intervals)
            if (s < end && start < e) return true;
        return false;
    }

    private static long MergeOverlaps(IEnumerable<(long Start, long End)> intervals)
    {
        var ordered = intervals.Where(i => i.End > i.Start).OrderBy(i => i.Start).ToList();
        long total = 0;
        long curStart = 0, curEnd = 0;
        var any = false;
        foreach (var (s, e) in ordered)
        {
            if (!any) { curStart = s; curEnd = e; any = true; continue; }
            if (s <= curEnd) curEnd = Math.Max(curEnd, e);
            else { total += curEnd - curStart; curStart = s; curEnd = e; }
        }
        if (any) total += curEnd - curStart;
        return total;
    }

    public static long IntersectionMs(IReadOnlyList<(long StartMs, long EndMs)> left, IReadOnlyList<(long StartMs, long EndMs)> right, long clipStartMs, long clipEndMs)
    {
        // Subtract union of intervals from total by merging both sets and intersecting.
        var a = left.Where(i => i.EndMs > i.StartMs).OrderBy(i => i.StartMs).ToList();
        var b = right.Where(i => i.EndMs > i.StartMs).OrderBy(i => i.StartMs).ToList();
        long total = 0;
        int i = 0, j = 0;
        while (i < a.Count && j < b.Count)
        {
            var s = Math.Max(Math.Max(a[i].StartMs, b[j].StartMs), clipStartMs);
            var e = Math.Min(Math.Min(a[i].EndMs, b[j].EndMs), clipEndMs);
            if (e > s) total += e - s;
            if (a[i].EndMs < b[j].EndMs) i++; else j++;
        }
        return total;
    }
}
