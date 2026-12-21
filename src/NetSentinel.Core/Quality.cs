namespace NetSentinel.Core;

public sealed record QualityBaseline(string CohortKey, int SuccessCount, int DistinctDays, double MedianRttMs, double MadMs, bool Ready)
{
    public double ThresholdExcessMs => Math.Max(40.0, 4.0 * MadMs);
    public double HighLatencyThresholdMs => Math.Max(MedianRttMs + ThresholdExcessMs, 1.5 * MedianRttMs);
    public double HalfExcessThresholdMs => MedianRttMs + ThresholdExcessMs / 2.0;
}

public static class QualityBaselineCalculator
{
    public const int MinimumSuccesses = 100;
    public const int MinimumDistinctDays = 3;

    public static QualityBaseline Build(string cohortKey, IReadOnlyList<(long DayIndex, double RttMs)> healthySamples)
    {
        var values = healthySamples.Select(s => s.RttMs).OrderBy(x => x).ToList();
        var distinctDays = healthySamples.Select(s => s.DayIndex).Distinct().Count();
        var median = values.Count > 0 ? Median(values) : 0;
        var deviations = values.Select(v => Math.Abs(v - median)).OrderBy(x => x).ToList();
        var mad = deviations.Count > 0 ? Median(deviations) : 0;
        return new QualityBaseline(cohortKey, values.Count, distinctDays, median, mad,
            values.Count >= MinimumSuccesses && distinctDays >= MinimumDistinctDays);
    }

    public static double Median(IReadOnlyList<double> sortedOrUnsorted)
    {
        if (sortedOrUnsorted.Count == 0) return 0;
        var sorted = sortedOrUnsorted.OrderBy(x => x).ToArray();
        var mid = sorted.Length / 2;
        return sorted.Length % 2 == 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2.0;
    }
}

/// <summary>Samples from one dependency group within one 5-minute window.</summary>
public sealed record QualityGroupWindow(string Group, int Sent, int Completed, IReadOnlyList<double> RttSamplesMs, bool CorroboratingWebFailure)
{
    public double LossFraction => Sent <= 0 ? 0 : (double)(Sent - Completed) / Sent;
    public bool LowSampleCount(int minimum = 20) => Sent < minimum;
}

public sealed record QualityWindow(string Label, IReadOnlyList<QualityGroupWindow> Groups);

public sealed record QualityWindowResult(
    bool HasEnoughSamples,
    IReadOnlySet<string> LatencyHighGroups,
    IReadOnlySet<string> LossHighGroups,
    IReadOnlyDictionary<string, double> GroupMediansMs,
    bool Qualifying,
    bool BelowClearance);

public enum QualityState
{
    ColdStart = 0,
    Normal = 1,
    Warning = 2,
    Alert = 3,
    Clearing = 4,
}

public sealed record QualityDecision(QualityState State, QualityState Previous, bool AlertRaised, bool AlertCleared, string Reason);

/// <summary>
/// Initial Q rules from Evidence.md. Thresholds are proposed until qualification. Q never triggers a
/// network switch; it can only contribute to a Degraded/Congestion presentation.
/// </summary>
public static class QualityEvaluator
{
    public const int MinimumSamplesPerGroup = 20;
    public const double LossThreshold = 0.10;
    public const double ClearLossThreshold = 0.05;

    public static QualityWindowResult EvaluateWindow(QualityWindow window, QualityBaseline baseline)
    {
        var medians = new Dictionary<string, double>(StringComparer.Ordinal);
        var latencyHigh = new HashSet<string>(StringComparer.Ordinal);
        var lossHigh = new HashSet<string>(StringComparer.Ordinal);

        if (!baseline.Ready)
        {
            return new QualityWindowResult(false, latencyHigh, lossHigh, medians, false, false);
        }

        var enough = true;
        foreach (var group in window.Groups)
        {
            medians[group.Group] = group.Completed > 0 ? QualityBaselineCalculator.Median(group.RttSamplesMs) : double.NaN;
            if (group.LowSampleCount(MinimumSamplesPerGroup)) { enough = false; continue; }
            var median = medians[group.Group];
            if (median > baseline.HighLatencyThresholdMs) latencyHigh.Add(group.Group);
            if (group.LossFraction >= LossThreshold && group.CorroboratingWebFailure) lossHigh.Add(group.Group);
        }
        if (!enough || window.Groups.Count < 2)
            return new QualityWindowResult(false, latencyHigh, lossHigh, medians, false, false);

        var qualifying = latencyHigh.Count >= 2 || lossHigh.Count >= 2;
        var belowClearance = window.Groups.All(g =>
            !g.LowSampleCount(MinimumSamplesPerGroup) &&
            ((double.IsNaN(medians[g.Group]) || medians[g.Group] < baseline.HalfExcessThresholdMs) && g.LossFraction < ClearLossThreshold));
        return new QualityWindowResult(true, latencyHigh, lossHigh, medians, qualifying, belowClearance);
    }
}

/// <summary>Stateful Q tracker over consecutive 5-minute windows. Low sample counts are inconclusive.</summary>
public sealed class QualityMonitor
{
    private readonly QualityBaseline _baseline;
    private QualityState _state = QualityState.Normal;
    private QualityState _previous = QualityState.Normal;
    private IReadOnlySet<string> _lastHighGroups = new HashSet<string>(StringComparer.Ordinal);

    public QualityMonitor(QualityBaseline baseline)
    {
        _baseline = baseline;
        if (!baseline.Ready) _state = QualityState.ColdStart;
        _previous = _state;
    }

    public QualityState State => _state;

    public QualityDecision OnWindow(QualityWindow window)
    {
        var previous = _state;
        if (!_baseline.Ready)
        {
            _previous = previous;
            _state = QualityState.ColdStart;
            return new QualityDecision(_state, previous, false, false, "Baseline not ready (needs 100 successes over at least 3 days).");
        }

        var result = QualityEvaluator.EvaluateWindow(window, _baseline);
        if (!result.HasEnoughSamples)
        {
            // Low sample count is inconclusive: never raise or clear.
            _previous = previous;
            return new QualityDecision(_state, previous, false, false, "Fewer than 20 samples per group in at least two groups; inconclusive.");
        }

        var highGroups = new HashSet<string>(result.LatencyHighGroups, StringComparer.Ordinal);
        highGroups.UnionWith(result.LossHighGroups);
        var sameGroups = highGroups.Intersect(_lastHighGroups, StringComparer.Ordinal).Count() >= 2;

        bool raised = false, cleared = false;
        if (result.Qualifying)
        {
            if (previous == QualityState.Alert || previous == QualityState.Clearing)
            {
                _state = QualityState.Alert;
                _lastHighGroups = highGroups;
                _previous = previous;
                return new QualityDecision(_state, previous, false, false, "Threshold still met; alert persists.");
            }
            if (previous == QualityState.Warning && sameGroups)
            {
                _state = QualityState.Alert;
                raised = true;
            }
            else if (previous == QualityState.Warning)
            {
                _state = QualityState.Warning; // groups not the same across windows
            }
            else
            {
                _state = QualityState.Warning;
            }
            _lastHighGroups = highGroups;
        }
        else if (result.BelowClearance)
        {
            if (previous == QualityState.Alert || previous == QualityState.Clearing)
            {
                if (previous == QualityState.Clearing)
                {
                    _state = QualityState.Normal;
                    cleared = true;
                }
                else
                {
                    _state = QualityState.Clearing;
                }
            }
            else
            {
                _state = QualityState.Normal;
            }
            _lastHighGroups = highGroups;
        }
        else
        {
            if (previous == QualityState.Alert) _state = QualityState.Clearing;
            else if (previous == QualityState.Clearing) _state = QualityState.Clearing;
            else _state = QualityState.Warning;
        }

        _previous = previous;
        return new QualityDecision(_state, previous, raised, cleared,
            raised ? "Q raised: two consecutive qualifying 5-minute windows across two independent groups."
            : cleared ? "Q cleared: two consecutive windows below half excess or below 5% loss."
            : $"Quality state {_state}.");
    }
}
