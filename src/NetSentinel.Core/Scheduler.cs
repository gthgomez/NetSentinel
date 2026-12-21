namespace NetSentinel.Core;

public enum ScheduleContext
{
    HealthyAc = 0,
    HealthyBattery = 1,
    Suspect = 2,
    Degraded = 3,
    LinkAbsent = 4,
    ConfirmedUpstreamOffline = 5,
    Recovering = 6,
    MeteredOrUnknownCost = 7,
    SleepPauseOrRevoked = 8,
}

/// <summary>
/// Adaptive cadence from Evidence.md. Pure timing decisions; the caller owns timers and probes.
/// Frequencies are per effective view (never multiplied by interface count). Sleep/pause/revoked
/// permission schedules nothing and never holds wake timers.
/// </summary>
public sealed class AdaptiveScheduler
{
    private ScheduleContext _context = ScheduleContext.HealthyAc;
    private long _contextStartedMs;
    private int _step;
    private long? _nextDueMs;

    public ScheduleContext Context => _context;
    public long? NextDueMs => _nextDueMs;
    public int Step => _step;

    public void Reset(ScheduleContext context, SampleTime at)
    {
        _context = context;
        _contextStartedMs = at.MonotonicMs;
        _step = 0;
        _nextDueMs = ComputeNext(context, 0, 0, at.MonotonicMs);
    }

    public void SetContext(ScheduleContext context, SampleTime at)
    {
        if (context == _context) return;
        Reset(context, at);
    }

    public bool IsDue(SampleTime now) => _nextDueMs is { } due && now.MonotonicMs >= due;
    public double? SecondsUntilDue(SampleTime now) => _nextDueMs is { } due ? Math.Max(0, (due - now.MonotonicMs) / 1000.0) : null;

    /// <summary>Call after a round for this context completed (or was skipped) to schedule the next one.</summary>
    public void OnRoundCompleted(SampleTime at)
    {
        var elapsedAtCompletion = at.MonotonicMs - _contextStartedMs;
        _step++;
        _nextDueMs = ComputeNext(_context, _step, elapsedAtCompletion, _contextStartedMs);
    }

    /// <summary>Context change caused by engine state, with elapsed timers preserved as needed.</summary>
    public void SyncFromEngine(UsabilityState state, SampleTime now, bool onAcPower, CostClass cost, bool meteredConsent, bool monitoringPaused, bool linkAbsent = false)
    {
        var context = SelectContext(state, onAcPower, cost, meteredConsent, monitoringPaused, linkAbsent);
        if (context != _context) Reset(context, now);
    }

    public static ScheduleContext SelectContext(UsabilityState state, bool onAcPower, CostClass cost, bool meteredConsent, bool monitoringPaused, bool linkAbsent = false)
    {
        if (monitoringPaused || state == UsabilityState.Gap) return ScheduleContext.SleepPauseOrRevoked;
        if (cost != CostClass.Unmetered)
            return meteredConsent ? ScheduleContext.MeteredOrUnknownCost : ScheduleContext.SleepPauseOrRevoked;
        if (linkAbsent) return ScheduleContext.LinkAbsent;
        return state switch
        {
            UsabilityState.Healthy or UsabilityState.Assessing or UsabilityState.Unknown => onAcPower ? ScheduleContext.HealthyAc : ScheduleContext.HealthyBattery,
            UsabilityState.Suspect => ScheduleContext.Suspect,
            UsabilityState.Degraded or UsabilityState.SignInNeeded => ScheduleContext.Degraded,
            UsabilityState.Recovering => ScheduleContext.Recovering,
            UsabilityState.Offline => ScheduleContext.ConfirmedUpstreamOffline,
            _ => ScheduleContext.SleepPauseOrRevoked,
        };
    }

    /// <summary>Delay in seconds before the next probe round for this context, step and elapsed time.</summary>
    public static long? NextDelaySeconds(ScheduleContext context, int step, long elapsedMs)
    {
        return context switch
        {
            ScheduleContext.HealthyAc => 30,
            ScheduleContext.HealthyBattery => 90,
            ScheduleContext.Suspect => step switch
            {
                0 => 0,
                1 => 10,
                2 => 10,
                _ => 30,
            },
            ScheduleContext.Degraded => elapsedMs < 300_000 ? 30 : 120,
            ScheduleContext.LinkAbsent or ScheduleContext.ConfirmedUpstreamOffline => step switch
            {
                0 => 15,
                1 => 15,
                2 => 30,
                _ => 120,
            },
            ScheduleContext.Recovering => step == 0 ? 0 : 30,
            ScheduleContext.MeteredOrUnknownCost => 300,
            ScheduleContext.SleepPauseOrRevoked => null,
            _ => null,
        };
    }

    private static long? ComputeNext(ScheduleContext context, int step, long elapsedAtCompletionMs, long contextStartedMs)
    {
        var delay = NextDelaySeconds(context, step, elapsedAtCompletionMs);
        if (delay is null) return null;
        return contextStartedMs + elapsedAtCompletionMs + delay.Value * 1000;
    }
}

/// <summary>What kinds of probes the current context permits. Skipped probes are neutral, never failures.</summary>
public sealed record ProbePermissions
{
    public bool RoutineHttps { get; init; }
    public bool ControlledDns { get; init; }
    public int DnsEveryNthRound { get; init; } = 4;
    public bool GatewayEcho { get; init; }
    public bool ExternalEcho { get; init; }
    public bool FullConfirmationRounds { get; init; }

    public static ProbePermissions For(ScheduleContext context) => context switch
    {
        ScheduleContext.HealthyAc => new ProbePermissions { RoutineHttps = true, ControlledDns = true, DnsEveryNthRound = 4, GatewayEcho = true, ExternalEcho = true, FullConfirmationRounds = false },
        ScheduleContext.HealthyBattery => new ProbePermissions { RoutineHttps = true, ControlledDns = true, DnsEveryNthRound = 4, GatewayEcho = false, ExternalEcho = false, FullConfirmationRounds = false },
        ScheduleContext.Suspect => new ProbePermissions { RoutineHttps = true, ControlledDns = true, DnsEveryNthRound = 1, GatewayEcho = true, ExternalEcho = true, FullConfirmationRounds = true },
        ScheduleContext.Degraded => new ProbePermissions { RoutineHttps = true, ControlledDns = true, DnsEveryNthRound = 1, GatewayEcho = true, ExternalEcho = false, FullConfirmationRounds = true },
        ScheduleContext.LinkAbsent => new ProbePermissions { RoutineHttps = false, ControlledDns = false, GatewayEcho = false, ExternalEcho = false, FullConfirmationRounds = false },
        ScheduleContext.ConfirmedUpstreamOffline => new ProbePermissions { RoutineHttps = true, ControlledDns = true, DnsEveryNthRound = 1, GatewayEcho = true, ExternalEcho = false, FullConfirmationRounds = true },
        ScheduleContext.Recovering => new ProbePermissions { RoutineHttps = true, ControlledDns = true, DnsEveryNthRound = 1, GatewayEcho = true, ExternalEcho = false, FullConfirmationRounds = true },
        ScheduleContext.MeteredOrUnknownCost => new ProbePermissions { RoutineHttps = true, ControlledDns = false, GatewayEcho = false, ExternalEcho = false, FullConfirmationRounds = false },
        _ => new ProbePermissions(),
    };
}

public enum BudgetMode
{
    Normal = 0,
    SlowCadence = 1,
    Exhausted = 2,
}

public sealed record BudgetStatus(long BudgetBytes, long UsedBytes, long InFlightBytes, double UsageFraction, BudgetMode Mode, long RemainingBytes);

/// <summary>
/// Rolling 24 h byte budget with a 20% anomaly reserve, 80% slow-cadence threshold and hard stop at
/// exhaustion. Estimates are conservative and include in-flight work; a meter is never presented as
/// wire-byte-exact nor as a carrier bill.
/// </summary>
public sealed class ProbeBudget
{
    private sealed record Spend(long MonotonicMs, DateTimeOffset Utc, long Bytes);
    private readonly List<Spend> _spends = [];
    private readonly long _budgetBytes;
    private readonly double _reserveFraction;
    private readonly double _slowFraction;
    private const long DayMs = 24 * 60 * 60 * 1000L;

    public ProbeBudget(long budgetBytes, double reserveFraction = 0.20, double slowFraction = 0.80)
    {
        if (budgetBytes <= 0) throw new ArgumentOutOfRangeException(nameof(budgetBytes));
        if (reserveFraction is < 0 or >= 1) throw new ArgumentOutOfRangeException(nameof(reserveFraction));
        if (slowFraction is <= 0 or > 1) throw new ArgumentOutOfRangeException(nameof(slowFraction));
        _budgetBytes = budgetBytes;
        _reserveFraction = reserveFraction;
        _slowFraction = slowFraction;
    }

    public static ProbeBudget For(ScheduleContext context, ProbeBudgets budgets) => context switch
    {
        ScheduleContext.HealthyBattery => new ProbeBudget(budgets.BatteryBytesPerDay, budgets.ReserveFraction, budgets.SlowCadenceFraction),
        ScheduleContext.MeteredOrUnknownCost => new ProbeBudget(budgets.MeteredBytesPerDay, budgets.ReserveFraction, budgets.SlowCadenceFraction),
        _ => new ProbeBudget(budgets.HealthyAcBytesPerDay, budgets.ReserveFraction, budgets.SlowCadenceFraction),
    };

    public void Prune(SampleTime now)
    {
        _spends.RemoveAll(s => s.MonotonicMs < now.MonotonicMs - DayMs);
    }

    public long UsedBytes(SampleTime now)
    {
        Prune(now);
        return _spends.Sum(s => s.Bytes);
    }

    public void RecordSpend(SampleTime at, long bytes)
    {
        if (bytes < 0) throw new ArgumentOutOfRangeException(nameof(bytes));
        _spends.Add(new Spend(at.MonotonicMs, at.Utc, bytes));
    }

    public BudgetStatus Status(SampleTime now, long inFlightBytes = 0)
    {
        var used = UsedBytes(now) + inFlightBytes;
        var fraction = (double)used / _budgetBytes;
        var mode = used >= _budgetBytes ? BudgetMode.Exhausted
            : fraction >= _slowFraction ? BudgetMode.SlowCadence
            : BudgetMode.Normal;
        return new BudgetStatus(_budgetBytes, UsedBytes(now), inFlightBytes, fraction, mode, Math.Max(0, _budgetBytes - used));
    }

    /// <summary>Whether an additional estimated exchange fits inside the rolling budget (including in-flight bytes).</summary>
    public bool CanSpend(SampleTime now, long estimatedBytes, long inFlightBytes = 0)
    {
        return UsedBytes(now) + inFlightBytes + estimatedBytes <= _budgetBytes;
    }

    /// <summary>Bytes available for routine scheduling: budget minus the 20% anomaly reserve.</summary>
    public long RoutineBytes => (long)(_budgetBytes * (1 - _reserveFraction));
}

/// <summary>Per-endpoint rate limit, Retry-After obedience and quarantine. No free retries.</summary>
public sealed class EndpointGate
{
    private readonly Dictionary<string, long> _lastProbeMs = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _quarantineUntilMs = new(StringComparer.Ordinal);

    public bool CanProbe(ApprovedTarget target, SampleTime now, long? lastProbeMs = null)
    {
        if (!target.Enabled) return false;
        var until = _quarantineUntilMs.GetValueOrDefault(target.Id, long.MinValue);
        if (now.MonotonicMs < until) return false;
        var last = lastProbeMs ?? (_lastProbeMs.TryGetValue(target.Id, out var v) ? v : long.MinValue);
        return last == long.MinValue || now.MonotonicMs - last >= target.ApprovedIntervalSeconds * 1000L;
    }

    public void RecordProbe(string targetId, SampleTime at) => _lastProbeMs[targetId] = at.MonotonicMs;

    public void RetryAfter(string targetId, SampleTime at, long retryAfterMs)
    {
        var until = at.MonotonicMs + Math.Max(retryAfterMs, 0);
        _quarantineUntilMs[targetId] = Math.Max(_quarantineUntilMs.GetValueOrDefault(targetId, long.MinValue), until);
    }

    public void Quarantine(string targetId, SampleTime at, long durationMs) => RetryAfter(targetId, at, durationMs);

    public bool IsQuarantined(string targetId, SampleTime now) => now.MonotonicMs < _quarantineUntilMs.GetValueOrDefault(targetId, long.MinValue);
}
