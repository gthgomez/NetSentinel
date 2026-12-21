namespace NetSentinel.Core;

/// <summary>
/// Sample time: monotonic milliseconds are authoritative for ordering, durations and cooldowns;
/// UTC wall time is retained for display, retention and report evidence. Values are never mixed
/// across boots (see <see cref="LedgerStamp"/>).
/// </summary>
public readonly record struct SampleTime(long MonotonicMs, DateTimeOffset Utc) : IComparable<SampleTime>
{
    public static SampleTime FromSeconds(double seconds, DateTimeOffset? origin = null)
    {
        var originValue = origin ?? new DateTimeOffset(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
        return new SampleTime((long)Math.Round(seconds * 1000.0, MidpointRounding.AwayFromZero), originValue.AddSeconds(seconds));
    }

    public long DeltaMs(SampleTime other) => MonotonicMs - other.MonotonicMs;

    public bool IsAtOrAfter(SampleTime other) => MonotonicMs >= other.MonotonicMs;

    public int CompareTo(SampleTime other) => MonotonicMs.CompareTo(other.MonotonicMs);

    public static bool operator >(SampleTime left, SampleTime right) => left.MonotonicMs > right.MonotonicMs;
    public static bool operator <(SampleTime left, SampleTime right) => left.MonotonicMs < right.MonotonicMs;
    public static bool operator >=(SampleTime left, SampleTime right) => left.MonotonicMs >= right.MonotonicMs;
    public static bool operator <=(SampleTime left, SampleTime right) => left.MonotonicMs <= right.MonotonicMs;
}

/// <summary>
/// Timestamp that survives restarts: boot identity plus both clocks. A stamp from another boot
/// cannot be compared monotonically; consumers must fall back to UTC with a safety margin.
/// </summary>
public readonly record struct LedgerStamp(string BootId, long MonotonicMs, DateTimeOffset Utc)
{
    public static LedgerStamp From(SampleTime time, string bootId) => new(bootId, time.MonotonicMs, time.Utc);

    /// <summary>
    /// Returns true when the stamp is inside the window ending at <paramref name="now"/>.
    /// Same boot: monotonic comparison. Different boot: UTC comparison inflated by
    /// <paramref name="rebootMarginMs"/> so uncertain reboot history extends holds/cooldowns (fail closed).
    /// </summary>
    public bool IsWithin(long windowMs, SampleTime now, string currentBootId, long rebootMarginMs = 300_000)
    {
        if (string.Equals(BootId, currentBootId, StringComparison.Ordinal))
            return now.MonotonicMs - MonotonicMs < windowMs;
        var elapsedWall = now.Utc - Utc;
        if (elapsedWall < TimeSpan.Zero) return true; // clock moved backwards: fail closed
        return elapsedWall.TotalMilliseconds < windowMs + rebootMarginMs;
    }
}

public static class ClockMath
{
    /// <summary>Detects an implausible wall-clock jump by disagreement with the monotonic delta.</summary>
    public static bool WallJumpDetected(SampleTime previous, SampleTime current, long toleranceMs = 5_000)
    {
        var monoDelta = current.MonotonicMs - previous.MonotonicMs;
        var wallDelta = (long)(current.Utc - previous.Utc).TotalMilliseconds;
        return Math.Abs(wallDelta - monoDelta) > toleranceMs;
    }
}
