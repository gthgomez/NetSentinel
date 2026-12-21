namespace NetSentinel.Core;

public enum TargetRole
{
    WebMarker = 1,
    DnsControlled = 2,
    TransportKnownAddress = 3,
}

/// <summary>
/// An explicitly permitted endpoint. No default public probes exist: targets are user-configured
/// after reviewing what a test sends. Raw URLs and markers stay in local configuration and are
/// never exported (reports use <see cref="Id"/> aliases and group tokens).
/// </summary>
public sealed record ApprovedTarget
{
    public required string Id { get; init; }
    public required string Group { get; init; }
    public required TargetRole Role { get; init; }
    public bool Enabled { get; init; } = true;
    /// <summary>Web only: https://host/path — no userinfo, query, fragment, redirects or non-443 port.</summary>
    public string? Url { get; init; }
    /// <summary>Dns/Transport: controlled hostname (SNI + certificate validation for transport).</summary>
    public string? Host { get; init; }
    /// <summary>Transport only: static public address of the permitted origin.</summary>
    public string? KnownAddress { get; init; }
    /// <summary>Web only: stable response marker body. Response is capped and discarded after comparison.</summary>
    public string? ExpectedMarker { get; init; }
    public int ExpectedStatus { get; init; } = 200;
    public IpFamily Families { get; init; } = IpFamily.Dual;
    public int ApprovedIntervalSeconds { get; init; } = 30;
    public bool PermitPathBound { get; init; }
    /// <summary>Custom targets never count toward broad failure or recovery votes until qualified.</summary>
    public bool IsCustom { get; init; }
    public string? OperatorLabel { get; init; }
}

public sealed record EnrolledPrimaryPath
{
    public required string PathToken { get; init; }
    public required string Alias { get; init; }
    public PathKind Kind { get; init; } = PathKind.Wlan;
    /// <summary>Opaque ACL-protected reference to the Windows-managed saved profile (never SSID/XML).</summary>
    public string? OsProfileToken { get; init; }
    /// <summary>Binding fingerprint observed at enrollment; a changed binding requires review.</summary>
    public string BindingFingerprint { get; init; } = "";
    public bool AutoReconnectQualified { get; init; }
    public bool Enabled { get; init; } = true;
}

public sealed record EnrolledBackup
{
    public required string PathToken { get; init; }
    public required string Alias { get; init; }
    public PathKind Kind { get; init; } = PathKind.UsbTether;
    /// <summary>Owner-marked mobile is always treated as metered regardless of Windows cost.</summary>
    public bool IsMobile { get; init; }
    public CostClass DeclaredCost { get; init; } = CostClass.Unknown;
    /// <summary>Topology passed independent supervised qualification (T15-T23, T33/34).</summary>
    public bool Qualified { get; init; }
    public bool PreauthorizedAutomatic { get; init; }
    public bool PreauthorizedCompensation { get; init; }
    public int AdvisoryAllowanceMiB { get; init; } = 100;
    public int MaxMinutes { get; init; } = 15;
    public bool StrictCap { get; init; } = true;
    public IpFamily RequiredFamilies { get; init; } = IpFamily.V4;
    public string BindingFingerprint { get; init; } = "";
}

public sealed record ProbeBudgets
{
    /// <summary>Bytes per rolling 24 h for healthy AC, battery healthy and metered/unknown cost.</summary>
    public long HealthyAcBytesPerDay { get; init; } = 32L * 1024 * 1024;
    public long BatteryBytesPerDay { get; init; } = 12L * 1024 * 1024;
    public long MeteredBytesPerDay { get; init; } = 4L * 1024 * 1024;
    public double ReserveFraction { get; init; } = 0.20;
    public double SlowCadenceFraction { get; init; } = 0.80;
    public int EstimatedHttpsBytes { get; init; } = 8 * 1024;
    public int EstimatedDnsBytes { get; init; } = 512;
    public int EstimatedEchoBytes { get; init; } = 256;

    public static ProbeBudgets Default { get; } = new();
}

public sealed record RetentionPolicy
{
    public int RawHours { get; init; } = 24;
    public int IncidentDetailDays { get; init; } = 30;
    public int MinuteBinsDays { get; init; } = 7;
    public int HourlyBinsDays { get; init; } = 90;
    public int SummariesDays { get; init; } = 365;
    public static RetentionPolicy Default { get; } = new();
}

public sealed record MeteredPolicy
{
    public int DefaultAllowanceMiB { get; init; } = 100;
    public int DefaultConfirmationMinutes { get; init; } = 15;
    public int[] WarnPercentages { get; init; } = [50, 80, 100];
    /// <summary>Strict cap prohibits mobile transition absent independently enforced limits.</summary>
    public bool StrictCap { get; init; } = true;
    public bool AllowUnattendedMeteredJoins { get; init; } = false;
    public static MeteredPolicy Default { get; } = new();
}

public sealed record PolicyDocument
{
    public int SchemaVersion { get; init; } = 1;
    public int Revision { get; init; } = 1;
    public SentinelMode Mode { get; init; } = SentinelMode.Assist;
    /// <summary>Explicit probe consent. False means passive-only (no active test traffic).</summary>
    public bool ProbesAuthorized { get; init; }
    public bool WlanDetailConsent { get; init; }
    public bool AutoReconnectOptIn { get; init; }
    /// <summary>Development preset: grace before non-urgent changes and acknowledgement for return during a hold.</summary>
    public bool DevelopmentPreset { get; init; } = true;
    public int NonUrgentGraceSeconds { get; init; } = 90;
    public int WorkHoldDefaultMinutes { get; init; } = 30;
    public int ReconnectCooldownMinutes { get; init; } = 15;
    public int HandoffCooldownMinutes { get; init; } = 30;
    public int TransactionDeadlineSeconds { get; init; } = 60;
    public int ReturnNoticeSeconds { get; init; } = 30;
    public int BackupDwellSeconds { get; init; } = 300;
    public int PrimaryCheckIntervalSeconds { get; init; } = 60;
    public bool LaunchAtSignIn { get; init; }
    public bool NotificationsEnabled { get; init; } = true;
    public bool IntegrationEnabled { get; init; }
    public bool EnableGatewayEcho { get; init; }
    public bool EnableExternalEcho { get; init; }
    /// <summary>Owner marks this connection as requiring a VPN; NetSentinel never bypasses protection.</summary>
    public bool VpnRequired { get; init; }
    /// <summary>Local owner cost markings by opaque path token (mobile is always metered).</summary>
    public Dictionary<string, CostClass> PathCostOverrides { get; init; } = new(StringComparer.Ordinal);
    public ApprovedTarget[] Targets { get; init; } = [];
    public EnrolledPrimaryPath[] EnrolledPrimaries { get; init; } = [];
    public EnrolledBackup[] EnrolledBackups { get; init; } = [];
    public ProbeBudgets Budgets { get; init; } = ProbeBudgets.Default;
    public RetentionPolicy Retention { get; init; } = RetentionPolicy.Default;
    public MeteredPolicy Metered { get; init; } = MeteredPolicy.Default;

    public bool PassiveOnly => !ProbesAuthorized || !Targets.Any(t => t.Enabled);
    public EnrolledBackup? FindBackup(string pathToken) =>
        EnrolledBackups.FirstOrDefault(b => string.Equals(b.PathToken, pathToken, StringComparison.Ordinal));
    public EnrolledPrimaryPath? FindPrimary(string pathToken) =>
        EnrolledPrimaries.FirstOrDefault(p => string.Equals(p.PathToken, pathToken, StringComparison.Ordinal));

    /// <summary>True when changes affect evidence identity or consent and must create a new epoch.</summary>
    public bool MateriallyDiffers(PolicyDocument other)
    {
        if (Mode != other.Mode || ProbesAuthorized != other.ProbesAuthorized ||
            WlanDetailConsent != other.WlanDetailConsent || AutoReconnectOptIn != other.AutoReconnectOptIn ||
            EnableGatewayEcho != other.EnableGatewayEcho || EnableExternalEcho != other.EnableExternalEcho)
            return true;
        if (!Targets.SequenceEqual(other.Targets)) return true;
        if (!EnrolledPrimaries.SequenceEqual(other.EnrolledPrimaries)) return true;
        if (!EnrolledBackups.SequenceEqual(other.EnrolledBackups)) return true;
        return false;
    }
}

public static class PolicyProjection
{
    public static CoverageContext BuildCoverage(PolicyDocument policy)
    {
        var targets = policy.Targets.Where(t => t.Enabled).ToList();
        var votingWeb = targets.Where(t => t.Role == TargetRole.WebMarker && !t.IsCustom).Select(t => t.Group).ToHashSet(StringComparer.Ordinal);
        var votingTransport = targets.Where(t => t.Role == TargetRole.TransportKnownAddress && !t.IsCustom && !string.IsNullOrWhiteSpace(t.KnownAddress))
            .Select(t => t.Group).ToHashSet(StringComparer.Ordinal);
        var controlledDns = targets.Where(t => t.Role == TargetRole.DnsControlled).Select(t => t.Id).ToHashSet(StringComparer.Ordinal);
        return new CoverageContext
        {
            VotingGroups = votingWeb,
            VotingTransportGroups = votingTransport,
            ControlledDnsNames = controlledDns,
            HasGatewayEcho = policy.EnableGatewayEcho,
        };
    }
}

public sealed record WorkHold
{
    public required LedgerStamp Started { get; init; }
    public required LedgerStamp Expires { get; init; }
    public string Reason { get; init; } = "protect-work";
    public bool AcknowledgedReturn { get; init; }
}

/// <summary>
/// Explicit timed pause. Survives restart; clock ambiguity (backwards wall clock, reboot without
/// trustworthy elapsed time) fails closed by leaving the pause active until the user resumes.
/// </summary>
public sealed record TimedPause
{
    public required string BootId { get; init; }
    public required long StartedMonotonicMs { get; init; }
    public required DateTimeOffset StartedUtc { get; init; }
    public long? DurationMs { get; init; }
    public DateTimeOffset? ExpiresUtc { get; init; }
    /// <summary>Set when restoration could not prove expiry; only explicit user resume clears it.</summary>
    public bool Ambiguous { get; init; }

    public static TimedPause Indefinite(SampleTime at, string bootId) => new()
    {
        BootId = bootId,
        StartedMonotonicMs = at.MonotonicMs,
        StartedUtc = at.Utc,
        DurationMs = null,
        ExpiresUtc = null,
    };

    public static TimedPause For(SampleTime at, long durationMs, string bootId) => new()
    {
        BootId = bootId,
        StartedMonotonicMs = at.MonotonicMs,
        StartedUtc = at.Utc,
        DurationMs = durationMs,
        ExpiresUtc = at.Utc.AddMilliseconds(durationMs),
    };

    public bool IsActive(SampleTime now, string currentBootId)
    {
        if (Ambiguous) return true;
        if (DurationMs is null || ExpiresUtc is null) return true;
        if (string.Equals(BootId, currentBootId, StringComparison.Ordinal))
        {
            // Monotonic reset or clock step backwards on the same boot is ambiguous: fail closed.
            if (now.MonotonicMs < StartedMonotonicMs) return true;
            return now.MonotonicMs - StartedMonotonicMs < DurationMs.Value;
        }
        // Different boot: monotonic values are incomparable. UTC earlier than expiry keeps pause active;
        // a wall clock that is behind the start time is ambiguous and also stays active.
        return now.Utc < ExpiresUtc.Value;
    }
}
