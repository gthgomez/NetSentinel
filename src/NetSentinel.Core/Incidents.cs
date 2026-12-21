namespace NetSentinel.Core;

/// <summary>
/// Incident record. Path incidents describe impairment of a specific connection; effective
/// incidents describe observed user impact. They are kept separately so a usable backup ends
/// observed impact while the primary incident stays open until independently resolved.
/// </summary>
public sealed record Incident
{
    public required string Id { get; init; }
    public required IncidentScope Scope { get; init; }
    public IncidentState State { get; init; } = IncidentState.Open;
    public required string PathToken { get; init; }
    public required string EpochId { get; init; }
    public required FindingCode Finding { get; init; }
    /// <summary>First corroborated (or later corroborated) failed sample time.</summary>
    public required SampleTime FirstBadAt { get; init; }
    /// <summary>Time the failure was confirmed by rule; detection latency = ConfirmedAt - FirstBadAt.</summary>
    public required SampleTime ConfirmedAt { get; init; }
    /// <summary>First valid usable sample after impairment (provisional end of impact).</summary>
    public SampleTime? ProvisionalUsableAt { get; init; }
    /// <summary>Recovery confirmation (R) time.</summary>
    public SampleTime? VerifiedUsableAt { get; init; }
    public SampleTime? ClosedAt { get; init; }
    public string? CloseReason { get; init; }
    public string? BackupPathToken { get; init; }
    public IReadOnlyList<string> Evidence { get; init; } = [];
    public IReadOnlyList<SampleTime> EpochBoundaries { get; init; } = [];

    public TimeSpan? ObservedDuration => VerifiedUsableAt is { } v && v >= ConfirmedAt ? v.Utc - ConfirmedAt.Utc : null;
}

public enum NotificationKind
{
    ConfirmedProblem = 1,
    BackupActivated = 2,
    SustainedRecovery = 3,
    Unresolved15Minutes = 4,
    ReturnNotice = 5,
    Degraded = 6,
}

public abstract record Effect(SampleTime At);

public sealed record StateTransitionEffect(SampleTime At, UsabilityState From, UsabilityState To, string ReasonCode, string Summary) : Effect(At);

public sealed record IncidentEffect(SampleTime At, Incident Incident, string Change) : Effect(At);

public sealed record ActionIntentEffect(SampleTime At, ActionIntent Intent) : Effect(At);

public sealed record ActionBlockedEffect(SampleTime At, ActionKind Kind, string ReasonCode, string Explanation) : Effect(At);

public sealed record ReturnNoticeEffect(SampleTime At, string IncidentId, SampleTime Deadline, string PrimaryPathToken, string BackupPathToken, string Summary) : Effect(At);

public sealed record ReturnNoticeCanceledEffect(SampleTime At, string IncidentId, string Reason) : Effect(At);

public sealed record NotificationEffect(SampleTime At, NotificationKind Kind, string Key, string Title, string Body, string? IncidentId) : Effect(At);

public sealed record CoverageGapEffect(SampleTime At, GapReason Reason, SampleTime GapStart, string Detail) : Effect(At);

public sealed record StrandedEffect(SampleTime At, string Explanation) : Effect(At);

public sealed record RoleChangedEffect(SampleTime At, PathRole From, PathRole To, string Reason) : Effect(At);

public sealed record BackupActivatedEffect(SampleTime At, string? IncidentId, SampleTime ProvisionalUsableAt, SampleTime VerifiedAt) : Effect(At);
