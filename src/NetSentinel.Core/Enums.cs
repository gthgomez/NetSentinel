namespace NetSentinel.Core;

/// <summary>Operating posture. A higher mode never grants an action by itself.</summary>
public enum SentinelMode
{
    Observe = 0,
    Assist = 1,
    Automatic = 2,
    Resilient = 3,
}

public enum PathKind
{
    Unknown = 0,
    Wlan = 1,
    Ethernet = 2,
    UsbTether = 3,
    Other = 4,
}

public enum CostClass
{
    Unknown = 0,
    Unmetered = 1,
    Metered = 2,
}

[Flags]
public enum IpFamily
{
    None = 0,
    V4 = 1,
    V6 = 2,
    Dual = V4 | V6,
}

public enum NcsiHint
{
    Unknown = 0,
    None = 1,
    Local = 2,
    Internet = 3,
}

public enum WlanLinkState
{
    Unknown = 0,
    Disconnected = 1,
    Connected = 2,
}

public enum WlanAuthOutcome
{
    Unknown = 0,
    Success = 1,
    Failed = 2,
    Timeout = 3,
}

public enum ProbeKind
{
    Https = 1,
    Dns = 2,
    Transport = 3,
    IcmpGateway = 4,
    IcmpExternal = 5,
}

/// <summary>How strongly the sample can be attributed to the intended path.</summary>
public enum Vantage
{
    /// <summary>Ordinary effective application path chosen by Windows.</summary>
    Effective = 0,
    /// <summary>Path-bound test with verified route/binding and post-check (lab-qualified only).</summary>
    PathBoundVerified = 1,
    /// <summary>Path attribution could not be verified; never counts as path-specific proof.</summary>
    PathBoundUnverified = 2,
}

public enum Outcome
{
    Success = 0,

    // Definitive negative outcomes.
    Timeout = 1,
    Refused = 2,
    Reset = 3,
    Unreachable = 4,
    TlsError = 5,
    CertificateError = 6,
    DnsError = 7,
    UnexpectedStatus = 8,
    WrongMarker = 9,
    Redirect = 10,
    ProxyAuthRequired = 11,
    DnsTimeout = 12,
    DnsNegativeAnswer = 13,
    DnsUnexpectedAnswer = 14,
    DnsServerFailure = 15,
    BodyTooLarge = 16,

    // Neutral outcomes: distinct from negative and never counted as failure votes.
    Skipped = 50,
    BlockedByPolicy = 51,
    Expired = 52,
    Canceled = 53,
    Unsupported = 54,
}

public enum OutcomeClass
{
    Positive = 0,
    Negative = 1,
    Neutral = 2,
}

public static class OutcomeFacts
{
    public static OutcomeClass Classify(Outcome outcome)
    {
        return outcome switch
        {
            Outcome.Success => OutcomeClass.Positive,
            Outcome.Skipped or Outcome.BlockedByPolicy or Outcome.Expired or Outcome.Canceled or Outcome.Unsupported => OutcomeClass.Neutral,
            _ => OutcomeClass.Negative,
        };
    }

    public static bool IsNegative(Outcome outcome) => Classify(outcome) == OutcomeClass.Negative;
    public static bool IsPositive(Outcome outcome) => Classify(outcome) == OutcomeClass.Positive;
    public static bool IsNeutral(Outcome outcome) => Classify(outcome) == OutcomeClass.Neutral;

    public static bool IsDnsNegative(Outcome outcome) =>
        outcome is Outcome.DnsTimeout or Outcome.DnsNegativeAnswer or Outcome.DnsUnexpectedAnswer or Outcome.DnsServerFailure;

    public static bool IsWebLayerNegative(Outcome outcome) =>
        outcome is Outcome.UnexpectedStatus or Outcome.WrongMarker or Outcome.Redirect or Outcome.ProxyAuthRequired or Outcome.BodyTooLarge;
}

public enum UsabilityState
{
    Assessing = 0,
    Healthy = 1,
    Suspect = 2,
    Degraded = 3,
    SignInNeeded = 4,
    Offline = 5,
    Recovering = 6,
    Unknown = 7,
    Gap = 8,
}

public enum Confidence
{
    Low = 0,
    Medium = 1,
    High = 2,
}

public enum FindingCode
{
    // Link / configuration findings
    AssociationLost,
    AuthenticationFailed,
    AdapterFault,
    DhcpV4Failure,
    IpConfigurationIssue,
    VpnPathSuspected,
    RouteConflict,
    LocalLinkDownManual,
    RadioOff,

    // Path / upstream findings
    GatewayPathIssue,
    BeyondReachableGateway,
    UpstreamUnavailableUnlocalized,
    InternetUnavailable,
    ResolverFailure,
    Ipv4Impaired,
    Ipv6Impaired,
    WebAccessImpaired,
    ProxyAuthenticationRequired,
    CertificateProblem,
    CaptivePortal,
    SingleService,
    PartialConnectivity,
    WeakSignal,
    RfContention,
    RouterInstability,
    ModemSyncLossPossible,
    ProviderInterruption,
    Congestion,
    ApplicationLocal,

    // Informational observations (never fault attribution on their own)
    GatewayReachable,
    GatewayEchoUnproven,
    NcsiDisagrees,
    NoProbesAuthorized,
    LimitedCoverage,
    NoValidTests,
    BackupUsable,
    BackupUnverified,
    PathAttributionUnverified,
    UnknownCause,
}

public enum IncidentScope
{
    Effective = 0,
    Path = 1,
    Scoped = 2,
}

public enum IncidentState
{
    Open = 0,
    Recovering = 1,
    ClosedResolved = 2,
    ClosedUnresolved = 3,
}

public enum ActionKind
{
    A0_ObserveAgain = 0,
    A1_Reconnect = 1,
    A2_RefreshProbes = 2,
    A3_RenewDhcp = 3,
    A4_AdapterRepair = 4,
    A5_BackupHandoff = 5,
    A6_Restore = 6,
    A7_HardwareIspAssistance = 7,
    A8_PrepareTether = 8,
}

public enum ConsentType
{
    None = 0,
    Automatic = 1,
    ExplicitPerEvent = 2,
    ManualGuidance = 3,
}

public enum ActionOutcomeKind
{
    Dispatched = 0,
    Succeeded = 1,
    Failed = 2,
    TimedOut = 3,
    Canceled = 4,
    Suppressed = 5,
    Reversed = 6,
}

public enum GapReason
{
    None = 0,
    UserPausedMonitoring = 1,
    SleepOrResume = 2,
    HeartbeatMissing = 3,
    Shutdown = 4,
    UserLogoff = 5,
    PermissionRevoked = 6,
    StorageFault = 7,
}

public enum PathRole
{
    OnPrimary = 0,
    BackupPending = 1,
    OnBackup = 2,
    ReturnNoticePending = 3,
    RestoringPrimary = 4,
    MonitoringPrimary = 5,
    Stranded = 6,
}

public enum RoundPurpose
{
    Initial = 0,
    Routine = 1,
    Confirmation = 2,
    Recovery = 3,
    BackupCheck = 4,
    PrimaryCheck = 5,
    PostSwitchVerification = 6,
    Trial = 7,
}

public enum BackupEvidenceClass
{
    None = 0,
    Unverified = 1,
    VerifiedUsable = 2,
    Sustained = 3,
}
