namespace NetSentinel.Core;

/// <summary>A ranked explanation tied to supporting evidence and an explicit next safe step.</summary>
public sealed record Finding
{
    public required FindingCode Code { get; init; }
    public required Confidence Confidence { get; init; }
    public required string Title { get; init; }
    public required string Explanation { get; init; }
    public required string NextStep { get; init; }
    public ActionKind SuggestedAction { get; init; } = ActionKind.A0_ObserveAgain;
    /// <summary>True for context labels that never count as fault attribution.</summary>
    public bool Informational { get; init; }
    public IReadOnlyList<long> EvidenceIds { get; init; } = [];
    public IReadOnlyList<string> EvidenceNotes { get; init; } = [];
    public string? CompetingExplanation { get; init; }
    public string? Scope { get; init; }

    public static Finding Informational_(FindingCode code, string title, string explanation, string? nextStep = null, ActionKind action = ActionKind.A0_ObserveAgain)
        => new()
        {
            Code = code,
            Confidence = Confidence.Low,
            Title = title,
            Explanation = explanation,
            NextStep = nextStep ?? "No action needed; continue observing.",
            SuggestedAction = action,
            Informational = true,
        };
}

/// <summary>Local plain-language templates. Text cites observations; it never asserts an unobservable owner of a fault.</summary>
public static class FindingCatalog
{
    public static string Title(FindingCode code) => code switch
    {
        FindingCode.AssociationLost => "Wi-Fi association lost",
        FindingCode.AuthenticationFailed => "Wi-Fi authentication failed",
        FindingCode.AdapterFault => "Adapter reported a fault",
        FindingCode.DhcpV4Failure => "IPv4 address configuration failed",
        FindingCode.IpConfigurationIssue => "IP configuration is incomplete",
        FindingCode.VpnPathSuspected => "VPN path suspected",
        FindingCode.RouteConflict => "Unexpected route or source change",
        FindingCode.LocalLinkDownManual => "Connection turned off",
        FindingCode.RadioOff => "Wi-Fi radio is off",
        FindingCode.GatewayPathIssue => "Gateway stopped responding",
        FindingCode.BeyondReachableGateway => "Internet tests failed beyond the gateway",
        FindingCode.UpstreamUnavailableUnlocalized => "Internet unavailable; local gateway unconfirmed",
        FindingCode.InternetUnavailable => "Internet unavailable",
        FindingCode.ResolverFailure => "Name resolution failing for tested names",
        FindingCode.Ipv4Impaired => "IPv4 tests failing while IPv6 works",
        FindingCode.Ipv6Impaired => "IPv6 tests failing while IPv4 works",
        FindingCode.WebAccessImpaired => "Web checks fail while direct transport works",
        FindingCode.ProxyAuthenticationRequired => "Proxy requires authentication",
        FindingCode.CertificateProblem => "Certificate or TLS validation failed",
        FindingCode.CaptivePortal => "Network may require sign-in",
        FindingCode.SingleService => "One test service failing while others pass",
        FindingCode.PartialConnectivity => "Partial connectivity",
        FindingCode.WeakSignal => "Weak wireless signal",
        FindingCode.RfContention => "Possible wireless contention",
        FindingCode.RouterInstability => "Repeated local link or lease loss",
        FindingCode.ModemSyncLossPossible => "Possible modem sync loss (owner report needed)",
        FindingCode.ProviderInterruption => "Possible provider interruption (notice required)",
        FindingCode.Congestion => "Sustained latency degradation",
        FindingCode.ApplicationLocal => "Application-local failure possible",
        FindingCode.GatewayReachable => "Gateway replied",
        FindingCode.GatewayEchoUnproven => "Gateway echo unanswered (not proof of failure)",
        FindingCode.NcsiDisagrees => "Windows connectivity hint disagrees with tests",
        FindingCode.NoProbesAuthorized => "Passive observation only",
        FindingCode.LimitedCoverage => "Limited endpoint diversity",
        FindingCode.NoValidTests => "No valid tests received",
        FindingCode.BackupUsable => "Backup path usable",
        FindingCode.BackupUnverified => "Backup path not yet verified",
        FindingCode.PathAttributionUnverified => "Path attribution could not be verified",
        FindingCode.UnknownCause => "Cause uncertain",
        _ => "Observation",
    };

    public static string NextStep(FindingCode code) => code switch
    {
        FindingCode.AssociationLost => "Check that the Wi-Fi radio is on and reconnect to an enrolled secure network.",
        FindingCode.AuthenticationFailed => "Open Windows network controls and check the saved network; NetSentinel never retries with credentials.",
        FindingCode.AdapterFault => "Review device status in Windows; if it persists after resume, contact the adapter vendor.",
        FindingCode.DhcpV4Failure => "Check the router's DHCP service; renew the IPv4 lease through Windows if guided to do so.",
        FindingCode.IpConfigurationIssue => "Check that the connection has a valid source address and route.",
        FindingCode.VpnPathSuspected => "Keep your protection enabled and open your VPN software; NetSentinel does not bypass tunnels or kill switches.",
        FindingCode.RouteConflict => "Review the selected route or proxy/VPN change; repeat occurrences deserve administrator review.",
        FindingCode.LocalLinkDownManual => "Reconnect when ready; no automatic action was taken for a deliberate disconnect.",
        FindingCode.RadioOff => "Turn the Wi-Fi radio on when ready; no automatic action was taken.",
        FindingCode.GatewayPathIssue => "Compare with another device or a cable; retest before changing anything.",
        FindingCode.BeyondReachableGateway => "Compare with another device and check your provider's official service status.",
        FindingCode.UpstreamUnavailableUnlocalized => "Check the local gateway and compare with another device before contacting your provider.",
        FindingCode.InternetUnavailable => "Check the connection and retest; see evidence for what could not be verified.",
        FindingCode.ResolverFailure => "Retest normal name resolution; if it persists, check DNS or VPN support.",
        FindingCode.Ipv4Impaired => "Show affected applications; check IPv4 route and DHCP configuration.",
        FindingCode.Ipv6Impaired => "Check IPv6 router advertisements and default route evidence with your router or provider.",
        FindingCode.WebAccessImpaired => "Check proxy, DNS or filtering policy; direct transport succeeded where web checks failed.",
        FindingCode.ProxyAuthenticationRequired => "Sign in to your configured proxy through normal system controls.",
        FindingCode.CertificateProblem => "Check the system clock and TLS interception policy; certificates are never bypassed.",
        FindingCode.CaptivePortal => "Open Windows network sign-in controls to complete sign-in.",
        FindingCode.SingleService => "Check the service's own status page; this target is excluded from global votes.",
        FindingCode.PartialConnectivity => "Review which scopes still work; check the failing family or destination.",
        FindingCode.ModemSyncLossPossible => "Ask the owner to check gateway lights or official service status; a light alone is not proof.",
        FindingCode.ProviderInterruption => "Record the provider notice separately and follow their guidance.",
        FindingCode.Congestion => "Consider pausing optional transfers and compare off-peak or wired.",
        FindingCode.ApplicationLocal => "Retry safely in the application; no process control is performed.",
        FindingCode.GatewayReachable => "No action needed for the gateway.",
        FindingCode.GatewayEchoUnproven => "Gateway echo may be filtered; rely on other evidence.",
        FindingCode.NcsiDisagrees => "Windows hint differs from fresh checks; rely on verified results.",
        FindingCode.NoProbesAuthorized => "Enable probe consent and add approved endpoints to verify usability.",
        FindingCode.LimitedCoverage => "Add a second independent operator's endpoint to enable broad failure voting.",
        FindingCode.NoValidTests => "Wait for a fresh check or run Check now; skipped or blocked tests are not failures.",
        FindingCode.BackupUsable => "Review the primary status and return options.",
        FindingCode.BackupUnverified => "Keep observing until backup usability is verified.",
        FindingCode.PathAttributionUnverified => "This path cannot be proven on the current hardware; results are effective-only.",
        FindingCode.UnknownCause => "Review missing evidence; fresh checks will reclassify.",
        _ => "Continue observing.",
    };

    public static ActionKind SuggestedAction(FindingCode code) => code switch
    {
        FindingCode.AssociationLost => ActionKind.A1_Reconnect,
        FindingCode.AuthenticationFailed => ActionKind.A0_ObserveAgain,
        FindingCode.AdapterFault => ActionKind.A4_AdapterRepair,
        FindingCode.DhcpV4Failure => ActionKind.A3_RenewDhcp,
        FindingCode.IpConfigurationIssue => ActionKind.A2_RefreshProbes,
        FindingCode.VpnPathSuspected => ActionKind.A0_ObserveAgain,
        FindingCode.RouteConflict => ActionKind.A2_RefreshProbes,
        FindingCode.GatewayPathIssue => ActionKind.A5_BackupHandoff,
        FindingCode.BeyondReachableGateway => ActionKind.A5_BackupHandoff,
        FindingCode.UpstreamUnavailableUnlocalized => ActionKind.A5_BackupHandoff,
        FindingCode.ResolverFailure => ActionKind.A2_RefreshProbes,
        FindingCode.Ipv4Impaired => ActionKind.A2_RefreshProbes,
        FindingCode.Ipv6Impaired => ActionKind.A2_RefreshProbes,
        FindingCode.CaptivePortal => ActionKind.A7_HardwareIspAssistance,
        FindingCode.PartialConnectivity => ActionKind.A2_RefreshProbes,
        FindingCode.ProxyAuthenticationRequired => ActionKind.A0_ObserveAgain,
        FindingCode.CertificateProblem => ActionKind.A0_ObserveAgain,
        FindingCode.ProviderInterruption => ActionKind.A7_HardwareIspAssistance,
        _ => ActionKind.A0_ObserveAgain,
    };

    public static Finding Make(FindingCode code, Confidence confidence, string explanation, Finding[]? others = null, string? competing = null,
        IReadOnlyList<long>? evidenceIds = null, IReadOnlyList<string>? notes = null, string? scope = null)
    {
        return new Finding
        {
            Code = code,
            Confidence = confidence,
            Title = Title(code),
            Explanation = explanation,
            NextStep = NextStep(code),
            SuggestedAction = SuggestedAction(code),
            CompetingExplanation = competing,
            EvidenceIds = evidenceIds ?? [],
            EvidenceNotes = notes ?? [],
            Scope = scope,
        };
    }
}
