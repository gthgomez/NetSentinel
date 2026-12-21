namespace NetSentinel.Core;

/// <summary>One immutable probe observation. Never contains raw URLs, addresses or payloads.</summary>
public sealed record Observation
{
    public long Id { get; init; }
    public required string EpochId { get; init; }
    public required long RoundId { get; init; }
    public int Sequence { get; init; }
    /// <summary>Local alias for the target (e.g. web-alpha-1, dns-alpha-v4, tr-alpha-v4, gw).</summary>
    public required string TargetToken { get; init; }
    /// <summary>Dependency group; endpoints sharing a resolver/operator/CDN share a group.</summary>
    public required string DependencyGroup { get; init; }
    public IpFamily Family { get; init; } = IpFamily.V4;
    public required ProbeKind Kind { get; init; }
    public Vantage Vantage { get; init; } = Vantage.Effective;
    public required Outcome Outcome { get; init; }
    public double? RttMs { get; init; }
    public int Sent { get; init; } = 1;
    public int Received { get; init; }
    public int BytesEstimate { get; init; }
    public string? ErrorCode { get; init; }
    public required SampleTime Started { get; init; }
    public required SampleTime Completed { get; init; }
    public int PolicyRevision { get; init; }
    /// <summary>True only when the probe used a fresh connection (required for F confirmation votes).</summary>
    public bool FreshConnection { get; init; }
    /// <summary>True for known-address transport checks that do not depend on name resolution.</summary>
    public bool IndependentOfDns { get; init; }
    public bool IsOwnerReported { get; init; }

    public OutcomeClass OutcomeClass => OutcomeFacts.Classify(Outcome);
    public bool IsTrusted => Vantage != Vantage.PathBoundUnverified;
}

/// <summary>A completed round of probes bound to one epoch and one intended path.</summary>
public sealed record ProbeRound
{
    public required long RoundId { get; init; }
    public required string EpochId { get; init; }
    public RoundPurpose Purpose { get; init; } = RoundPurpose.Routine;
    public required SampleTime Started { get; init; }
    public required SampleTime Completed { get; init; }
    public IReadOnlyList<Observation> Observations { get; init; } = [];
    public NcsiHint NcsiHint { get; init; } = NcsiHint.Unknown;
    public bool NcsiCaptivePortalHint { get; init; }
    public bool TimedOut { get; init; }
    public bool Incomplete { get; init; }
    public string? ForPathToken { get; init; }
    public string? ObservedEgressPathToken { get; init; }
    public bool AttributionChecked { get; init; }

    /// <summary>Path attribution holds only when a check ran and identified the intended egress.</summary>
    public bool AttributionVerified =>
        AttributionChecked && ForPathToken is not null &&
        string.Equals(ForPathToken, ObservedEgressPathToken, StringComparison.Ordinal);
}

/// <summary>Groups and targets that are allowed to vote in broad-failure confirmation.</summary>
public sealed record CoverageContext
{
    public IReadOnlySet<string> VotingGroups { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> VotingTransportGroups { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> ControlledDnsNames { get; init; } = new HashSet<string>();
    public bool HasGatewayEcho { get; init; }
    public int ConfiguredVotingGroupCount => VotingGroups.Count;
    public bool LimitedCoverage => VotingGroups.Count < 2;
}

public enum ScopedIssueKind
{
    None = 0,
    Ipv4Impaired = 1,
    Ipv6Impaired = 2,
    DnsResolver = 3,
    WebAccessOnly = 4,
    SingleService = 5,
    Portal = 6,
    ProxyAuth = 7,
    Certificate = 8,
}

/// <summary>Pure evaluation of one probe round against coverage context and snapshot state.</summary>
public sealed record RoundAssessment
{
    public bool HasAnyPositiveWeb { get; init; }
    public bool HasDecisiveWebData { get; init; }
    public bool HasDecisiveData { get; init; }
    public bool IsW { get; init; }
    public bool IsUsable => HasAnyPositiveWeb;
    public bool IsF { get; init; }
    public bool NotFreshBlocksF { get; init; }
    public bool UncertaintyBlocksF { get; init; }
    public bool TransportMissingBlocksF { get; init; }
    public bool DnsD { get; init; }
    public bool PortalPattern { get; init; }
    public bool RedirectObserved { get; init; }
    public bool ProxyAuthObserved { get; init; }
    public bool CertificateObserved { get; init; }
    public bool V4Impaired { get; init; }
    public bool V6Impaired { get; init; }
    public bool V4Usable { get; init; }
    public bool V6Usable { get; init; }
    public bool GatewayPositive { get; init; }
    public bool GatewayNegative { get; init; }
    public bool AnyTransportSuccess { get; init; }
    public bool AnyTransportNegative { get; init; }
    public bool AnyWebNegative { get; init; }
    public ScopedIssueKind PrimaryScopedIssue { get; init; }
    public IReadOnlySet<string> WebSuccessGroups { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> WebFailGroups { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> TransportSuccessGroups { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> TransportFailGroups { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> FailedSingleTargets { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> FailedDnsNames { get; init; } = new HashSet<string>();
    public IReadOnlyList<long> SupportingObservationIds { get; init; } = [];
    public bool Ambiguous { get; init; }
    public bool Clean => IsW && !AnyWebNegative && !AnyTransportNegative && PrimaryScopedIssue == ScopedIssueKind.None && !DnsD;
}

public static class RoundAssessor
{
    public static RoundAssessment Assess(ProbeRound round, CoverageContext coverage, PathSnapshot? snapshot)
    {
        var observations = round.Observations.Where(o => o.IsTrusted).ToList();
        var web = observations.Where(o => o.Kind == ProbeKind.Https).ToList();
        var transport = observations.Where(o => o.Kind == ProbeKind.Transport).ToList();
        var dns = observations.Where(o => o.Kind == ProbeKind.Dns).ToList();
        var gateway = observations.Where(o => o.Kind == ProbeKind.IcmpGateway).ToList();

        var webSuccess = web.Where(o => o.Outcome == Outcome.Success).ToList();
        var webNegative = web.Where(o => OutcomeFacts.IsNegative(o.Outcome)).ToList();
        var transportSuccess = transport.Where(o => o.Outcome == Outcome.Success).ToList();
        var transportNegative = transport.Where(o => OutcomeFacts.IsNegative(o.Outcome)).ToList();

        var webSuccessGroups = webSuccess.Select(o => o.DependencyGroup).ToHashSet(StringComparer.Ordinal);
        var webFailGroups = webNegative
            .Where(o => coverage.VotingGroups.Contains(o.DependencyGroup))
            .Select(o => o.DependencyGroup)
            .ToHashSet(StringComparer.Ordinal);
        var transportSuccessGroups = transportSuccess.Select(o => o.DependencyGroup).ToHashSet(StringComparer.Ordinal);
        var transportFailGroups = transportNegative
            .Where(o => o.IndependentOfDns && coverage.VotingTransportGroups.Contains(o.DependencyGroup))
            .Select(o => o.DependencyGroup)
            .ToHashSet(StringComparer.Ordinal);

        var votingWebSuccessGroups = webSuccessGroups.Where(coverage.VotingGroups.Contains).ToHashSet(StringComparer.Ordinal);
        var votingTransportSuccessGroups = transportSuccessGroups.Where(coverage.VotingTransportGroups.Contains).ToHashSet(StringComparer.Ordinal);

        // Family analysis uses only voting groups so one unconfigured target cannot vote.
        var v4WebOk = webSuccess.Count(o => o.Family == IpFamily.V4 && coverage.VotingGroups.Contains(o.DependencyGroup));
        var v6WebOk = webSuccess.Count(o => o.Family == IpFamily.V6 && coverage.VotingGroups.Contains(o.DependencyGroup));
        var v4WebFailGroups = webNegative.Count(o => o.Family == IpFamily.V4 && coverage.VotingGroups.Contains(o.DependencyGroup));
        var v6WebFailGroups = webNegative.Count(o => o.Family == IpFamily.V6 && coverage.VotingGroups.Contains(o.DependencyGroup));
        var v4TrOk = transportSuccess.Count(o => o.Family == IpFamily.V4 && coverage.VotingTransportGroups.Contains(o.DependencyGroup));
        var v6TrOk = transportSuccess.Count(o => o.Family == IpFamily.V6 && coverage.VotingTransportGroups.Contains(o.DependencyGroup));

        var v4Usable = v4WebOk >= 1;
        var v6Usable = v6WebOk >= 1;
        // "Previously working v4 fails two groups, v6 web works": require two voting groups failing web on
        // that family, no success on it, no contradicting transport success, and the other family working.
        var v4Impaired = v4WebFailGroups >= 2 && !v4Usable && v4TrOk == 0 && v6Usable;
        var v6Impaired = v6WebFailGroups >= 2 && !v6Usable && v6TrOk == 0 && v4Usable;

        // D: two controlled names fail normal resolution while known-address transports work.
        var failedDnsNames = dns
            .Where(o => coverage.ControlledDnsNames.Contains(o.TargetToken) && OutcomeFacts.IsDnsNegative(o.Outcome))
            .Select(o => o.TargetToken)
            .ToHashSet(StringComparer.Ordinal);
        var anyTransportSuccess = transportSuccess.Count > 0;
        var dnsD = failedDnsNames.Count >= 2 && anyTransportSuccess;

        // F: two independent voting groups fail fresh web checks and independent transport fails to both.
        var freshWeb = web.Where(o => o.FreshConnection && coverage.VotingGroups.Contains(o.DependencyGroup)).ToList();
        var freshTransport = transport.Where(o => o.FreshConnection && o.IndependentOfDns && coverage.VotingTransportGroups.Contains(o.DependencyGroup)).ToList();
        var freshWebFailGroups = freshWeb.Where(o => OutcomeFacts.IsNegative(o.Outcome)).Select(o => o.DependencyGroup).ToHashSet(StringComparer.Ordinal);
        var freshTransportFailGroups = freshTransport.Where(o => OutcomeFacts.IsNegative(o.Outcome)).Select(o => o.DependencyGroup).ToHashSet(StringComparer.Ordinal);

        var expectedFamilies = snapshot?.UsableFamilies ?? IpFamily.Dual;
        bool TransportFailsFor(string group, IpFamily expected) =>
            freshTransport.Any(o => o.DependencyGroup == group && OutcomeFacts.IsNegative(o.Outcome) && (o.Family & expected) != 0);

        var freshComplete = freshWebFailGroups.Count >= 2 &&
                            web.Where(o => coverage.VotingGroups.Contains(o.DependencyGroup)).All(o => o.FreshConnection) &&
                            transport.Where(o => coverage.VotingTransportGroups.Contains(o.DependencyGroup)).All(o => o.FreshConnection);
        var notFreshBlocksF = !freshComplete && freshWebFailGroups.Count >= 2 && freshTransportFailGroups.Count >= 2;

        var proxyPresent = snapshot?.ProxyPresent ?? false;
        var protectionUncertain = snapshot?.ProtectionUncertain ?? false;
        var vpnExpectedButInactive = snapshot is { VpnExpected: true, VpnActive: false };
        var uncertaintyBlocksF = proxyPresent || protectionUncertain || vpnExpectedButInactive ||
                                 (snapshot is { AttributionUncertain: true });

        var transportMissingBlocksF = freshWebFailGroups.Count >= 2 && anyTransportSuccess;
        var freshPairs = freshWebFailGroups.Count >= 2 &&
                         freshTransportFailGroups.Count >= 2 &&
                         freshWebFailGroups.All(g => freshTransportFailGroups.Contains(g) && TransportFailsFor(g, expectedFamilies));

        var isF = !webSuccess.Any() && freshPairs && !uncertaintyBlocksF && !transportMissingBlocksF && freshComplete;

        var redirectObserved = web.Any(o => o.Outcome == Outcome.Redirect);
        var wrongMarker = web.Any(o => o.Outcome == Outcome.WrongMarker);
        var portalPattern = redirectObserved || (wrongMarker && round.NcsiCaptivePortalHint);
        var proxyAuth = web.Any(o => o.Outcome == Outcome.ProxyAuthRequired) || transport.Any(o => o.Outcome == Outcome.ProxyAuthRequired);
        var certificate = web.Any(o => o.Outcome is Outcome.CertificateError or Outcome.TlsError) ||
                          transport.Any(o => o.Outcome is Outcome.CertificateError or Outcome.TlsError);

        var anyWebSuccess = webSuccess.Count > 0;
        var anyWebNegative = webNegative.Count > 0;
        var anyTransportNegative = transportNegative.Count > 0;
        var failedSingleTargets = webNegative.Select(o => o.TargetToken).ToHashSet(StringComparer.Ordinal);

        var primaryScoped = ScopedIssueKind.None;
        if (portalPattern) primaryScoped = ScopedIssueKind.Portal;
        else if (proxyAuth) primaryScoped = ScopedIssueKind.ProxyAuth;
        else if (certificate && !anyWebSuccess) primaryScoped = ScopedIssueKind.Certificate;
        else if (dnsD) primaryScoped = ScopedIssueKind.DnsResolver;
        else if (v4Impaired) primaryScoped = ScopedIssueKind.Ipv4Impaired;
        else if (v6Impaired) primaryScoped = ScopedIssueKind.Ipv6Impaired;
        else if (anyWebSuccess && anyWebNegative) primaryScoped = ScopedIssueKind.SingleService;
        else if (!anyWebSuccess && webFailGroups.Count >= 2 && anyTransportSuccess) primaryScoped = ScopedIssueKind.WebAccessOnly;

        var hasDecisiveWeb = web.Any(o => OutcomeFacts.Classify(o.Outcome) != OutcomeClass.Neutral);
        var hasDecisive = hasDecisiveWeb || transport.Any(o => OutcomeFacts.Classify(o.Outcome) != OutcomeClass.Neutral) ||
                          dns.Any(o => o.Outcome != Outcome.Success && OutcomeFacts.IsDnsNegative(o.Outcome));

        var supporting = web.Concat(transport).Concat(dns).Concat(gateway)
            .Where(o => OutcomeFacts.Classify(o.Outcome) != OutcomeClass.Neutral)
            .Select(o => o.Id)
            .ToList();

        return new RoundAssessment
        {
            HasAnyPositiveWeb = anyWebSuccess,
            HasDecisiveWebData = hasDecisiveWeb,
            HasDecisiveData = hasDecisive,
            IsW = votingWebSuccessGroups.Count >= 2,
            IsF = isF,
            NotFreshBlocksF = notFreshBlocksF,
            UncertaintyBlocksF = uncertaintyBlocksF && webFailGroups.Count >= 2 && transportFailGroups.Count >= 2,
            TransportMissingBlocksF = transportMissingBlocksF && !anyWebSuccess,
            DnsD = dnsD,
            PortalPattern = portalPattern,
            RedirectObserved = redirectObserved,
            ProxyAuthObserved = proxyAuth,
            CertificateObserved = certificate,
            V4Impaired = v4Impaired,
            V6Impaired = v6Impaired,
            V4Usable = v4Usable,
            V6Usable = v6Usable,
            GatewayPositive = gateway.Any(o => o.Outcome == Outcome.Success),
            GatewayNegative = gateway.Any(o => OutcomeFacts.IsNegative(o.Outcome)),
            AnyTransportSuccess = anyTransportSuccess,
            AnyTransportNegative = anyTransportNegative,
            AnyWebNegative = anyWebNegative,
            PrimaryScopedIssue = primaryScoped,
            WebSuccessGroups = webSuccessGroups,
            WebFailGroups = webFailGroups,
            TransportSuccessGroups = transportSuccessGroups,
            TransportFailGroups = transportFailGroups,
            FailedSingleTargets = failedSingleTargets,
            FailedDnsNames = failedDnsNames,
            SupportingObservationIds = supporting,
            Ambiguous = !hasDecisive && !portalPattern,
        };
    }
}
