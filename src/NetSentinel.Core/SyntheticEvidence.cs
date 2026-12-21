namespace NetSentinel.Core;

/// <summary>
/// Builders for synthetic, labelled fixture evidence used by virtual-clock scenarios and tests.
/// Nothing here performs network I/O; every value is a test input, never a field measurement.
/// </summary>
public static class SyntheticEvidence
{
    public static readonly DateTimeOffset FixtureOrigin = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);

    public static SampleTime T(double seconds) => SampleTime.FromSeconds(seconds, FixtureOrigin);

    public static Observation Web(long roundId, string epoch, double start, double end, string group, IpFamily family, Outcome outcome, bool fresh = true, long id = 0, string? targetSuffix = null)
    {
        var target = $"web-{group}-{targetSuffix ?? "1"}";
        return new Observation
        {
            Id = id,
            EpochId = epoch,
            RoundId = roundId,
            TargetToken = target,
            DependencyGroup = group,
            Family = family,
            Kind = ProbeKind.Https,
            Vantage = Vantage.Effective,
            Outcome = outcome,
            RttMs = outcome == Outcome.Success ? 14 : null,
            Sent = 1,
            Received = outcome == Outcome.Success ? 1 : 0,
            BytesEstimate = 8192,
            Started = T(start),
            Completed = T(end),
            PolicyRevision = 1,
            FreshConnection = fresh,
        };
    }

    public static Observation Transport(long roundId, string epoch, double start, double end, string group, IpFamily family, Outcome outcome, bool fresh = true, bool independentOfDns = true, long id = 0)
    {
        var fam = family == IpFamily.V6 ? "v6" : "v4";
        return new Observation
        {
            Id = id,
            EpochId = epoch,
            RoundId = roundId,
            TargetToken = $"tr-{group}-{fam}",
            DependencyGroup = group,
            Family = family,
            Kind = ProbeKind.Transport,
            Vantage = Vantage.Effective,
            Outcome = outcome,
            RttMs = outcome == Outcome.Success ? 9 : null,
            Sent = 1,
            Received = outcome == Outcome.Success ? 1 : 0,
            BytesEstimate = 2048,
            Started = T(start),
            Completed = T(end),
            PolicyRevision = 1,
            FreshConnection = fresh,
            IndependentOfDns = independentOfDns,
        };
    }

    public static Observation Dns(long roundId, string epoch, double start, double end, string name, Outcome outcome, long id = 0)
    {
        return new Observation
        {
            Id = id,
            EpochId = epoch,
            RoundId = roundId,
            TargetToken = $"dns-{name}",
            DependencyGroup = name,
            Family = IpFamily.V4,
            Kind = ProbeKind.Dns,
            Vantage = Vantage.Effective,
            Outcome = outcome,
            RttMs = outcome == Outcome.Success ? 6 : null,
            Sent = 1,
            Received = outcome == Outcome.Success ? 1 : 0,
            BytesEstimate = 512,
            Started = T(start),
            Completed = T(end),
            PolicyRevision = 1,
            FreshConnection = true,
        };
    }

    public static Observation Gateway(long roundId, string epoch, double start, double end, Outcome outcome = Outcome.Success, long id = 0)
    {
        return new Observation
        {
            Id = id,
            EpochId = epoch,
            RoundId = roundId,
            TargetToken = "gw",
            DependencyGroup = "gateway",
            Family = IpFamily.V4,
            Kind = ProbeKind.IcmpGateway,
            Vantage = Vantage.Effective,
            Outcome = outcome,
            RttMs = outcome == Outcome.Success ? 5 : null,
            Sent = 1,
            Received = outcome == Outcome.Success ? 1 : 0,
            BytesEstimate = 256,
            Started = T(start),
            Completed = T(end),
            PolicyRevision = 1,
            FreshConnection = true,
        };
    }

    /// <summary>Two independent groups succeed on both web and known-address transport for the given families.</summary>
    public static List<Observation> HealthyObservations(long roundId, string epoch, double start, double end, IpFamily families = IpFamily.Dual, bool gateway = true, bool dns = true, long firstId = 1)
    {
        var list = new List<Observation>();
        long id = firstId;
        foreach (var family in Families(families))
        {
            list.Add(Web(roundId, epoch, start, end, "alpha", family, Outcome.Success, id: id++));
            list.Add(Web(roundId, epoch, start, end, "beta", family, Outcome.Success, id: id++));
            list.Add(Transport(roundId, epoch, start, end, "alpha", family, Outcome.Success, id: id++));
            list.Add(Transport(roundId, epoch, start, end, "beta", family, Outcome.Success, id: id++));
        }
        if (dns)
        {
            list.Add(Dns(roundId, epoch, start, end, "alpha", Outcome.Success, id++));
            list.Add(Dns(roundId, epoch, start, end, "beta", Outcome.Success, id++));
        }
        if (gateway) list.Add(Gateway(roundId, epoch, start, end, Outcome.Success, id++));
        return list;
    }

    /// <summary>Complete broad-loss evidence: two independent groups fail fresh web and known-address transport.</summary>
    public static List<Observation> WanFailureObservations(long roundId, string epoch, double start, double end, IpFamily families = IpFamily.Dual,
        Outcome? gatewayOutcome = Outcome.Success, bool fresh = true, bool includeTransport = true, bool includeDns = false, long firstId = 1)
    {
        var list = new List<Observation>();
        long id = firstId;
        foreach (var family in Families(families))
        {
            list.Add(Web(roundId, epoch, start, end, "alpha", family, Outcome.Timeout, fresh, id++));
            list.Add(Web(roundId, epoch, start, end, "beta", family, Outcome.Timeout, fresh, id++));
            if (includeTransport)
            {
                list.Add(Transport(roundId, epoch, start, end, "alpha", family, Outcome.Timeout, fresh, id: id++));
                list.Add(Transport(roundId, epoch, start, end, "beta", family, Outcome.Timeout, fresh, id: id++));
            }
        }
        if (includeDns)
        {
            list.Add(Dns(roundId, epoch, start, end, "alpha", Outcome.DnsTimeout, id++));
            list.Add(Dns(roundId, epoch, start, end, "beta", Outcome.DnsTimeout, id++));
        }
        if (gatewayOutcome is { } g) list.Add(Gateway(roundId, epoch, start, end, g, id++));
        return list;
    }

    public static ProbeRound Round(long roundId, string epoch, double start, double end, string forPath, string? observedPath = null,
        IReadOnlyList<Observation>? observations = null, RoundPurpose purpose = RoundPurpose.Routine, NcsiHint ncsi = NcsiHint.Internet,
        bool captivePortalHint = false, bool attributionChecked = true, bool timedOut = false, bool incomplete = false)
    {
        return new ProbeRound
        {
            RoundId = roundId,
            EpochId = epoch,
            Purpose = purpose,
            Started = T(start),
            Completed = T(end),
            Observations = observations ?? [],
            NcsiHint = ncsi,
            NcsiCaptivePortalHint = captivePortalHint,
            ForPathToken = forPath,
            ObservedEgressPathToken = observedPath ?? (attributionChecked ? forPath : null),
            AttributionChecked = attributionChecked,
            TimedOut = timedOut,
            Incomplete = incomplete,
        };
    }

    public static IEnumerable<IpFamily> Families(IpFamily families)
    {
        if (families.HasFlag(IpFamily.V4)) yield return IpFamily.V4;
        if (families.HasFlag(IpFamily.V6)) yield return IpFamily.V6;
    }
}
