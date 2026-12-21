using NetSentinel.Core;

namespace NetSentinel.Core.Tests;

internal static class Kit
{
    public static SampleTime T(double s) => SyntheticEvidence.T(s);

    public static SentinelEngine HealthyEngine(PolicyDocument? policy = null)
    {
        var p = policy ?? SyntheticPolicies.ResilientUnmetered();
        var e = new SentinelEngine(p, "boot-1", T(-1));
        e.Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0)));
        e.Post(new RoundEvent(HealthyRound(1, e.CurrentEpochId, 0.1, 0.5)));
        return e;
    }

    public static ProbeRound HealthyRound(long id, string epoch, double start, double end, string path = "home", string? observed = null,
        IpFamily families = IpFamily.Dual, bool gateway = true)
        => SyntheticEvidence.Round(id, epoch, start, end, path, observed,
            SyntheticEvidence.HealthyObservations(id, epoch, start, end, families, gateway));

    public static ProbeRound Round(long id, string epoch, double start, double end, IEnumerable<Observation> observations, string path = "home",
        string? observed = null, RoundPurpose purpose = RoundPurpose.Routine, NcsiHint ncsi = NcsiHint.Internet, bool captive = false, bool attributionChecked = true)
        => SyntheticEvidence.Round(id, epoch, start, end, path, observed, observations.ToList(), purpose, ncsi, captive, attributionChecked);

    public static ProbeRound FailureRound(long id, string epoch, double start, double end, Outcome? gateway = Outcome.Success, bool fresh = true,
        string path = "home", string? observed = null, bool includeTransport = true, bool includeDns = false, IpFamily families = IpFamily.Dual)
        => SyntheticEvidence.Round(id, epoch, start, end, path, observed,
            SyntheticEvidence.WanFailureObservations(id, epoch, start, end, families, gateway, fresh, includeTransport, includeDns));

    /// <summary>Web + transport fail on V4 for both groups while V6 works and gateway replies.</summary>
    public static List<Observation> Ipv4ImpairedObservations(long roundId, string epoch, double start, double end, long firstId = 1)
    {
        var list = new List<Observation>();
        long id = firstId;
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "alpha", IpFamily.V4, Outcome.Timeout, id: id++));
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "beta", IpFamily.V4, Outcome.Timeout, id: id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "alpha", IpFamily.V4, Outcome.Timeout, id: id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "beta", IpFamily.V4, Outcome.Timeout, id: id++));
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "alpha", IpFamily.V6, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "beta", IpFamily.V6, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "alpha", IpFamily.V6, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "beta", IpFamily.V6, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Dns(roundId, epoch, start, end, "alpha", Outcome.Success, id++));
        list.Add(SyntheticEvidence.Dns(roundId, epoch, start, end, "beta", Outcome.Success, id++));
        list.Add(SyntheticEvidence.Gateway(roundId, epoch, start, end, Outcome.Success, id++));
        return list;
    }

    /// <summary>Web + transport fail on V6 for both groups while V4 works and gateway replies.</summary>
    public static List<Observation> Ipv6ImpairedObservations(long roundId, string epoch, double start, double end, long firstId = 1)
    {
        var list = new List<Observation>();
        long id = firstId;
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "alpha", IpFamily.V6, Outcome.Timeout, id: id++));
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "beta", IpFamily.V6, Outcome.Timeout, id: id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "alpha", IpFamily.V6, Outcome.Timeout, id: id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "beta", IpFamily.V6, Outcome.Timeout, id: id++));
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "alpha", IpFamily.V4, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "beta", IpFamily.V4, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "alpha", IpFamily.V4, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "beta", IpFamily.V4, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Dns(roundId, epoch, start, end, "alpha", Outcome.Success, id++));
        list.Add(SyntheticEvidence.Dns(roundId, epoch, start, end, "beta", Outcome.Success, id++));
        list.Add(SyntheticEvidence.Gateway(roundId, epoch, start, end, Outcome.Success, id++));
        return list;
    }

    /// <summary>Two controlled DNS names fail while known-address transport and web checks work.</summary>
    public static List<Observation> DnsFailureObservations(long roundId, string epoch, double start, double end, Outcome dnsOutcome = Outcome.DnsTimeout, long firstId = 1)
    {
        var list = new List<Observation>();
        long id = firstId;
        list.Add(SyntheticEvidence.Dns(roundId, epoch, start, end, "alpha", dnsOutcome, id++));
        list.Add(SyntheticEvidence.Dns(roundId, epoch, start, end, "beta", Outcome.DnsNegativeAnswer, id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "alpha", IpFamily.V4, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "beta", IpFamily.V4, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "alpha", IpFamily.V4, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "beta", IpFamily.V4, Outcome.Success, id: id++));
        list.Add(SyntheticEvidence.Gateway(roundId, epoch, start, end, Outcome.Success, id++));
        return list;
    }

    /// <summary>Web fails in two groups for both families while known-address transport succeeds.</summary>
    public static List<Observation> WebOnlyFailureObservations(long roundId, string epoch, double start, double end, long firstId = 1)
    {
        var list = new List<Observation>();
        long id = firstId;
        foreach (var family in new[] { IpFamily.V4, IpFamily.V6 })
        {
            list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "alpha", family, Outcome.Timeout, id: id++));
            list.Add(SyntheticEvidence.Web(roundId, epoch, start, end, "beta", family, Outcome.Timeout, id: id++));
            list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "alpha", family, Outcome.Success, id: id++));
            list.Add(SyntheticEvidence.Transport(roundId, epoch, start, end, "beta", family, Outcome.Success, id: id++));
        }
        list.Add(SyntheticEvidence.Dns(roundId, epoch, start, end, "alpha", Outcome.Success, id++));
        list.Add(SyntheticEvidence.Dns(roundId, epoch, start, end, "beta", Outcome.Success, id++));
        list.Add(SyntheticEvidence.Gateway(roundId, epoch, start, end, Outcome.Success, id++));
        return list;
    }
}
