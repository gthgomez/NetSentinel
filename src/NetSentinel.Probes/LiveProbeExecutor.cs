using NetSentinel.Core;

namespace NetSentinel.Probes;

/// <summary>
/// Production composition of the live probes. Test seams in HttpsProbeOptions/TransportProbeOptions
/// are left at their safe defaults here: public targets only and strict certificate validation.
/// </summary>
public sealed class LiveProbeExecutor : IProbeExecutor, IDisposable
{
    private readonly HttpsProbe _https;
    private readonly DnsProbe _dns;
    private readonly TransportProbe _transport;
    private readonly IcmpEchoProbe _icmp = new();

    public LiveProbeExecutor(HttpsProbeOptions? httpsOptions = null, TransportProbeOptions? transportOptions = null, IDnsResolver? dnsResolver = null)
    {
        _https = new HttpsProbe(httpsOptions);
        _dns = new DnsProbe(dnsResolver);
        _transport = new TransportProbe(transportOptions);
    }

    public Task<ProbeOutcome> ExecuteHttpsAsync(ApprovedTarget target, IpFamily family, bool freshConnection, CancellationToken ct)
    {
        if (family == IpFamily.None || !target.Families.HasFlag(family))
            return Task.FromResult(Blocked("FamilyNotApproved"));
        return _https.ProbeAsync(target, family, freshConnection, ct);
    }

    public Task<ProbeOutcome> ExecuteDnsAsync(ApprovedTarget target, IpFamily family, CancellationToken ct)
    {
        if (family == IpFamily.None || !target.Families.HasFlag(family))
            return Task.FromResult(Blocked("FamilyNotApproved"));
        return _dns.ProbeAsync(target, family, ct);
    }

    public Task<ProbeOutcome> ExecuteTransportAsync(ApprovedTarget target, IpFamily family, bool freshConnection, CancellationToken ct)
    {
        if (family == IpFamily.None || !target.Families.HasFlag(family))
            return Task.FromResult(Blocked("FamilyNotApproved"));
        return _transport.ProbeAsync(target, family, ct);
    }

    public async Task<ProbeOutcome> ExecuteGatewayEchoAsync(string gatewayAddress, CancellationToken ct)
    {
        return await _icmp.ProbeAsync(gatewayAddress, 1000, ct).ConfigureAwait(false);
    }

    private static ProbeOutcome Blocked(string code) => new()
    {
        Outcome = Outcome.BlockedByPolicy,
        Sent = 0,
        Received = 0,
        BytesEstimate = 0,
        ErrorCode = code,
    };

    public void Dispose() => _https.Dispose();
}
