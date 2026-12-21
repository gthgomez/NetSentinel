using NetSentinel.Core;

namespace NetSentinel.Probes;

/// <summary>Outcome of one probe attempt. No raw errors, URLs or payloads are retained.</summary>
public sealed record ProbeOutcome
{
    public required Outcome Outcome { get; init; }
    public double? RttMs { get; init; }
    public int Sent { get; init; } = 1;
    public int Received { get; init; }
    public int BytesEstimate { get; init; }
    public string? ErrorCode { get; init; }
    public bool UsedFreshConnection { get; init; }
    public long? RetryAfterMs { get; init; }
    public Vantage Vantage { get; init; } = Vantage.Effective;

    public static ProbeOutcome Success(double? rttMs, int bytes, bool fresh = false) =>
        new() { Outcome = Core.Outcome.Success, RttMs = rttMs, Sent = 1, Received = 1, BytesEstimate = bytes, UsedFreshConnection = fresh };
}

/// <summary>Abstraction over live probes so round orchestration can be tested with fakes.</summary>
public interface IProbeExecutor
{
    Task<ProbeOutcome> ExecuteHttpsAsync(ApprovedTarget target, IpFamily family, bool freshConnection, CancellationToken ct);
    Task<ProbeOutcome> ExecuteDnsAsync(ApprovedTarget target, IpFamily family, CancellationToken ct);
    Task<ProbeOutcome> ExecuteTransportAsync(ApprovedTarget target, IpFamily family, bool freshConnection, CancellationToken ct);
    Task<ProbeOutcome> ExecuteGatewayEchoAsync(string gatewayAddress, CancellationToken ct);
}

public sealed record RoundRequest
{
    public required long RoundId { get; init; }
    public required string EpochId { get; init; }
    public required string ForPathToken { get; init; }
    public string? ObservedEgressPathToken { get; init; }
    public bool AttributionChecked { get; init; } = true;
    public RoundPurpose Purpose { get; init; } = RoundPurpose.Routine;
    public required IReadOnlyList<ApprovedTarget> Targets { get; init; }
    public IReadOnlyList<IpFamily> UsableFamilies { get; init; } = [IpFamily.V4, IpFamily.V6];
    public string? GatewayAddressV4 { get; init; }
    public bool AllowGatewayEcho { get; init; }
    public bool ConfirmationFresh { get; init; }
    public bool FullRound { get; init; } = true;
    public int RotationIndex { get; init; }
    public bool IncludeDns { get; init; } = true;
    public TimeSpan TransportDeadline { get; init; } = TimeSpan.FromSeconds(2);
    public TimeSpan WebDeadline { get; init; } = TimeSpan.FromSeconds(4);
    public TimeSpan OverallDeadline { get; init; } = TimeSpan.FromSeconds(8);
    public int MaxConcurrentSockets { get; init; } = 4;
    public int PolicyRevision { get; init; }
    public NcsiHint NcsiHint { get; init; } = NcsiHint.Unknown;
    public bool NcsiCaptivePortalHint { get; init; }
    public Func<DateTimeOffset>? UtcNow { get; init; }
    public Func<long>? MonotonicMs { get; init; }
}

public sealed record RoundExecutionResult(ProbeRound Round, long BytesEstimated, bool OverallDeadlineHit);

/// <summary>
/// Executes one probe round with bounded concurrency (at most four sockets), per-probe deadlines
/// (2 s transport, 4 s total web, 8 s overall), cancellation on epoch change, conservative byte
/// accounting and no catch-up bursts. Skipped/blocked/canceled probes are neutral observations.
/// </summary>
public sealed class ProbeRoundRunner
{
    private readonly IProbeExecutor _executor;
    private readonly EndpointGate _endpointGate = new();
    private readonly object _gateLock = new();

    public ProbeRoundRunner(IProbeExecutor executor)
    {
        _executor = executor;
    }

    public async Task<RoundExecutionResult> RunAsync(RoundRequest request, CancellationToken outerCt = default)
    {
        var utcNow = request.UtcNow ?? (() => DateTimeOffset.UtcNow);
        var monoNow = request.MonotonicMs ?? (() => Environment.TickCount64);
        SampleTime Now() => new(monoNow(), utcNow());

        var started = Now();
        using var overallCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
        overallCts.CancelAfter(request.OverallDeadline);
        var overallToken = overallCts.Token;

        var familyOrder = request.UsableFamilies;
        var tasks = new List<Task<Observation>>();
        using var gate = new SemaphoreSlim(Math.Clamp(request.MaxConcurrentSockets, 1, 4));
        long sequence = 0;

        async Task<Observation> RunOne(ApprovedTarget target, ProbeKind kind, IpFamily family, Func<CancellationToken, Task<ProbeOutcome>> action, TimeSpan deadline, int bytesIfNeutral)
        {
            var seq = Interlocked.Increment(ref sequence) - 1;
            var obsStarted = Now();
            var acquired = false;
            try
            {
                if (!overallToken.IsCancellationRequested)
                {
                    try
                    {
                        acquired = await gate.WaitAsync(0, overallToken).ConfigureAwait(false);
                        if (!acquired) await gate.WaitAsync(overallToken).ConfigureAwait(false);
                        acquired = true;
                    }
                    catch (OperationCanceledException)
                    {
                        acquired = false;
                    }
                }
                if (!acquired)
                {
                    var neutral = new ProbeOutcome
                    {
                        Outcome = outerCt.IsCancellationRequested ? Core.Outcome.Canceled : Core.Outcome.Expired,
                        Sent = 1,
                        BytesEstimate = 0,
                    };
                    return MakeObservation(target, kind, family, seq, neutral, obsStarted, Now());
                }

                // Per-endpoint approved cadence: never probe faster than the owner-approved interval.
                // A skipped probe is a neutral observation with zero bytes, never a failure vote.
                if (kind != ProbeKind.IcmpGateway)
                {
                    bool allowed;
                    lock (_gateLock) allowed = _endpointGate.CanProbe(target with { Id = $"{target.Id}:{family}" }, obsStarted);
                    if (!allowed)
                    {
                        var skipped = new ProbeOutcome { Outcome = Core.Outcome.Skipped, Sent = 0, Received = 0, BytesEstimate = 0, ErrorCode = "EndpointCadence" };
                        return MakeObservation(target, kind, family, seq, skipped, obsStarted, Now());
                    }
                }

                using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(overallToken);
                probeCts.CancelAfter(deadline);
                ProbeOutcome result;
                try
                {
                    result = await action(probeCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Outer cancellation -> Canceled; overall round deadline -> Expired; per-probe deadline -> Timeout.
                    var outcome = outerCt.IsCancellationRequested ? Core.Outcome.Canceled
                        : overallToken.IsCancellationRequested ? Core.Outcome.Expired
                        : Core.Outcome.Timeout;
                    result = new ProbeOutcome
                    {
                        Outcome = outcome,
                        Sent = 1,
                        BytesEstimate = bytesIfNeutral,
                    };
                }
                catch
                {
                    // Fault isolation: an unexpected probe failure is reported as a transport error, never a crash.
                    result = new ProbeOutcome { Outcome = Core.Outcome.Timeout, Sent = 1, BytesEstimate = bytesIfNeutral, ErrorCode = "ProbeFault" };
                }
                if (kind != ProbeKind.IcmpGateway)
                {
                    lock (_gateLock)
                    {
                        _endpointGate.RecordProbe($"{target.Id}:{family}", obsStarted);
                        // Rate limiting or a retry hint: quarantine the endpoint instead of contributing negative votes.
                        if (string.Equals(result.ErrorCode, "Http429", StringComparison.OrdinalIgnoreCase))
                            _endpointGate.RetryAfter($"{target.Id}:{family}", obsStarted, result.RetryAfterMs ?? 60_000);
                    }
                }
                return MakeObservation(target, kind, family, seq, result, obsStarted, Now());
            }
            finally
            {
                if (acquired) gate.Release();
            }
        }

        var selected = SelectTargets(request, familyOrder);
        foreach (var item in selected)
        {
            var fresh = request.ConfirmationFresh;
            var (target, kind, family) = item;
            switch (kind)
            {
                case ProbeKind.Https:
                    tasks.Add(RunOne(target, kind, family, ct => _executor.ExecuteHttpsAsync(target, family, fresh, ct), request.WebDeadline, 4096));
                    break;
                case ProbeKind.Transport:
                    tasks.Add(RunOne(target, kind, family, ct => _executor.ExecuteTransportAsync(target, family, fresh, ct), request.TransportDeadline, 1024));
                    break;
                case ProbeKind.Dns:
                    tasks.Add(RunOne(target, kind, family, ct => _executor.ExecuteDnsAsync(target, family, ct), request.TransportDeadline, 256));
                    break;
                case ProbeKind.IcmpGateway:
                    tasks.Add(RunOne(target, kind, family, ct => _executor.ExecuteGatewayEchoAsync(request.GatewayAddressV4!, ct), request.TransportDeadline, 128));
                    break;
            }
        }

        if (request.GatewayAddressV4 is not null && request.AllowGatewayEcho)
        {
            var gw = new ApprovedTarget { Id = "gateway", Group = "gateway", Role = TargetRole.TransportKnownAddress, KnownAddress = request.GatewayAddressV4, Host = "gateway.local" };
            tasks.Add(RunOne(gw, ProbeKind.IcmpGateway, IpFamily.V4, ct => _executor.ExecuteGatewayEchoAsync(request.GatewayAddressV4, ct), request.TransportDeadline, 128));
        }

        Observation[] observations;
        try
        {
            observations = await Task.WhenAll(tasks).WaitAsync(request.OverallDeadline + TimeSpan.FromMilliseconds(250), overallToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Overall deadline or outer cancellation: every probe task converts cancellation into a
            // neutral observation, so await them all and keep the complete round record.
            try
            {
                observations = await Task.WhenAll(tasks).ConfigureAwait(false);
            }
            catch
            {
                observations = tasks.Where(t => t.IsCompletedSuccessfully).Select(t => t.Result).ToArray();
            }
        }

        var completedAt = Now();
        // Stable sequence numbers and round binding.
        var ordered = observations.OrderBy(o => o.Sequence).Select((o, i) => o with
        {
            Sequence = i + 1,
            EpochId = request.EpochId,
            RoundId = request.RoundId,
            PolicyRevision = request.PolicyRevision,
        }).ToList();
        var bytes = ordered.Sum(o => (long)o.BytesEstimate);
        var round = new ProbeRound
        {
            RoundId = request.RoundId,
            EpochId = request.EpochId,
            Purpose = request.Purpose,
            Started = started,
            Completed = completedAt,
            Observations = ordered,
            NcsiHint = request.NcsiHint,
            NcsiCaptivePortalHint = request.NcsiCaptivePortalHint,
            TimedOut = overallCts.IsCancellationRequested && !outerCt.IsCancellationRequested,
            Incomplete = ordered.Count(o => o.Outcome == Core.Outcome.Expired || o.Outcome == Core.Outcome.Canceled) > 0,
            ForPathToken = request.ForPathToken,
            ObservedEgressPathToken = request.ObservedEgressPathToken ?? request.ForPathToken,
            AttributionChecked = request.AttributionChecked,
        };
        return new RoundExecutionResult(round, bytes, overallCts.IsCancellationRequested && !outerCt.IsCancellationRequested);
    }

    private static Observation MakeObservation(ApprovedTarget target, ProbeKind kind, IpFamily family, long seq, ProbeOutcome result, SampleTime started, SampleTime completed)
    {
        var group = kind == ProbeKind.IcmpGateway ? "gateway" : target.Group;
        var token = kind switch
        {
            ProbeKind.Https => target.Id,
            ProbeKind.Transport => $"{target.Id}-{(family == IpFamily.V6 ? "v6" : "v4")}",
            ProbeKind.Dns => target.Id,
            ProbeKind.IcmpGateway => "gw",
            _ => target.Id,
        };
        return new Observation
        {
            Id = 0,
            EpochId = "",
            RoundId = 0,
            Sequence = (int)seq,
            TargetToken = token,
            DependencyGroup = group,
            Family = family,
            Kind = kind,
            Vantage = result.Vantage,
            Outcome = result.Outcome,
            RttMs = result.RttMs,
            Sent = result.Sent,
            Received = result.Received,
            BytesEstimate = result.BytesEstimate,
            ErrorCode = result.ErrorCode,
            Started = started,
            Completed = completed,
            FreshConnection = result.UsedFreshConnection,
            IndependentOfDns = kind == ProbeKind.Transport,
        };
    }

    private static List<(ApprovedTarget Target, ProbeKind Kind, IpFamily Family)> SelectTargets(RoundRequest request, IReadOnlyList<IpFamily> usableFamilies)
    {
        var list = new List<(ApprovedTarget, ProbeKind, IpFamily)>();
        var enabled = request.Targets.Where(t => t.Enabled).ToList();

        if (!request.FullRound)
        {
            // Sparse healthy round: one small HTTPS marker rotating groups/families, optional DNS and gateway.
            var web = enabled.Where(t => t.Role == TargetRole.WebMarker && SyntheticFamilies(t.Families, usableFamilies).Any()).ToList();
            if (web.Count > 0)
            {
                var target = web[Math.Abs(request.RotationIndex) % web.Count];
                var family = SelectSingleFamily(target.Families, usableFamilies);
                if (family != IpFamily.None) list.Add((target, ProbeKind.Https, family));
            }
            if (request.IncludeDns)
            {
                foreach (var dns in enabled.Where(t => t.Role == TargetRole.DnsControlled && SyntheticFamilies(t.Families, usableFamilies).Any()))
                {
                    var family = SelectSingleFamily(dns.Families, usableFamilies);
                    if (family != IpFamily.None) list.Add((dns, ProbeKind.Dns, family));
                }
            }
            return list;
        }

        foreach (var target in enabled)
        {
            switch (target.Role)
            {
                case TargetRole.WebMarker:
                    foreach (var family in SyntheticFamilies(target.Families, usableFamilies))
                        list.Add((target, ProbeKind.Https, family));
                    break;
                case TargetRole.TransportKnownAddress:
                    foreach (var family in SyntheticFamilies(target.Families, usableFamilies))
                        list.Add((target, ProbeKind.Transport, family));
                    break;
                case TargetRole.DnsControlled:
                    if (!request.IncludeDns) break;
                    foreach (var family in SyntheticFamilies(target.Families, usableFamilies))
                        list.Add((target, ProbeKind.Dns, family));
                    break;
            }
        }
        return list;
    }

    private static IpFamily SelectSingleFamily(IpFamily targetFamilies, IReadOnlyList<IpFamily> usable)
    {
        if (targetFamilies.HasFlag(IpFamily.V4) && usable.Contains(IpFamily.V4)) return IpFamily.V4;
        if (targetFamilies.HasFlag(IpFamily.V6) && usable.Contains(IpFamily.V6)) return IpFamily.V6;
        return IpFamily.None;
    }

    private static IEnumerable<IpFamily> SyntheticFamilies(IpFamily targetFamilies, IReadOnlyList<IpFamily> usable)
    {
        if (targetFamilies.HasFlag(IpFamily.V4) && usable.Contains(IpFamily.V4)) yield return IpFamily.V4;
        if (targetFamilies.HasFlag(IpFamily.V6) && usable.Contains(IpFamily.V6)) yield return IpFamily.V6;
    }
}
