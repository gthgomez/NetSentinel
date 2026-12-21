using System.Diagnostics;
using System.Net;
using NetSentinel.Core;
using NetSentinel.Probes;
using Xunit;

namespace NetSentinel.Probes.Tests;

public class ProbeTests
{
    private static ApprovedTarget LoopbackWeb(LoopbackTlsServer server, string path = "/marker", string marker = "netsentinel-ok") => new()
    {
        Id = "web-loopback",
        Group = "alpha",
        Role = TargetRole.WebMarker,
        Url = $"https://127.0.0.1:{server.Port}{path}",
        ExpectedMarker = marker,
        ExpectedStatus = 200,
        Families = IpFamily.V4,
    };

    private static HttpsProbe PermissiveProbe() => new(new HttpsProbeOptions
    {
        AllowNonPublicTargets = true,
        TestOnlyCertificateValidator = (_, _, _, _) => true,
    });

    private static async Task<ProbeOutcome> HttpsOutcome(LoopbackTlsServer server, string path, bool fresh = true, HttpsProbe? probe = null, string marker = "netsentinel-ok")
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var owned = probe is null ? PermissiveProbe() : null;
        return await (probe ?? owned!).ProbeAsync(LoopbackWeb(server, path, marker), IpFamily.V4, fresh, cts.Token);
    }

    [Fact]
    public async Task Https_MarkerSuccess_ReturnsSuccessWithFreshConnectionAndByteEstimate()
    {
        await using var server = new LoopbackTlsServer();
        var outcome = await HttpsOutcome(server, "/marker", fresh: true);
        Assert.Equal(Outcome.Success, outcome.Outcome);
        Assert.Equal(1, outcome.Received);
        Assert.NotNull(outcome.RttMs);
        Assert.Equal(8192, outcome.BytesEstimate);
        Assert.True(outcome.UsedFreshConnection);
        Assert.Contains("/marker", server.RequestPaths);

        var reused = await HttpsOutcome(server, "/marker", fresh: false);
        Assert.Equal(Outcome.Success, reused.Outcome);
        Assert.False(reused.UsedFreshConnection);
    }

    [Fact]
    public async Task Https_WrongMarker_WrongStatus_RedirectNotFollowed_BodyCap_ProxyAuth()
    {
        await using var server = new LoopbackTlsServer();
        Assert.Equal(Outcome.WrongMarker, (await HttpsOutcome(server, "/wrong")).Outcome);

        var redirect = await HttpsOutcome(server, "/redirect");
        Assert.Equal(Outcome.Redirect, redirect.Outcome);
        Assert.Equal(0, redirect.Received);
        Assert.DoesNotContain("/marker", server.RequestPaths); // redirects are never followed

        Assert.Equal(Outcome.UnexpectedStatus, (await HttpsOutcome(server, "/error")).Outcome);
        Assert.Equal(Outcome.BodyTooLarge, (await HttpsOutcome(server, "/big")).Outcome);
        Assert.Equal(Outcome.ProxyAuthRequired, (await HttpsOutcome(server, "/proxy")).Outcome);
        Assert.Equal(Outcome.UnexpectedStatus, (await HttpsOutcome(server, "/missing")).Outcome);
    }

    [Fact]
    public async Task Https_StrictValidation_RejectsSelfSignedCertificate_AndPolicyRejectsNonPublicTarget()
    {
        await using var server = new LoopbackTlsServer();
        using var strict = new HttpsProbe(new HttpsProbeOptions { AllowNonPublicTargets = true });
        var strictOutcome = await HttpsOutcome(server, "/marker", probe: strict);
        Assert.Equal(Outcome.CertificateError, strictOutcome.Outcome);
        Assert.Equal(0, strictOutcome.Received);

        using var policyProbe = new HttpsProbe(); // production defaults
        var blocked = await policyProbe.ProbeAsync(LoopbackWeb(server), IpFamily.V4, true, CancellationToken.None);
        Assert.Equal(Outcome.BlockedByPolicy, blocked.Outcome);
        Assert.Equal(0, blocked.Sent);

        var badScheme = LoopbackWeb(server) with { Url = $"http://127.0.0.1:{server.Port}/marker" };
        using var permissive = PermissiveProbe();
        var schemeBlocked = await permissive.ProbeAsync(badScheme, IpFamily.V4, true, CancellationToken.None);
        Assert.Equal(Outcome.BlockedByPolicy, schemeBlocked.Outcome);
        Assert.Empty(server.RequestPaths);
    }

    [Fact]
    public async Task Https_ThroughRunner_SlowEndpointTimesOut_WithinDeadline()
    {
        await using var server = new LoopbackTlsServer();
        using var probe = new LiveProbeExecutor(new HttpsProbeOptions
        {
            AllowNonPublicTargets = true,
            TestOnlyCertificateValidator = (_, _, _, _) => true,
        });
        var runner = new ProbeRoundRunner(probe);
        var request = RunnerRequest(full: true, fresh: true, targets: [LoopbackWeb(server, "/slow")], allowGateway: false,
            families: [IpFamily.V4], webDeadline: TimeSpan.FromMilliseconds(400), transportDeadline: TimeSpan.FromMilliseconds(400), overall: TimeSpan.FromSeconds(15));

        var watch = Stopwatch.StartNew();
        var result = await runner.RunAsync(request);
        watch.Stop();

        var obs = Assert.Single(result.Round.Observations);
        Assert.Equal(Outcome.Timeout, obs.Outcome);
        Assert.Equal(ProbeKind.Https, obs.Kind);
        Assert.InRange(watch.ElapsedMilliseconds, 0, 12000);
        Assert.False(result.OverallDeadlineHit);
    }

    // ---------------------------------------------------------------- transport probe
    private static ApprovedTarget LoopbackTransport(LoopbackTlsServer server) => new()
    {
        Id = "tr-loopback-v4",
        Group = "alpha",
        Role = TargetRole.TransportKnownAddress,
        Host = "localhost",
        KnownAddress = "127.0.0.1",
        Families = IpFamily.V4,
    };

    [Fact]
    public async Task Transport_TlsHandshakeWithSniAndValidation_IndependentOfDns()
    {
        await using var server = new LoopbackTlsServer();
        var target = LoopbackTransport(server);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));

        var permissive = new TransportProbe(new TransportProbeOptions
        {
            Port = server.Port,
            AllowNonPublicTargets = true,
            TestOnlyCertificateValidator = (_, _, _, _) => true,
        });
        var ok = await permissive.ProbeAsync(target, IpFamily.V4, cts.Token);
        Assert.Equal(Outcome.Success, ok.Outcome);
        Assert.True(ok.UsedFreshConnection);
        Assert.Equal(Vantage.Effective, ok.Vantage);
        Assert.NotNull(ok.RttMs);

        var strict = new TransportProbe(new TransportProbeOptions { Port = server.Port, AllowNonPublicTargets = true });
        var certError = await strict.ProbeAsync(target, IpFamily.V4, cts.Token);
        Assert.Equal(Outcome.CertificateError, certError.Outcome);
        Assert.Equal(0, certError.Received);

        var production = new TransportProbe();
        var blocked = await production.ProbeAsync(target, IpFamily.V4, cts.Token);
        Assert.Equal(Outcome.BlockedByPolicy, blocked.Outcome);

        var mismatch = await permissive.ProbeAsync(target, IpFamily.V6, cts.Token);
        Assert.Equal(Outcome.BlockedByPolicy, mismatch.Outcome);
    }

    [Fact]
    public async Task Transport_ConnectionRefused_MapsToRefused()
    {
        var probeListener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        probeListener.Start();
        var closedPort = ((IPEndPoint)probeListener.LocalEndpoint).Port;
        probeListener.Stop();

        var target = new ApprovedTarget
        {
            Id = "tr-closed", Group = "alpha", Role = TargetRole.TransportKnownAddress, Host = "localhost", KnownAddress = "127.0.0.1", Families = IpFamily.V4,
        };
        var probe = new TransportProbe(new TransportProbeOptions { Port = closedPort, AllowNonPublicTargets = true });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var outcome = await probe.ProbeAsync(target, IpFamily.V4, cts.Token);
        Assert.Contains(outcome.Outcome, new[] { Outcome.Refused, Outcome.Timeout, Outcome.Unreachable });
        Assert.Equal(0, outcome.Received);
    }

    [Fact]
    public async Task Transport_PathBinding_IsNeverReportedAsEffectiveOnly_WhenRequested()
    {
        await using var server = new LoopbackTlsServer();
        var target = LoopbackTransport(server);
        var probe = new TransportProbe(new TransportProbeOptions
        {
            Port = server.Port,
            AllowNonPublicTargets = true,
            TestOnlyCertificateValidator = (_, _, _, _) => true,
            UsePathBinding = true,
        });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var outcome = await probe.ProbeAsync(target, IpFamily.V4, cts.Token);
        Assert.Equal(Outcome.Success, outcome.Outcome);
        // Without a two-uplink external oracle, a path-bound probe is never downgraded to plain effective.
        Assert.Contains(outcome.Vantage, new[] { Vantage.PathBoundVerified, Vantage.PathBoundUnverified });
    }

    [Fact]
    public void PathBinding_ResolvePublicDestination_ReturnsRouteOrReportsUnavailable_NoPackets()
    {
        var info = PathBinding.Resolve(IPAddress.Parse("1.1.1.1"));
        if (info.Success)
        {
            Assert.NotNull(info.SourceAddress);
            Assert.NotEqual(0u, info.InterfaceIndex);
        }
        else
        {
            Assert.NotNull(info.ErrorCode);
        }
    }

    // ---------------------------------------------------------------- DNS probe
    private sealed class FakeResolver : IDnsResolver
    {
        private readonly DnsResolverResult _result;
        public FakeResolver(DnsResolverResult result) { _result = result; }
        public string? LastHost { get; private set; }
        public IpFamily LastFamily { get; private set; }
        public Task<DnsResolverResult> QueryAsync(string host, IpFamily family, CancellationToken ct)
        {
            LastHost = host;
            LastFamily = family;
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(_result);
        }
    }

    [Fact]
    public async Task DnsProbe_ValidatesTargetAndFamily_AndClassifiesThroughResolver()
    {
        var target = new ApprovedTarget { Id = "dns-alpha", Group = "alpha", Role = TargetRole.DnsControlled, Host = "dns-alpha.example.org", Families = IpFamily.Dual };

        var okResolver = new FakeResolver(new DnsResolverResult(Outcome.Success, 7.5, null, 512));
        var probe = new DnsProbe(okResolver);
        var ok = await probe.ProbeAsync(target, IpFamily.V4, CancellationToken.None);
        Assert.Equal(Outcome.Success, ok.Outcome);
        Assert.Equal("dns-alpha.example.org", okResolver.LastHost);
        Assert.Equal(IpFamily.V4, okResolver.LastFamily);
        Assert.Equal(1, ok.Received);

        var negResolver = new FakeResolver(new DnsResolverResult(Outcome.DnsNegativeAnswer, 5, "NameErrorOrNoData", 512));
        var neg = await new DnsProbe(negResolver).ProbeAsync(target, IpFamily.V6, CancellationToken.None);
        Assert.Equal(Outcome.DnsNegativeAnswer, neg.Outcome);
        Assert.Equal(0, neg.Received);
        Assert.Equal(IpFamily.V6, negResolver.LastFamily);

        Assert.Equal(Outcome.BlockedByPolicy, (await probe.ProbeAsync(target with { Host = "localhost" }, IpFamily.V4, CancellationToken.None)).Outcome);
        Assert.Equal(Outcome.BlockedByPolicy, (await probe.ProbeAsync(target, IpFamily.Dual, CancellationToken.None)).Outcome);
        Assert.Equal(Outcome.BlockedByPolicy, (await probe.ProbeAsync(target with { Role = TargetRole.WebMarker }, IpFamily.V4, CancellationToken.None)).Outcome);
    }

    [Theory]
    [InlineData(0, true, Outcome.Success)]
    [InlineData(0, false, Outcome.DnsNegativeAnswer)]
    [InlineData(9003, true, Outcome.DnsNegativeAnswer)]
    [InlineData(9501, false, Outcome.DnsNegativeAnswer)]
    [InlineData(1460, false, Outcome.DnsTimeout)]
    [InlineData(9002, false, Outcome.DnsServerFailure)]
    [InlineData(9005, false, Outcome.DnsServerFailure)]
    [InlineData(12345, false, Outcome.DnsUnexpectedAnswer)]
    public void WindowsDnsResolver_StatusMapping(int status, bool hasRecords, Outcome expected)
    {
        Assert.Equal(expected, WindowsDnsResolver.MapStatus(status, 10.0, hasRecords).Outcome);
    }

    [Fact]
    [Trait("Category", "LiveDns")]
    public async Task WindowsDnsResolver_LiveQuery_CompletesOrTimesOutWithoutCrash()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        try
        {
            var result = await new WindowsDnsResolver().QueryAsync("example.com", IpFamily.V4, cts.Token);
            Assert.True(Enum.IsDefined(result.Outcome));
        }
        catch (OperationCanceledException)
        {
            // A slow resolver timeout is an acceptable outcome of this P/Invoke smoke check.
        }
    }

    // ---------------------------------------------------------------- ICMP
    [Fact]
    public async Task Icmp_InvalidAddressBlocked_Ipv6Unsupported_LoopbackReturnsReplyOrTimeout()
    {
        var probe = new IcmpEchoProbe();
        Assert.Equal(Outcome.BlockedByPolicy, (await probe.ProbeAsync("not-an-address", 200, CancellationToken.None)).Outcome);
        var v6 = await probe.ProbeAsync("::1", 200, CancellationToken.None);
        Assert.Equal(Outcome.Unsupported, v6.Outcome);
        Assert.Equal(0, v6.Sent);

        var v4 = await probe.ProbeAsync("127.0.0.1", 500, CancellationToken.None);
        Assert.Contains(v4.Outcome, new[] { Outcome.Success, Outcome.Timeout, Outcome.Unreachable });
        Assert.Equal(1, v4.Sent);
        if (v4.Outcome == Outcome.Success) Assert.True(v4.RttMs >= 0);
    }

    // ---------------------------------------------------------------- runner
    private sealed class FakeExecutor : IProbeExecutor
    {
        private int _current;
        public int MaxConcurrent;
        public Func<ApprovedTarget, ProbeKind, IpFamily, bool, CancellationToken, Task<ProbeOutcome>> Handler { get; set; } =
            (_, kind, _, fresh, _) => Task.FromResult(new ProbeOutcome
            {
                Outcome = Outcome.Success,
                RttMs = 5,
                Sent = 1,
                Received = 1,
                BytesEstimate = kind switch { ProbeKind.Https => 1000, ProbeKind.Transport => 500, ProbeKind.Dns => 200, _ => 250 },
                UsedFreshConnection = fresh,
            });

        private async Task<ProbeOutcome> Run(ApprovedTarget t, ProbeKind kind, IpFamily family, bool fresh, CancellationToken ct)
        {
            var cur = Interlocked.Increment(ref _current);
            UpdateMax(cur);
            try { return await Handler(t, kind, family, fresh, ct); }
            finally { Interlocked.Decrement(ref _current); }
        }

        private void UpdateMax(int value)
        {
            int old;
            do { old = Volatile.Read(ref MaxConcurrent); if (value <= old) return; }
            while (Interlocked.CompareExchange(ref MaxConcurrent, value, old) != old);
        }

        public Task<ProbeOutcome> ExecuteHttpsAsync(ApprovedTarget target, IpFamily family, bool freshConnection, CancellationToken ct) => Run(target, ProbeKind.Https, family, freshConnection, ct);
        public Task<ProbeOutcome> ExecuteDnsAsync(ApprovedTarget target, IpFamily family, CancellationToken ct) => Run(target, ProbeKind.Dns, family, true, ct);
        public Task<ProbeOutcome> ExecuteTransportAsync(ApprovedTarget target, IpFamily family, bool freshConnection, CancellationToken ct) => Run(target, ProbeKind.Transport, family, freshConnection, ct);
        public Task<ProbeOutcome> ExecuteGatewayEchoAsync(string gatewayAddress, CancellationToken ct) => Run(new ApprovedTarget { Id = "gateway", Group = "gateway", Role = TargetRole.TransportKnownAddress }, ProbeKind.IcmpGateway, IpFamily.V4, true, ct);
    }

    private static RoundRequest RunnerRequest(bool full, bool fresh, IReadOnlyList<ApprovedTarget>? targets = null, bool allowGateway = true,
        IReadOnlyList<IpFamily>? families = null, int rotation = 0, TimeSpan? webDeadline = null, TimeSpan? transportDeadline = null, TimeSpan? overall = null, int maxSockets = 4)
    {
        return new RoundRequest
        {
            RoundId = 42,
            EpochId = "e7",
            ForPathToken = "home",
            Purpose = RoundPurpose.Confirmation,
            Targets = targets ?? SyntheticPolicies.StandardTargets(),
            UsableFamilies = families ?? [IpFamily.V4, IpFamily.V6],
            GatewayAddressV4 = allowGateway ? "192.168.1.1" : null,
            AllowGatewayEcho = allowGateway,
            ConfirmationFresh = fresh,
            FullRound = full,
            RotationIndex = rotation,
            IncludeDns = true,
            TransportDeadline = transportDeadline ?? TimeSpan.FromSeconds(2),
            WebDeadline = webDeadline ?? TimeSpan.FromSeconds(4),
            OverallDeadline = overall ?? TimeSpan.FromSeconds(8),
            MaxConcurrentSockets = maxSockets,
            PolicyRevision = 3,
            UtcNow = () => SyntheticEvidence.FixtureOrigin,
            MonotonicMs = () => 50_000,
        };
    }

    [Fact]
    public async Task Runner_FullRound_SelectsTargetsBindsRoundAndCountsBytes()
    {
        var fake = new FakeExecutor();
        var runner = new ProbeRoundRunner(fake);
        var result = await runner.RunAsync(RunnerRequest(full: true, fresh: true));

        var obs = result.Round.Observations;
        Assert.Equal(13, obs.Count); // 4 web + 4 transport + 4 dns + 1 gateway
        Assert.Equal(4, obs.Count(o => o.Kind == ProbeKind.Https));
        Assert.Equal(4, obs.Count(o => o.Kind == ProbeKind.Transport));
        Assert.Equal(4, obs.Count(o => o.Kind == ProbeKind.Dns));
        var gw = Assert.Single(obs, o => o.Kind == ProbeKind.IcmpGateway);
        Assert.Equal("gw", gw.TargetToken);
        Assert.All(obs, o =>
        {
            Assert.Equal("e7", o.EpochId);
            Assert.Equal(42, o.RoundId);
            Assert.Equal(3, o.PolicyRevision);
        });
        Assert.Equal(Enumerable.Range(1, 13), obs.Select(o => o.Sequence).ToArray());
        Assert.Equal(4, obs.Count(o => o.IndependentOfDns));
        Assert.All(obs.Where(o => o.Kind is ProbeKind.Https or ProbeKind.Transport), o => Assert.True(o.FreshConnection));
        Assert.Equal(4 * 1000 + 4 * 500 + 4 * 200 + 250, result.BytesEstimated);
        Assert.Equal("home", result.Round.ForPathToken);
        Assert.Equal("home", result.Round.ObservedEgressPathToken);
        Assert.True(result.Round.AttributionVerified);
        Assert.Equal("e7", result.Round.EpochId);
    }

    [Fact]
    public async Task Runner_SparseRoutineRound_RotatesGroups_OneWebMarkerAndControlledDns()
    {
        var fake = new FakeExecutor();
        var runner = new ProbeRoundRunner(fake);
        var first = await runner.RunAsync(RunnerRequest(full: false, fresh: false, allowGateway: false, rotation: 0));
        Assert.Equal(3, first.Round.Observations.Count);
        var web0 = Assert.Single(first.Round.Observations, o => o.Kind == ProbeKind.Https);
        Assert.Equal("web-alpha-1", web0.TargetToken);
        Assert.Equal(IpFamily.V4, web0.Family);
        Assert.All(first.Round.Observations.Where(o => o.Kind is ProbeKind.Https or ProbeKind.Transport), o => Assert.False(o.FreshConnection));

        var second = await runner.RunAsync(RunnerRequest(full: false, fresh: false, allowGateway: false, rotation: 1));
        var web1 = Assert.Single(second.Round.Observations, o => o.Kind == ProbeKind.Https);
        Assert.Equal("web-beta-1", web1.TargetToken);

        // Only usable families are probed.
        var v4Only = await runner.RunAsync(RunnerRequest(full: true, fresh: true, allowGateway: false, families: [IpFamily.V4]));
        Assert.Equal(6, v4Only.Round.Observations.Count); // 2 web + 2 transport + 2 dns on v4 only
        Assert.All(v4Only.Round.Observations, o => Assert.Equal(IpFamily.V4, o.Family));
    }

    [Fact]
    public async Task Runner_BoundedConcurrency_NeverExceedsFourSockets()
    {
        var fake = new FakeExecutor
        {
            Handler = async (_, kind, _, fresh, ct) =>
            {
                await Task.Delay(60, ct);
                return new ProbeOutcome { Outcome = Outcome.Success, RttMs = 5, Sent = 1, Received = 1, BytesEstimate = 100, UsedFreshConnection = fresh };
            },
        };
        var runner = new ProbeRoundRunner(fake);
        var result = await runner.RunAsync(RunnerRequest(full: true, fresh: true, maxSockets: 4, overall: TimeSpan.FromSeconds(30)));
        Assert.Equal(13, result.Round.Observations.Count);
        Assert.All(result.Round.Observations, o => Assert.Equal(Outcome.Success, o.Outcome));
        Assert.InRange(fake.MaxConcurrent, 1, 4);
    }

    [Fact]
    public async Task Runner_PerProbeDeadline_ProducesTimeout_OverallDeadline_ProducesCanceledAndIncomplete()
    {
        var hanging = new FakeExecutor
        {
            Handler = async (_, _, _, _, ct) => { await Task.Delay(Timeout.Infinite, ct); return new ProbeOutcome { Outcome = Outcome.Success }; },
        };
        var runner = new ProbeRoundRunner(hanging);

        // Per-probe deadline (web/transport 150 ms) fires before the 3 s overall deadline.
        var perProbe = await runner.RunAsync(RunnerRequest(full: true, fresh: true, webDeadline: TimeSpan.FromMilliseconds(150), transportDeadline: TimeSpan.FromMilliseconds(150), overall: TimeSpan.FromSeconds(3)));
        Assert.Equal(13, perProbe.Round.Observations.Count);
        Assert.All(perProbe.Round.Observations, o => Assert.Equal(Outcome.Timeout, o.Outcome));
        Assert.False(perProbe.OverallDeadlineHit);

        // Overall deadline (200 ms) cancels everything still running (fresh runner: endpoints are due again).
        var overall = await new ProbeRoundRunner(hanging).RunAsync(RunnerRequest(full: true, fresh: true, webDeadline: TimeSpan.FromSeconds(5), transportDeadline: TimeSpan.FromSeconds(5), overall: TimeSpan.FromMilliseconds(200)));
        Assert.True(overall.OverallDeadlineHit);
        Assert.NotEmpty(overall.Round.Observations);
        Assert.All(overall.Round.Observations, o => Assert.Contains(o.Outcome, new[] { Outcome.Expired, Outcome.Canceled }));
        Assert.True(overall.Round.Incomplete);
    }

    [Fact]
    public async Task Runner_OuterCancellation_IsNeutralCanceled_AndFaultsAreIsolated()
    {
        var hanging = new FakeExecutor
        {
            Handler = async (_, _, _, _, ct) => { await Task.Delay(Timeout.Infinite, ct); return new ProbeOutcome { Outcome = Outcome.Success }; },
        };
        var runner = new ProbeRoundRunner(hanging);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var canceled = await runner.RunAsync(RunnerRequest(full: true, fresh: true), cts.Token);
        Assert.All(canceled.Round.Observations, o => Assert.Equal(Outcome.Canceled, o.Outcome));
        Assert.False(canceled.OverallDeadlineHit);
        Assert.True(canceled.Round.Incomplete);

        var faulty = new FakeExecutor
        {
            Handler = (_, kind, _, _, _) => kind == ProbeKind.Https
                ? Task.FromException<ProbeOutcome>(new InvalidOperationException("fault"))
                : Task.FromResult(new ProbeOutcome { Outcome = Outcome.Success, BytesEstimate = 10, Received = 1 }),
        };
        var isolated = await new ProbeRoundRunner(faulty).RunAsync(RunnerRequest(full: true, fresh: false, allowGateway: false));
        var webObs = isolated.Round.Observations.Where(o => o.Kind == ProbeKind.Https).ToList();
        Assert.Equal(4, webObs.Count);
        Assert.All(webObs, o =>
        {
            Assert.Equal(Outcome.Timeout, o.Outcome);
            Assert.Equal("ProbeFault", o.ErrorCode);
        });
        Assert.All(isolated.Round.Observations.Where(o => o.Kind != ProbeKind.Https), o => Assert.Equal(Outcome.Success, o.Outcome));
    }

    [Fact]
    public async Task Runner_EndpointCadence_SkipsNotDueTargetsAsNeutralObservations()
    {
        var fake = new FakeExecutor();
        var runner = new ProbeRoundRunner(fake);
        var first = await runner.RunAsync(RunnerRequest(full: true, fresh: true, allowGateway: false, families: [IpFamily.V4]));
        Assert.Equal(6, first.Round.Observations.Count);
        Assert.All(first.Round.Observations, o => Assert.Equal(Outcome.Success, o.Outcome));

        // Same fake clock instant: every endpoint was just probed, so nothing is due again.
        var second = await runner.RunAsync(RunnerRequest(full: true, fresh: true, allowGateway: false, families: [IpFamily.V4]));
        Assert.Equal(6, second.Round.Observations.Count);
        Assert.All(second.Round.Observations, o =>
        {
            Assert.Equal(Outcome.Skipped, o.Outcome);
            Assert.Equal("EndpointCadence", o.ErrorCode);
            Assert.Equal(0, o.BytesEstimate);
            Assert.Equal(OutcomeClass.Neutral, o.OutcomeClass);
        });
        Assert.Equal(0, second.BytesEstimated);
    }

    [Fact]
    public async Task LiveProbeExecutor_RejectsFamilyNotApprovedForTarget()
    {
        using var executor = new LiveProbeExecutor();
        var v4Only = SyntheticPolicies.StandardTargets().First(t => t.Role == TargetRole.WebMarker) with { Families = IpFamily.V4 };
        var outcome = await executor.ExecuteHttpsAsync(v4Only, IpFamily.V6, true, CancellationToken.None);
        Assert.Equal(Outcome.BlockedByPolicy, outcome.Outcome);
        Assert.Equal("FamilyNotApproved", outcome.ErrorCode);
    }
}
