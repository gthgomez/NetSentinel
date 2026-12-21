using System.Globalization;
using System.Text.Json;
using NetSentinel.Core;
using NetSentinel.Probes;
using NetSentinel.Storage;
using NetSentinel.Windows;

namespace NetSentinel.Cli;

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintHelp();
            return 0;
        }

        try
        {
            return args[0].ToLowerInvariant() switch
            {
                "replay" => RunReplay(args[1..]),
                "snapshot" => RunSnapshot(args[1..]),
                "watch" => RunWatch(args[1..]),
                "validate-policy" => RunValidatePolicy(args[1..]),
                "journal" => RunJournal(args[1..]),
                "version" => RunVersion(),
                _ => Unknown(args[0]),
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 2;
        }
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
NetSentinel CLI (local, read-only unless explicitly configured)

Commands:
  replay --scenario <T34|T34-hold|T34-wrong-egress|T34-cancel-505|T34-cancel-510> [--out <dir>]
      Virtual-clock replay of synthetic qualification scenarios. No sockets or actuators.
  snapshot [--policy <policy.json>] [--json]
      One live read-only snapshot (no active probes) printed with private values redacted.
  watch --seconds <n> [--policy <policy.json>] [--db <dir>]
      Passive observation loop for n seconds; records epochs and coverage samples to a local journal.
      Performs no network changes and no active probes unless an explicit policy enables targets.
  validate-policy --file <policy.json>
      Validates approved targets and policy settings.
  journal --db <journal.db>
      Prints a redacted summary of a local journal (counts, epochs, incidents, gaps, actions).
  version
""");
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"unknown command: {command}");
        PrintHelp();
        return 2;
    }

    private static int RunVersion()
    {
        Console.WriteLine($"NetSentinel CLI 0.1.0 (schema {JournalStore.SchemaVersion}, report template {ReportRenderer.TemplateVersion}, .NET {Environment.Version})");
        return 0;
    }

    private static string? Option(string[] args, string name)
    {
        for (var i = 0; i < args.Length - 1; i++)
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        return null;
    }

    private static bool Flag(string[] args, string name) => args.Any(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));

    private static int RunReplay(string[] args)
    {
        var scenario = (Option(args, "--scenario") ?? "T34").ToLowerInvariant();
        var outDir = Option(args, "--out");
        HandoffVariant variant = scenario switch
        {
            "t34" or "normal" => HandoffVariant.Normal,
            "t34-hold" or "hold" => HandoffVariant.HoldAt33,
            "t34-wrong-egress" or "wrong-egress" => HandoffVariant.WrongPrimaryEgress,
            "t34-cancel-505" or "cancel-505" => HandoffVariant.CancelAt505,
            "t34-cancel-510" or "cancel-510" => HandoffVariant.CancelAt510,
            _ => throw new ArgumentException($"unknown scenario: {scenario}"),
        };
        var run = HandoffScenario.Run(variant);
        Console.WriteLine($"scenario T34 ({variant}): state={run.Engine.State} role={run.Engine.Role} actions={run.Actions.Count} incidents={run.Engine.Incidents.Count}");
        foreach (var line in run.Trace) Console.WriteLine(line);
        if (outDir is not null)
        {
            Directory.CreateDirectory(outDir);
            File.WriteAllText(Path.Combine(outDir, $"t34-{variant}.txt"), run.RenderTrace());
        }
        return 0;
    }

    private static PolicyDocument LoadPolicy(string? path)
    {
        if (path is null) return new PolicyDocument();
        var json = File.ReadAllText(path);
        return JsonSerializer.Deserialize<PolicyDocument>(json, JsonDefaults.Options) ?? new PolicyDocument();
    }

    private static int RunSnapshot(string[] args)
    {
        var policy = LoadPolicy(Option(args, "--policy"));
        var collector = new SnapshotCollector();
        var now = new SampleTime(Environment.TickCount64, DateTimeOffset.UtcNow);
        var collected = collector.Collect(now, policy);
        if (Flag(args, "--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(new { path = collected.Path, targets = new { hasGatewayV4 = collected.Targets.GatewayV4 is not null, hasGatewayV6 = collected.Targets.GatewayV6 is not null }, adapters = collected.Adapters }, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }
        PrintSnapshot(collected);
        return 0;
    }

    private static void PrintSnapshot(CollectedSnapshot collected)
    {
        var s = collected.Path;
        Console.WriteLine($"snapshot utc={s.Taken.Utc:O}");
        Console.WriteLine($"  path={s.PathToken} alias=\"{s.Alias}\" kind={s.Kind}");
        Console.WriteLine($"  linkUp={s.LinkUp} defaultRoute={s.HasDefaultRoute} usableSource={s.HasUsableSourceAddress} families={s.UsableFamilies} gateways={s.GatewayFamilies}");
        Console.WriteLine($"  wlanDetail={s.WlanDetailAvailable} wlanState={s.WlanState} signal={(s.SignalQuality?.ToString(CultureInfo.InvariantCulture) ?? "n/a")} radioOn={s.RadioOn} profileToken={s.ProfileToken ?? "none"} band={s.BandMhz?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} secondarySta={(s.SecondaryStaCount?.ToString(CultureInfo.InvariantCulture) ?? "n/a")}");
        Console.WriteLine($"  cost={s.Cost} costKnown={s.CostKnown} onAc={s.OnAcPower} proxy={s.ProxyPresent} vpnExpected={s.VpnExpected} vpnActive={s.VpnActive} protectionUncertain={s.ProtectionUncertain}");
        Console.WriteLine($"  ncsiHint={s.NcsiHint} dhcpV4={s.DhcpV4Enabled} hasV4Lease={s.HasV4Lease} intentAmbiguous={s.IntentAmbiguous} adapterError={s.AdapterError}");
        Console.WriteLine($"  adaptersVisible={collected.Adapters.Count} gatewayV4={(collected.Targets.GatewayV4 is null ? "none" : "present")} gatewayV6={(collected.Targets.GatewayV6 is null ? "none" : "present")}");
        foreach (var a in collected.Adapters) Console.WriteLine($"  adapter token={a.Token} kind={a.Kind} up={a.IsUp} gateway={a.HasGateway}");
    }

    private static int RunWatch(string[] args)
    {
        var seconds = int.TryParse(Option(args, "--seconds"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? Math.Clamp(parsed, 1, 3600) : 15;
        var policy = LoadPolicy(Option(args, "--policy"));
        var dbDir = Option(args, "--db") ?? Path.Combine(Path.GetTempPath(), "netsentinel-watch-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dbDir);
        var dbPath = Path.Combine(dbDir, "journal.db");
        var store = JournalStore.Open(dbPath);
        var collector = new SnapshotCollector();
        var engine = new SentinelEngine(policy, "cli-boot", new SampleTime(Environment.TickCount64, DateTimeOffset.UtcNow));
        Console.WriteLine($"watching passively for {seconds}s; journal={dbPath}");

        var lastState = engine.State.ToString();
        long lastReport = 0;
        var start = Environment.TickCount64;
        while (Environment.TickCount64 - start < seconds * 1000L)
        {
            var now = new SampleTime(Environment.TickCount64, DateTimeOffset.UtcNow);
            var collected = collector.Collect(now, policy);
            foreach (var effect in engine.Post(new SnapshotEvent(collected.Path)))
            {
                HandleEffect(store, effect, now);
                if (effect is StateTransitionEffect st) Console.WriteLine($"t+{(now.MonotonicMs - start) / 1000.0:0.0}s state {st.From} -> {st.To} ({st.ReasonCode})");
            }
            Tick(engine, store, now);
            store.RecordEpoch(engine.CurrentEpoch);
            if (now.MonotonicMs - lastReport >= 2000)
            {
                lastReport = now.MonotonicMs;
                var outcome = engine.State switch
                {
                    UsabilityState.Healthy => CoverageSampleOutcome.Good,
                    UsabilityState.Degraded or UsabilityState.SignInNeeded => CoverageSampleOutcome.Degraded,
                    UsabilityState.Offline => CoverageSampleOutcome.Bad,
                    _ => CoverageSampleOutcome.Mixed,
                };
                store.RecordCoverageSample(now, "cli-boot", collected.Path.PathToken, engine.CurrentEpochId, outcome, engine.State.ToString());
                if (engine.State.ToString() != lastState)
                {
                    lastState = engine.State.ToString();
                    PrintSnapshot(collected);
                }
            }
            store.RecordHeartbeat(now, "cli-boot");
            Thread.Sleep(250);
        }

        Tick(engine, store, now: new SampleTime(Environment.TickCount64, DateTimeOffset.UtcNow));
        Console.WriteLine($"done: state={engine.State} epoch={engine.CurrentEpochId} observations={store.CountObservations()} incidents={engine.Incidents.Count} journalHealthy={store.Health.IsHealthy}");
        foreach (var finding in engine.Findings) Console.WriteLine($"  finding: {finding.Code} [{finding.Confidence}] {finding.Explanation}");
        store.Dispose();
        return 0;
    }

    private static void Tick(SentinelEngine engine, JournalStore store, SampleTime now)
    {
        foreach (var effect in engine.Tick(now)) HandleEffect(store, effect, now);
    }

    private static void HandleEffect(JournalStore store, Effect effect, SampleTime now)
    {
        switch (effect)
        {
            case IncidentEffect ie: RecordIncident(store, ie, now); break;
            case CoverageGapEffect gap:
                store.RecordGap(gap.Reason, gap.GapStart.Utc, gap.At.Utc, gap.Detail);
                break;
            case NotificationEffect n:
                Console.WriteLine($"notify [{n.Kind}] {n.Title}: {n.Body}");
                break;
        }
    }

    private static void RecordIncident(JournalStore store, IncidentEffect ie, SampleTime now)
    {
        try { store.UpsertIncident(ie.Incident, ie.Change, now.Utc); }
        catch (JournalException ex) { Console.Error.WriteLine($"journal: {ex.Message}"); }
    }

    private static int RunValidatePolicy(string[] args)
    {
        var file = Option(args, "--file") ?? throw new ArgumentException("--file is required");
        var policy = LoadPolicy(file);
        var issues = TargetValidator.ValidatePolicy(policy);
        if (issues.Count == 0) { Console.WriteLine("policy valid (no issues)"); return 0; }
        foreach (var issue in issues) Console.WriteLine($"{(issue.IsError ? "error" : "warning")} {issue.Code}: {issue.Message}");
        return issues.Any(i => i.IsError) ? 1 : 0;
    }

    private static int RunJournal(string[] args)
    {
        var path = Option(args, "--db") ?? throw new ArgumentException("--db is required");
        using var store = JournalStore.Open(path);
        Console.WriteLine($"journal: {Path.GetFullPath(path)}");
        Console.WriteLine($"  health: healthy={store.Health.IsHealthy} canMutate={store.Health.CanMutate} recoveredFromBackup={store.Health.RecoveredFromBackup} explicitGap={store.Health.ExplicitGapRecorded} {store.Health.Message}");
        Console.WriteLine($"  schema_version={store.GetMeta("schema_version")} onboarding_completed={store.GetMeta("onboarding_completed") ?? "n/a"} last_state={store.GetMeta("last_state") ?? "n/a"} last_boot={store.GetMeta("last_boot_id") ?? "n/a"} last_heartbeat_utc={store.GetMeta("last_heartbeat_utc") ?? "n/a"}");
        var epochs = store.GetEpochs();
        Console.WriteLine($"  epochs={epochs.Count} observations={store.CountObservations()} incidents={store.GetIncidents().Count} actions={store.GetActions().Count} gaps={store.GetGaps().Count}");
        foreach (var e in epochs.TakeLast(5)) Console.WriteLine($"  epoch {e.EpochId} path={e.PathToken} started={e.StartedAt.Utc:O} reasons={string.Join(",", e.GenerationReasons)}");
        foreach (var i in store.GetIncidents()) Console.WriteLine($"  incident {i.Incident.Id} scope={i.Incident.Scope} state={i.Incident.State} finding={i.Incident.Finding} confirmedUtc={i.Incident.ConfirmedAt.Utc:O}");
        foreach (var g in store.GetGaps()) Console.WriteLine($"  gap reason={g.Reason} start={g.StartUtc:O} detail=\"{g.Detail}\"");
        foreach (var a in store.GetActions()) Console.WriteLine($"  action {a.ActionId} kind={a.Kind} outcome={a.Outcome} trigger={a.Trigger}");
        var saved = store.LoadPolicyAndSafety();
        if (saved is { } s)
            Console.WriteLine($"  policy revision={s.Policy.Revision} mode={s.Policy.Mode} probesAuthorized={s.Policy.ProbesAuthorized} targets={s.Policy.Targets.Length} enrolledBackups={s.Policy.EnrolledBackups.Length}; safety hold={(s.Safety.Hold is not null)} pauseActions={(s.Safety.PauseActions is not null)} pauseMonitoring={(s.Safety.PauseMonitoring is not null)} ledgerEntries={s.Safety.Ledger.History.Count} suspended={s.Safety.Ledger.ChangesSuspended} unresolved={s.Safety.Ledger.UnresolvedActionId ?? "none"}");
        else Console.WriteLine("  no saved policy/safety row");
        return 0;
    }

}


