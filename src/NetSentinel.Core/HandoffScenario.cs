using System.Globalization;
using System.Text;

namespace NetSentinel.Core;

public enum HandoffVariant
{
    Normal = 0,
    HoldAt33 = 1,
    WrongPrimaryEgress = 2,
    CancelAt505 = 3,
    CancelAt510 = 4,
}

public sealed record ScenarioResult
{
    public required HandoffVariant Variant { get; init; }
    public required SentinelEngine Engine { get; init; }
    public required IReadOnlyList<Effect> Effects { get; init; }
    public required IReadOnlyList<string> Trace { get; init; }

    public IReadOnlyList<ActionIntent> Actions => Effects.OfType<ActionIntentEffect>().Select(e => e.Intent).ToList();
    public IReadOnlyList<StateTransitionEffect> Transitions => Effects.OfType<StateTransitionEffect>().ToList();
    public IReadOnlyList<ReturnNoticeEffect> ReturnNotices => Effects.OfType<ReturnNoticeEffect>().ToList();
    public IReadOnlyList<ActionBlockedEffect> Blocked => Effects.OfType<ActionBlockedEffect>().ToList();
    public IReadOnlyList<IncidentEffect> IncidentEffects => Effects.OfType<IncidentEffect>().ToList();
    public IReadOnlyList<BackupActivatedEffect> BackupActivations => Effects.OfType<BackupActivatedEffect>().ToList();

    public string RenderTrace()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# NetSentinel virtual-clock replay: T34 handoff ({Variant})");
        sb.AppendLine("All times and observations are synthetic test inputs.");
        foreach (var line in Trace) sb.AppendLine(line);
        return sb.ToString();
    }
}

/// <summary>
/// Synthetic T34 handoff scenario described in Qualification.md. The harness only feeds typed
/// synthetic events and a virtual clock; no sockets, adapters or actuators are involved.
/// </summary>
public static class HandoffScenario
{
    public static ScenarioResult Run(HandoffVariant variant = HandoffVariant.Normal)
    {
        var policy = SyntheticPolicies.ResilientUnmetered(developmentPreset: false);
        var engine = new SentinelEngine(policy, "boot-1", SyntheticEvidence.T(0));
        var effects = new List<Effect>();
        var trace = new List<string>();

        void Record(IReadOnlyList<Effect> newEffects, double at)
        {
            foreach (var e in newEffects)
            {
                effects.Add(e);
                trace.Add(FormatEffect(at, e));
            }
        }
        void Post(EngineEvent evt) => Record(engine.Post(evt), evt.At.MonotonicMs / 1000.0);
        void Tick(double t) => Record(engine.Tick(SyntheticEvidence.T(t)), t);
        ProbeRound HealthyRound(long id, string epoch, double start, double end, string forPath, string? observed = null) =>
            SyntheticEvidence.Round(id, epoch, start, end, forPath, observed,
                SyntheticEvidence.HealthyObservations(id, epoch, start, end));
        ProbeRound WanFailRound(long id, string epoch, double start, double end) =>
            SyntheticEvidence.Round(id, epoch, start, end, "home",
                observations: SyntheticEvidence.WanFailureObservations(id, epoch, start, end, gatewayOutcome: Outcome.Success));

        // Stable primary epoch with independently attested web and gateway success.
        Post(new SnapshotEvent(SyntheticPolicies.HealthySnapshot(0)));
        var primaryEpoch = engine.CurrentEpochId;
        Post(new RoundEvent(HealthyRound(1, primaryEpoch, 0.1, 0.5, "home")));

        // WAN failure. F rounds start at 4, 14 and 24; each completes within 8 s.
        Post(new RoundEvent(WanFailRound(2, primaryEpoch, 4.0, 6.0)));
        Post(new RoundEvent(WanFailRound(3, primaryEpoch, 14.0, 22.0)));
        Post(new RoundEvent(WanFailRound(4, primaryEpoch, 24.0, 32.0)));
        if (variant == HandoffVariant.HoldAt33)
            Post(new WorkHoldEvent(SyntheticEvidence.T(33), 30 * 60_000L));
        Tick(25);
        Tick(30);
        Tick(33);
        Tick(34);

        if (variant == HandoffVariant.HoldAt33)
        {
            Tick(600);
            return new ScenarioResult { Variant = variant, Engine = engine, Effects = effects, Trace = trace };
        }

        var backupEpoch = engine.CurrentEpochId;
        // Two backup W results at 50 and 60, then one at 110.
        Post(new RoundEvent(HealthyRound(5, backupEpoch, 49.5, 50.0, "phone")));
        Post(new RoundEvent(HealthyRound(6, backupEpoch, 59.5, 60.0, "phone")));
        Post(new RoundEvent(HealthyRound(7, backupEpoch, 109.5, 110.0, "phone")));
        Tick(110);

        // Routine backup witness while on backup.
        Post(new RoundEvent(HealthyRound(8, backupEpoch, 299.5, 300.0, "phone")));

        // Independent clean primary checks at 360, 420 and 480 while the backup stays usable.
        var observed = variant == HandoffVariant.WrongPrimaryEgress ? "phone" : "home";
        Post(new RoundEvent(HealthyRound(9, backupEpoch, 359.5, 360.0, "home", observed)));
        Post(new RoundEvent(HealthyRound(10, backupEpoch, 419.5, 420.0, "home", observed)));
        Post(new RoundEvent(HealthyRound(11, backupEpoch, 479.5, 480.0, "home", observed)));
        Tick(480);

        if (variant == HandoffVariant.WrongPrimaryEgress)
        {
            Tick(600);
            return new ScenarioResult { Variant = variant, Engine = engine, Effects = effects, Trace = trace };
        }

        if (variant == HandoffVariant.CancelAt505)
        {
            Post(new CancelPendingReturnEvent(SyntheticEvidence.T(505)));
            Tick(505);
            Tick(510);
            return new ScenarioResult { Variant = variant, Engine = engine, Effects = effects, Trace = trace };
        }
        if (variant == HandoffVariant.CancelAt510)
        {
            Post(new CancelPendingReturnEvent(SyntheticEvidence.T(510)));
            Tick(510);
            return new ScenarioResult { Variant = variant, Engine = engine, Effects = effects, Trace = trace };
        }

        // Normal: notice expires at 510 and the return is dispatched; verify primary again.
        Tick(505);
        Tick(510);
        var returnEpoch = engine.CurrentEpochId;
        Post(new RoundEvent(HealthyRound(12, returnEpoch, 519.5, 520.0, "home")));
        Post(new RoundEvent(HealthyRound(13, returnEpoch, 529.5, 530.0, "home")));
        Post(new RoundEvent(HealthyRound(14, returnEpoch, 579.5, 580.0, "home")));
        Tick(580);

        return new ScenarioResult { Variant = variant, Engine = engine, Effects = effects, Trace = trace };
    }

    private static string FormatEffect(double at, Effect e)
    {
        var t = at.ToString("0.0", CultureInfo.InvariantCulture);
        return e switch
        {
            StateTransitionEffect st => $"[t={t}] STATE {st.From} -> {st.To} ({st.ReasonCode})",
            ActionIntentEffect ai => $"[t={t}] ACTION {ai.Intent.Kind} id={ai.Intent.ActionId} incident={ai.Intent.IncidentId} target={ai.Intent.TargetPathToken} consent={ai.Intent.Consent}",
            ActionBlockedEffect ab => $"[t={t}] BLOCKED {ab.Kind} ({ab.ReasonCode}): {ab.Explanation}",
            IncidentEffect ie => $"[t={t}] INCIDENT {ie.Change} {ie.Incident.Id} scope={ie.Incident.Scope} finding={ie.Incident.Finding} state={ie.Incident.State} firstBad={ie.Incident.FirstBadAt.MonotonicMs / 1000.0:0.0} confirmed={ie.Incident.ConfirmedAt.MonotonicMs / 1000.0:0.0} provisional={Seconds(ie.Incident.ProvisionalUsableAt)} verified={Seconds(ie.Incident.VerifiedUsableAt)}",
            ReturnNoticeEffect rn => $"[t={t}] RETURN_NOTICE incident={rn.IncidentId} deadline={rn.Deadline.MonotonicMs / 1000.0:0.0}",
            ReturnNoticeCanceledEffect rc => $"[t={t}] RETURN_NOTICE_CANCELED incident={rc.IncidentId} reason={rc.Reason}",
            RoleChangedEffect role => $"[t={t}] ROLE {role.From} -> {role.To} ({role.Reason})",
            BackupActivatedEffect ba => $"[t={t}] BACKUP_ACTIVATED incident={ba.IncidentId} provisional={ba.ProvisionalUsableAt.MonotonicMs / 1000.0:0.0} verified={ba.VerifiedAt.MonotonicMs / 1000.0:0.0}",
            NotificationEffect n => $"[t={t}] NOTIFY {n.Kind}: {n.Title} ({n.Key})",
            CoverageGapEffect g => $"[t={t}] GAP {g.Reason}: {g.Detail}",
            StrandedEffect s => $"[t={t}] STRANDED: {s.Explanation}",
            _ => $"[t={t}] {e.GetType().Name}",
        };
    }

    private static string Seconds(SampleTime? time) => time is { } v ? (v.MonotonicMs / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) : "-";
}
