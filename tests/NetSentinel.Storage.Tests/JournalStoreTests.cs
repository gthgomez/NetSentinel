using Microsoft.Data.Sqlite;
using NetSentinel.Core;
using NetSentinel.Storage;
using Xunit;

namespace NetSentinel.Storage.Tests;

public sealed class JournalStoreTests : IDisposable
{
    private readonly string _dir;
    private readonly string _db;

    public JournalStoreTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "netsentinel-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
        _db = Path.Combine(_dir, "journal.db");
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* test cleanup best effort */ }
    }

    private static readonly DateTimeOffset Origin = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
    private static SampleTime T(double seconds) => new((long)(seconds * 1000), Origin.AddSeconds(seconds));

    private static ProbeRound Round(long id, string epoch, double start, double end, int count = 3)
    {
        var obs = SyntheticEvidence.HealthyObservations(id, epoch, start, end).Take(count).ToList();
        return SyntheticEvidence.Round(id, epoch, start, end, "home", observations: obs);
    }

    private static Incident Incident(string id, IncidentState state = IncidentState.Open, double confirmedAt = 10, double? closedAt = null)
    {
        return new Incident
        {
            Id = id,
            Scope = IncidentScope.Path,
            State = state,
            PathToken = "home",
            EpochId = "e1",
            Finding = FindingCode.BeyondReachableGateway,
            FirstBadAt = T(4),
            ConfirmedAt = T(confirmedAt),
            ProvisionalUsableAt = state == IncidentState.ClosedResolved ? T(50) : null,
            VerifiedUsableAt = state == IncidentState.ClosedResolved ? T(110) : null,
            ClosedAt = closedAt is { } c ? T(c) : null,
            CloseReason = state == IncidentState.ClosedResolved ? "RecoveryConfirmed" : null,
            Evidence = ["synthetic evidence"],
            EpochBoundaries = [T(0)],
        };
    }

    [Fact]
    public void Open_CreatesHealthyJournal_RoundTripsAllEntities()
    {
        using var store = JournalStore.Open(_db, Origin);
        Assert.True(store.Health.IsHealthy);
        Assert.True(store.Health.CanMutate);
        Assert.Equal("1", store.GetMeta("schema_version"));

        store.RecordEpoch(new EpochInfo { EpochId = "e1", PathToken = "home", StartedAt = T(0), GenerationReasons = ["Initial"], AssociationFingerprint = "a", ConfigFingerprint = "c" });
        Assert.Equal(3, store.RecordRound(Round(1, "e1", 0, 1)));
        Assert.Equal(0, store.RecordRound(Round(1, "e1", 0, 1))); // idempotent replay, no duplicates
        Assert.Equal(3, store.CountObservations());
        Assert.Single(store.GetEpochs());

        var inc = Incident("inc-1");
        store.UpsertIncident(inc, "Opened", T(10).Utc);
        var closed = inc with { State = IncidentState.ClosedResolved, ProvisionalUsableAt = T(50), VerifiedUsableAt = T(110), ClosedAt = T(110), CloseReason = "RecoveryConfirmed" };
        store.UpsertIncident(closed, "ClosedResolved", T(110).Utc);
        var stored = Assert.Single(store.GetIncidents());
        Assert.Equal(IncidentState.ClosedResolved, stored.Incident.State);
        Assert.Equal(T(110).MonotonicMs, stored.Incident.VerifiedUsableAt!.Value.MonotonicMs);
        Assert.Equal("RecoveryConfirmed", stored.Incident.CloseReason);
        Assert.Single(stored.Incident.Evidence);

        var intent = new ActionIntent
        {
            ActionId = "act-1", Kind = ActionKind.A5_BackupHandoff, IncidentId = "inc-1", EpochId = "e1", PolicyRevision = 1,
            CreatedAt = T(34), ExpiresUtc = T(94).Utc, Trigger = "UpstreamLossConfirmed", Reason = "synthetic", PriorPathToken = "home", TargetPathToken = "phone", Consent = ConsentType.Automatic,
        };
        store.RecordActionIntent(intent, "boot-1");
        store.UpdateActionOutcome("act-1", ActionOutcomeKind.Succeeded, T(40), "verified");
        var action = Assert.Single(store.GetActions());
        Assert.Equal(ActionOutcomeKind.Succeeded, action.Outcome);
        Assert.Equal("verified", action.OutcomeDetail);
        Assert.Equal("boot-1", action.Created.BootId);

        store.RecordCoverageSample(T(0), "boot-1", "home", "e1", CoverageSampleOutcome.Good, "Healthy");
        store.RecordCoverageSample(T(30), "boot-1", "home", "e1", CoverageSampleOutcome.Bad, "Offline");
        Assert.Equal(2, store.GetCoverageSamples(Origin.AddSeconds(-1), Origin.AddMinutes(1)).Count);

        store.RecordGap(GapReason.SleepOrResume, T(40).Utc, T(90).Utc, "suspend");
        var gap = Assert.Single(store.GetGaps());
        Assert.Equal(GapReason.SleepOrResume, gap.Reason);
        Assert.Equal("suspend", gap.Detail);

        store.RecordHeartbeat(T(55), "boot-1");
        var hb = store.GetLastHeartbeat();
        Assert.NotNull(hb);
        Assert.Equal(55_000, hb!.Value.MonotonicMs);
        Assert.Equal("boot-1", hb.Value.BootId);

        var policy = SyntheticPolicies.ResilientUnmetered();
        var ledger = new ActionLedger().Add(new DispatchedAction { ActionId = "act-9", Kind = ActionKind.A1_Reconnect, IncidentId = "inc-1", Created = new LedgerStamp("boot-1", 1000, Origin.AddSeconds(1)), Outcome = ActionOutcomeKind.Dispatched });
        var safety = new SafetyState
        {
            Hold = new WorkHold { Started = new LedgerStamp("boot-1", 5000, Origin.AddSeconds(5)), Expires = new LedgerStamp("boot-1", 5000 + 1_800_000, Origin.AddSeconds(1805)) },
            Ledger = ledger,
        };
        store.SavePolicyAndSafety(policy, safety, Origin);
        var loaded = store.LoadPolicyAndSafety();
        Assert.NotNull(loaded);
        Assert.Equal(policy.Mode, loaded!.Value.Policy.Mode);
        Assert.Equal(policy.Targets.Length, loaded.Value.Policy.Targets.Length);
        Assert.NotNull(loaded.Value.Safety.Hold);
        Assert.Single(loaded.Value.Safety.Ledger.History);
    }

    [Fact]
    public async Task Journal_UsesWal_AndSerializesConcurrentWritesWithReads()
    {
        using var store = JournalStore.Open(_db, Origin);
        store.RecordEpoch(new EpochInfo { EpochId = "e1", PathToken = "home", StartedAt = T(0) });
        Assert.True(File.Exists(_db + "-wal"));

        using (var raw = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = _db, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString()))
        {
            raw.Open();
            using var cmd = raw.CreateCommand();
            cmd.CommandText = "PRAGMA journal_mode;";
            Assert.Equal("wal", cmd.ExecuteScalar()?.ToString(), ignoreCase: true);
        }

        var writers = Enumerable.Range(0, 4).Select(worker => Task.Run(() =>
        {
            for (var i = 0; i < 15; i++)
            {
                store.RecordRound(Round(1000 + worker * 100 + i, "e1", i, i + 1, count: 2));
            }
        })).ToArray();
        var reader = Task.Run(() =>
        {
            for (var i = 0; i < 30; i++) _ = store.GetIncidents().Count;
        });
        await Task.WhenAll(writers.Select(t => (Task)t).Append(reader));
        Assert.Equal(4 * 15 * 2, store.CountObservations());
    }

    [Fact]
    public void Backup_IsValidated_AndRetainsNewestThree()
    {
        using var store = JournalStore.Open(_db, Origin);
        store.RecordEpoch(new EpochInfo { EpochId = "e1", PathToken = "home", StartedAt = T(0) });
        store.UpsertIncident(Incident("inc-1"), "Opened", T(10).Utc);
        var backups = new List<string>();
        for (var i = 0; i < 4; i++)
        {
            backups.Add(store.CreateBackup($"n{i}"));
            Thread.Sleep(5);
        }
        var files = Directory.GetFiles(store.BackupDirectory, "journal-*.db");
        Assert.Equal(3, files.Length);

        var probe = Path.Combine(_dir, "backup-check.db");
        File.Copy(backups[^1], probe);
        using var restored = JournalStore.Open(probe, Origin);
        Assert.True(restored.Health.IsHealthy);
        Assert.Single(restored.GetIncidents());
    }

    [Fact]
    public void Corruption_Quarantines_AndRestoresLatestValidBackup_WithExplicitGap()
    {
        string backupPath;
        using (var store = JournalStore.Open(_db, Origin))
        {
            store.RecordEpoch(new EpochInfo { EpochId = "e1", PathToken = "home", StartedAt = T(0) });
            store.RecordRound(Round(1, "e1", 0, 1));
            store.UpsertIncident(Incident("inc-1"), "Opened", T(10).Utc);
            backupPath = store.CreateBackup("good");
            store.RecordRound(Round(2, "e1", 10, 11));
            store.RecordRound(Round(3, "e1", 20, 21));
        }
        // Destroy the live database and leave no usable WAL.
        foreach (var suffix in new[] { "-wal", "-shm" })
            if (File.Exists(_db + suffix)) File.Delete(_db + suffix);
        File.WriteAllBytes(_db, Enumerable.Repeat((byte)0x5A, 8192).ToArray());

        using var recovered = JournalStore.Open(_db, Origin);
        Assert.True(recovered.Health.IsHealthy);
        Assert.True(recovered.Health.RecoveredFromBackup);
        Assert.True(recovered.Health.ExplicitGapRecorded);
        Assert.NotNull(recovered.Health.QuarantinePath);
        Assert.True(Directory.Exists(recovered.Health.QuarantinePath));
        Assert.NotEmpty(Directory.GetFiles(recovered.Health.QuarantinePath!));

        // Backup data restored; later rounds lost and recorded as an explicit gap.
        Assert.Single(recovered.GetIncidents());
        Assert.Equal(3, recovered.CountObservations());
        var gap = Assert.Single(recovered.GetGaps());
        Assert.Equal(GapReason.StorageFault, gap.Reason);
        Assert.Contains("restored validated backup", gap.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(backupPath));
    }

    [Fact]
    public void Corruption_WithoutBackup_CreatesFreshStore_WithExplicitGap()
    {
        using (var store = JournalStore.Open(_db, Origin))
        {
            store.RecordEpoch(new EpochInfo { EpochId = "e1", PathToken = "home", StartedAt = T(0) });
            store.RecordRound(Round(1, "e1", 0, 1));
        }
        File.WriteAllBytes(_db, Enumerable.Repeat((byte)0x33, 4096).ToArray());

        using var fresh = JournalStore.Open(_db, Origin);
        Assert.True(fresh.Health.IsHealthy);
        Assert.False(fresh.Health.RecoveredFromBackup);
        Assert.True(fresh.Health.ExplicitGapRecorded);
        Assert.Equal(0, fresh.CountObservations());
        var gap = Assert.Single(fresh.GetGaps());
        Assert.Equal(GapReason.StorageFault, gap.Reason);
        Assert.Contains("fresh store", gap.Detail, StringComparison.OrdinalIgnoreCase);

        fresh.RecordEpoch(new EpochInfo { EpochId = "e2", PathToken = "home", StartedAt = T(100) });
        Assert.Single(fresh.GetEpochs());
    }

    [Fact]
    public void RollupAndPrune_RollsCoverageAndEnforcesRetention()
    {
        var now = Origin.AddDays(31);
        using var store = JournalStore.Open(_db, Origin);
        // Coverage: 4 old samples (>1 h) should roll into minute bins; 2 recent remain raw.
        foreach (var seconds in new[] { -7200.0, -7170, -7140, -7110 })
            store.RecordCoverageSample(new SampleTime((long)(seconds * 1000), now.AddSeconds(seconds)), "boot-1", "home", "e1", CoverageSampleOutcome.Good, "Healthy");
        store.RecordCoverageSample(new SampleTime(-1800_000, now.AddSeconds(-1800)), "boot-1", "home", "e1", CoverageSampleOutcome.Good, "Healthy");
        store.RecordCoverageSample(new SampleTime(-1770_000, now.AddSeconds(-1770)), "boot-1", "home", "e1", CoverageSampleOutcome.Bad, "Offline");

        // Observations: one older than 24h pruned, one recent kept.
        var oldRound = SyntheticEvidence.Round(1, "e1", 0, 1, "home", observations: SyntheticEvidence.HealthyObservations(1, "e1", 0, 1).Take(2).Select(o => o with
        {
            Started = new SampleTime((long)(now.AddHours(-25) - Origin).TotalMilliseconds, now.AddHours(-25)),
            Completed = new SampleTime((long)(now.AddHours(-25) - Origin).TotalMilliseconds + 1000, now.AddHours(-25).AddSeconds(1)),
        }).ToList());
        store.RecordRound(oldRound);
        var recentRound = SyntheticEvidence.Round(2, "e1", 0, 1, "home", observations: SyntheticEvidence.HealthyObservations(2, "e1", 0, 1).Take(3).Select(o => o with
        {
            Started = new SampleTime((long)(now.AddHours(-1) - Origin).TotalMilliseconds, now.AddHours(-1)),
            Completed = new SampleTime((long)(now.AddHours(-1) - Origin).TotalMilliseconds + 1000, now.AddHours(-1).AddSeconds(1)),
        }).ToList());
        store.RecordRound(recentRound);

        // Incidents: closed old pruned; open old kept; closed recent kept.
        store.UpsertIncident(Incident("inc-old-closed", IncidentState.ClosedResolved, closedAt: 10) with
        {
            FirstBadAt = new SampleTime(0, now.AddDays(-40)), ConfirmedAt = new SampleTime(0, now.AddDays(-40)), ClosedAt = new SampleTime(0, now.AddDays(-40)),
        }, "Opened", now.AddDays(-40));
        store.UpsertIncident(Incident("inc-old-open") with
        {
            FirstBadAt = new SampleTime(0, now.AddDays(-40)), ConfirmedAt = new SampleTime(0, now.AddDays(-40)),
        }, "Opened", now.AddDays(-40));
        store.UpsertIncident(Incident("inc-recent-closed", IncidentState.ClosedResolved, closedAt: 10) with
        {
            FirstBadAt = new SampleTime(0, now.AddDays(-5)), ConfirmedAt = new SampleTime(0, now.AddDays(-5)), ClosedAt = new SampleTime(0, now.AddDays(-5)),
        }, "Opened", now.AddDays(-5));

        store.RollupAndPrune(RetentionPolicy.Default, now);

        Assert.Equal(3, store.CountObservations());
        Assert.Equal(2, store.GetCoverageSamples(now.AddHours(-2), now.AddMinutes(1)).Count);
        Assert.Equal(4, store.TotalBinSamples("minute_bins"));
        Assert.Equal(2, store.CountBinRows("minute_bins"));
        var incidents = store.GetIncidents().Select(i => i.Incident.Id).OrderBy(x => x).ToArray();
        Assert.Equal(["inc-old-open", "inc-recent-closed"], incidents);

        // A week later minute bins roll into hourly bins.
        var later = now.AddDays(8);
        store.RollupAndPrune(RetentionPolicy.Default, later);
        Assert.Equal(0, store.CountBinRows("minute_bins"));
        Assert.Equal(6, store.TotalBinSamples("hourly_bins"));
    }

    [Fact]
    public void ClearHistory_ClearsDataAndBackups_PreservesSafetyState()
    {
        using var store = JournalStore.Open(_db, Origin);
        store.RecordEpoch(new EpochInfo { EpochId = "e1", PathToken = "home", StartedAt = T(0) });
        store.RecordRound(Round(1, "e1", 0, 1));
        store.UpsertIncident(Incident("inc-1"), "Opened", T(10).Utc);
        store.RecordCoverageSample(T(0), "boot-1", "home", "e1", CoverageSampleOutcome.Good, "Healthy");
        store.CreateBackup("keep");
        Assert.NotEmpty(Directory.GetFiles(store.BackupDirectory));

        var policy = SyntheticPolicies.ResilientUnmetered();
        var safety = new SafetyState
        {
            Hold = new WorkHold { Started = new LedgerStamp("boot-1", 1000, Origin.AddSeconds(1)), Expires = new LedgerStamp("boot-1", 1_801_000, Origin.AddSeconds(1801)) },
            PauseActions = TimedPause.For(T(5), 600_000, "boot-1"),
            Ledger = new ActionLedger().Add(new DispatchedAction { ActionId = "act-1", Kind = ActionKind.A5_BackupHandoff, IncidentId = "inc-1", Created = new LedgerStamp("boot-1", 34_000, Origin.AddSeconds(34)), Outcome = ActionOutcomeKind.Dispatched }),
        };
        store.SavePolicyAndSafety(policy, safety, Origin);

        store.ClearHistory();

        Assert.Equal(0, store.CountObservations());
        Assert.Empty(store.GetIncidents());
        Assert.Empty(store.GetEpochs());
        Assert.Empty(store.GetCoverageSamples(Origin.AddDays(-1), Origin.AddDays(1)));
        Assert.Empty(Directory.GetFiles(store.BackupDirectory));

        // Safety cooldowns, holds and pauses survive history clearing until expiry or explicit action.
        var loaded = store.LoadPolicyAndSafety();
        Assert.NotNull(loaded);
        Assert.NotNull(loaded!.Value.Safety.Hold);
        Assert.NotNull(loaded.Value.Safety.PauseActions);
        Assert.Single(loaded.Value.Safety.Ledger.History);
        Assert.NotNull(store.GetMeta("history_cleared_utc"));
    }

    [Fact]
    public void Migration_NewerSchemaOrUnversionedNonEmpty_FailClosed()
    {
        using (var store = JournalStore.Open(_db, Origin))
        {
            store.RecordEpoch(new EpochInfo { EpochId = "e1", PathToken = "home", StartedAt = T(0) });
        }
        using (var raw = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = _db, Pooling = false }.ToString()))
        {
            raw.Open();
            using var cmd = raw.CreateCommand();
            cmd.CommandText = "PRAGMA user_version=99;";
            cmd.ExecuteNonQuery();
        }
        Assert.Throws<MigrationException>(() => JournalStore.Open(_db, Origin));

        var other = Path.Combine(_dir, "unversioned.db");
        using (var raw = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = other, Pooling = false }.ToString()))
        {
            raw.Open();
            using var cmd = raw.CreateCommand();
            cmd.CommandText = "CREATE TABLE legacy(id INTEGER PRIMARY KEY); INSERT INTO legacy VALUES(1);";
            cmd.ExecuteNonQuery();
        }
        Assert.Throws<MigrationException>(() => JournalStore.Open(other, Origin));
    }
}
