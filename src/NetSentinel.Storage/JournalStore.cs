using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetSentinel.Core;

namespace NetSentinel.Storage;

public class JournalException : Exception
{
    public JournalException(string message, Exception? inner = null) : base(message, inner) { }
}

public sealed class JournalUnavailableException : JournalException
{
    public JournalUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
}

public sealed class MigrationException : JournalException
{
    public MigrationException(string message) : base(message) { }
}

public sealed record JournalHealth(bool IsHealthy, bool CanMutate, string Message, bool RecoveredFromBackup, string? QuarantinePath, bool ExplicitGapRecorded);

public sealed record StoredIncident(Incident Incident, string UpdatedUtc);

public sealed record StoredAction(DispatchedAction Action);

public sealed record StoredCoverageSample(long Id, DateTimeOffset AtUtc, string BootId, string PathToken, string EpochId, CoverageSampleOutcome Outcome, string State);

public sealed record StoredGap(long Id, GapReason Reason, DateTimeOffset StartUtc, DateTimeOffset? EndUtc, string Detail);

/// <summary>
/// Versioned local SQLite journal. Single serialized writer connection with WAL and
/// synchronous=FULL; independent short-lived read transactions; bounded WAL; transactional
/// rollups/pruning; integrity check and private quarantine recovery from the latest valid backup
/// or a fresh store with an explicit gap. If the journal is unhealthy, mutations are inhibited
/// (fail closed).
/// </summary>
public sealed class JournalStore : IDisposable
{
    public const int SchemaVersion = 1;
    private const int DefaultBusyTimeoutMs = 5000;
    private const int MaxQuarantineFolders = 3;

    private readonly string _databasePath;
    private readonly string _directory;
    private readonly string _quarantineRoot;
    private readonly string _backupRoot;
    private readonly object _gate = new();
    private readonly string _connectionString;
    private SqliteConnection? _writer;
    private bool _disposed;

    public JournalHealth Health { get; private set; }
    public string DatabasePath => _databasePath;
    public string BackupDirectory => _backupRoot;
    public string QuarantineDirectory => _quarantineRoot;

    private JournalStore(string databasePath, JournalHealth health)
    {
        _databasePath = Path.GetFullPath(databasePath);
        _directory = Path.GetDirectoryName(_databasePath) ?? ".";
        _quarantineRoot = Path.Combine(_directory, "quarantine");
        _backupRoot = Path.Combine(_directory, "backups");
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = _databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
            ForeignKeys = true,
        }.ToString();
        Health = health;
    }

    /// <summary>Opens or creates the journal, recovering from corruption/quarantine when required.</summary>
    public static JournalStore Open(string databasePath, DateTimeOffset? nowUtc = null)
    {
        var now = nowUtc ?? DateTimeOffset.UtcNow;
        var fullPath = Path.GetFullPath(databasePath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath) ?? ".");
        var healthy = new JournalHealth(true, true, "Journal healthy.", false, null, false);

        if (File.Exists(fullPath))
        {
            var integrity = CheckIntegrity(fullPath);
            if (integrity != IntegrityResult.Ok)
            {
                var recovered = RecoverCorrupt(fullPath, integrity, now);
                return recovered;
            }
            var version = ReadUserVersion(fullPath);
            if (version > SchemaVersion)
                throw new MigrationException($"Journal schema version {version} is newer than supported version {SchemaVersion}; refusing to modify it.");
            var store = new JournalStore(fullPath, healthy);
            store.MigrateOrInitialize(now);
            return store;
        }

        var fresh = new JournalStore(fullPath, healthy);
        fresh.InitializeFresh(now);
        return fresh;
    }

    private enum IntegrityResult { Ok, Corrupt, Missing }

    private static IntegrityResult CheckIntegrity(string path)
    {
        try
        {
            var cs = new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString();
            using var conn = new SqliteConnection(cs);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "PRAGMA integrity_check;";
            var result = cmd.ExecuteScalar()?.ToString();
            return string.Equals(result, "ok", StringComparison.OrdinalIgnoreCase) ? IntegrityResult.Ok : IntegrityResult.Corrupt;
        }
        catch
        {
            return IntegrityResult.Corrupt;
        }
    }

    private static int ReadUserVersion(string path)
    {
        try
        {
            var cs = new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString();
            using var conn = new SqliteConnection(cs);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "PRAGMA user_version;";
            return Convert.ToInt32(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
        }
        catch
        {
            return 0;
        }
    }

    private static JournalStore RecoverCorrupt(string databasePath, IntegrityResult reason, DateTimeOffset now)
    {
        var directory = Path.GetDirectoryName(databasePath) ?? ".";
        var quarantineRoot = Path.Combine(directory, "quarantine");
        var backupRoot = Path.Combine(directory, "backups");
        var stamp = now.UtcDateTime.ToString("yyyyMMdd-HHmmssfff", CultureInfo.InvariantCulture);
        var quarantineDir = Path.Combine(quarantineRoot, $"corrupt-{stamp}");
        Directory.CreateDirectory(quarantineDir);

        // Move the corrupt database and its sidecars into private quarantine.
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            var source = databasePath + suffix;
            if (!File.Exists(source)) continue;
            try
            {
                File.Move(source, Path.Combine(quarantineDir, Path.GetFileName(source)), overwrite: true);
            }
            catch
            {
                try { File.Copy(source, Path.Combine(quarantineDir, Path.GetFileName(source)), overwrite: true); File.Delete(source); } catch { /* best effort quarantine */ }
            }
        }
        PruneQuarantine(quarantineRoot);

        // Try the latest valid backup.
        if (Directory.Exists(backupRoot))
        {
            foreach (var backup in Directory.GetFiles(backupRoot, "*.db").OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase))
            {
                if (CheckIntegrity(backup) != IntegrityResult.Ok) continue;
                File.Copy(backup, databasePath, overwrite: true);
                var store = new JournalStore(databasePath, new JournalHealth(true, true,
                    "Journal was corrupt; restored the latest validated backup and recorded an explicit gap.", true, quarantineDir, true));
                store.LoadSchemaVersionOrInitialize(now);
                store.RecordGapInternal(GapReason.StorageFault, now, now, $"Journal corruption ({reason}); restored validated backup {Path.GetFileName(backup)}. Observations between the backup and recovery are missing.");
                return store;
            }
        }

        var fresh = new JournalStore(databasePath, new JournalHealth(true, true,
            "Journal was corrupt and no valid backup existed; created a fresh store with an explicit gap.", false, quarantineDir, true));
        fresh.InitializeFresh(now);
        fresh.RecordGapInternal(GapReason.StorageFault, now, now, $"Journal corruption ({reason}); fresh store created. Prior history is quarantined and missing from active history.");
        return fresh;
    }

    private static void PruneQuarantine(string quarantineRoot)
    {
        try
        {
            if (!Directory.Exists(quarantineRoot)) return;
            var dirs = Directory.GetDirectories(quarantineRoot).OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase).ToList();
            foreach (var old in dirs.Skip(MaxQuarantineFolders)) Directory.Delete(old, recursive: true);
        }
        catch { /* quarantine pruning is best effort; preservation preferred */ }
    }

    private void InitializeFresh(DateTimeOffset now)
    {
        lock (_gate)
        {
            OpenWriter();
            using var tx = _writer!.BeginTransaction();
            CreateSchema(tx);
            Execute(tx, $"PRAGMA user_version={SchemaVersion};");
            SetMeta(tx, "schema_version", SchemaVersion.ToString(CultureInfo.InvariantCulture));
            SetMeta(tx, "created_utc", now.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            tx.Commit();
        }
    }

    private void LoadSchemaVersionOrInitialize(DateTimeOffset now)
    {
        lock (_gate)
        {
            OpenWriter();
            using var tx = _writer!.BeginTransaction();
            var version = Convert.ToInt32(ScalarConn("PRAGMA user_version;") ?? "0", CultureInfo.InvariantCulture);
            if (version == 0)
            {
                CreateSchema(tx);
                Execute(tx, $"PRAGMA user_version={SchemaVersion};");
                SetMeta(tx, "schema_version", SchemaVersion.ToString(CultureInfo.InvariantCulture));
                SetMeta(tx, "created_utc", now.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            }
            tx.Commit();
        }
    }

    private void MigrateOrInitialize(DateTimeOffset now)
    {
        lock (_gate)
        {
            OpenWriter();
            var version = Convert.ToInt32(ScalarConn("PRAGMA user_version;") ?? "0", CultureInfo.InvariantCulture);
            if (version == SchemaVersion) return;
            if (version == 0)
            {
                // Pre-versioned/empty database: initialize schema only when no user tables exist; otherwise fail closed.
                var tableCount = Convert.ToInt32(ScalarConn("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';") ?? "0", CultureInfo.InvariantCulture);
                if (tableCount > 0)
                    throw new MigrationException("Unversioned non-empty database cannot be migrated safely.");
                InitializeFresh(now);
                return;
            }
            throw new MigrationException($"Unsupported journal schema version {version}.");
        }
    }

    private void OpenWriter()
    {
        _writer = new SqliteConnection(_connectionString);
        _writer.Open();
        using var cmd = _writer.CreateCommand();
        cmd.CommandText = $"PRAGMA busy_timeout={DefaultBusyTimeoutMs}; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=1000; PRAGMA journal_size_limit=4194304;";
        cmd.ExecuteNonQuery();
    }

    private static void CreateSchema(SqliteTransaction tx)
    {
        Execute(tx, """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS epochs (
  epoch_id TEXT PRIMARY KEY,
  path_token TEXT NOT NULL,
  started_utc TEXT NOT NULL,
  started_mono_ms INTEGER NOT NULL,
  reasons TEXT NOT NULL,
  association_fp TEXT NOT NULL,
  config_fp TEXT NOT NULL,
  policy_revision INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rounds (
  epoch_id TEXT NOT NULL,
  round_id INTEGER NOT NULL,
  purpose TEXT NOT NULL,
  started_utc TEXT NOT NULL,
  started_mono_ms INTEGER NOT NULL,
  completed_utc TEXT NOT NULL,
  completed_mono_ms INTEGER NOT NULL,
  for_path TEXT NULL,
  observed_path TEXT NULL,
  attribution_checked INTEGER NOT NULL,
  ncsi_hint TEXT NOT NULL,
  captive_hint INTEGER NOT NULL,
  timed_out INTEGER NOT NULL,
  incomplete INTEGER NOT NULL,
  PRIMARY KEY (epoch_id, round_id)
);
CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  epoch_id TEXT NOT NULL,
  round_id INTEGER NOT NULL,
  sequence INTEGER NOT NULL,
  target_token TEXT NOT NULL,
  dependency_group TEXT NOT NULL,
  family TEXT NOT NULL,
  kind TEXT NOT NULL,
  vantage TEXT NOT NULL,
  outcome TEXT NOT NULL,
  rtt_ms REAL NULL,
  sent INTEGER NOT NULL,
  received INTEGER NOT NULL,
  bytes_estimate INTEGER NOT NULL,
  error_code TEXT NULL,
  started_utc TEXT NOT NULL,
  started_mono_ms INTEGER NOT NULL,
  completed_utc TEXT NOT NULL,
  completed_mono_ms INTEGER NOT NULL,
  policy_revision INTEGER NOT NULL,
  fresh_connection INTEGER NOT NULL,
  independent_of_dns INTEGER NOT NULL,
  is_owner_reported INTEGER NOT NULL DEFAULT 0,
  UNIQUE (epoch_id, round_id, sequence, target_token, kind)
);
CREATE INDEX IF NOT EXISTS ix_observations_time ON observations (completed_utc);
CREATE INDEX IF NOT EXISTS ix_observations_epoch ON observations (epoch_id, completed_mono_ms);
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  scope TEXT NOT NULL,
  state TEXT NOT NULL,
  path_token TEXT NOT NULL,
  epoch_id TEXT NOT NULL,
  finding TEXT NOT NULL,
  first_bad_utc TEXT NOT NULL,
  first_bad_mono_ms INTEGER NOT NULL,
  confirmed_utc TEXT NOT NULL,
  confirmed_mono_ms INTEGER NOT NULL,
  provisional_utc TEXT NULL,
  provisional_mono_ms INTEGER NULL,
  verified_utc TEXT NULL,
  verified_mono_ms INTEGER NULL,
  closed_utc TEXT NULL,
  closed_mono_ms INTEGER NULL,
  close_reason TEXT NULL,
  backup_path_token TEXT NULL,
  evidence_json TEXT NOT NULL,
  epoch_boundaries_json TEXT NOT NULL,
  updated_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_incidents_state ON incidents (state);
CREATE INDEX IF NOT EXISTS ix_incidents_confirmed ON incidents (confirmed_utc);
CREATE TABLE IF NOT EXISTS incident_transitions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  utc TEXT NOT NULL,
  mono_ms INTEGER NOT NULL,
  change TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS actions (
  action_id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  incident_id TEXT NULL,
  epoch_id TEXT NULL,
  policy_revision INTEGER NOT NULL,
  created_utc TEXT NOT NULL,
  created_mono_ms INTEGER NOT NULL,
  boot_id TEXT NOT NULL,
  expires_utc TEXT NOT NULL,
  trigger TEXT NOT NULL,
  reason TEXT NOT NULL,
  prior_path TEXT NULL,
  target_path TEXT NULL,
  consent TEXT NOT NULL,
  is_compensation INTEGER NOT NULL,
  outcome TEXT NOT NULL,
  outcome_utc TEXT NULL,
  outcome_mono_ms INTEGER NULL,
  outcome_detail TEXT NULL
);
CREATE INDEX IF NOT EXISTS ix_actions_time ON actions (created_utc);
CREATE TABLE IF NOT EXISTS coverage_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at_utc TEXT NOT NULL,
  at_mono_ms INTEGER NOT NULL,
  boot_id TEXT NOT NULL,
  path_token TEXT NOT NULL,
  epoch_id TEXT NOT NULL,
  outcome TEXT NOT NULL,
  state TEXT NOT NULL,
  stale_after_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_coverage_time ON coverage_samples (at_utc);
CREATE TABLE IF NOT EXISTS gaps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reason TEXT NOT NULL,
  start_utc TEXT NOT NULL,
  start_mono_ms INTEGER NOT NULL,
  end_utc TEXT NULL,
  end_mono_ms INTEGER NULL,
  detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS minute_bins (
  bucket_start_utc TEXT NOT NULL,
  path_token TEXT NOT NULL,
  epoch_id TEXT NOT NULL,
  outcome TEXT NOT NULL,
  samples INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket_start_utc, path_token, epoch_id, outcome)
);
CREATE TABLE IF NOT EXISTS hourly_bins (
  bucket_start_utc TEXT NOT NULL,
  path_token TEXT NOT NULL,
  samples INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket_start_utc, path_token)
);
CREATE TABLE IF NOT EXISTS daily_bins (
  day_utc TEXT NOT NULL,
  path_token TEXT NOT NULL,
  samples INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day_utc, path_token)
);
CREATE TABLE IF NOT EXISTS safety_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  policy_json TEXT NOT NULL,
  safety_json TEXT NOT NULL,
  updated_utc TEXT NOT NULL
);
""");
    }

    private static void Execute(SqliteTransaction? tx, string sql)
    {
        var conn = tx?.Connection ?? throw new InvalidOperationException("Transaction required.");
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private static object? Scalar(SqliteTransaction? tx, string sql, params (string Name, object? Value)[] args)
    {
        using var cmd = (tx?.Connection ?? throw new InvalidOperationException("Transaction or connection required.")).CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        foreach (var (name, value) in args) cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return cmd.ExecuteScalar();
    }

    private object? ScalarConn(string sql, params (string Name, object? Value)[] args)
    {
        using var cmd = _writer!.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in args) cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return cmd.ExecuteScalar();
    }

    private void Mutate(Action<SqliteTransaction> action)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!Health.CanMutate) throw new JournalUnavailableException("Journal is read-only/unhealthy; mutations are inhibited.");
            try
            {
                using var tx = _writer!.BeginTransaction();
                action(tx);
                tx.Commit();
            }
            catch (SqliteException ex)
            {
                Health = new JournalHealth(false, false, $"Journal write failed: {ex.SqliteErrorCode}. Mutations are inhibited until the journal is healthy.", Health.RecoveredFromBackup, Health.QuarantinePath, Health.ExplicitGapRecorded);
                throw new JournalUnavailableException("Journal write failed; durable state unavailable.", ex);
            }
        }
    }

    private static void SetMeta(SqliteTransaction tx, string key, string value)
        => Execute(tx, $"INSERT INTO meta(key,value) VALUES('{key.Replace("'", "''", StringComparison.Ordinal)}','{value.Replace("'", "''", StringComparison.Ordinal)}') ON CONFLICT(key) DO UPDATE SET value=excluded.value;");

    private static string Iso(DateTimeOffset value) => value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
    private static DateTimeOffset ParseIso(string value) => DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

    // ---------------------------------------------------------------- writer API
    public void RecordEpoch(EpochInfo epoch)
    {
        Mutate(tx =>
        {
            using var cmd = tx.Connection!.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "INSERT OR IGNORE INTO epochs(epoch_id,path_token,started_utc,started_mono_ms,reasons,association_fp,config_fp,policy_revision) VALUES($id,$path,$utc,$mono,$reasons,$assoc,$cfg,0)";
            cmd.Parameters.AddWithValue("$id", epoch.EpochId);
            cmd.Parameters.AddWithValue("$path", epoch.PathToken);
            cmd.Parameters.AddWithValue("$utc", Iso(epoch.StartedAt.Utc));
            cmd.Parameters.AddWithValue("$mono", epoch.StartedAt.MonotonicMs);
            cmd.Parameters.AddWithValue("$reasons", string.Join(";", epoch.GenerationReasons));
            cmd.Parameters.AddWithValue("$assoc", epoch.AssociationFingerprint);
            cmd.Parameters.AddWithValue("$cfg", epoch.ConfigFingerprint);
            cmd.ExecuteNonQuery();
        });
    }

    public int RecordRound(ProbeRound round)
    {
        var inserted = 0;
        Mutate(tx =>
        {
            using (var cmd = tx.Connection!.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = "INSERT OR REPLACE INTO rounds(epoch_id,round_id,purpose,started_utc,started_mono_ms,completed_utc,completed_mono_ms,for_path,observed_path,attribution_checked,ncsi_hint,captive_hint,timed_out,incomplete) VALUES($e,$r,$p,$su,$sm,$cu,$cm,$fp,$op,$ac,$nh,$ch,$to,$inc)";
                cmd.Parameters.AddWithValue("$e", round.EpochId);
                cmd.Parameters.AddWithValue("$r", round.RoundId);
                cmd.Parameters.AddWithValue("$p", round.Purpose.ToString());
                cmd.Parameters.AddWithValue("$su", Iso(round.Started.Utc));
                cmd.Parameters.AddWithValue("$sm", round.Started.MonotonicMs);
                cmd.Parameters.AddWithValue("$cu", Iso(round.Completed.Utc));
                cmd.Parameters.AddWithValue("$cm", round.Completed.MonotonicMs);
                cmd.Parameters.AddWithValue("$fp", (object?)round.ForPathToken ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$op", (object?)round.ObservedEgressPathToken ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$ac", round.AttributionChecked ? 1 : 0);
                cmd.Parameters.AddWithValue("$nh", round.NcsiHint.ToString());
                cmd.Parameters.AddWithValue("$ch", round.NcsiCaptivePortalHint ? 1 : 0);
                cmd.Parameters.AddWithValue("$to", round.TimedOut ? 1 : 0);
                cmd.Parameters.AddWithValue("$inc", round.Incomplete ? 1 : 0);
                cmd.ExecuteNonQuery();
            }

            var sequence = 0;
            foreach (var o in round.Observations)
            {
                sequence++;
                using var cmd = tx.Connection!.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = """
INSERT OR IGNORE INTO observations(epoch_id,round_id,sequence,target_token,dependency_group,family,kind,vantage,outcome,rtt_ms,sent,received,bytes_estimate,error_code,started_utc,started_mono_ms,completed_utc,completed_mono_ms,policy_revision,fresh_connection,independent_of_dns,is_owner_reported)
VALUES($e,$r,$seq,$tt,$dg,$fam,$kind,$vant,$out,$rtt,$sent,$recv,$bytes,$err,$su,$sm,$cu,$cm,$pr,$fresh,$ind,$own)
""";
                cmd.Parameters.AddWithValue("$e", o.EpochId);
                cmd.Parameters.AddWithValue("$r", o.RoundId);
                cmd.Parameters.AddWithValue("$seq", o.Sequence != 0 ? o.Sequence : sequence);
                cmd.Parameters.AddWithValue("$tt", o.TargetToken);
                cmd.Parameters.AddWithValue("$dg", o.DependencyGroup);
                cmd.Parameters.AddWithValue("$fam", o.Family.ToString());
                cmd.Parameters.AddWithValue("$kind", o.Kind.ToString());
                cmd.Parameters.AddWithValue("$vant", o.Vantage.ToString());
                cmd.Parameters.AddWithValue("$out", o.Outcome.ToString());
                cmd.Parameters.AddWithValue("$rtt", (object?)o.RttMs ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$sent", o.Sent);
                cmd.Parameters.AddWithValue("$recv", o.Received);
                cmd.Parameters.AddWithValue("$bytes", o.BytesEstimate);
                cmd.Parameters.AddWithValue("$err", (object?)o.ErrorCode ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$su", Iso(o.Started.Utc));
                cmd.Parameters.AddWithValue("$sm", o.Started.MonotonicMs);
                cmd.Parameters.AddWithValue("$cu", Iso(o.Completed.Utc));
                cmd.Parameters.AddWithValue("$cm", o.Completed.MonotonicMs);
                cmd.Parameters.AddWithValue("$pr", o.PolicyRevision);
                cmd.Parameters.AddWithValue("$fresh", o.FreshConnection ? 1 : 0);
                cmd.Parameters.AddWithValue("$ind", o.IndependentOfDns ? 1 : 0);
                cmd.Parameters.AddWithValue("$own", o.IsOwnerReported ? 1 : 0);
                inserted += cmd.ExecuteNonQuery();
            }
        });
        return inserted;
    }

    public void UpsertIncident(Incident incident, string? change, DateTimeOffset atUtc)
    {
        Mutate(tx =>
        {
            using (var cmd = tx.Connection!.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
INSERT INTO incidents(id,scope,state,path_token,epoch_id,finding,first_bad_utc,first_bad_mono_ms,confirmed_utc,confirmed_mono_ms,provisional_utc,provisional_mono_ms,verified_utc,verified_mono_ms,closed_utc,closed_mono_ms,close_reason,backup_path_token,evidence_json,epoch_boundaries_json,updated_utc)
VALUES($id,$scope,$state,$path,$epoch,$finding,$fbu,$fbm,$cu,$cm,$pu,$pum,$vu,$vum,$clu,$clm,$cr,$bpt,$ev,$eb,$upd)
ON CONFLICT(id) DO UPDATE SET
 state=excluded.state, path_token=excluded.path_token, epoch_id=excluded.epoch_id, finding=excluded.finding,
 first_bad_utc=excluded.first_bad_utc, first_bad_mono_ms=excluded.first_bad_mono_ms,
 confirmed_utc=excluded.confirmed_utc, confirmed_mono_ms=excluded.confirmed_mono_ms,
 provisional_utc=excluded.provisional_utc, provisional_mono_ms=excluded.provisional_mono_ms,
 verified_utc=excluded.verified_utc, verified_mono_ms=excluded.verified_mono_ms,
 closed_utc=excluded.closed_utc, closed_mono_ms=excluded.closed_mono_ms,
 close_reason=excluded.close_reason, backup_path_token=excluded.backup_path_token, evidence_json=excluded.evidence_json,
 epoch_boundaries_json=excluded.epoch_boundaries_json, updated_utc=excluded.updated_utc
""";
                cmd.Parameters.AddWithValue("$id", incident.Id);
                cmd.Parameters.AddWithValue("$scope", incident.Scope.ToString());
                cmd.Parameters.AddWithValue("$state", incident.State.ToString());
                cmd.Parameters.AddWithValue("$path", incident.PathToken);
                cmd.Parameters.AddWithValue("$epoch", incident.EpochId);
                cmd.Parameters.AddWithValue("$finding", incident.Finding.ToString());
                cmd.Parameters.AddWithValue("$fbu", Iso(incident.FirstBadAt.Utc));
                cmd.Parameters.AddWithValue("$fbm", incident.FirstBadAt.MonotonicMs);
                cmd.Parameters.AddWithValue("$cu", Iso(incident.ConfirmedAt.Utc));
                cmd.Parameters.AddWithValue("$cm", incident.ConfirmedAt.MonotonicMs);
                cmd.Parameters.AddWithValue("$pu", incident.ProvisionalUsableAt is { } pu ? Iso(pu.Utc) : DBNull.Value);
                cmd.Parameters.AddWithValue("$pum", incident.ProvisionalUsableAt is { } pu2 ? pu2.MonotonicMs : DBNull.Value);
                cmd.Parameters.AddWithValue("$vu", incident.VerifiedUsableAt is { } vu ? Iso(vu.Utc) : DBNull.Value);
                cmd.Parameters.AddWithValue("$vum", incident.VerifiedUsableAt is { } vu2 ? vu2.MonotonicMs : DBNull.Value);
                cmd.Parameters.AddWithValue("$clu", incident.ClosedAt is { } cu ? Iso(cu.Utc) : DBNull.Value);
                cmd.Parameters.AddWithValue("$clm", incident.ClosedAt is { } cu2 ? cu2.MonotonicMs : DBNull.Value);
                cmd.Parameters.AddWithValue("$cr", (object?)incident.CloseReason ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$bpt", (object?)incident.BackupPathToken ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$ev", JsonSerializer.Serialize(incident.Evidence));
                cmd.Parameters.AddWithValue("$eb", JsonSerializer.Serialize(incident.EpochBoundaries.Select(b => b.MonotonicMs).ToArray()));
                cmd.Parameters.AddWithValue("$upd", Iso(atUtc));
                cmd.ExecuteNonQuery();
            }
            if (change is not null)
            {
                using var cmd = tx.Connection!.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = "INSERT INTO incident_transitions(incident_id,utc,mono_ms,change) VALUES($id,$u,$m,$c)";
                cmd.Parameters.AddWithValue("$id", incident.Id);
                cmd.Parameters.AddWithValue("$u", Iso(atUtc));
                cmd.Parameters.AddWithValue("$m", incident.ConfirmedAt.MonotonicMs);
                cmd.Parameters.AddWithValue("$c", change);
                cmd.ExecuteNonQuery();
            }
        });
    }

    public void RecordActionIntent(ActionIntent intent, string bootId)
    {
        Mutate(tx =>
        {
            using var cmd = tx.Connection!.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
INSERT OR IGNORE INTO actions(action_id,kind,incident_id,epoch_id,policy_revision,created_utc,created_mono_ms,boot_id,expires_utc,trigger,reason,prior_path,target_path,consent,is_compensation,outcome)
VALUES($id,$kind,$inc,$epoch,$pr,$cu,$cm,$boot,$exp,$tr,$rs,$pp,$tp,$consent,$comp,$out)
""";
            cmd.Parameters.AddWithValue("$id", intent.ActionId);
            cmd.Parameters.AddWithValue("$kind", intent.Kind.ToString());
            cmd.Parameters.AddWithValue("$inc", (object?)intent.IncidentId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$epoch", intent.EpochId);
            cmd.Parameters.AddWithValue("$pr", intent.PolicyRevision);
            cmd.Parameters.AddWithValue("$cu", Iso(intent.CreatedAt.Utc));
            cmd.Parameters.AddWithValue("$cm", intent.CreatedAt.MonotonicMs);
            cmd.Parameters.AddWithValue("$boot", bootId);
            cmd.Parameters.AddWithValue("$exp", Iso(intent.ExpiresUtc));
            cmd.Parameters.AddWithValue("$tr", intent.Trigger);
            cmd.Parameters.AddWithValue("$rs", intent.Reason);
            cmd.Parameters.AddWithValue("$pp", (object?)intent.PriorPathToken ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$tp", (object?)intent.TargetPathToken ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$consent", intent.Consent.ToString());
            cmd.Parameters.AddWithValue("$comp", intent.IsCompensation ? 1 : 0);
            cmd.Parameters.AddWithValue("$out", ActionOutcomeKind.Dispatched.ToString());
            cmd.ExecuteNonQuery();
        });
    }

    public void UpdateActionOutcome(string actionId, ActionOutcomeKind outcome, SampleTime at, string? detail = null)
    {
        Mutate(tx =>
        {
            using var cmd = tx.Connection!.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "UPDATE actions SET outcome=$o, outcome_utc=$u, outcome_mono_ms=$m, outcome_detail=$d WHERE action_id=$id";
            cmd.Parameters.AddWithValue("$o", outcome.ToString());
            cmd.Parameters.AddWithValue("$u", Iso(at.Utc));
            cmd.Parameters.AddWithValue("$m", at.MonotonicMs);
            cmd.Parameters.AddWithValue("$d", (object?)detail ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$id", actionId);
            cmd.ExecuteNonQuery();
        });
    }

    public void RecordCoverageSample(SampleTime at, string bootId, string pathToken, string epochId, CoverageSampleOutcome outcome, string state, long staleAfterMs = 30_000)
    {
        Mutate(tx =>
        {
            using var cmd = tx.Connection!.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "INSERT INTO coverage_samples(at_utc,at_mono_ms,boot_id,path_token,epoch_id,outcome,state,stale_after_ms) VALUES($u,$m,$b,$p,$e,$o,$s,$st)";
            cmd.Parameters.AddWithValue("$u", Iso(at.Utc));
            cmd.Parameters.AddWithValue("$m", at.MonotonicMs);
            cmd.Parameters.AddWithValue("$b", bootId);
            cmd.Parameters.AddWithValue("$p", pathToken);
            cmd.Parameters.AddWithValue("$e", epochId);
            cmd.Parameters.AddWithValue("$o", outcome.ToString());
            cmd.Parameters.AddWithValue("$s", state);
            cmd.Parameters.AddWithValue("$st", staleAfterMs);
            cmd.ExecuteNonQuery();
        });
    }

    public void RecordGap(GapReason reason, DateTimeOffset startUtc, DateTimeOffset endUtc, string detail)
    {
        Mutate(tx => RecordGapTx(tx, reason, startUtc, endUtc, detail));
    }

    private void RecordGapInternal(GapReason reason, DateTimeOffset startUtc, DateTimeOffset endUtc, string detail)
    {
        lock (_gate)
        {
            using var tx = _writer!.BeginTransaction();
            RecordGapTx(tx, reason, startUtc, endUtc, detail);
            tx.Commit();
        }
    }

    private static void RecordGapTx(SqliteTransaction tx, GapReason reason, DateTimeOffset startUtc, DateTimeOffset endUtc, string detail)
    {
        using var cmd = tx.Connection!.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "INSERT INTO gaps(reason,start_utc,start_mono_ms,end_utc,end_mono_ms,detail) VALUES($r,$su,0,$eu,0,$d)";
        cmd.Parameters.AddWithValue("$r", reason.ToString());
        cmd.Parameters.AddWithValue("$su", Iso(startUtc));
        cmd.Parameters.AddWithValue("$eu", Iso(endUtc));
        cmd.Parameters.AddWithValue("$d", detail);
        cmd.ExecuteNonQuery();
    }

    public void SavePolicyAndSafety(PolicyDocument policy, SafetyState safety, DateTimeOffset nowUtc)
    {
        var policyJson = JsonSerializer.Serialize(policy, JsonDefaults.Options);
        var safetyJson = JsonSerializer.Serialize(safety, JsonDefaults.Options);
        Mutate(tx =>
        {
            using var cmd = tx.Connection!.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "INSERT INTO safety_state(id,policy_json,safety_json,updated_utc) VALUES(1,$p,$s,$u) ON CONFLICT(id) DO UPDATE SET policy_json=excluded.policy_json, safety_json=excluded.safety_json, updated_utc=excluded.updated_utc";
            cmd.Parameters.AddWithValue("$p", policyJson);
            cmd.Parameters.AddWithValue("$s", safetyJson);
            cmd.Parameters.AddWithValue("$u", Iso(nowUtc));
            cmd.ExecuteNonQuery();
        });
    }

    public (PolicyDocument Policy, SafetyState Safety)? LoadPolicyAndSafety()
    {
        lock (_gate)
        {
            using var cmd = _writer!.CreateCommand();
            cmd.CommandText = "SELECT policy_json, safety_json FROM safety_state WHERE id=1";
            using var reader = cmd.ExecuteReader();
            if (!reader.Read()) return null;
            var policy = JsonSerializer.Deserialize<PolicyDocument>(reader.GetString(0), JsonDefaults.Options);
            var safety = JsonSerializer.Deserialize<SafetyState>(reader.GetString(1), JsonDefaults.Options);
            if (policy is null || safety is null) return null;
            return (policy, safety);
        }
    }

    private void SetMetaPublic(string key, string value) => Mutate(tx => SetMeta(tx, key, value));
    public void SetMeta(string key, string value) => SetMetaPublic(key, value);

    public string? GetMeta(string key)
    {
        lock (_gate)
        {
            using var cmd = _writer!.CreateCommand();
            cmd.CommandText = "SELECT value FROM meta WHERE key=$k";
            cmd.Parameters.AddWithValue("$k", key);
            return cmd.ExecuteScalar()?.ToString();
        }
    }

    public void RecordHeartbeat(SampleTime at, string bootId)
    {
        Mutate(tx =>
        {
            SetMeta(tx, "last_heartbeat_utc", Iso(at.Utc));
            SetMeta(tx, "last_heartbeat_mono_ms", at.MonotonicMs.ToString(CultureInfo.InvariantCulture));
            SetMeta(tx, "last_boot_id", bootId);
        });
    }

    public (DateTimeOffset Utc, long MonotonicMs, string? BootId)? GetLastHeartbeat()
    {
        lock (_gate)
        {
            var utc = GetMetaNoLock("last_heartbeat_utc");
            var mono = GetMetaNoLock("last_heartbeat_mono_ms");
            var boot = GetMetaNoLock("last_boot_id");
            if (utc is null || mono is null) return null;
            return (ParseIso(utc), long.Parse(mono, CultureInfo.InvariantCulture), boot);
        }
    }

    private string? GetMetaNoLock(string key)
    {
        using var cmd = _writer!.CreateCommand();
        cmd.CommandText = "SELECT value FROM meta WHERE key=$k";
        cmd.Parameters.AddWithValue("$k", key);
        return cmd.ExecuteScalar()?.ToString();
    }

    // ---------------------------------------------------------------- backups / maintenance / prune
    /// <summary>Creates a validated consistent backup using SQLite's online backup API and keeps the newest 3.</summary>
    public string CreateBackup(string? label = null)
    {
        lock (_gate)
        {
            Directory.CreateDirectory(_backupRoot);
            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmssfff", CultureInfo.InvariantCulture);
            var name = string.IsNullOrEmpty(label) ? $"journal-{stamp}.db" : $"journal-{stamp}-{label}.db";
            var target = Path.Combine(_backupRoot, name);
            var cs = new SqliteConnectionStringBuilder { DataSource = target, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString();
            using (var dest = new SqliteConnection(cs))
            {
                dest.Open();
                _writer!.BackupDatabase(dest);
            }
            if (CheckIntegrity(target) != IntegrityResult.Ok)
                throw new JournalException("Backup integrity check failed.");
            foreach (var old in Directory.GetFiles(_backupRoot, "journal-*.db").OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase).Skip(3))
            {
                try { File.Delete(old); } catch { /* retain if locked */ }
            }
            return target;
        }
    }

    /// <summary>Transactional rollups and retention pruning. Routine raw data 24 h, incident detail 30 d, minute bins 7 d, hourly 90 d, daily 12 months.</summary>
    public void RollupAndPrune(RetentionPolicy retention, DateTimeOffset nowUtc)
    {
        var rawCutoff = Iso(nowUtc.AddHours(-retention.RawHours));
        var minuteSourceCutoff = Iso(nowUtc.AddHours(-1)); // older than 1h -> minute bins
        var minuteCutoff = Iso(nowUtc.AddDays(-retention.MinuteBinsDays));
        var hourlyCutoff = Iso(nowUtc.AddDays(-retention.HourlyBinsDays));
        var dailyCutoff = Iso(nowUtc.AddDays(-retention.SummariesDays));
        var incidentCutoff = Iso(nowUtc.AddDays(-retention.IncidentDetailDays));

        Mutate(tx =>
        {
            // coverage_samples older than 1 h -> minute_bins (transactional rollup before pruning)
            Execute(tx, $"""
INSERT INTO minute_bins(bucket_start_utc,path_token,epoch_id,outcome,samples)
SELECT substr(at_utc,1,16) || ':00.0000000Z', path_token, epoch_id, outcome, COUNT(*)
FROM coverage_samples WHERE at_utc < '{minuteSourceCutoff}'
GROUP BY substr(at_utc,1,16), path_token, epoch_id, outcome
ON CONFLICT(bucket_start_utc,path_token,epoch_id,outcome) DO UPDATE SET samples = samples + excluded.samples;
DELETE FROM coverage_samples WHERE at_utc < '{minuteSourceCutoff}';
""");
            Execute(tx, $"""
INSERT INTO hourly_bins(bucket_start_utc,path_token,samples)
SELECT substr(bucket_start_utc,1,13) || ':00:00.0000000Z', path_token, SUM(samples)
FROM minute_bins WHERE bucket_start_utc < '{minuteCutoff}'
GROUP BY substr(bucket_start_utc,1,13), path_token
ON CONFLICT(bucket_start_utc,path_token) DO UPDATE SET samples = samples + excluded.samples;
DELETE FROM minute_bins WHERE bucket_start_utc < '{minuteCutoff}';
""");
            Execute(tx, $"""
INSERT INTO daily_bins(day_utc,path_token,samples)
SELECT substr(bucket_start_utc,1,10), path_token, SUM(samples)
FROM hourly_bins WHERE bucket_start_utc < '{hourlyCutoff}'
GROUP BY substr(bucket_start_utc,1,10), path_token
ON CONFLICT(day_utc,path_token) DO UPDATE SET samples = samples + excluded.samples;
DELETE FROM hourly_bins WHERE bucket_start_utc < '{hourlyCutoff}';
""");
            Execute(tx, $"DELETE FROM daily_bins WHERE day_utc < '{dailyCutoff[..10]}';");
            Execute(tx, $"DELETE FROM observations WHERE completed_utc < '{rawCutoff}';");
            Execute(tx, $"DELETE FROM rounds WHERE completed_utc < '{rawCutoff}';");
            Execute(tx, $"DELETE FROM incidents WHERE state IN ('ClosedResolved','ClosedUnresolved') AND COALESCE(closed_utc, confirmed_utc) < '{incidentCutoff}';");
            Execute(tx, $"DELETE FROM actions WHERE created_utc < '{dailyCutoff}';");
            Execute(tx, $"DELETE FROM gaps WHERE start_utc < '{dailyCutoff}';");
        });
    }

    /// <summary>
    /// Clears local history and local backups while preserving safety cooldowns, holds, pauses and
    /// the action ledger (until they expire or are cleared explicitly) in safety_state.
    /// </summary>
    public void ClearHistory()
    {
        Mutate(tx =>
        {
            foreach (var table in new[] { "incident_transitions", "incidents", "actions", "coverage_samples", "gaps", "observations", "rounds", "epochs", "minute_bins", "hourly_bins", "daily_bins" })
                Execute(tx, $"DELETE FROM {table};");
            SetMeta(tx, "history_cleared_utc", Iso(DateTimeOffset.UtcNow));
        });
        try
        {
            if (Directory.Exists(_backupRoot))
                foreach (var file in Directory.GetFiles(_backupRoot)) File.Delete(file);
        }
        catch { /* best effort; caller surfaces warning if needed */ }
    }

    // ---------------------------------------------------------------- readers (short-lived connections)
    private SqliteConnection OpenReader()
    {
        var cs = new SqliteConnectionStringBuilder
        {
            DataSource = _databasePath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        }.ToString();
        var conn = new SqliteConnection(cs);
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA busy_timeout=3000; PRAGMA query_only=ON;";
        cmd.ExecuteNonQuery();
        return conn;
    }

    public int CountObservations(DateTimeOffset? fromUtc = null, DateTimeOffset? toUtc = null)
    {
        lock (_gate)
        {
            try
            {
                using var cmd = _writer!.CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM observations WHERE ($f IS NULL OR completed_utc >= $f) AND ($t IS NULL OR completed_utc <= $t)";
                cmd.Parameters.AddWithValue("$f", (object?)(fromUtc is { } f ? Iso(f) : null) ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$t", (object?)(toUtc is { } t ? Iso(t) : null) ?? DBNull.Value);
                return Convert.ToInt32(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
            }
            catch { return 0; }
        }
    }

    public IReadOnlyList<StoredIncident> GetIncidents()
    {
        lock (_gate)
        {
            var list = new List<StoredIncident>();
            using var cmd = _writer!.CreateCommand();
            cmd.CommandText = "SELECT id,scope,state,path_token,epoch_id,finding,first_bad_utc,first_bad_mono_ms,confirmed_utc,confirmed_mono_ms,provisional_utc,provisional_mono_ms,verified_utc,verified_mono_ms,closed_utc,closed_mono_ms,close_reason,backup_path_token,evidence_json,epoch_boundaries_json,updated_utc FROM incidents ORDER BY confirmed_mono_ms, id";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var evidence = JsonSerializer.Deserialize<List<string>>(r.GetString(18)) ?? [];
                var boundaries = (JsonSerializer.Deserialize<long[]>(r.GetString(19)) ?? []).Select(ms => new SampleTime(ms, DateTimeOffset.UnixEpoch)).ToList();
                var incident = new Incident
                {
                    Id = r.GetString(0),
                    Scope = Enum.Parse<IncidentScope>(r.GetString(1)),
                    State = Enum.Parse<IncidentState>(r.GetString(2)),
                    PathToken = r.GetString(3),
                    EpochId = r.GetString(4),
                    Finding = Enum.Parse<FindingCode>(r.GetString(5)),
                    FirstBadAt = new SampleTime(r.GetInt64(7), ParseIso(r.GetString(6))),
                    ConfirmedAt = new SampleTime(r.GetInt64(9), ParseIso(r.GetString(8))),
                    ProvisionalUsableAt = r.IsDBNull(10) ? null : new SampleTime(r.GetInt64(11), ParseIso(r.GetString(10))),
                    VerifiedUsableAt = r.IsDBNull(12) ? null : new SampleTime(r.GetInt64(13), ParseIso(r.GetString(12))),
                    ClosedAt = r.IsDBNull(14) ? null : new SampleTime(r.GetInt64(15), ParseIso(r.GetString(14))),
                    CloseReason = r.IsDBNull(16) ? null : r.GetString(16),
                    BackupPathToken = r.IsDBNull(17) ? null : r.GetString(17),
                    Evidence = evidence,
                    EpochBoundaries = boundaries,
                };
                list.Add(new StoredIncident(incident, r.GetString(20)));
            }
            return list;
        }
    }

    public IReadOnlyList<DispatchedAction> GetActions()
    {
        lock (_gate)
        {
            var list = new List<DispatchedAction>();
            using var cmd = _writer!.CreateCommand();
            cmd.CommandText = "SELECT action_id,kind,incident_id,epoch_id,policy_revision,created_utc,created_mono_ms,boot_id,expires_utc,trigger,reason,prior_path,target_path,consent,is_compensation,outcome,outcome_utc,outcome_mono_ms,outcome_detail FROM actions ORDER BY created_mono_ms, action_id";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var createdStamp = new LedgerStamp(r.GetString(7), r.GetInt64(6), ParseIso(r.GetString(5)));
                LedgerStamp? outcomeStamp = r.IsDBNull(16) ? null : new LedgerStamp(r.GetString(7), r.GetInt64(17), ParseIso(r.GetString(16)));
                list.Add(new DispatchedAction
                {
                    ActionId = r.GetString(0),
                    Kind = Enum.Parse<ActionKind>(r.GetString(1)),
                    IncidentId = r.IsDBNull(2) ? null : r.GetString(2),
                    EpochId = r.IsDBNull(3) ? null : r.GetString(3),
                    PolicyRevision = r.GetInt32(4),
                    Created = createdStamp,
                    ExpiresUtc = ParseIso(r.GetString(8)),
                    Trigger = r.GetString(9),
                    Reason = r.GetString(10),
                    PriorPathToken = r.IsDBNull(11) ? null : r.GetString(11),
                    TargetPathToken = r.IsDBNull(12) ? null : r.GetString(12),
                    Consent = Enum.Parse<ConsentType>(r.GetString(13)),
                    IsCompensation = r.GetInt32(14) != 0,
                    Outcome = Enum.Parse<ActionOutcomeKind>(r.GetString(15)),
                    OutcomeStamp = outcomeStamp,
                    OutcomeDetail = r.IsDBNull(18) ? null : r.GetString(18),
                });
            }
            return list;
        }
    }

    public IReadOnlyList<StoredCoverageSample> GetCoverageSamples(DateTimeOffset fromUtc, DateTimeOffset toUtc)
    {
        lock (_gate)
        {
            var list = new List<StoredCoverageSample>();
            using var cmd = _writer!.CreateCommand();
            cmd.CommandText = "SELECT id,at_utc,boot_id,path_token,epoch_id,outcome,state FROM coverage_samples WHERE at_utc >= $f AND at_utc <= $t ORDER BY at_utc, id";
            cmd.Parameters.AddWithValue("$f", Iso(fromUtc));
            cmd.Parameters.AddWithValue("$t", Iso(toUtc));
            using var r = cmd.ExecuteReader();
            while (r.Read())
                list.Add(new StoredCoverageSample(r.GetInt64(0), ParseIso(r.GetString(1)), r.GetString(2), r.GetString(3), r.GetString(4), Enum.Parse<CoverageSampleOutcome>(r.GetString(5)), r.GetString(6)));
            return list;
        }
    }

    public IReadOnlyList<StoredGap> GetGaps()
    {
        lock (_gate)
        {
            var list = new List<StoredGap>();
            using var cmd = _writer!.CreateCommand();
            cmd.CommandText = "SELECT id,reason,start_utc,end_utc,detail FROM gaps ORDER BY start_utc";
            using var r = cmd.ExecuteReader();
            while (r.Read())
                list.Add(new StoredGap(r.GetInt64(0), Enum.Parse<GapReason>(r.GetString(1)), ParseIso(r.GetString(2)), r.IsDBNull(3) ? null : ParseIso(r.GetString(3)), r.GetString(4)));
            return list;
        }
    }

    public IReadOnlyList<EpochInfo> GetEpochs()
    {
        lock (_gate)
        {
            var list = new List<EpochInfo>();
            using var cmd = _writer!.CreateCommand();
            cmd.CommandText = "SELECT epoch_id,path_token,started_utc,started_mono_ms,reasons,association_fp,config_fp FROM epochs ORDER BY started_mono_ms, epoch_id";
            using var r = cmd.ExecuteReader();
            while (r.Read())
                list.Add(new EpochInfo
                {
                    EpochId = r.GetString(0),
                    PathToken = r.GetString(1),
                    StartedAt = new SampleTime(r.GetInt64(3), ParseIso(r.GetString(2))),
                    GenerationReasons = r.GetString(4).Split(';', StringSplitOptions.RemoveEmptyEntries),
                    AssociationFingerprint = r.GetString(5),
                    ConfigFingerprint = r.GetString(6),
                });
            return list;
        }
    }

    public long CountBinRows(string table)
    {
        if (table is not ("minute_bins" or "hourly_bins" or "daily_bins")) throw new ArgumentException("Unknown bins table.", nameof(table));
        lock (_gate)
        {
            using var cmd = _writer!.CreateCommand();
            cmd.CommandText = $"SELECT COUNT(*) FROM {table}";
            return Convert.ToInt64(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
        }
    }

    public long TotalBinSamples(string table)
    {
        if (table is not ("minute_bins" or "hourly_bins" or "daily_bins")) throw new ArgumentException("Unknown bins table.", nameof(table));
        lock (_gate)
        {
            using var cmd = _writer!.CreateCommand();
            cmd.CommandText = $"SELECT COALESCE(SUM(samples),0) FROM {table}";
            return Convert.ToInt64(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
        }
    }

    public void Checkpoint()
    {
        lock (_gate) ExecuteRaw("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    private void ExecuteRaw(string sql)
    {
        using var cmd = _writer!.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            try { ExecuteRaw("PRAGMA wal_checkpoint(PASSIVE);"); } catch { /* best effort */ }
            _writer?.Dispose();
            _writer = null;
        }
    }
}

public static class JsonDefaults
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true,
    };
}
