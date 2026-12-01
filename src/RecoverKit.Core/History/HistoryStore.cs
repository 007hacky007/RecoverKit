using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.Core.History;

public enum StepResult { Running, Found, Exhausted, Stopped, Error, Skipped }

/// <summary>One attack step of a run: what it tried, how many candidates and how it ended.</summary>
public sealed record HistoryStep(int Index, string Description, StepResult Result, string? Reason, long Tested, double Keyspace,
    double AverageSpeed, TimeSpan Duration);

/// <summary>One recovery attempt on a file, with the settings used and its steps in order.</summary>
public sealed record HistoryRun(long Id, string FileKey, string FileName, string FilePath, string Format, DateTime StartedUtc,
    DateTime? EndedUtc, SessionOutcome? Outcome, string? Error, bool FolderMode, string? Password, string? Key, string SettingsJson,
    IReadOnlyList<HistoryStep> Steps)
{
    /// <summary>Wall-clock time of the run; for an unfinished run, the time its steps took.</summary>
    public TimeSpan Duration => EndedUtc is { } end ? end - StartedUtc : TimeSpan.FromTicks(Steps.Sum(s => s.Duration.Ticks));

    /// <summary>Candidates tested per second over all steps.</summary>
    public double AverageSpeed
    {
        get
        {
            double seconds = Steps.Sum(s => s.Duration.TotalSeconds);
            return seconds > 0 ? Steps.Sum(s => (double)s.Tested) / seconds : 0;
        }
    }
}

/// <summary>
/// The attack history database (SQLite). Every call opens its own connection and closes it again,
/// so no lock is held between calls and the app and the CLI can both write.
/// </summary>
public sealed class HistoryStore(string path)
{
    private const int SchemaVersion = 2;
    private bool _ready;

    public string Path { get; } = path;

    private SqliteConnection Open()
    {
        if (System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(Path)) is { Length: > 0 } dir) Directory.CreateDirectory(dir);
        CreateUserOnly();
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = Path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
            DefaultTimeout = 5,   // seconds: a busy database must not hold up a step change
        }.ToString());
        try
        {
            connection.Open();
            if (!_ready)
            {
                EnsureSchema(connection);
                _ready = true;
            }
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    /// <summary>On Unix the database holds found passwords, so it is created readable by the user only.</summary>
    private void CreateUserOnly()
    {
        if (OperatingSystem.IsWindows() || File.Exists(Path)) return;
        try
        {
            using var _ = new FileStream(Path, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
            });
        }
        catch (IOException) when (File.Exists(Path)) { }   // created by another process meanwhile
    }

    private static void EnsureSchema(SqliteConnection c)
    {
        long version = (long)Scalar(c, "PRAGMA user_version")!;
        if (version >= SchemaVersion) return;
        using var tx = c.BeginTransaction();
        if (version < 1) Execute(c, """
            CREATE TABLE IF NOT EXISTS run (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_key TEXT NOT NULL,
                file_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                format TEXT NOT NULL,
                started_utc TEXT NOT NULL,
                ended_utc TEXT,
                outcome TEXT,
                error TEXT,
                folder_mode INTEGER NOT NULL DEFAULT 0,
                password TEXT,
                key TEXT,
                settings_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS run_file_key ON run(file_key);
            CREATE INDEX IF NOT EXISTS run_started ON run(started_utc);
            CREATE TABLE IF NOT EXISTS step (
                run_id INTEGER NOT NULL,
                position INTEGER NOT NULL,
                step_index INTEGER NOT NULL,
                description TEXT NOT NULL,
                result TEXT NOT NULL,
                reason TEXT,
                tested INTEGER NOT NULL,
                keyspace REAL NOT NULL,
                average_speed REAL NOT NULL,
                duration_ms REAL NOT NULL,
                PRIMARY KEY (run_id, position)
            );
            """, tx);
        Execute(c, """
            CREATE TABLE IF NOT EXISTS file_hash (
                path TEXT PRIMARY KEY,
                size INTEGER,
                mtime_utc TEXT,
                sha256 TEXT
            );
            CREATE TABLE IF NOT EXISTS exhausted (
                file_key TEXT,
                fingerprint TEXT,
                description TEXT,
                at_utc TEXT,
                run_id INTEGER
            );
            CREATE INDEX IF NOT EXISTS exhausted_key ON exhausted(file_key, fingerprint);
            """, tx);
        Execute(c, $"PRAGMA user_version = {SchemaVersion}", tx);
        tx.Commit();
    }

    public long BeginRun(HistoryRun run)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO run (file_key, file_name, file_path, format, started_utc, ended_utc, outcome, error, folder_mode, password, key, settings_json)
            VALUES ($fileKey, $fileName, $filePath, $format, $started, $ended, $outcome, $error, $folder, $password, $key, $settings);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$fileKey", run.FileKey);
        cmd.Parameters.AddWithValue("$fileName", run.FileName);
        cmd.Parameters.AddWithValue("$filePath", run.FilePath);
        cmd.Parameters.AddWithValue("$format", run.Format);
        cmd.Parameters.AddWithValue("$started", Time(run.StartedUtc));
        cmd.Parameters.AddWithValue("$ended", run.EndedUtc is { } e ? Time(e) : DBNull.Value);
        cmd.Parameters.AddWithValue("$outcome", run.Outcome?.ToString() ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$error", run.Error ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$folder", run.FolderMode ? 1 : 0);
        cmd.Parameters.AddWithValue("$password", run.Password ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$key", run.Key ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$settings", run.SettingsJson);
        long id = (long)cmd.ExecuteScalar()!;
        if (run.Steps.Count > 0) WriteSteps(c, id, run.Steps);
        return id;
    }

    /// <summary>Replaces all steps of the run.</summary>
    public void SaveSteps(long runId, IReadOnlyList<HistoryStep> steps)
    {
        using var c = Open();
        WriteSteps(c, runId, steps);
    }

    private static void WriteSteps(SqliteConnection c, long runId, IReadOnlyList<HistoryStep> steps)
    {
        using var tx = c.BeginTransaction();
        using (var delete = c.CreateCommand())
        {
            delete.Transaction = tx;
            delete.CommandText = "DELETE FROM step WHERE run_id = $run";
            delete.Parameters.AddWithValue("$run", runId);
            delete.ExecuteNonQuery();
        }
        using var insert = c.CreateCommand();
        insert.Transaction = tx;
        insert.CommandText = """
            INSERT INTO step (run_id, position, step_index, description, result, reason, tested, keyspace, average_speed, duration_ms)
            VALUES ($run, $position, $index, $description, $result, $reason, $tested, $keyspace, $speed, $duration)
            """;
        var run = insert.Parameters.Add("$run", SqliteType.Integer);
        var position = insert.Parameters.Add("$position", SqliteType.Integer);
        var index = insert.Parameters.Add("$index", SqliteType.Integer);
        var description = insert.Parameters.Add("$description", SqliteType.Text);
        var result = insert.Parameters.Add("$result", SqliteType.Text);
        var reason = insert.Parameters.Add("$reason", SqliteType.Text);
        var tested = insert.Parameters.Add("$tested", SqliteType.Integer);
        var keyspace = insert.Parameters.Add("$keyspace", SqliteType.Real);
        var speed = insert.Parameters.Add("$speed", SqliteType.Real);
        var duration = insert.Parameters.Add("$duration", SqliteType.Real);
        for (int i = 0; i < steps.Count; i++)
        {
            var s = steps[i];
            run.Value = runId;
            position.Value = i;
            index.Value = s.Index;
            description.Value = s.Description;
            result.Value = s.Result.ToString();
            reason.Value = s.Reason ?? (object)DBNull.Value;
            tested.Value = s.Tested;
            keyspace.Value = Finite(s.Keyspace);
            speed.Value = Finite(s.AverageSpeed);
            duration.Value = s.Duration.TotalMilliseconds;
            insert.ExecuteNonQuery();
        }
        tx.Commit();
    }

    public void EndRun(long runId, SessionOutcome outcome, string? error, string? password, string? key, DateTime endedUtc)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE run SET ended_utc = $ended, outcome = $outcome, error = $error, password = $password, key = $key WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", runId);
        cmd.Parameters.AddWithValue("$ended", Time(endedUtc));
        cmd.Parameters.AddWithValue("$outcome", outcome.ToString());
        cmd.Parameters.AddWithValue("$error", error ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$password", password ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$key", key ?? (object)DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    /// <summary>Runs, newest first; <paramref name="search"/> matches the file name or path, <paramref name="fileKey"/> the file identity.</summary>
    public IReadOnlyList<HistoryRun> Runs(string? search = null, string? fileKey = null)
    {
        using var c = Open();
        var where = new List<string>();
        void Bind(SqliteCommand cmd)
        {
            if (!string.IsNullOrEmpty(search)) cmd.Parameters.AddWithValue("$search", "%" + EscapeLike(search) + "%");
            if (fileKey is not null) cmd.Parameters.AddWithValue("$fileKey", fileKey);
        }
        if (!string.IsNullOrEmpty(search)) where.Add("(file_name LIKE $search ESCAPE '!' OR file_path LIKE $search ESCAPE '!')");
        if (fileKey is not null) where.Add("file_key = $fileKey");
        string filter = where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "";

        var steps = new Dictionary<long, List<HistoryStep>>();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT run_id, step_index, description, result, reason, tested, keyspace, average_speed, duration_ms FROM step " +
                              $"WHERE run_id IN (SELECT id FROM run{filter}) ORDER BY run_id, position";
            Bind(cmd);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                long runId = r.GetInt64(0);
                if (!steps.TryGetValue(runId, out var list)) steps[runId] = list = [];
                list.Add(new HistoryStep(r.GetInt32(1), r.GetString(2),
                    Enum.TryParse<StepResult>(r.GetString(3), out var result) ? result : StepResult.Error,
                    r.IsDBNull(4) ? null : r.GetString(4), r.GetInt64(5), r.GetDouble(6), r.GetDouble(7),
                    TimeSpan.FromMilliseconds(r.GetDouble(8))));
            }
        }

        var runs = new List<HistoryRun>();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT id, file_key, file_name, file_path, format, started_utc, ended_utc, outcome, error, folder_mode, password, key, settings_json " +
                              $"FROM run{filter} ORDER BY started_utc DESC, id DESC";
            Bind(cmd);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                long id = r.GetInt64(0);
                runs.Add(new HistoryRun(id, r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), ParseTime(r.GetString(5)),
                    r.IsDBNull(6) ? null : ParseTime(r.GetString(6)),
                    !r.IsDBNull(7) && Enum.TryParse<SessionOutcome>(r.GetString(7), out var outcome) ? outcome : null,
                    r.IsDBNull(8) ? null : r.GetString(8), r.GetInt64(9) != 0,
                    r.IsDBNull(10) ? null : r.GetString(10), r.IsDBNull(11) ? null : r.GetString(11), r.GetString(12),
                    steps.TryGetValue(id, out var list) ? list : []));
            }
        }
        return runs;
    }

    /// <summary>Records that a step with this fingerprint ran to the end on the file without finding the password.</summary>
    public void MarkExhausted(long runId, string fileKey, string fingerprint, string description, DateTime atUtc)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT INTO exhausted (file_key, fingerprint, description, at_utc, run_id) VALUES ($key, $fp, $desc, $at, $run)";
        cmd.Parameters.AddWithValue("$key", fileKey);
        cmd.Parameters.AddWithValue("$fp", fingerprint);
        cmd.Parameters.AddWithValue("$desc", description);
        cmd.Parameters.AddWithValue("$at", Time(atUtc));
        cmd.Parameters.AddWithValue("$run", runId);
        cmd.ExecuteNonQuery();
    }

    /// <summary>Steps that already ran to the end on the file, newest first.</summary>
    public IReadOnlyList<ExhaustedStep> Exhausted(string fileKey)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT fingerprint, description, at_utc, run_id FROM exhausted WHERE file_key = $key ORDER BY at_utc DESC, rowid DESC";
        cmd.Parameters.AddWithValue("$key", fileKey);
        var list = new List<ExhaustedStep>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new ExhaustedStep(r.GetString(0), r.GetString(1), ParseTime(r.GetString(2)), r.GetInt64(3)));
        return list;
    }

    /// <summary>SHA-256 hex of a file's contents, or null when it cannot be read. Cached by path, reused while size and write time match.</summary>
    public string? FileHash(string path)
    {
        FileInfo info;
        try
        {
            info = new FileInfo(System.IO.Path.GetFullPath(path));
            if (!info.Exists) return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return null; }
        string key = info.FullName;
        long size = info.Length;
        string mtime = Time(info.LastWriteTimeUtc);
        using var c = Open();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT size, mtime_utc, sha256 FROM file_hash WHERE path = $path";
            cmd.Parameters.AddWithValue("$path", key);
            using var r = cmd.ExecuteReader();
            if (r.Read() && r.GetInt64(0) == size && r.GetString(1) == mtime) return r.GetString(2);
        }
        string hash;
        try
        {
            using var stream = new FileStream(key, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "INSERT OR REPLACE INTO file_hash (path, size, mtime_utc, sha256) VALUES ($path, $size, $mtime, $hash)";
            cmd.Parameters.AddWithValue("$path", key);
            cmd.Parameters.AddWithValue("$size", size);
            cmd.Parameters.AddWithValue("$mtime", mtime);
            cmd.Parameters.AddWithValue("$hash", hash);
            cmd.ExecuteNonQuery();
        }
        return hash;
    }

    public void DeleteRun(long id)
    {
        using var c = Open();
        using var tx = c.BeginTransaction();
        foreach (string sql in new[] { "DELETE FROM step WHERE run_id = $id", "DELETE FROM exhausted WHERE run_id = $id", "DELETE FROM run WHERE id = $id" })
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = sql;
            cmd.Parameters.AddWithValue("$id", id);
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    public void DeleteAll()
    {
        using var c = Open();
        using var tx = c.BeginTransaction();
        Execute(c, "DELETE FROM step; DELETE FROM run; DELETE FROM exhausted; DELETE FROM file_hash;", tx);
        tx.Commit();
        Execute(c, "VACUUM");
    }

    /// <summary>The settings that shape an attack, as JSON: device strategy and devices in use, workload, kernels, hybrid, power limit, priority.</summary>
    public static string SettingsSnapshot(Settings s, IReadOnlyList<BackendDevice>? devices)
    {
        var usable = (devices ?? []).Where(d => !d.IsSkippedAlias && !HashcatRunner.IsDisabled(s, d)).ToList();
        bool anyGpu = usable.Any(d => d.IsGpu);
        var inUse = s.Strategy switch
        {
            DeviceStrategy.CpuOnly => usable.Where(d => !d.IsGpu),
            DeviceStrategy.GpuAndCpu => usable,
            _ => anyGpu ? usable.Where(d => d.IsGpu) : usable,
        };
        return JsonSerializer.Serialize(new
        {
            Strategy = s.Strategy.ToString(),
            s.Workload,
            s.OptimizedKernels,
            s.HybridCpuGpu,
            s.GpuPowerLimit,
            Priority = s.Priority.ToString(),
            Devices = inUse.Select(d => d.Name).ToArray(),
        });
    }

    private static string Time(DateTime utc) => utc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    private static DateTime ParseTime(string text) => DateTime.Parse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();

    private static double Finite(double value) => double.IsFinite(value) ? value : 0;

    private static string EscapeLike(string text) => text.Replace("!", "!!").Replace("%", "!%").Replace("_", "!_");

    private static object? Scalar(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return cmd.ExecuteScalar();
    }

    private static void Execute(SqliteConnection c, string sql, SqliteTransaction? tx = null)
    {
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
