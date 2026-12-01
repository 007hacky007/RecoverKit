using Microsoft.Data.Sqlite;
using RecoverKit.Core;
using RecoverKit.Core.History;
using Xunit;

namespace RecoverKit.Tests;

public sealed class HistoryStoreTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rk-history-" + Guid.NewGuid().ToString("N"))).FullName;
    private HistoryStore Store => new(Path.Combine(_dir, "history.db"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static HistoryRun Run(string path, DateTime started, string fileKey = "k1") =>
        new(0, fileKey, Path.GetFileName(path.Replace('\\', '/')), path, "ZIP AES", started, null, null, null, false, null, null, "{}", []);

    [Fact]
    public void FileHashIsCachedUntilFileChanges()
    {
        var store = Store;
        string f = Path.Combine(_dir, "words.txt");
        File.WriteAllText(f, "aaaa");
        var t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(f, t);
        string? h1 = store.FileHash(f);
        Assert.Equal(64, h1!.Length);
        File.WriteAllText(f, "bbbb");
        File.SetLastWriteTimeUtc(f, t);
        Assert.Equal(h1, store.FileHash(f));   // same size and time: cached
        File.SetLastWriteTimeUtc(f, t.AddMinutes(1));
        Assert.NotEqual(h1, store.FileHash(f));
        Assert.Null(store.FileHash(Path.Combine(_dir, "missing.txt")));
    }

    [Fact]
    public void ExhaustedRowsRoundTripAndDeleteWithRun()
    {
        var store = Store;
        var at = new DateTime(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc);
        long r1 = store.BeginRun(Run("a.zip", at));
        long r2 = store.BeginRun(Run("a.zip", at.AddHours(1)));
        store.MarkExhausted(r1, "k1", "fp1", "Mask ?d", at);
        store.MarkExhausted(r2, "k1", "fp2", "Mask ?l", at.AddHours(1));
        store.MarkExhausted(r2, "other", "fp3", "x", at);
        var list = store.Exhausted("k1");
        Assert.Equal(["fp2", "fp1"], list.Select(e => e.Fingerprint));
        Assert.Equal(new ExhaustedStep("fp1", "Mask ?d", at, r1), list[1]);
        store.DeleteRun(r2);
        Assert.Equal(["fp1"], store.Exhausted("k1").Select(e => e.Fingerprint));
        Assert.Empty(store.Exhausted("other"));
        store.DeleteAll();
        Assert.Empty(store.Exhausted("k1"));
    }

    [Fact]
    public void Version1DatabaseMigratesKeepingRuns()
    {
        string db = Path.Combine(_dir, "history.db");
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE run (id INTEGER PRIMARY KEY AUTOINCREMENT, file_key TEXT NOT NULL, file_name TEXT NOT NULL, file_path TEXT NOT NULL,
                    format TEXT NOT NULL, started_utc TEXT NOT NULL, ended_utc TEXT, outcome TEXT, error TEXT, folder_mode INTEGER NOT NULL DEFAULT 0,
                    password TEXT, key TEXT, settings_json TEXT NOT NULL DEFAULT '{}');
                CREATE TABLE step (run_id INTEGER NOT NULL, position INTEGER NOT NULL, step_index INTEGER NOT NULL, description TEXT NOT NULL,
                    result TEXT NOT NULL, reason TEXT, tested INTEGER NOT NULL, keyspace REAL NOT NULL, average_speed REAL NOT NULL,
                    duration_ms REAL NOT NULL, PRIMARY KEY (run_id, position));
                INSERT INTO run (file_key, file_name, file_path, format, started_utc) VALUES ('k1', 'a.zip', 'a.zip', 'ZIP', '2026-11-01T00:00:00.0000000Z');
                PRAGMA user_version = 1;
                """;
            cmd.ExecuteNonQuery();
        }
        var store = new HistoryStore(db);
        Assert.Equal("a.zip", Assert.Single(store.Runs()).FileName);
        Assert.Empty(store.Exhausted("k1"));
        using var check = new SqliteConnection($"Data Source={db};Pooling=False");
        check.Open();
        using var v = check.CreateCommand();
        v.CommandText = "PRAGMA user_version";
        Assert.Equal(2L, (long)v.ExecuteScalar()!);
    }

    [Fact]
    public void RoundTripsARunWithSteps()
    {
        var store = Store;
        var started = new DateTime(2026, 11, 29, 10, 0, 0, DateTimeKind.Utc);
        long id = store.BeginRun(Run(@"D:\Archives\invoice.pdf", started) with { Format = "PDF 1.7", FolderMode = true, SettingsJson = "{\"Workload\":3}" });
        store.SaveSteps(id, [
            new HistoryStep(0, "Passwords found earlier (42)", StepResult.Exhausted, null, 42, 42, 420, TimeSpan.FromSeconds(0.1)),
            new HistoryStep(1, "Dictionary rockyou.txt", StepResult.Found, null, 14_300_000, 14_344_391, 1_200_000, TimeSpan.FromSeconds(12)),
        ]);
        store.EndRun(id, SessionOutcome.Found, null, "Kaja1987", null, started.AddMinutes(2));

        var run = Assert.Single(store.Runs());
        Assert.Equal(id, run.Id);
        Assert.Equal("Kaja1987", run.Password);
        Assert.Equal(SessionOutcome.Found, run.Outcome);
        Assert.Equal("PDF 1.7", run.Format);
        Assert.True(run.FolderMode);
        Assert.Equal("{\"Workload\":3}", run.SettingsJson);
        Assert.Equal(started, run.StartedUtc);
        Assert.Equal(DateTimeKind.Utc, run.StartedUtc.Kind);
        Assert.Equal(TimeSpan.FromMinutes(2), run.Duration);
        Assert.Equal(["Passwords found earlier (42)", "Dictionary rockyou.txt"], run.Steps.Select(s => s.Description));
        Assert.Equal(StepResult.Found, run.Steps[1].Result);
        Assert.Equal(14_300_000, run.Steps[1].Tested);
        Assert.Equal(TimeSpan.FromSeconds(12), run.Steps[1].Duration);
        Assert.Equal((42 + 14_300_000) / 12.1, run.AverageSpeed, 3);
    }

    [Fact]
    public void SaveStepsReplacesTheRunsSteps()
    {
        var store = Store;
        long id = store.BeginRun(Run("a.zip", DateTime.UtcNow));
        store.SaveSteps(id, [new HistoryStep(0, "one", StepResult.Running, null, 1, 10, 1, TimeSpan.FromSeconds(1))]);
        store.SaveSteps(id, [new HistoryStep(0, "one", StepResult.Exhausted, null, 10, 10, 1, TimeSpan.FromSeconds(10)),
                             new HistoryStep(1, "two", StepResult.Skipped, "no reason", 0, 0, 0, TimeSpan.Zero)]);
        var steps = Assert.Single(store.Runs()).Steps;
        Assert.Equal([StepResult.Exhausted, StepResult.Skipped], steps.Select(s => s.Result));
        Assert.Equal("no reason", steps[1].Reason);
    }

    [Fact]
    public void SearchMatchesNameOrPath()
    {
        var store = Store;
        store.BeginRun(Run(@"C:\a\x.zip", DateTime.UtcNow));
        store.BeginRun(Run(@"D:\b\y.pdf", DateTime.UtcNow));
        Assert.Equal(@"D:\b\y.pdf", Assert.Single(store.Runs("y.p")).FilePath);
        Assert.Equal(@"C:\a\x.zip", Assert.Single(store.Runs("C:\\a")).FilePath);
        Assert.Equal(2, store.Runs("").Count);
        Assert.Empty(store.Runs("%"));
    }

    [Fact]
    public void FilterByFileKey()
    {
        var store = Store;
        store.BeginRun(Run("a.zip", DateTime.UtcNow, "aaaa"));
        store.BeginRun(Run("b.zip", DateTime.UtcNow, "bbbb"));
        store.BeginRun(Run("renamed.zip", DateTime.UtcNow, "aaaa"));
        Assert.Equal(["renamed.zip", "a.zip"], store.Runs(fileKey: "aaaa").Select(r => r.FileName));
    }

    [Fact]
    public void NewestFirst()
    {
        var store = Store;
        var t = new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc);
        store.BeginRun(Run("middle.zip", t.AddDays(1)));
        store.BeginRun(Run("newest.zip", t.AddDays(2)));
        store.BeginRun(Run("oldest.zip", t));
        Assert.Equal(["newest.zip", "middle.zip", "oldest.zip"], store.Runs().Select(r => r.FileName));
    }

    [Fact]
    public void DeleteRunAndDeleteAll()
    {
        var store = Store;
        long a = store.BeginRun(Run("a.zip", DateTime.UtcNow));
        long b = store.BeginRun(Run("b.zip", DateTime.UtcNow));
        store.BeginRun(Run("c.zip", DateTime.UtcNow));
        store.SaveSteps(a, [new HistoryStep(0, "one", StepResult.Exhausted, null, 1, 1, 1, TimeSpan.FromSeconds(1))]);
        store.DeleteRun(a);
        Assert.Equal(["b.zip", "c.zip"], store.Runs().Select(r => r.FileName).Order());
        Assert.All(store.Runs(), r => Assert.Empty(r.Steps));
        store.DeleteAll();
        Assert.Empty(store.Runs());
        Assert.True(store.BeginRun(Run("d.zip", DateTime.UtcNow)) > b);
    }

    [Fact]
    public void PasswordWithUnicodeAndEmptyRoundTrips()
    {
        var store = Store;
        long a = store.BeginRun(Run("a.zip", DateTime.UtcNow.AddMinutes(-1)));
        long b = store.BeginRun(Run("b.zip", DateTime.UtcNow));
        store.EndRun(a, SessionOutcome.Found, null, "žluťoučký", null, DateTime.UtcNow);
        store.EndRun(b, SessionOutcome.Found, null, "", null, DateTime.UtcNow);
        var runs = store.Runs();
        Assert.Equal("žluťoučký", runs.Single(r => r.Id == a).Password);
        Assert.Equal("", runs.Single(r => r.Id == b).Password);
    }

    [Fact]
    public void UnfinishedRunHasNoEndOrOutcome()
    {
        var store = Store;
        store.BeginRun(Run("a.zip", DateTime.UtcNow));
        var run = Assert.Single(store.Runs());
        Assert.Null(run.EndedUtc);
        Assert.Null(run.Outcome);
        Assert.Null(run.Password);
    }

    [Fact]
    public void CreatesTheSchemaWithAVersion()
    {
        string path = Path.Combine(_dir, "history.db");
        new HistoryStore(path).Runs();
        using var c = new SqliteConnection($"Data Source={path};Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "PRAGMA user_version";
        Assert.Equal(2L, (long)cmd.ExecuteScalar()!);
    }

    [Fact]
    public void DatabaseIsUserOnlyOnUnix()
    {
        if (OperatingSystem.IsWindows()) return;
        string path = Path.Combine(_dir, "history.db");
        new HistoryStore(path).BeginRun(Run("a.zip", DateTime.UtcNow));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
    }

    [Fact]
    public void SettingsSnapshotNamesTheChoicesAndDevicesInUse()
    {
        var s = new Settings { Strategy = DeviceStrategy.GpuOnly, Workload = 4, OptimizedKernels = false, HybridCpuGpu = true, GpuPowerLimit = true, Priority = ProcessPriority.Normal };
        var devices = new List<RecoverKit.Core.Hashcat.BackendDevice>
        {
            new() { Id = 1, Type = "GPU", Name = "NVIDIA GeForce RTX 4090" },
            new() { Id = 2, Type = "CPU", Name = "Intel Core i9" },
        };
        string json = HistoryStore.SettingsSnapshot(s, devices);
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal("GpuOnly", root.GetProperty("Strategy").GetString());
        Assert.Equal(4, root.GetProperty("Workload").GetInt32());
        Assert.False(root.GetProperty("OptimizedKernels").GetBoolean());
        Assert.True(root.GetProperty("HybridCpuGpu").GetBoolean());
        Assert.True(root.GetProperty("GpuPowerLimit").GetBoolean());
        Assert.Equal("Normal", root.GetProperty("Priority").GetString());
        Assert.Contains("NVIDIA GeForce RTX 4090", root.GetProperty("Devices").EnumerateArray().Select(e => e.GetString()));
        Assert.DoesNotContain("Intel Core i9", root.GetProperty("Devices").EnumerateArray().Select(e => e.GetString()));
        s.Strategy = DeviceStrategy.GpuAndCpu;
        using var both = System.Text.Json.JsonDocument.Parse(HistoryStore.SettingsSnapshot(s, devices));
        Assert.Equal(2, both.RootElement.GetProperty("Devices").GetArrayLength());
        using var none = System.Text.Json.JsonDocument.Parse(HistoryStore.SettingsSnapshot(s, null));
        Assert.Equal(0, none.RootElement.GetProperty("Devices").GetArrayLength());
    }
}
