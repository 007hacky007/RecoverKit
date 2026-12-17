using System.Numerics;
using Microsoft.Data.Sqlite;
using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;
using RecoverKit.Core.History;
using Xunit;

namespace RecoverKit.Tests;

public sealed class HistoryRecorderTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rk-recorder-" + Guid.NewGuid().ToString("N"))).FullName;
    private readonly FakeEvents _events = new();
    private DateTime _now = new(2026, 11, 30, 8, 0, 0, DateTimeKind.Utc);

    private string FilePath => Path.Combine(_dir, "invoice.pdf");
    private string DbPath => Path.Combine(_dir, "history.db");
    private HistoryStore Store => new(DbPath);

    private static readonly HashTarget Target = new() { FormatId = "PDF", FormatName = "PDF 1.7", Protection = "AES-256", Modes = [10700], HashLines = "$pdf$test" };

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private sealed class FakeEvents : IRunEvents
    {
        public event Action<int, int, string, BigInteger>? StepStarted;
        public event Action<int, string, string>? StepSkipped;
        public event Action<HashcatStatus>? Status;
        public event Action<int, AttackSpec>? StepExhausted;
        public void Start(int i, string d, long keyspace) => StepStarted?.Invoke(i, 3, d, keyspace);
        public void Skip(int i, string d, string reason) => StepSkipped?.Invoke(i, d, reason);
        public void Progress(long done, long resumedFrom = 0) => Status?.Invoke(new HashcatStatus { ProgressDone = done, ResumedFrom = resumedFrom });
        public void Exhaust(int i, AttackSpec spec) => StepExhausted?.Invoke(i, spec);
        public bool HasListeners => StepStarted is not null || StepSkipped is not null || Status is not null || StepExhausted is not null;
    }

    private HistoryRecorder Attach(Settings? s = null, HistoryStore? store = null) =>
        HistoryRecorder.Attach(_events, s ?? new Settings(), store ?? Store, Target, FilePath, false, null, Context, () => _now)!;

    private static readonly PlannerContext Context = new();

    private HistoryRun OnlyRun() => Assert.Single(Store.Runs());

    [Fact]
    public void AttachRecordsTheRunAtOnce()
    {
        Attach();
        var run = OnlyRun();
        Assert.Equal("invoice.pdf", run.FileName);
        Assert.Equal(FilePath, run.FilePath);
        Assert.Equal(SessionState.KeyFor(Target), run.FileKey);
        Assert.Equal("PDF 1.7", run.Format);
        Assert.Equal(_now, run.StartedUtc);
        Assert.Null(run.Outcome);
    }

    [Fact]
    public void NextStepClosesPreviousAsExhausted()
    {
        Attach();
        _events.Start(0, "Dictionary a.txt", 100);
        _now = _now.AddSeconds(5);
        _events.Progress(100);
        _events.Start(1, "Brute force 1-4", 1000);
        var steps = OnlyRun().Steps;
        Assert.Equal(2, steps.Count);
        Assert.Equal(StepResult.Exhausted, steps[0].Result);
        Assert.Equal(100, steps[0].Tested);
        Assert.Equal(100, steps[0].Keyspace);
        Assert.Equal(TimeSpan.FromSeconds(5), steps[0].Duration);
        Assert.Equal(StepResult.Running, steps[1].Result);
        Assert.Equal("Brute force 1-4", steps[1].Description);
        Assert.Equal(1, steps[1].Index);
    }

    [Fact]
    public void SkippedStepIsRecordedWithReason()
    {
        Attach();
        _events.Start(0, "Dictionary a.txt", 100);
        _events.Skip(1, "Precomputed PMK table", "the PMK table was made for another network.");
        var steps = OnlyRun().Steps;
        Assert.Equal(StepResult.Exhausted, steps[0].Result);
        Assert.Equal(StepResult.Skipped, steps[1].Result);
        Assert.Equal("Precomputed PMK table", steps[1].Description);
        Assert.Equal("the PMK table was made for another network.", steps[1].Reason);
    }

    [Fact]
    public void FoundClosesRunningStepAsFoundAndStoresPassword()
    {
        var recorder = Attach();
        _events.Start(0, "Dictionary a.txt", 100);
        _now = _now.AddSeconds(2);
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.Found, Passwords = ["Kaja1987"] });
        var run = OnlyRun();
        Assert.Equal(SessionOutcome.Found, run.Outcome);
        Assert.Equal("Kaja1987", run.Password);
        Assert.Equal(_now, run.EndedUtc);
        Assert.Equal(StepResult.Found, Assert.Single(run.Steps).Result);
        Assert.False(_events.HasListeners);
    }

    [Fact]
    public void KeyRecoveredStoresTheKey()
    {
        var recorder = Attach();
        _events.Start(0, "Key search", 100);
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.KeyRecovered, Key = "0123456789" });
        var run = OnlyRun();
        Assert.Equal("0123456789", run.Key);
        Assert.Equal(StepResult.Found, Assert.Single(run.Steps).Result);
    }

    [Fact]
    public void StoppedClosesRunningStepAsStopped()
    {
        var recorder = Attach();
        _events.Start(0, "Dictionary a.txt", 100);
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.Stopped });
        var run = OnlyRun();
        Assert.Equal(SessionOutcome.Stopped, run.Outcome);
        Assert.Null(run.Password);
        Assert.Equal(StepResult.Stopped, Assert.Single(run.Steps).Result);
    }

    [Fact]
    public void ErrorAndNotFoundCloseTheStep()
    {
        var recorder = Attach();
        _events.Start(0, "Dictionary a.txt", 100);
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.Error, Error = "hashcat crashed" });
        var run = OnlyRun();
        Assert.Equal("hashcat crashed", run.Error);
        Assert.Equal(StepResult.Error, Assert.Single(run.Steps).Result);

        Store.DeleteAll();
        recorder = Attach();
        _events.Start(0, "Dictionary a.txt", 100);
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.NotFound });
        Assert.Equal(StepResult.Exhausted, Assert.Single(OnlyRun().Steps).Result);
    }

    [Fact]
    public void FoundInCacheRecordsNoSteps()
    {
        var recorder = Attach();
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.FoundInCache, Passwords = ["cached"] });
        var run = OnlyRun();
        Assert.Equal(SessionOutcome.FoundInCache, run.Outcome);
        Assert.Equal("cached", run.Password);
        Assert.Empty(run.Steps);
    }

    [Fact]
    public void AverageSpeedIsTestedOverElapsed()
    {
        var recorder = Attach();
        _events.Start(0, "Brute force", 10_000);
        _now = _now.AddSeconds(10);
        _events.Progress(1000, 0);
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.NotFound });
        var step = Assert.Single(OnlyRun().Steps);
        Assert.Equal(1000, step.Tested);
        Assert.Equal(100, step.AverageSpeed, 6);
    }

    [Fact]
    public void ResumedProgressIsNotCountedAsTested()
    {
        var recorder = Attach();
        _events.Start(0, "Brute force", 10_000);
        _now = _now.AddSeconds(10);
        _events.Progress(5000, 4000);
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.Stopped });
        var step = Assert.Single(OnlyRun().Steps);
        Assert.Equal(1000, step.Tested);
        Assert.Equal(100, step.AverageSpeed, 6);
    }

    [Fact]
    public void StatusAloneDoesNotWriteUntilTheNextBoundary()
    {
        Attach();
        _events.Start(0, "Brute force", 10_000);
        _events.Progress(1000);
        Assert.Equal(0, Assert.Single(OnlyRun().Steps).Tested);
    }

    [Fact]
    public void DisabledHistoryRecordsNothing()
    {
        var s = new Settings { KeepHistory = false };
        Assert.Null(HistoryRecorder.Attach(new RecoverySession(null, s), s, Store, Target, "a.pdf", false, null));
        Assert.Null(HistoryRecorder.Attach(_events, s, Store, Target, "a.pdf", false, null, Context, () => _now));
        Assert.False(File.Exists(DbPath));
        Assert.False(_events.HasListeners);
    }

    [Fact]
    public void RecorderSwallowsStoreErrors()
    {
        string blocker = Path.Combine(_dir, "not-a-folder");
        File.WriteAllText(blocker, "");
        var store = new HistoryStore(Path.Combine(blocker, "sub", "history.db"));
        var recorder = HistoryRecorder.Attach(_events, new Settings(), store, Target, "a.pdf", false, null, Context, () => _now);
        Assert.NotNull(recorder);
        _events.Start(0, "Dictionary a.txt", 100);
        _events.Progress(50);
        _events.Skip(1, "Mask", "reason");
        recorder!.Finish(new SessionResult { Outcome = SessionOutcome.Found, Passwords = ["x"] });
    }

    [Fact]
    public void RecorderSwallowsUnexpectedStoreErrors()
    {
        var store = new HistoryStore(Path.Combine(_dir, "bad\0name", "history.db"));
        Assert.ThrowsAny<ArgumentException>(() => store.Runs());
        var recorder = HistoryRecorder.Attach(_events, new Settings(), store, Target, FilePath, false, null, Context, () => _now);
        Assert.NotNull(recorder);
        _events.Start(0, "Dictionary a.txt", 100);
        _events.Progress(50);
        _events.Skip(1, "Mask", "reason");
        _events.Start(2, "Brute force", 100);
        recorder!.Finish(new SessionResult { Outcome = SessionOutcome.NotFound });
    }

    [Fact]
    public void RecoverySessionIsARunEventSource()
    {
        var s = new Settings();
        var session = new RecoverySession(null, s);
        var recorder = HistoryRecorder.Attach(session, s, Store, Target, "a.pdf", true, null);
        Assert.NotNull(recorder);
        recorder!.Finish(new SessionResult { Outcome = SessionOutcome.NotFound });
        Assert.True(OnlyRun().FolderMode);
    }

    [Fact]
    public void RecordersOfOneBatchRunEachKeepTheirOwnFileKeyPathAndExhaustedSteps()
    {
        var a = new HashTarget { FormatId = "RAR3", FormatName = "RAR 3.x archive", Protection = "x", Modes = [23800], HashLines = "$RAR3$*1*aa*1*" };
        var b = new HashTarget { FormatId = "RAR3", FormatName = "RAR 3.x archive", Protection = "x", Modes = [23800], HashLines = "$RAR3$*1*bb*2*" };
        string pathA = Path.Combine(_dir, "a.rar"), pathB = Path.Combine(_dir, "b.rar");
        var store = Store;
        var recorderA = HistoryRecorder.Attach(_events, new Settings(), store, a, pathA, true, null, Context, () => _now)!;
        var recorderB = HistoryRecorder.Attach(_events, new Settings(), store, b, pathB, true, null, Context, () => _now)!;
        var mask = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d?d?d" };
        _events.Start(0, mask.Describe(), 1000);
        _events.Exhaust(0, mask);
        recorderA.Finish(new SessionResult { Outcome = SessionOutcome.Found, Passwords = ["pw"] });
        recorderB.Finish(new SessionResult { Outcome = SessionOutcome.NotFound });

        var runs = store.Runs();
        Assert.Equal(2, runs.Count);
        var runA = Assert.Single(store.Runs(fileKey: SessionState.KeyFor(a)));
        var runB = Assert.Single(store.Runs(fileKey: SessionState.KeyFor(b)));
        Assert.Equal(pathA, runA.FilePath);
        Assert.Equal(SessionOutcome.Found, runA.Outcome);
        Assert.Equal("pw", runA.Password);
        Assert.Equal(pathB, runB.FilePath);
        Assert.Equal(SessionOutcome.NotFound, runB.Outcome);
        // The exhausted step is on record for each file, so the repeat check works per file.
        Assert.Single(store.Exhausted(SessionState.KeyFor(a)));
        Assert.Single(store.Exhausted(SessionState.KeyFor(b)));
        var plan = RepeatCheck.Apply([mask], SessionState.KeyFor(b), store, Context, repeatFailed: false);
        Assert.True(plan.AllSkipped);
    }

    [Fact]
    public void DiscardRemovesTheRunWithItsStepsAndExhaustedRowsAndStopsListening()
    {
        var store = Store;
        var kept = HistoryRecorder.Attach(_events, new Settings(), store, Target, FilePath, true, null, Context, () => _now)!;
        var other = new HashTarget { FormatId = "RAR3", FormatName = "RAR 3.x archive", Protection = "x", Modes = [23800], HashLines = "$RAR3$*1*bb*2*" };
        var discarded = HistoryRecorder.Attach(_events, new Settings(), store, other, Path.Combine(_dir, "b.rar"), true, null, Context, () => _now)!;
        var mask = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d?d?d" };
        _events.Start(0, mask.Describe(), 1000);
        _events.Exhaust(0, mask);
        Assert.Equal(2, store.Runs().Count);

        discarded.Discard();
        Assert.Empty(store.Runs(fileKey: SessionState.KeyFor(other)));
        Assert.Empty(store.Exhausted(SessionState.KeyFor(other)));
        // Events after the discard and a later Finish write nothing for it.
        _events.Start(1, mask.Describe(), 1000);
        _events.Exhaust(1, mask);
        discarded.Finish(new SessionResult { Outcome = SessionOutcome.Error, Error = "x" });
        Assert.Empty(store.Runs(fileKey: SessionState.KeyFor(other)));

        // The other file's run is untouched; Discard after Finish keeps it.
        kept.Finish(new SessionResult { Outcome = SessionOutcome.NotFound });
        kept.Discard();
        var run = Assert.Single(store.Runs());
        Assert.Equal(SessionState.KeyFor(Target), run.FileKey);
        Assert.Equal(SessionOutcome.NotFound, run.Outcome);
        Assert.NotEmpty(store.Exhausted(SessionState.KeyFor(Target)));
    }

    [Fact]
    public void StepExhaustedWritesFingerprintRow()
    {
        Attach();
        var mask = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d?d?d?d" };
        _events.Start(0, mask.Describe(), 10_000);
        _events.Exhaust(0, mask);
        var store = Store;
        var row = Assert.Single(store.Exhausted(SessionState.KeyFor(Target)));
        Assert.Equal(StepFingerprint.Of(mask, Context, store.FileHash), row.Fingerprint);
        Assert.NotEqual("", row.Fingerprint);
        Assert.Equal(mask.Describe(), row.Description);
        Assert.Equal(_now, row.AtUtc);
        Assert.Equal(OnlyRun().Id, row.RunId);
    }

    [Fact]
    public void IneligibleOrUnreadableStepIsNotWritten()
    {
        Attach();
        _events.Exhaust(0, new AttackSpec { Kind = AttackKind.KeySearch });
        _events.Exhaust(1, new AttackSpec { Kind = AttackKind.Dictionary, Dictionaries = [Path.Combine(_dir, "missing.txt"), null, null, null] });
        Assert.Empty(Store.Exhausted(SessionState.KeyFor(Target)));
    }

    [Fact]
    public void StoppedStepWritesNothing()
    {
        var recorder = Attach();
        _events.Start(0, "Brute force", 100);
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.Stopped });
        Assert.Empty(Store.Exhausted(SessionState.KeyFor(Target)));
    }

    [Fact]
    public void StepExhaustedAfterFinishWritesNothing()
    {
        var recorder = Attach();
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.NotFound });
        _events.Exhaust(0, new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d" });
        Assert.Empty(Store.Exhausted(SessionState.KeyFor(Target)));
    }
    [Fact]
    public void RepeatCheckSkipsAreRecordedAsSkippedSteps()
    {
        var recorder = Attach();
        var mask = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d?d" };
        var earlier = new ExhaustedStep("fp", mask.Describe(), new DateTime(2026, 11, 28, 10, 0, 0, DateTimeKind.Utc), 7);
        recorder.RecordSkipped(mask, earlier);
        _events.Start(0, "Brute force 1-4", 1000);
        _events.Progress(1000);
        recorder.Finish(new SessionResult { Outcome = SessionOutcome.NotFound });
        var steps = OnlyRun().Steps;
        Assert.Equal(2, steps.Count);
        Assert.Equal(StepResult.Skipped, steps[0].Result);
        Assert.Equal(mask.Describe(), steps[0].Description);
        Assert.Equal(HistoryText.SkippedReason(earlier), steps[0].Reason);
        Assert.StartsWith("already ran to the end on this file on ", steps[0].Reason);
        Assert.Equal(0, steps[0].Tested);
        Assert.Equal(StepResult.Exhausted, steps[1].Result);
        Assert.Equal("Brute force 1-4", steps[1].Description);
    }

    [Fact]
    public void NoExhaustedRowWithoutARunRow()
    {
        // BeginRun fails (the folder cannot be created); even when the database works again later, no row may
        // point at a run that was never recorded.
        string blocker = Path.Combine(_dir, "blocked");
        File.WriteAllText(blocker, "");
        string db = Path.Combine(blocker, "history.db");
        var store = new HistoryStore(db);
        Attach(store: store);
        File.Delete(blocker);
        Directory.CreateDirectory(blocker);
        var mask = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d" };
        _events.Start(0, mask.Describe(), 10);
        _events.Exhaust(0, mask);
        Assert.Empty(new HistoryStore(db).Exhausted(SessionState.KeyFor(Target)));
    }
}
