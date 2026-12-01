using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;
using RecoverKit.Core.History;
using RecoverKit.Core.Native;
using Xunit;

namespace RecoverKit.Tests;

public sealed class StepExhaustionTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("rk-exhaustion").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    private static readonly HashTarget Target = new() { FormatId = "PDF", FormatName = "PDF 1.7", Protection = "AES-256", Modes = [10700], HashLines = "$pdf$exhaustion" };

    private static SessionState State(params int[] origins) => new()
    {
        Key = SessionState.KeyFor(Target),
        Steps = origins.Select(_ => new AttackSpec()).ToList(),
        StepOrigins = origins.ToList(),
        UserSteps = origins.Distinct().Select(_ => new AttackSpec()).ToList(),
    };

    [Fact]
    public void SinglePartStepIsConfirmedAtOnce()
    {
        var state = State(0, 1);
        Assert.True(state.ConfirmPart(0, out int user));
        Assert.Equal(0, user);
        Assert.True(state.ConfirmPart(1, out user));
        Assert.Equal(1, user);
    }

    [Fact]
    public void SplitStepNeedsAllParts()
    {
        var state = State(0, 0, 0, 1);
        Assert.False(state.ConfirmPart(0, out _));
        Assert.False(state.ConfirmPart(1, out _));
        Assert.True(state.ConfirmPart(2, out int user));
        Assert.Equal(0, user);
    }

    [Fact]
    public void ConfirmingAPartTwiceDoesNotConfirmTheStepAgain()
    {
        var state = State(0);
        Assert.True(state.ConfirmPart(0, out _));
        Assert.False(state.ConfirmPart(0, out _));
    }

    [Fact]
    public void ConfirmedPartsSurviveSaveAndLoad()
    {
        var settings = new Settings { SessionsDir = _dir };
        var state = State(0, 0);
        Assert.False(state.ConfirmPart(0, out _));
        state.Save(settings);
        var loaded = SessionState.Load(settings, Target)!;
        Assert.Equal([0], loaded.ConfirmedParts);
        Assert.True(loaded.ConfirmPart(1, out int user));
        Assert.Equal(0, user);
    }

    [Fact]
    public void OldSessionWithoutOriginsNeverConfirms()
    {
        var state = new SessionState { Key = "k", Steps = [new AttackSpec()] };
        Assert.False(state.ConfirmPart(0, out _));
        var mismatched = State(0, 1);
        mismatched.StepOrigins = [0];
        Assert.False(mismatched.ConfirmPart(0, out _));
        var noUserSteps = State(0);
        noUserSteps.UserSteps = [];
        Assert.False(noUserSteps.ConfirmPart(0, out _));
    }

    // ---- planner keeps origins parallel to the prepared steps

    private HashcatTool FakeTool()
    {
        // This file cannot execute. Any accidental hashcat invocation makes the test fail.
        string exe = Path.Combine(_dir, OperatingSystem.IsWindows() ? "hashcat.exe" : "hashcat");
        File.WriteAllText(exe, "not an executable");
        return HashcatTool.Locate(exe, _dir, _dir)!;
    }

    [Fact]
    public async Task PlannerKeepsOriginsForUnsplitSteps()
    {
        string dict = Path.Combine(_dir, "words.txt");
        File.WriteAllText(dict, "a\n");
        var settings = new Settings { SessionsDir = _dir, OptimizedKernels = false };
        var state = new SessionState
        {
            Key = SessionState.KeyFor(Target), Modes = [10700], DictionaryPlanPending = true,
            Steps = [new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "a?d" },
                new AttackSpec { Kind = AttackKind.Dictionary, Dictionaries = [dict, null, null, null] },
                new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "b?d" }],
            StepOrigins = [0, 1, 2],
        };
        await DictionaryKernelPlanner.PrepareSessionAsync(state, Target, FakeTool(), settings, null, new(), null, default);
        Assert.Equal(state.Steps.Count, state.StepOrigins.Count);
        Assert.Equal([0, 1, 2], state.StepOrigins);
    }

    [Fact]
    public void SplitStepKeepsItsOriginAndIsConfirmedOnlyAfterAllParts()
    {
        // PrepareSessionAsync splits a dictionary step only with a real hashcat (mode info, kernel rates), so the
        // origin tracking it uses is driven here the way its loop drives it: after each input step, with the step count.
        string dict = Path.Combine(_dir, "words.txt");
        File.WriteAllText(dict, "a\n");
        var maskA = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "a?d" };
        var dictionary = new AttackSpec { Kind = AttackKind.Dictionary, Dictionaries = [dict, null, null, null] };
        var maskB = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "b?d" };
        var pass1 = dictionary.Clone();
        pass1.DictionaryKernel = new DictionaryKernelPass { Pass = 1 };
        var pass2 = dictionary.Clone();
        pass2.DictionaryKernel = new DictionaryKernelPass { Pass = 2 };
        var rescued = dictionary.Clone();
        rescued.DictionaryKernel = new DictionaryKernelPass { RuleExpanded = true };

        var steps = new List<AttackSpec>();
        var tracker = new StepOriginTracker([0, 1, 2], 3);
        steps.Add(maskA);
        tracker.After(0, steps.Count);
        steps.AddRange([pass1, pass2, rescued]);
        tracker.After(1, steps.Count);
        steps.Add(maskB);
        tracker.After(2, steps.Count);

        var state = new SessionState
        {
            Key = SessionState.KeyFor(Target), Steps = steps, StepOrigins = tracker.Result,
            UserSteps = [maskA, dictionary, maskB],
        };
        Assert.Equal([0, 1, 1, 1, 2], state.StepOrigins);

        Assert.False(state.ConfirmPart(2, out _));   // Pass 2 alone
        Assert.True(state.ConfirmPart(0, out int user));
        Assert.Equal(0, user);
        Assert.False(state.ConfirmPart(1, out _));   // Pass 1: the rescued extra is still open
        Assert.True(state.ConfirmPart(4, out user));
        Assert.Equal(2, user);
        Assert.True(state.ConfirmPart(3, out user)); // the last part of the dictionary step
        Assert.Equal(1, user);
    }

    [Fact]
    public void OriginTrackerDropsOriginsThatDoNotMatchTheSteps()
    {
        var tracker = new StepOriginTracker([0], 2);
        tracker.After(0, 3);
        tracker.After(1, 4);
        Assert.Empty(tracker.Result);
    }

    [Fact]
    public async Task PlannerDropsOriginsThatDoNotMatchTheSteps()
    {
        var settings = new Settings { SessionsDir = _dir, OptimizedKernels = false };
        var state = new SessionState
        {
            Key = SessionState.KeyFor(Target), Modes = [10700], DictionaryPlanPending = true,
            Steps = [new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "a?d" }],
        };
        await DictionaryKernelPlanner.PrepareSessionAsync(state, Target, FakeTool(), settings, null, new(), null, default);
        Assert.Empty(state.StepOrigins);
    }

    // ---- hashcat/native path (a large ZIP entry that only the built-in CPU engine checks)

    private (RecoverySession Session, HashTarget Target, string Archive, Settings Settings, List<(int Index, AttackSpec Spec)> Exhausted) ZipSession(bool native = true)
    {
        var data = new byte[330_000];
        new Random(74).NextBytes(data);
        string archive = Path.Combine(_dir, "sample.zip");
        File.WriteAllBytes(archive, ZipCryptoSample.Archive([new("large.bin", data, false)], "ab1"u8, new Random(8)));
        var detection = new Detection { FilePath = archive };
        using (var stream = File.OpenRead(archive)) ZipExtractor.Extract(stream, detection);
        var settings = new Settings { SessionsDir = _dir, DontUsePasswordCache = true, UseNativeCpuEngine = native, MaxCpuThreads = 1 };
        var session = new RecoverySession(FakeTool(), settings)
        {
            Devices = [new BackendDevice { Id = 1, Type = "GPU", Vendor = "Apple", Backend = "Metal" }],
        };
        var exhausted = new List<(int, AttackSpec)>();
        session.StepExhausted += (i, spec) => exhausted.Add((i, spec));
        return (session, detection.Target!, archive, settings, exhausted);
    }

    private async Task<(SessionResult Result, List<(int Index, AttackSpec Spec)> Exhausted)> RunZip(AttackSpec[] steps, bool native = true,
        CancellationToken ct = default, Action<RecoverySession>? configure = null)
    {
        var (session, target, archive, _, exhausted) = ZipSession(native);
        configure?.Invoke(session);
        var result = await session.RunAsync(target, archive, steps, null, ct);
        return (result, exhausted);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DictionaryChangedBetweenStopAndResumeIsNotConfirmed(bool change)
    {
        string dict = Path.Combine(_dir, "words.txt");
        File.WriteAllText(dict, "wrong\nanother\n");
        var spec = new AttackSpec { Kind = AttackKind.Dictionary, Dictionaries = [dict, null, null, null] };
        var (session, target, archive, settings, exhausted) = ZipSession();
        using var stop = new CancellationTokenSource();
        session.StepStarted += (_, _, _, _) => stop.Cancel();
        Assert.Equal(SessionOutcome.Stopped, (await session.RunAsync(target, archive, [spec], null, stop.Token)).Outcome);
        var saved = SessionState.Load(settings, target)!;
        Assert.NotNull(Assert.Single(saved.UserStepStamps));
        if (change) File.AppendAllText(dict, "added\n");
        var resumed = new RecoverySession(FakeTool(), settings) { Devices = session.Devices };
        var events = new List<int>();
        resumed.StepExhausted += (i, _) => events.Add(i);
        Assert.Equal(SessionOutcome.NotFound, (await resumed.RunAsync(target, archive, [spec], saved, default)).Outcome);
        Assert.Empty(exhausted);
        Assert.Equal(change ? [] : [0], events);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ResumePastTheFirstModeKeepsAnEarlierMiss(bool missed)
    {
        var (session, target, archive, settings, exhausted) = ZipSession();
        var spec = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "zz?d" };
        var state = new SessionState
        {
            FilePath = archive, Key = SessionState.KeyFor(target), Modes = [target.Modes[0], target.Modes[0]],
            Steps = [spec], UserSteps = [spec.Clone()], StepOrigins = [0],
            UserStepStamps = [StepFingerprint.Stamp(spec, session.PlannerContext)],
            StepIndex = 0, ModeIndex = 1, StepMissed = missed,
        };
        var result = await session.RunAsync(target, archive, [spec], state, default);
        Assert.Equal(SessionOutcome.NotFound, result.Outcome);
        Assert.Equal(missed ? [] : [0], exhausted.Select(e => e.Index));
    }

    [Fact]
    public void StepMissedSurvivesSaveAndLoad()
    {
        var settings = new Settings { SessionsDir = _dir };
        var state = State(0);
        state.StepMissed = true;
        state.Save(settings);
        Assert.True(SessionState.Load(settings, Target)!.StepMissed);
    }

    [Fact]
    public void StampCoversFilesAndIsNullForAnUnreadableRulesFile()
    {
        var spec = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "zz?d" };
        Assert.Equal(string.Join('\n', ["", "", "", ""]), StepFingerprint.Stamp(spec, new()));
        Assert.Null(StepFingerprint.Stamp(new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.CustomFile,
            RulesFile = Path.Combine(_dir, "missing.rule"), Dictionaries = ["a", null, null, null] }, new()));
    }

    [Fact]
    public async Task EngineEndOnTheMainPathIsConfirmed()
    {
        var first = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "zz?d" };
        var second = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "yy?d" };
        var (result, exhausted) = await RunZip([first, second]);
        Assert.Equal(SessionOutcome.NotFound, result.Outcome);
        Assert.Equal([0, 1], exhausted.Select(e => e.Index));
        Assert.Equal("zz?d", exhausted[0].Spec.HashcatMask);
        Assert.Equal("yy?d", exhausted[1].Spec.HashcatMask);
    }

    [Fact]
    public async Task FoundStepIsNotConfirmed()
    {
        var (result, exhausted) = await RunZip([new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "zz?d" },
            new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "ab?d" }]);
        Assert.Equal(SessionOutcome.Found, result.Outcome);
        Assert.Equal([0], exhausted.Select(e => e.Index));
    }

    [Fact]
    public async Task StoppedStepIsNotConfirmed()
    {
        using var stop = new CancellationTokenSource();
        var (result, exhausted) = await RunZip([new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?a?a?a?a?a?a" }], ct: stop.Token,
            configure: session => session.Status += _ => stop.Cancel());
        Assert.Equal(SessionOutcome.Stopped, result.Outcome);
        Assert.Empty(exhausted);
    }

    [Fact]
    public async Task CpuOnlySkipIsNotConfirmed()
    {
        var (result, exhausted) = await RunZip([new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "zz?d" }], native: false);
        Assert.Equal(SessionOutcome.Error, result.Outcome);
        Assert.Empty(exhausted);
    }

    [Fact]
    public async Task PlanErrorSkipIsNotConfirmed()
    {
        var missing = new AttackSpec { Kind = AttackKind.Dictionary, Dictionaries = [Path.Combine(_dir, "missing.txt"), null, null, null] };
        var (result, exhausted) = await RunZip([missing, new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "zz?d" }]);
        Assert.Equal(SessionOutcome.NotFound, result.Outcome);
        Assert.Equal([1], exhausted.Select(e => e.Index));
    }

    // ---- 7-Zip CPU path

    private async Task<(SessionResult Result, List<int> Exhausted)> RunSevenZip(AttackSpec[] steps, CancellationToken ct = default)
    {
        var cpu = SevenZipCpuTests.CpuTarget("7zz-LZMA2-off");
        HashTarget target;
        try
        {
            SevenZipExtractor.TestDataLimit = 1;
            target = FormatDetector.Detect(SevenZipCpuTests.Fixture("7zz-LZMA2-off")).Target!;
        }
        finally { SevenZipExtractor.TestDataLimit = 0; }
        var settings = new Settings { SessionsDir = _dir, DontUsePasswordCache = true, MaxCpuThreads = 1 };
        var session = new RecoverySession(FakeTool(), settings);
        var exhausted = new List<int>();
        session.StepExhausted += (i, _) => exhausted.Add(i);
        return (await session.RunAsync(target, cpu.Paths[0], steps, null, ct), exhausted);
    }

    [Fact]
    public async Task SevenZipEngineEndIsConfirmedAndAFindIsNot()
    {
        var (result, exhausted) = await RunSevenZip([new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "zz?d" },
            new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "kit?d" }]);
        Assert.Equal(SessionOutcome.Found, result.Outcome);
        Assert.Equal([0], exhausted);
    }

    [Fact]
    public async Task SevenZipStoppedStepIsNotConfirmed()
    {
        using var stop = new CancellationTokenSource();
        stop.Cancel();
        var (result, exhausted) = await RunSevenZip([new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "zz?d" }], stop.Token);
        Assert.Equal(SessionOutcome.Stopped, result.Outcome);
        Assert.Empty(exhausted);
    }

    // ---- RAR 3 CPU path

    [Fact]
    public async Task Rar3EngineEndIsConfirmedAndSkippedStepsAreNot()
    {
        using var sample = new Rar3FileCpuTests.Sample("ab");
        var session = new RecoverySession(null, sample.Settings);
        var exhausted = new List<int>();
        session.StepExhausted += (i, _) => exhausted.Add(i);
        var unsupported = new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.Simple, Dictionaries = [Path.Combine(_dir, "w.txt"), null, null, null] };
        var result = await session.RunAsync(sample.Target, sample.Path,
            [unsupported, new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "x?d" }], null, CancellationToken.None);
        Assert.Equal(SessionOutcome.NotFound, result.Outcome);
        Assert.Equal([1], exhausted);
    }

    [Fact]
    public async Task Rar3PossiblePasswordsBlockConfirmation()
    {
        if (!RkNative.Available) return;
        using var sample = new Rar3FileCpuTests.CompressedSample(unconfirmed: true);
        await File.WriteAllLinesAsync(sample.Dictionary, ["kit3"]);
        var session = new RecoverySession(null, sample.Settings);
        var exhausted = new List<int>();
        session.StepExhausted += (i, _) => exhausted.Add(i);
        var result = await session.RunAsync(sample.Target, sample.Path, [sample.Attack], null, CancellationToken.None);
        Assert.Equal(SessionOutcome.Error, result.Outcome);
        Assert.NotEmpty(result.PossiblePasswords);
        Assert.Empty(exhausted);
    }
}
