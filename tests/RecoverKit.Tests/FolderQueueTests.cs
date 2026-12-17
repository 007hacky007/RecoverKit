using Xunit;
using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Folder;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.Tests;

public sealed class FolderQueueTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rk-folder-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private static HashTarget Target(string id = "ZIPC") => new()
    {
        FormatId = id, FormatName = "Format " + id, Protection = "test", Modes = [13600], HashLines = "hash-" + id,
    };

    private string Touch(string relative)
    {
        var path = Path.Combine(_dir, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, "x");
        return path;
    }

    private static Detection Fake(string path) => Path.GetFileName(path) switch
    {
        "a.zip" => new Detection { FilePath = path, TypeName = "ZIP", Target = Target() },
        "b.txt" => Detection.Fail(path, "Text", "Not a protected file."),
        "d.dat" => Detection.Fail(path, "Unknown", "Cannot open file: in use"),
        "e.bad" => throw new InvalidDataException("damaged header"),
        _ => throw new IOException("locked by another process"),
    };

    private static FolderQueue Queue(params FolderItemState[] states) => new()
    {
        Folder = "x",
        Items = states.Select((s, i) => new FolderItem { Path = $"f{i}.zip", State = s }).ToList(),
    };

    [Fact]
    public void ResetChangedTargetsReopensOnlyUnfoundFilesWhoseTargetChanged()
    {
        var targets = new Dictionary<string, HashTarget?>
        {
            ["a"] = Target("A"), ["b"] = Target("B"), ["c"] = null, ["e"] = Target("E"), ["f"] = Target("F"), ["g"] = Target("G"),
        };
        HashTarget? Detect(string path) => path == "d" ? throw new IOException("unreadable") : targets[path];
        var q = new FolderQueue
        {
            Folder = _dir,
            Items =
            [
                new() { Path = "a", State = FolderItemState.NotFound, FileKey = "old-a", Format = "old", Message = "Not found" },
                new() { Path = "b", State = FolderItemState.AlreadyTried, FileKey = SessionState.KeyFor(Target("B")) },
                new() { Path = "c", State = FolderItemState.NotFound, FileKey = "old-c" },        // no target any more
                new() { Path = "d", State = FolderItemState.NotFound, FileKey = "old-d" },        // cannot be read
                new() { Path = "e", State = FolderItemState.Found, FileKey = "old-e" },
                new() { Path = "f", State = FolderItemState.Skipped, FileKey = "old-f" },
                new() { Path = "g", State = FolderItemState.AlreadyTried, FileKey = "old-g" },
                new() { Path = "h", State = FolderItemState.NotFound },                          // no key on record
            ],
            Position = 8,
        };

        var reset = q.ResetChangedTargets(Detect);

        Assert.Equal(["a", "g"], reset.Select(i => i.Path));
        Assert.Equal(FolderItemState.Pending, q.Items[0].State);
        Assert.Null(q.Items[0].Message);
        Assert.Equal(SessionState.KeyFor(Target("A")), q.Items[0].FileKey);
        Assert.Equal("Format A", q.Items[0].Format);
        Assert.Equal(
            [FolderItemState.AlreadyTried, FolderItemState.NotFound, FolderItemState.NotFound, FolderItemState.Found,
             FolderItemState.Skipped, FolderItemState.Pending, FolderItemState.NotFound],
            q.Items.Skip(1).Select(i => i.State));
        // The run goes back to the first reset file, which lies before the saved position.
        Assert.Equal(0, q.Position);
        Assert.Same(q.Items[0], q.Next());

        // Nothing changed: no reset and the position stays.
        q.Position = 3;
        Assert.Empty(q.ResetChangedTargets(Detect));
        Assert.Equal(3, q.Position);
    }

    [Fact]
    public void ScanIsRecursiveAndClassifies()
    {
        var a = Touch("a.zip");
        var b = Touch(Path.Combine("sub", "b.txt"));
        var c = Touch("c.bin");
        var d = Touch("d.dat");
        var q = FolderQueue.Scan(_dir, Fake, CancellationToken.None);
        Assert.Equal([a, c, d, b], q.Items.Select(i => i.Path));
        Assert.Equal([FolderItemState.Pending, FolderItemState.Unreadable, FolderItemState.Unreadable, FolderItemState.NotProtected],
            q.Items.Select(i => i.State));
        Assert.Equal(SessionState.KeyFor(Target()), q.Items[0].FileKey);
        Assert.Equal("Format ZIPC", q.Items[0].Format);
        Assert.Equal("locked by another process", q.Items[1].Message);
        Assert.Equal("Not a protected file.", q.Items[3].Message);
        Assert.Same(q.Items[0], q.Next());
    }

    [Fact]
    public void ScanReportsProgress()
    {
        Touch("a.zip");
        Touch(Path.Combine("sub", "b.txt"));
        var seen = new List<(int, int)>();
        FolderQueue.Scan(_dir, Fake, CancellationToken.None, new SyncProgress(seen.Add));
        Assert.Equal([(0, 2), (1, 2), (2, 2)], seen);
    }

    private sealed class SyncProgress(Action<(int, int)> report) : IProgress<(int Done, int Total)>
    {
        public void Report((int Done, int Total) value) => report(value);
    }

    [Fact]
    public void ScanGoesOnAfterAnyDetectionFailure()
    {
        var a = Touch("a.zip");
        var e = Touch("e.bad");
        var b = Touch(Path.Combine("sub", "b.txt"));
        var q = FolderQueue.Scan(_dir, Fake, CancellationToken.None);
        Assert.Equal([a, e, b], q.Items.Select(i => i.Path));
        Assert.Equal([FolderItemState.Pending, FolderItemState.Unreadable, FolderItemState.NotProtected], q.Items.Select(i => i.State));
        Assert.Equal("damaged header", q.Items[1].Message);
    }

    [Fact]
    public void ScanIncludesHiddenFiles()
    {
        var a = Touch(".a.zip");
        if (OperatingSystem.IsWindows()) File.SetAttributes(a, FileAttributes.Hidden);
        var q = FolderQueue.Scan(_dir, p => new Detection { FilePath = p, Target = Target() }, CancellationToken.None);
        Assert.Equal([a], q.Items.Select(i => i.Path));
    }

    [Fact]
    public void ScanKeepsLinkedFilesAndDoesNotFollowLinkedFolders()
    {
        var a = Touch(Path.Combine("sub", "a.zip"));
        var link = Path.Combine(_dir, "link.zip");
        var loop = Path.Combine(_dir, "sub", "loop");
        try
        {
            File.CreateSymbolicLink(link, a);
            Directory.CreateSymbolicLink(loop, _dir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // creating links is not permitted here (Windows without developer mode)
        }
        var q = FolderQueue.Scan(_dir, p => new Detection { FilePath = p, Target = Target() }, CancellationToken.None);
        Assert.Equal([link, a], q.Items.Select(i => i.Path));
    }

    [Fact]
    public void ScanOfMissingFolderThrows()
        => Assert.Throws<DirectoryNotFoundException>(() => FolderQueue.Scan(Path.Combine(_dir, "missing"), Fake, CancellationToken.None));

    [Fact]
    public void ScanStopsWhenCancelled()
    {
        Touch("a.zip");
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => FolderQueue.Scan(_dir, Fake, cts.Token));
    }

    [Fact]
    public void CompleteMapsOutcomes()
    {
        var q = Queue(Enumerable.Repeat(FolderItemState.Pending, 6).ToArray());
        q.Complete(q.Items[0], new SessionResult { Outcome = SessionOutcome.Found, Passwords = ["secret"] });
        q.Complete(q.Items[1], new SessionResult { Outcome = SessionOutcome.FoundInCache, Passwords = ["secret"] });
        q.Complete(q.Items[2], new SessionResult { Outcome = SessionOutcome.KeyRecovered, DecryptedCopy = "copy.zip" });
        q.Complete(q.Items[3], new SessionResult { Outcome = SessionOutcome.NotFound });
        q.Complete(q.Items[4], new SessionResult { Outcome = SessionOutcome.Error, Error = "x" });
        Assert.Equal(5, q.Position);
        q.Complete(q.Items[5], new SessionResult { Outcome = SessionOutcome.Stopped });
        Assert.Equal([FolderItemState.Found, FolderItemState.Found, FolderItemState.Unlocked, FolderItemState.NotFound,
            FolderItemState.Error, FolderItemState.Pending], q.Items.Select(i => i.State));
        Assert.Equal("x", q.Items[4].Message);
        Assert.Equal("copy.zip", q.Items[2].Message);
        Assert.DoesNotContain(q.Items, i => i.Message == "secret");
        Assert.Equal(5, q.Position);
        Assert.Same(q.Items[5], q.Next());
        Assert.Equal((2, 1, 1, 1, 0, 1, 0), q.Counts());
    }

    [Fact]
    public void EnvironmentErrorLeavesItemPending()
    {
        var q = Queue(FolderItemState.Pending, FolderItemState.Pending);
        q.Complete(q.Items[0], new SessionResult { Outcome = SessionOutcome.Error, Error = SmartAppControl.BlockedMessage });
        Assert.Equal(FolderItemState.Pending, q.Items[0].State);
        Assert.Equal(0, q.Position);
        Assert.Same(q.Items[0], q.Next());
    }

    [Fact]
    public void EnvironmentErrorsAreRecognized()
    {
        Assert.True(FolderQueue.IsEnvironmentError(HashcatRunner.NoCpuDeviceMessage + "\nhashcat: No devices found/left."));
        Assert.True(FolderQueue.IsEnvironmentError("clGetPlatformIDs(): CL_PLATFORM_NOT_FOUND_KHR\n\nATTENTION! No OpenCL, HIP or CUDA compatible platform found."));
        Assert.True(FolderQueue.IsEnvironmentError("ATTENTION! no opencl, hip or cuda compatible platform found."));
        Assert.True(FolderQueue.IsEnvironmentError(SmartAppControl.BlockedMessage));
        Assert.True(FolderQueue.IsEnvironmentError(
            $"hashcat did not start within {HashcatTool.VersionTimeout.TotalSeconds:F0} s. Antivirus software may be scanning or blocking it: " +
            @"allow the folder C:\hashcat in your antivirus (and restore hashcat from its quarantine if it is there), then click Check again."));
        Assert.True(FolderQueue.IsEnvironmentError(HashcatTool.StartTimeoutMessage(@"C:\hashcat", HashcatTool.VersionTimeout)));
        var policy = SmartAppControl.Explain(new System.ComponentModel.Win32Exception(SmartAppControl.PolicyViolation), SmartAppControlState.Off, @"C:\hashcat");
        Assert.NotNull(policy);
        Assert.True(FolderQueue.IsEnvironmentError(policy));
        Assert.True(FolderQueue.IsEnvironmentError(HashcatTool.DevicesTimeoutMessage(HashcatTool.DevicesTimeout)));
        Assert.False(FolderQueue.IsEnvironmentError("Cannot read file"));
        Assert.False(FolderQueue.IsEnvironmentError("The helper did not start."));
        Assert.False(FolderQueue.IsEnvironmentError("Step 2: the program did not start within the time."));
        Assert.False(FolderQueue.IsEnvironmentError(null));
        Assert.False(FolderQueue.IsEnvironmentError(""));
    }

    [Fact]
    public void Hashcat8AndMacDeviceErrorsAreEnvironmentErrors()
    {
        Assert.True(FolderQueue.IsEnvironmentError("ATTENTION! No OpenCL, Metal, HIP or CUDA compatible platform found."));
        Assert.True(HashcatRunner.IsNoPlatformError("ATTENTION! No OpenCL, Metal, HIP or CUDA compatible platform found."));
        Assert.True(HashcatRunner.IsNoPlatformError("No OpenCL, HIP or CUDA compatible platform found"));
        Assert.False(HashcatRunner.IsNoPlatformError("No OpenCL devices left"));
        Assert.False(HashcatRunner.IsNoPlatformError(null));
        Assert.True(FolderQueue.IsEnvironmentError(HashcatRunner.NoCpuDeviceMacMessage + "\nhashcat could not complete the attack (exit code 255)."));
        Assert.True(HashcatRunner.IsNoCpuDeviceError(HashcatRunner.NoCpuDeviceMacMessage));
        Assert.False(HashcatRunner.IsNoCpuDeviceError("hashcat could not complete the attack (exit code 255)."));
    }

    [Fact]
    public void SameErrorTwiceInARowIsRepeated()
    {
        const string error = "hashcat could not compile the attack kernel. Check the compute driver and compiler installation.";
        Assert.True(FolderQueue.IsRepeatedError(error, error));
        Assert.True(FolderQueue.IsRepeatedError(error + "\n", "  " + error));
        Assert.False(FolderQueue.IsRepeatedError(null, error));
        Assert.False(FolderQueue.IsRepeatedError(error, null));
        Assert.False(FolderQueue.IsRepeatedError("", ""));
        Assert.False(FolderQueue.IsRepeatedError(error, error.ToUpperInvariant()));
        Assert.False(FolderQueue.IsRepeatedError("Cannot read file a.zip", "Cannot read file b.zip"));
    }

    [Fact]
    public void MissingFileIsFileErrorNotEnvironmentError()
    {
        Assert.False(FolderQueue.IsEnvironmentError("Could not find file 'C:\\x.zip'."));
        var q = Queue(FolderItemState.Pending, FolderItemState.Pending);
        q.Complete(q.Items[0], new SessionResult { Outcome = SessionOutcome.Error, Error = "Could not find file 'C:\\x.zip'." });
        Assert.Equal(FolderItemState.Error, q.Items[0].State);
        Assert.Same(q.Items[1], q.Next());
    }

    [Fact]
    public void ContinueSkipsFinishedItems()
    {
        var q = Queue(FolderItemState.Found, FolderItemState.NotFound, FolderItemState.Pending);
        q.Position = 2;
        var path = Path.Combine(_dir, "state", "folder-queue.json");
        q.Save(path);
        var loaded = FolderQueue.Load(path)!;
        Assert.Equal(2, loaded.Position);
        Assert.Equal("f2.zip", loaded.Next()!.Path);
        Assert.Equal((1, 1, 0, 0, 0, 1, 0), loaded.Counts());
    }

    [Fact]
    public void LoadReturnsNullForMissingOrDamagedFile()
    {
        var path = Path.Combine(_dir, "folder-queue.json");
        Assert.Null(FolderQueue.Load(path));
        File.WriteAllText(path, "{ not json");
        Assert.Null(FolderQueue.Load(path));
        File.WriteAllText(path, "{ \"Folder\": \"x\", \"Items\": null, \"Position\": 0 }");
        Assert.Null(FolderQueue.Load(path));
        File.WriteAllText(path, "{ \"Folder\": \"x\", \"Items\": [null], \"Position\": 0 }");
        Assert.Null(FolderQueue.Load(path));
        File.WriteAllText(path, "null");
        Assert.Null(FolderQueue.Load(path));
    }

    [Fact]
    public void RoundTripsCustomSteps()
    {
        var q = Queue(FolderItemState.Pending);
        q.Choice = FolderPlan.Custom;
        q.CustomSteps =
        [
            new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.Simple, Dictionaries = ["words.txt", null, null, null] },
            new AttackSpec { Kind = AttackKind.BruteForce, Caps = true, MinLength = 2, MaxLength = 5, MaskSymbol = '#', Mask = "ab##" },
        ];
        var path = Path.Combine(_dir, "folder-queue.json");
        q.Save(path);
        var loaded = FolderQueue.Load(path)!;
        Assert.Equal(FolderPlan.Custom, loaded.Choice);
        Assert.Equal(q.CustomSteps.Select(s => s.Describe()), loaded.CustomSteps!.Select(s => s.Describe()));
        Assert.Equal('#', loaded.CustomSteps[1].MaskSymbol);
        Assert.Equal("words.txt", loaded.CustomSteps[0].Dictionaries[0]);
    }
    [Theory]
    [InlineData(SessionOutcome.Error)]
    [InlineData(SessionOutcome.Stopped)]
    [InlineData(SessionOutcome.NotFound)]
    public void FoundPasswordWinsOverTheOutcome(SessionOutcome outcome)
    {
        var q = Queue(FolderItemState.Pending, FolderItemState.Pending);
        q.Complete(q.Items[0], new SessionResult { Outcome = outcome, Error = outcome == SessionOutcome.Error ? "late failure" : null, Passwords = ["secret"] });
        Assert.Equal(FolderItemState.Found, q.Items[0].State);
        Assert.Null(q.Items[0].Message);
        Assert.Equal(1, q.Position);
        Assert.Same(q.Items[1], q.Next());
    }

    [Fact]
    public void FoundPasswordWinsOverAnEnvironmentError()
    {
        var q = Queue(FolderItemState.Pending, FolderItemState.Pending);
        var r = new SessionResult { Outcome = SessionOutcome.Error, Error = SmartAppControl.BlockedMessage, Passwords = ["secret"] };
        Assert.Equal(FolderPause.Environment, q.Record(q.Items[0], r, null));
        Assert.Equal(FolderItemState.Found, q.Items[0].State);
        Assert.Same(q.Items[1], q.Next());
        var repeated = new SessionResult { Outcome = SessionOutcome.Error, Error = "same", Passwords = ["secret"] };
        Assert.Equal(FolderPause.None, q.Record(q.Items[1], repeated, "same"));
        Assert.Equal(FolderItemState.Found, q.Items[1].State);
    }

    [Fact]
    public void RecordPausesOnEnvironmentAndRepeatedErrors()
    {
        var q = Queue(FolderItemState.Pending, FolderItemState.Pending, FolderItemState.Pending);
        q.Position = 0;
        Assert.Equal(FolderPause.Environment, q.Record(q.Items[0], new SessionResult { Outcome = SessionOutcome.Error, Error = SmartAppControl.BlockedMessage }, null));
        Assert.Equal(FolderPause.Environment, q.Record(q.Items[0], new SessionResult { Outcome = SessionOutcome.NotFound }, null, startFailed: true));
        Assert.Equal(FolderItemState.Pending, q.Items[0].State);
        Assert.Equal(FolderPause.None, q.Record(q.Items[0], new SessionResult { Outcome = SessionOutcome.Error, Error = "broken" }, null));
        Assert.Equal(FolderItemState.Error, q.Items[0].State);
        Assert.Null(q.PausedError);
        Assert.Equal(FolderPause.RepeatedError, q.Record(q.Items[1], new SessionResult { Outcome = SessionOutcome.Error, Error = "broken" }, "broken"));
        Assert.Equal(FolderItemState.Pending, q.Items[1].State);
        Assert.Equal(1, q.Position);
        Assert.Equal("broken", q.PausedError);
    }

    [Fact]
    public void ContinuingAfterARepeatedErrorPauseDoesNotPauseAgainForIt()
    {
        var q = Queue(FolderItemState.Error, FolderItemState.Pending, FolderItemState.Pending, FolderItemState.Pending);
        q.Position = 1;
        Assert.Equal(FolderPause.RepeatedError, q.Record(q.Items[1], new SessionResult { Outcome = SessionOutcome.Error, Error = "broken" }, "broken"));
        var path = Path.Combine(_dir, "folder-queue.json");
        q.Save(path);
        var loaded = FolderQueue.Load(path)!;
        Assert.Equal("broken", loaded.PausedError);
        // Continue: the run starts without a previous error; the paused file and the next with the same error fail on their own.
        var paused = loaded.Next()!;
        Assert.Equal("f1.zip", paused.Path);
        Assert.Equal(FolderPause.None, loaded.Record(paused, new SessionResult { Outcome = SessionOutcome.Error, Error = "broken" }, null));
        Assert.Equal(FolderItemState.Error, paused.State);
        var next = loaded.Next()!;
        Assert.Equal(FolderPause.None, loaded.Record(next, new SessionResult { Outcome = SessionOutcome.Error, Error = "broken\n" }, "broken"));
        Assert.Equal(FolderItemState.Error, next.State);
        // A different error repeated still pauses.
        var last = loaded.Next()!;
        Assert.Equal(FolderPause.RepeatedError, loaded.Record(last, new SessionResult { Outcome = SessionOutcome.Error, Error = "other" }, "other"));
        Assert.Equal("other", loaded.PausedError);
        Assert.Equal(FolderItemState.Pending, last.State);
    }
    [Fact]
    public void AlreadyTriedCountsAsNotFoundAndIsNotPending()
    {
        var q = Queue(FolderItemState.AlreadyTried, FolderItemState.Pending);
        var counts = q.Counts();
        Assert.Equal(1, counts.NotFound);
        Assert.Equal(1, counts.Left);
        Assert.Equal(0, counts.Skipped);
        Assert.Equal("f1.zip", q.Next()!.Path);
    }

    [Fact]
    public void RepeatFailedRoundTrips()
    {
        var q = Queue(FolderItemState.Pending, FolderItemState.AlreadyTried);
        Assert.False(q.RepeatFailed);
        q.RepeatFailed = true;
        var path = Path.Combine(_dir, "folder-queue.json");
        q.Save(path);
        var loaded = FolderQueue.Load(path)!;
        Assert.True(loaded.RepeatFailed);
        Assert.Equal(FolderItemState.AlreadyTried, loaded.Items[1].State);
    }

    [Fact]
    public void SkipMarksItemAndNextMovesOn()
    {
        var q = Queue(FolderItemState.Pending, FolderItemState.Pending);
        var first = q.Next()!;
        q.Skip(first, "Skipped by user");
        Assert.Equal(FolderItemState.Skipped, first.State);
        Assert.Equal("Skipped by user", first.Message);
        Assert.Equal("f1.zip", q.Next()!.Path);
        q.Position = 0;
        Assert.Equal("f1.zip", q.Next()!.Path);
    }

    [Fact]
    public void SkipDoesNotOverwriteFound()
    {
        var q = Queue(FolderItemState.Pending, FolderItemState.Pending);
        q.Complete(q.Items[0], new SessionResult { Outcome = SessionOutcome.Stopped, Passwords = ["secret"] });
        q.Skip(q.Items[0], "Time limit 1 min reached");
        Assert.Equal(FolderItemState.Found, q.Items[0].State);
        Assert.Null(q.Items[0].Message);
    }

    [Fact]
    public void ElapsedAndTimeLimitRoundTrip()
    {
        var q = Queue(FolderItemState.Pending, FolderItemState.Skipped);
        Assert.Null(q.TimeLimit);
        q.TimeLimit = TimeSpan.FromMinutes(150);
        q.Items[0].Elapsed = TimeSpan.FromSeconds(4321);
        q.Items[1].Message = "Time limit 2 h 30 min reached";
        var path = Path.Combine(_dir, "folder-queue.json");
        q.Save(path);
        var loaded = FolderQueue.Load(path)!;
        Assert.Equal(TimeSpan.FromMinutes(150), loaded.TimeLimit);
        Assert.Equal(TimeSpan.FromSeconds(4321), loaded.Items[0].Elapsed);
        Assert.Equal(FolderItemState.Skipped, loaded.Items[1].State);
        Assert.Equal("Time limit 2 h 30 min reached", loaded.Items[1].Message);
    }

    [Fact]
    public void LimitTextFormats()
    {
        Assert.Equal("2 h 30 min", FolderQueue.LimitText(TimeSpan.FromMinutes(150)));
        Assert.Equal("45 min", FolderQueue.LimitText(TimeSpan.FromMinutes(45)));
        Assert.Equal("3 h", FolderQueue.LimitText(TimeSpan.FromMinutes(180)));
    }

    [Fact]
    public void SkippedIsCountedSeparately()
    {
        var q = Queue(FolderItemState.Skipped, FolderItemState.NotProtected, FolderItemState.Pending);
        var counts = q.Counts();
        Assert.Equal(1, counts.UserSkipped);
        Assert.Equal(1, counts.Skipped);
        Assert.Equal(1, counts.Left);
        Assert.Equal(0, counts.NotFound);
    }
}
