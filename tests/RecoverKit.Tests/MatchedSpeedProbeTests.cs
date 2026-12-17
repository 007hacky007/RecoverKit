using RecoverKit.Core;
using RecoverKit.Core.Diagnostics;
using RecoverKit.Core.Hashcat;
using RecoverKit.Core.Native;
using Xunit;

namespace RecoverKit.Tests;

[Collection("NativeFeatures")]
public class MatchedSpeedProbeTests
{
    private sealed class TempDir : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("matched-probe-test-").FullName;
        public void Dispose() => Directory.Delete(Path, true);
    }

    [Theory]
    [InlineData(12500, 4)]   // RAR 3's cost grows with the length: measured like the commercial product's figure
    [InlineData(17210, 7)]
    [InlineData(10700, 7)]
    [InlineData(13600, 7)]
    [InlineData(22000, 8)]
    [InlineData(29331, 7)]
    public void CpuAndGpuUseSameSyntheticFixtureAndMaskLength(int mode, int length)
    {
        var request = MatchedSpeedProbe.CreateRequest(mode, new Settings(), [], "probe", TimeSpan.FromSeconds(8), true);
        Assert.Equal(NativeKernels.BenchmarkHashes[mode], MatchedSpeedProbe.HashLine(mode));
        var space = MaskSpace.FromHashcatArgs(request.Attack.Args.Take(5).ToArray());
        Assert.NotNull(space);
        Assert.Equal(length, MatchedSpeedProbe.LengthFor(mode));
        Assert.Equal(length, space.MinLength);
        Assert.Equal(length, space.MaxLength);
        Assert.Equal("?u?d?s", request.Attack.Args[3]);
        Assert.DoesNotContain("-b", request.Attack.Args);
    }

    [Fact]
    public void SettingsCopiesKeepThePathsAndChoicesThatAreNeverSaved()
    {
        using var t = new TempDir();
        var choice = new PerformanceDecision { Domain = "gpu", Mode = 12500, Engine = "gpu" };
        var settings = new Settings
        {
            PotfilePath = System.IO.Path.Combine(t.Path, "own.potfile"),
            KeyCachePath = System.IO.Path.Combine(t.Path, "own-keys.cache"),
            SessionsDir = t.Path,
            PerformanceChoice = choice,
            GpuPerformanceChoice = choice,
        };

        var clone = settings.Clone();
        Assert.NotSame(settings, clone);
        Assert.Equal(settings.PotfilePath, clone.PotfilePath);
        Assert.Equal(settings.KeyCachePath, clone.KeyCachePath);
        Assert.Equal(settings.SessionsDir, clone.SessionsDir);
        Assert.Same(choice, clone.PerformanceChoice);
        Assert.Same(choice, clone.GpuPerformanceChoice);
        clone.DontUsePasswordCache = !settings.DontUsePasswordCache;
        Assert.NotEqual(settings.DontUsePasswordCache, clone.DontUsePasswordCache);

        // Every copy made for a run or a probe keeps them: none may fall back to the user's real password cache.
        var probe = MatchedSpeedProbe.CreateRequest(12500, settings, [], "probe", TimeSpan.FromSeconds(8), true);
        var example = MatchedSpeedProbe.CreateExampleRequest(11600, ExampleInfo(), settings, [], "probe", TimeSpan.FromSeconds(8), false);
        var attack = ProfileSettings.ForAttack(settings, new PerformanceProfile(), [], 12500, 4, MatchedSpeedProbe.HashLine(12500));
        foreach (var copy in new[] { probe.Settings, example!.Settings, attack })
        {
            Assert.Equal(settings.PotfilePath, copy.PotfilePath);
            Assert.Equal(settings.KeyCachePath, copy.KeyCachePath);
        }
    }

    [Fact]
    public void ProbeRequestKeepsGuardsAndIsolatesWritesWithoutChangingPreferences()
    {
        var settings = new Settings { GpuTempGuard = true, GpuTempLimit = 74, GpuDutyPercent = 25, DontUsePasswordCache = false };
        settings.SpeedByMode[12500] = 123;
        var device = new BackendDevice { Id = 1, Name = "Test GPU", Type = "GPU" };
        var request = MatchedSpeedProbe.CreateRequest(12500, settings, [device], "probe", TimeSpan.FromSeconds(8), true);
        Assert.NotSame(settings, request.Settings);
        Assert.True(request.Settings.DontUsePasswordCache);
        Assert.False(settings.DontUsePasswordCache);
        Assert.Equal(123, settings.SpeedByMode[12500]);
        Assert.NotNull(request.Guard);
        Assert.True(request.Guard.TemperatureGuard);
        Assert.Equal(74, request.Guard.Limit);
        Assert.Equal(25, request.Settings.GpuDutyPercent);
        using var temp = new TempDir();
        var exe = Path.Combine(temp.Path, "hashcat");
        File.WriteAllText(exe, "");
        var args = new HashcatRunner(HashcatTool.Locate(exe, temp.Path, temp.Path)!) { HashcatMajorVersion = 8, KnownDevices = [device] }.BuildArguments(request);
        Assert.Contains("--potfile-disable", args);
        Assert.Contains("--restore-disable", args);
        Assert.Contains("--logfile-disable", args);
        Assert.Contains("--keep-guessing", args);
        Assert.Contains("--runtime", args);
        Assert.Equal("probe", request.SessionDir);
    }

    private static HashModeInfo ExampleInfo(string? hash = "x", string? mask = "?b?b?b?b?b?b?b") => new()
    {
        Mode = 11600, Name = "7-Zip", ExampleHash = hash, BenchmarkMask = mask, BenchmarkCharset1 = null,
    };

    [Fact]
    public void ExampleRequestUsesExampleHashMaskAndGuard()
    {
        var settings = new Settings { GpuTempGuard = true, GpuTempLimit = 80, DontUsePasswordCache = false };
        var request = MatchedSpeedProbe.CreateExampleRequest(11600, ExampleInfo(), settings, [], "probe", TimeSpan.FromSeconds(8), false);
        Assert.NotNull(request);
        Assert.True(request.Guard is { Active: true });
        var args = request.Attack.Args;
        Assert.Equal("-a", args[0]);
        Assert.Equal("3", args[1]);
        Assert.Contains("?b?b?b?b?b?b?b", args);
        Assert.DoesNotContain("-1", args);
        Assert.Contains("--runtime", args);
        Assert.Contains("--restore-disable", args);
        Assert.Contains("--logfile-disable", args);
        Assert.Contains("--keep-guessing", args);
        Assert.DoesNotContain("-b", args);
        Assert.True(request.Settings.DontUsePasswordCache);
        Assert.False(settings.DontUsePasswordCache);
        Assert.Equal(Path.Combine("probe", "synthetic.hash"), request.HashFile);
        Assert.Equal(11600, request.Mode);
    }

    [Fact]
    public void ExampleRequestPassesCustomCharset()
    {
        var info = new HashModeInfo { Mode = 1, ExampleHash = "x", BenchmarkMask = "?1?1?1", BenchmarkCharset1 = "?l?d" };
        var request = MatchedSpeedProbe.CreateExampleRequest(1, info, new Settings(), [], "probe", TimeSpan.FromSeconds(8), false);
        Assert.NotNull(request);
        Assert.Equal(["-a", "3", "-1", "?l?d", "?1?1?1"], request.Attack.Args.Take(5));
    }

    [Fact]
    public void ExampleRequestNeedsExampleHashAndMask()
    {
        Assert.Null(MatchedSpeedProbe.CreateExampleRequest(11600, ExampleInfo(hash: null), new Settings(), [], "probe", TimeSpan.FromSeconds(8), false));
        Assert.Null(MatchedSpeedProbe.CreateExampleRequest(11600, ExampleInfo(hash: ""), new Settings(), [], "probe", TimeSpan.FromSeconds(8), false));
        Assert.Null(MatchedSpeedProbe.CreateExampleRequest(11600, ExampleInfo(mask: null), new Settings(), [], "probe", TimeSpan.FromSeconds(8), false));
    }

    [Fact]
    public void ExampleRequestKeepsDuty()
    {
        var request = MatchedSpeedProbe.CreateExampleRequest(11600, ExampleInfo(), new Settings { GpuDutyPercent = 50 }, [], "probe", TimeSpan.FromSeconds(8), false);
        Assert.NotNull(request);
        Assert.NotNull(request.Guard);
        Assert.Equal(50, request.Guard.DutyPercent);
    }

    [Fact]
    public void ExampleHashFromBinaryFileIsWrittenAsBytes()
    {
        var info = new HashModeInfo { Mode = 6211, ExampleHash = "00ff10", ExampleHashFormat = "hex-encoded (binary file only)" };
        Assert.Equal(new byte[] { 0, 255, 16 }, MatchedSpeedProbe.ExampleHashBytes(info));
        var plain = new HashModeInfo { Mode = 11600, ExampleHash = "$7z$0", ExampleHashFormat = "plain" };
        Assert.Equal("$7z$0\n"u8.ToArray(), MatchedSpeedProbe.ExampleHashBytes(plain));
    }

    private static readonly DateTime T0 = new(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void SummarizeCountsPausesAndTime()
    {
        var events = new List<(DateTime, ThermalEvent)>
        {
            (T0, new ThermalEvent(ThermalState.Paused, 85, 84, 80)),
            (T0.AddSeconds(10), new ThermalEvent(ThermalState.Normal, 79, 84, 80)),
            (T0.AddSeconds(20), new ThermalEvent(ThermalState.Paused, 86, 84, 80)),
        };
        var info = MatchedSpeedProbe.Summarize(events, T0.AddSeconds(24), 100);
        Assert.Equal(2, info.Pauses);
        Assert.Equal(TimeSpan.FromSeconds(14), info.Paused);
        Assert.True(info.Throttled);
    }

    [Fact]
    public void SummarizeNoEventsIsNotThrottled()
    {
        var info = MatchedSpeedProbe.Summarize([], T0, 100);
        Assert.False(info.Throttled);
        Assert.Empty(info.ReportLines());
    }

    [Fact]
    public void SummarizeDutyBelow100IsThrottled()
    {
        var info = MatchedSpeedProbe.Summarize([], T0, 50);
        Assert.True(info.Throttled);
        Assert.Equal(["GPU duty cycle 50%: the rate is limited by it"], info.ReportLines());
    }

    [Fact]
    public void SummarizeHottestFromEvents()
    {
        var events = new List<(DateTime, ThermalEvent)>
        {
            (T0, new ThermalEvent(ThermalState.Paused, 80, 84, 80)),
            (T0.AddSeconds(1), new ThermalEvent(ThermalState.Normal, 86, 84, 80)),
            (T0.AddSeconds(2), new ThermalEvent(ThermalState.Paused, -1, 84, 80)),
        };
        Assert.Equal(86, MatchedSpeedProbe.Summarize(events, T0.AddSeconds(3), 100).HottestC);
    }

    [Fact]
    public void ThrottleReportLinesMatchReportText()
    {
        var info = new ThrottleInfo(2, TimeSpan.FromSeconds(14), 86, 50);
        Assert.Equal([
            "Throttled by the GPU temperature limit: paused 2 times, 14 s in total, hottest 86 C; the rate is measured while running, and the GPU may also clock down when hot",
            "GPU duty cycle 50%: the rate is limited by it",
        ], info.ReportLines());
        Assert.Equal(["Throttled by the GPU temperature limit: paused 1 time, 3 s in total, hottest temperature not reported; the rate is measured while running, and the GPU may also clock down when hot"],
            new ThrottleInfo(1, TimeSpan.FromSeconds(2.6), -1, 100).ReportLines());
    }

    [Fact]
    public void HybridRateRequiresBothEngines()
    {
        Assert.Equal(0, MatchedSpeedProbe.CombinedRate(100, 0));
        Assert.Equal(0, MatchedSpeedProbe.CombinedRate(0, 100));
        Assert.Equal(250, MatchedSpeedProbe.CombinedRate(100, 150));
    }

    private static HashcatStatus Status(int state, double speed, long done = 100) => new()
    {
        Status = state, ProgressDone = done,
        Devices = [new() { Id = 1, Speed = speed }],
    };

    [Fact]
    public async Task RuntimeExitKeepsMeasuredFinalSpeedWithoutRunningSamples()
    {
        var final = Status(11, 150);
        var rates = await MatchedSpeedProbe.MeasureAsync(29331, TimeSpan.FromSeconds(8), (received, _) =>
        {
            received(final);
            return Task.FromResult(new RunResult { Outcome = RunOutcome.Aborted, ExitCode = 4, LastStatus = final });
        }, null, default);
        Assert.Equal((0d, 150d), rates);
    }

    [Fact]
    public async Task FinalRateUsesGuardAdjustedSpeed()
    {
        var rates = await MatchedSpeedProbe.MeasureAsync(29331, TimeSpan.FromSeconds(8), (received, _) =>
        {
            received(Status(11, 150)); // The guard accounts for a 25% GPU duty cycle.
            return Task.FromResult(new RunResult { Outcome = RunOutcome.Aborted, ExitCode = 4, LastStatus = Status(11, 600) });
        }, null, default);
        Assert.Equal((0d, 150d), rates);
    }

    [Theory]
    [InlineData(RunOutcome.Error, -1, 11, 150, 100)]
    [InlineData(RunOutcome.Aborted, 2, 7, 150, 100)]
    [InlineData(RunOutcome.Aborted, 4, 11, 0, 100)]
    [InlineData(RunOutcome.Aborted, 4, 11, 150, 0)]
    [InlineData(RunOutcome.Aborted, 4, 1, 150, 100)]
    public async Task FinalSpeedRequiresRuntimeExitAndCompletedWork(RunOutcome outcome, int exit, int state, double speed, long done)
    {
        var final = Status(state, speed, done);
        var rates = await MatchedSpeedProbe.MeasureAsync(29331, TimeSpan.FromSeconds(8), (received, _) =>
        {
            received(final);
            return Task.FromResult(new RunResult { Outcome = outcome, ExitCode = exit, LastStatus = final });
        }, null, default);
        Assert.Equal((0d, 0d), rates);
    }

    [Fact]
    public async Task GpuErrorDiscardsEarlierRunningSamples()
    {
        var rates = await MatchedSpeedProbe.MeasureAsync(29331, TimeSpan.FromSeconds(8), (received, _) =>
        {
            received(Status(3, 150));
            return Task.FromResult(new RunResult { Outcome = RunOutcome.Error, ExitCode = -1, Error = "CUDA self-test failed" });
        }, null, default);
        Assert.Equal((0d, 0d), rates);
    }

    [Theory]
    [InlineData(100, 999, 100)]
    [InlineData(0, 75, 75)]
    [InlineData(0, 0, 0)]
    public async Task InterruptedCpuWindowOnlyCountsWhenNoFullWindowSucceeded(double full, double partial, double expected)
    {
        var second = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int windows = 0;
        var rates = await MatchedSpeedProbe.MeasureAsync(29331, TimeSpan.FromSeconds(8), async (received, _) =>
        {
            await second.Task.WaitAsync(TimeSpan.FromSeconds(10));
            received(Status(3, 150));
            return new RunResult { Outcome = RunOutcome.Aborted, ExitCode = 4 };
        }, token =>
        {
            if (++windows == 1) return full;
            second.SetResult();
            token.WaitHandle.WaitOne();
            return partial;
        }, default);
        Assert.Equal((expected, 150d), rates);
    }

    [Fact]
    public async Task CpuExceptionDiscardsPreviousWindowAndDoesNotEscape()
    {
        var failed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int windows = 0;
        var rates = await MatchedSpeedProbe.MeasureAsync(29331, TimeSpan.FromSeconds(8), async (received, _) =>
        {
            await failed.Task.WaitAsync(TimeSpan.FromSeconds(10));
            received(Status(3, 150));
            return new RunResult { Outcome = RunOutcome.Aborted, ExitCode = 4 };
        }, _ =>
        {
            if (++windows == 1) return 100;
            failed.SetResult();
            throw new InvalidOperationException("rknative rejected the Whirlpool request");
        }, default);
        Assert.Equal((0d, 150d), rates);
    }

    [Fact]
    public async Task RunningMedianTakesPrecedenceOverFinalRate()
    {
        var final = Status(11, 999);
        var rates = await MatchedSpeedProbe.MeasureAsync(29331, TimeSpan.FromSeconds(8), (received, _) =>
        {
            foreach (double speed in new[] { 100d, 200, 300, 400, 500 }) received(Status(3, speed));
            received(final);
            return Task.FromResult(new RunResult { Outcome = RunOutcome.Aborted, ExitCode = 4, LastStatus = final });
        }, null, default);
        Assert.Equal((0d, 400d), rates);
    }

    [Fact]
    public async Task CancellationWaitsForCpuAndPropagates()
    {
        using var cancel = new CancellationTokenSource();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool finished = false;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => MatchedSpeedProbe.MeasureAsync(29331,
            TimeSpan.FromSeconds(8), async (_, token) =>
            {
                await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
                cancel.Cancel();
                token.ThrowIfCancellationRequested();
                return new RunResult();
            }, token =>
            {
                started.SetResult();
                token.WaitHandle.WaitOne();
                finished = true;
                return 0;
            }, cancel.Token));
        Assert.True(finished);
    }

    [Theory]
    [InlineData(12500)]
    [InlineData(13000)]
    [InlineData(17210)]
    [InlineData(10700)]
    [InlineData(9700)]
    [InlineData(29331)]
    public async Task FailedHybridLogsBothSides(int mode)
    {
        DebugLog.Start("matched-probe-test", "test", []);
        string log = DebugLog.CurrentFile!;
        try
        {
            var failed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var rates = await MatchedSpeedProbe.MeasureAsync(mode, TimeSpan.FromSeconds(8), async (received, _) =>
            {
                await failed.Task.WaitAsync(TimeSpan.FromSeconds(10));
                received(Status(1, 0));
                return new RunResult { Outcome = RunOutcome.Error, ExitCode = -1, Error = "CUDA self-test failed" };
            }, _ =>
            {
                failed.SetResult();
                throw new InvalidOperationException("test CPU kernel failure");
            }, default);
            Assert.Equal((0d, 0d), rates);
            // The log stays open for writing; Windows refuses File.ReadAllText's FileShare.Read.
            string text;
            using (var reader = new StreamReader(new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)))
                text = reader.ReadToEnd();
            Assert.Contains($"Matched speed probe, mode {mode}: GPU failed", text);
            Assert.Contains("hashcat outcome Error, exit -1, error: CUDA self-test failed, status lines 1, running speed samples 0", text);
            Assert.Contains("CPU failed, rate 0", text);
            Assert.Contains("exception: test CPU kernel failure", text);
        }
        finally { DebugLog.Stop(); }
    }

    [Theory]
    [InlineData(2)]
    [InlineData(60)]
    [Trait("Category", "Slow")]
    public async Task WhirlpoolMeasuresBothEnginesWithRealHashcat(int statusInterval)
    {
        string? executable = Environment.GetEnvironmentVariable("RECOVERKIT_TEST_HASHCAT");
        Assert.False(string.IsNullOrWhiteSpace(executable), "Set RECOVERKIT_TEST_HASHCAT to a private hashcat 8 copy.");
        Assert.True(RkNative.Available);
        var tool = HashcatTool.ForExe(executable!);
        var devices = await tool.DevicesAsync();
        Assert.Contains(devices, d => d.IsGpu);
        using var selection = KernelVariants.Select(29331, "scalar");
        // The long interval leaves only the final runtime status in an eight-second run.
        var settings = new Settings { Priority = ProcessPriority.Normal, ExtraArguments = $"--status-timer {statusInterval}" };
        var rates = await MatchedSpeedProbe.MeasureAsync(tool, settings,
            devices, 29331, Math.Max(1, Environment.ProcessorCount - 1), TimeSpan.FromSeconds(8), true, default);
        Assert.True(rates.Cpu > 0, $"CPU rate: {rates.Cpu}");
        Assert.True(rates.Gpu > 0, $"GPU rate: {rates.Gpu}");
    }
}
