using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using RecoverKit.Core;
using RecoverKit.Core.Hashcat;
using RecoverKit.Core.Native;
using Xunit;

namespace RecoverKit.Tests;

/// <summary>The live view's "Testing:" line: a candidate each engine tested at about its reported position.</summary>
[Collection("NativeFeatures")]
public sealed class LiveCandidateTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("rk-live-candidate").FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    /// <summary>Records every prefix in the order one thread searches it.</summary>
    private sealed class OrderKernel(List<string> order) : NativeKernel
    {
        public override string Name => "order";
        public override double SpeedHint => 1000;
        public override KernelWorker CreateWorker() => new Worker(order);
        public override bool Verify(ReadOnlySpan<byte> password) => false;

        private sealed class Worker(List<string> order) : KernelWorker
        {
            public override int Search(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> last)
            {
                lock (order) order.Add(Encoding.Latin1.GetString(prefix) + (char)last[0]);
                return -1;
            }
        }
    }

    [Fact]
    public void BuiltInEngineCandidateFollowsTheOrderItTestsIn()
    {
        var space = MaskSpace.FromHashcatArgs(["-a", "3", "-1", "xyz", "?d?1?l?d"])!;
        var order = new List<string>();
        var reported = new ConcurrentBag<string>();
        var engine = new NativeEngine(new OrderKernel(order), space) { Threads = 1, Priority = ThreadPriority.Normal, ProgressInterval = TimeSpan.FromMilliseconds(1) };
        engine.Progress += p => { if (p.Candidate is { } c) reported.Add(Encoding.Latin1.GetString(c)); };
        Assert.Equal(NativeOutcome.Exhausted, engine.Run(null, CancellationToken.None).Outcome);

        // One thread searches the prefixes in order; the flat index of prefix i is i * last length.
        int lastLength = space.Positions[3].Length;
        Assert.Equal(10 * 3 * 26, order.Count);
        for (int i = 0; i < order.Count; i++)
            Assert.Equal(order[i], Encoding.Latin1.GetString(NativeEngine.CandidateAt(space.Positions, 4, (long)i * lastLength)));
        // Every candidate a progress report named is one the engine tested.
        Assert.All(reported, c => Assert.Contains(c, order));
    }

    [Fact]
    public void PositionTakesTheStepAtTheRestorePointAsALowerBound()
    {
        // hashcat -m 0 -a 3 ?l?l?l?l?l?l?l?l -s 3000000 -l 5000000, at progress 9,284,157,440 (its text status said step 3908).
        Assert.Equal((3_000_000L, 1856L), HashcatOrder.Position(3_000_000, 8_000_000, 17576, 3_000_000, 9_284_157_440));
        // Further in: the chunk is bounded by the rest of the range, the step by the amplifier.
        Assert.Equal((5_000_000L, 0L), HashcatOrder.Position(3_000_000, 8_000_000, 17576, 5_000_000, 2_000_000L * 17576));
        Assert.Equal((7_999_999L, 17575L), HashcatOrder.Position(3_000_000, 8_000_000, 17576, 7_999_999, 5_000_000L * 17576));
        // A restore point outside the range, or no amplifier: no position.
        Assert.Null(HashcatOrder.Position(3_000_000, 8_000_000, 17576, 2_999_999, 0));
        Assert.Null(HashcatOrder.Position(3_000_000, 8_000_000, 17576, 8_000_000, 0));
        Assert.Null(HashcatOrder.Position(0, 10, 0, 0, 0));
    }

    [Fact]
    public void KernelCandidateMatchesWhatHashcatReportedTesting()
    {
        // On the Intel CPU OpenCL runtime the amplifier ran the other way: hashcat 8.0 with "?d?l?1?l?l?l?l?l -1 ?d?u",
        // Restore.Point 3003112, Restore.Sub 936 showed "6p3imwog" (6 + 15 * 10 + 3 * 260 = 936), which is Candidate's order.
        var mixed = HashcatOrder.FromKeyspace(
            HashcatOrder.SortedPositions(MaskSpace.FromHashcatArgs(["-a", "3", "-1", "?d?u", "?d?l?1?l?l?l?l?l"])!, 8), 11_881_376)!;
        Assert.Equal("6p3imwog", Encoding.ASCII.GetString(mixed.Candidate(936, 3_003_112)));
        Assert.Equal("imwog", Encoding.ASCII.GetString(mixed.KernelCandidate(936, 3_003_112))[3..]);

        // hashcat 8.1 with RecoverKit's ordered Markov table, -m 0 -a 3 ?l?l?l?l?l?l?l?l -s 3000000: at Restore.Sub 0 its
        // text status showed "Candidates: aaaqwrog -> ...", at Restore.Sub 3908 "fuiqwrog -> ...".
        var sorted = HashcatOrder.SortedPositions(MaskSpace.FromHashcatArgs(["-a", "3", "?l?l?l?l?l?l?l?l"])!, 8);
        var order = HashcatOrder.FromKeyspace(sorted, 11_881_376)!;
        Assert.Equal(3, order.AmplifierPositions);
        Assert.Equal("aaaqwrog", Encoding.ASCII.GetString(order.KernelCandidate(0, 3_000_000)));
        Assert.Equal("fuiqwrog", Encoding.ASCII.GetString(order.KernelCandidate(3908, 3_000_000)));
    }

    [HashcatFact(NeedsDevices = true)]
    public async Task KernelCandidateMatchesHashcatsOwnStatusOnAMixedMask()
    {
        var tool = HashcatTool.Locate(null);
        Assert.NotNull(tool);
        // Positions of different sizes catch a wrong digit order in the amplifier and the base word.
        string[] mask = ["-a", "3", "-1", "?d?u", "?d?l?1?l?l?l?l?l"];
        var sorted = HashcatOrder.SortedPositions(MaskSpace.FromHashcatArgs(mask)!, 8);
        long? baseCount = await tool.KeyspaceAsync(0, mask);
        Assert.NotNull(baseCount);
        var order = HashcatOrder.FromKeyspace(sorted, baseCount.Value);
        Assert.NotNull(order);

        string hash = Path.Combine(_dir, "h.txt");
        File.WriteAllText(hash, "00000000000000000000000000000001\n");
        long skip = baseCount.Value / 4;
        var args = new List<string> { "-m", "0", hash, "--potfile-disable", "--restore-disable", "--logfile-disable", "--session", "rk-live-" + Guid.NewGuid().ToString("N"),
            "--markov-hcstat2", OrderedMarkov.Ensure(_dir), "--status", "--status-timer", "1", "-s", skip.ToString(), "-l", (baseCount.Value / 2).ToString() };
        args.AddRange(mask);
        var psi = tool.StartInfo(args);
        psi.RedirectStandardInput = true;
        using var p = Process.Start(psi)!;
        _ = p.StandardError.ReadToEndAsync();
        long? restore = null;
        var subs = new Dictionary<string, long>();
        int compared = 0, matched = 0;
        var watch = Stopwatch.StartNew();
        try
        {
            while (compared < 3 && watch.Elapsed < TimeSpan.FromSeconds(90) && await p.StandardOutput.ReadLineAsync() is { } line)
            {
                if (Regex.Match(line, @"^Restore\.Point\.+: (\d+)/") is { Success: true } rp) restore = long.Parse(rp.Groups[1].Value);
                else if (Regex.Match(line, @"^Restore\.Sub\.+: #(\d+):(\d+)/") is { Success: true } sub) subs[sub.Groups[1].Value] = long.Parse(sub.Groups[2].Value);
                else if (Regex.Match(line, @"^Candidates\.#(\d+)\.+: (\S+) -> ") is { Success: true } c && restore is { } at
                         && subs.TryGetValue(c.Groups[1].Value, out long step) && step > 0)
                {
                    compared++;
                    string reported = c.Groups[2].Value;
                    string shown = Encoding.ASCII.GetString(order.KernelCandidate(step, at));
                    // The base word part is exact; the amplifier follows one of the two orders hashcat's kernels were seen to use.
                    if (shown[order.AmplifierPositions..] == reported[order.AmplifierPositions..]
                        && (shown == reported || Encoding.ASCII.GetString(order.Candidate(step, at)) == reported)) matched++;
                }
            }
        }
        finally { try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { } }
        Assert.True(compared > 0, "hashcat printed no status with an amplifier step to compare");
        // With several devices only the one whose chunk starts at the restore point matches; with one, every report does.
        Assert.True(matched > 0, $"no hashcat status matched ({compared} compared)");
    }

    [HashcatFact]
    public async Task DictionaryPositionLooksUpTheWordAndRuleAtTheReportedPosition()
    {
        var tool = HashcatTool.Locate(null);
        Assert.NotNull(tool);
        string dict = Path.Combine(_dir, "words.txt"), rules = Path.Combine(_dir, "five.rule");
        File.WriteAllLines(dict, Enumerable.Range(0, 50).Select(i => $"word{i:00}x"));
        File.WriteAllLines(rules, [":", "u", "$1", "r", "c"]);
        string[] attack = ["-a", "0", dict, "-r", rules];

        async Task<string?> At(DictionaryPosition position, HashcatStatus status)
        {
            var watch = Stopwatch.StartNew();
            while (watch.Elapsed < TimeSpan.FromSeconds(30))
            {
                if (position.Update(status) is { } c) return c;
                await Task.Delay(100);
            }
            return null;
        }

        // Whole list: 50 words x 5 rules. Restore point 20, progress 20*5 + 30*3: step 3 (r) of word 20.
        var whole = DictionaryPosition.For(tool, 0, attack)!;
        Assert.Equal("x02drow", await At(whole, new HashcatStatus { Status = 3, ProgressTotal = 250, RestorePoint = 20, ProgressDone = 20 * 5 + 30 * 3 }));

        // A --skip/--limit range (progress counts from the skip, the restore point is absolute): words 10-39, restore
        // point 25, progress 15*5 + 15*2: step 2 ($1) of word 25.
        var range = DictionaryPosition.For(tool, 0, [.. attack, "--skip", "10", "--limit", "30"])!;
        Assert.Equal("word25x1", await At(range, new HashcatStatus { Status = 3, ProgressTotal = 150, RestorePoint = 25, ProgressDone = 15 * 5 + 15 * 2 }));

        // Not a dictionary attack, or a total that does not fit the range: nothing.
        Assert.Null(DictionaryPosition.For(tool, 0, ["-a", "3", "?d?d"]));
        Assert.Null(range.Update(new HashcatStatus { Status = 3, ProgressTotal = 151, RestorePoint = 25, ProgressDone = 0 }));
    }
}
