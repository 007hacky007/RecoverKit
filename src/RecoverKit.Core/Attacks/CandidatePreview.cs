using System.Diagnostics;
using System.Numerics;
using System.Text;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.Core.Attacks;

/// <summary>
/// Generates small candidate previews for an <see cref="AttackSpec"/>: either the first N combinations
/// in order, or a sample spread across the wordlist / keyspace.
/// </summary>
public static class CandidatePreview
{
    public const int DefaultCount = 1000;

    /// <summary>Returns up to <paramref name="count"/> initial candidates for <paramref name="spec"/>.</summary>
    public static async Task<IReadOnlyList<string>> FirstAsync(
        AttackSpec spec, HashTarget target, PlannerContext ctx, HashcatTool? tool,
        int count = DefaultCount, CancellationToken ct = default)
    {
        var prepared = AttackPlanner.Prepare(spec, target, ctx, _ => 1);
        return await GenerateFromArgsAsync(prepared, ctx, tool, count, ct);
    }

    /// <summary>
    /// Returns up to <paramref name="count"/> candidates sampled across the wordlist or keyspace.
    /// </summary>
    public static async Task<IReadOnlyList<string>> SampledAsync(
        AttackSpec spec, HashTarget target, PlannerContext ctx, HashcatTool? tool,
        int count = DefaultCount, CancellationToken ct = default)
    {
        var prepared = AttackPlanner.Prepare(spec, target, ctx, _ => 1);
        if (spec.Kind == AttackKind.Dictionary)
        {
            var sampled = await TrySampleDictionaryAsync(prepared, ctx, tool, count, ct);
            if (sampled is { Count: > 0 }) return sampled;
        }
        else if (spec.Kind is AttackKind.Mask or AttackKind.BruteForce)
        {
            if (prepared.Keyspace <= count)
                return await GenerateFromArgsAsync(prepared, ctx, tool, count, ct);
            if (TrySampleMaskLocally(prepared, tool, ctx.HashcatDir ?? ctx.DataPath, count, ct) is { Count: > 0 } localSample)
                return localSample;
            if (tool is not null)
            {
                var sampled = await TrySampleMaskWithHashcatAsync(prepared, tool, count, ct);
                if (sampled is { Count: > 0 }) return sampled;
            }
            if (prepared.Keyspace <= 250_000 && ExportCandidates.TryCreate(prepared, ct, ctx.HashcatDir ?? ctx.DataPath) is { } local)
            {
                long total = (long)prepared.Keyspace;
                long stride = Math.Max(1, total / count);
                var list = new List<string>(count);
                long idx = 0;
                foreach (var c in local)
                {
                    ct.ThrowIfCancellationRequested();
                    if (idx % stride == 0)
                    {
                        list.Add(c);
                        if (list.Count >= count) break;
                    }
                    idx++;
                }
                if (list.Count > 0) return list;
            }
        }
        return await GenerateFromArgsAsync(prepared, ctx, tool, count, ct);
    }

    private static async Task<IReadOnlyList<string>> GenerateFromArgsAsync(
        PreparedAttack prepared, PlannerContext ctx, HashcatTool? tool, int count, CancellationToken ct)
    {
        if (ExportCandidates.TryCreate(prepared, ct, ctx.HashcatDir ?? ctx.DataPath, tool?.Exe) is { } local)
        {
            return await Task.Run(() =>
            {
                var list = new List<string>(Math.Min(count, 1024));
                foreach (var c in local)
                {
                    ct.ThrowIfCancellationRequested();
                    list.Add(c);
                    if (list.Count >= count) break;
                }
                return (IReadOnlyList<string>)list;
            }, ct);
        }
        if (tool is not null)
            return await RunHashcatStdoutAsync(tool, prepared.Args, count, ct);
        return [];
    }

    private static async Task<IReadOnlyList<string>?> TrySampleDictionaryAsync(
        PreparedAttack prepared, PlannerContext ctx, HashcatTool? tool, int count, CancellationToken ct)
    {
        // Locate positional input wordlist(s) in prepared.Args (skipping -a, -r, -j, -k, etc.).
        int wordArgIndex = FindFirstPositionalArgIndex(prepared.Args);
        if (wordArgIndex < 0) return null;
        string wordPath = Path.GetFullPath(prepared.Args[wordArgIndex], ctx.HashcatDir ?? ctx.DataPath ?? Environment.CurrentDirectory);
        if (!File.Exists(wordPath)) return null;

        bool hasRules = prepared.Args.Any(a => a is "-r" or "-j" or "-k");
        int slices = 20;
        int linesPerSlice = hasRules ? 3 : Math.Max(30, (count + slices - 1) / slices + 5);
        var lines = (await Task.Run(() => SampleLinesFromFile(wordPath, slices, linesPerSlice, ct), ct)).Distinct().ToList();
        if (lines.Count == 0) return null;

        string tempFile = Path.Combine(Path.GetTempPath(), $"rk-sample-{Guid.NewGuid():N}.txt");
        try
        {
            await File.WriteAllLinesAsync(tempFile, lines, new UTF8Encoding(false), ct);
            var args = prepared.Args.ToList();
            args[wordArgIndex] = tempFile;
            var mini = new PreparedAttack { Description = prepared.Description, Keyspace = prepared.Keyspace };
            mini.Args.AddRange(args);
            var all = (await GenerateFromArgsAsync(mini, ctx, tool, Math.Max(count * 4, 4000), ct)).Distinct().ToList();
            if (all.Count <= count) return all;
            // Spread proportionally over all expanded candidates, so the last slice of the wordlist and rules at the end of the
            // rule file are represented too (a whole-number stride would take only the first count candidates).
            var result = new List<string>(count);
            for (int i = 0; i < count; i++)
                result.Add(all[(int)((long)i * all.Count / count)]);
            return result;
        }
        finally
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); }
            catch (IOException) { }
        }
    }

    /// <summary>
    /// Picks candidates evenly over the mask's keyspace in hashcat's order, or null when the arguments need hashcat itself: a
    /// mask or custom charset that names a file (ExportCandidates does not parse those as text either), or a length beyond the
    /// limit --stdout applies (256).
    /// </summary>
    internal static IReadOnlyList<string>? TrySampleMaskLocally(
        PreparedAttack prepared, HashcatTool? tool, string? workingDirectory, int count, CancellationToken ct)
    {
        if (ArgsNameAFile(prepared.Args, workingDirectory)) return null;
        var space = Native.MaskSpace.FromHashcatArgs(prepared.Args);
        if (space is null || space.TotalKeyspace <= 0) return null;
        // The previews run hashcat --stdout without -O, so the generic limit of ExportCandidates applies.
        const int limit = 256;
        if (space.MinLength > limit) return null;
        var ranks = HashcatMaskOrder.TryGet(tool?.Exe);
        if (ranks is null) return null;

        var positions = space.Positions.Select(p => p.OrderBy(b => ranks[b]).ToArray()).ToArray();
        int lastLength = Math.Min(space.MaxLength, limit);
        var lengths = new List<(int Length, BigInteger Keyspace)>(lastLength - space.MinLength + 1);
        BigInteger total = 0;
        for (int len = space.MinLength; len <= lastLength; len++)
        {
            BigInteger ks = space.Keyspace(len);
            if (ks > 0)
            {
                lengths.Add((len, ks));
                total += ks;
            }
        }
        if (total <= 0) return null;

        int targetCount = (int)BigInteger.Min(count, total);
        var result = new List<string>(targetCount);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        BigInteger stride = total / targetCount;
        if (stride < 1) stride = 1;

        for (int i = 0; i < targetCount; i++)
        {
            ct.ThrowIfCancellationRequested();
            BigInteger idx = stride * i;
            if (idx >= total) break;
            int len = space.MinLength;
            BigInteger offset = idx;
            foreach (var (l, ks) in lengths)
            {
                if (offset < ks) { len = l; break; }
                offset -= ks;
            }
            var bytes = new byte[len];
            for (int p = 0; p < len; p++)
            {
                int plen = positions[p].Length;
                bytes[p] = positions[p][(int)(offset % plen)];
                offset /= plen;
            }
            string candidate = DecodeBytes(bytes);
            if (seen.Add(candidate)) result.Add(candidate);
        }
        return result;
    }

    /// <summary>True when the mask argument or a -1..-8 charset value is an existing file (a mask file or a charset file).</summary>
    private static bool ArgsNameAFile(IReadOnlyList<string> args, string? workingDirectory)
    {
        bool IsFile(string value)
        {
            try { return File.Exists(Path.GetFullPath(value, workingDirectory ?? Environment.CurrentDirectory)); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or IOException) { return false; }
        }
        for (int i = 0; i < args.Count; i++)
        {
            string a = args[i];
            if (a is "-a" or "--increment-min" or "--increment-max") { i++; continue; }
            if (a.Length == 2 && a[0] == '-' && a[1] is >= '1' and <= '8')
            {
                if (++i < args.Count && IsFile(args[i])) return true;
                continue;
            }
            if (!a.StartsWith('-') && IsFile(a)) return true;
        }
        return false;
    }

    private static string DecodeBytes(byte[] bytes)
    {
        try { return new UTF8Encoding(false, true).GetString(bytes); }
        catch (DecoderFallbackException) { return Encoding.Latin1.GetString(bytes); }
    }

    private static async Task<IReadOnlyList<string>?> TrySampleMaskWithHashcatAsync(
        PreparedAttack prepared, HashcatTool tool, int count, CancellationToken ct)
    {
        const int slices = 20;
        int perSlice = Math.Max(1, count / slices);
        var space = Native.MaskSpace.FromHashcatArgs(prepared.Args);
        if (space is not null && space.MinLength < space.MaxLength)
        {
            // For --increment masks, hashcat applies -s per length, so target one length per slice across [MinLength..MaxLength].
            int span = space.MaxLength - space.MinLength + 1;
            var baseArgs = StripIncrementBounds(prepared.Args);
            var keyspaceByLen = new Dictionary<int, long>();
            var nextStartByLen = new Dictionary<int, long>();   // where the previous slice of a length ended
            var result = new List<string>(count);
            for (int i = 0; i < slices && result.Count < count; i++)
            {
                ct.ThrowIfCancellationRequested();
                int len = space.MinLength + (i * span) / slices;
                int sameLenBefore = 0, sameLenTotal = 0;
                for (int s = 0; s < slices; s++)
                {
                    if (space.MinLength + (s * span) / slices == len)
                    {
                        if (s < i) sameLenBefore++;
                        sameLenTotal++;
                    }
                }
                var lenArgs = new List<string>(baseArgs) { "--increment-min", len.ToString(), "--increment-max", len.ToString() };
                if (!keyspaceByLen.TryGetValue(len, out long baseKs))
                {
                    // Mode 99999 is hashcat's internal --stdout (Plaintext) mode, whose amplifier matches --stdout.
                    baseKs = await tool.KeyspaceAsync(99999, lenArgs, ct) ?? 0;
                    keyspaceByLen[len] = baseKs;
                }
                if (baseKs <= 0) continue;
                long skip = SliceStart(baseKs, sameLenBefore, sameLenTotal);
                // A length with few candidates gets several slices; each starts where the previous one ended, so none repeats.
                if (nextStartByLen.TryGetValue(len, out long previousEnd) && skip < previousEnd) skip = previousEnd;
                if (skip >= baseKs) continue;
                int take = (int)Math.Min(perSlice, baseKs - skip);
                nextStartByLen[len] = skip + take;
                lenArgs.AddRange(["-s", skip.ToString(), "-l", take.ToString()]);
                var chunk = await RunHashcatStdoutAsync(tool, lenArgs, take, ct);
                if (chunk.Count == 0 && i == 0) return null;
                result.AddRange(chunk);
            }
            return result.Distinct().ToList();
        }

        long? hcKeyspace = await tool.KeyspaceAsync(99999, prepared.Args, ct);
        if (hcKeyspace is not > 0) return null;
        int actualSlices = (int)Math.Min(slices, hcKeyspace.Value);
        var sampled = new List<string>(count);
        for (int i = 0; i < actualSlices && sampled.Count < count; i++)
        {
            ct.ThrowIfCancellationRequested();
            long skip = SliceStart(hcKeyspace.Value, i, actualSlices);
            var args = new List<string>(prepared.Args) { "-s", skip.ToString(), "-l", perSlice.ToString() };
            var chunk = await RunHashcatStdoutAsync(tool, args, perSlice, ct);
            if (chunk.Count == 0 && i == 0) return null;
            sampled.AddRange(chunk);
        }
        return sampled.Distinct().ToList();
    }

    /// <summary>
    /// Where slice <paramref name="index"/> of <paramref name="slices"/> starts in a keyspace: keyspace * index / slices, in
    /// big integers (a keyspace near 2^63 times the index overflows a long), at most the last candidate.
    /// </summary>
    internal static long SliceStart(long keyspace, int index, int slices)
    {
        if (keyspace <= 0) return 0;
        long start = (long)(new BigInteger(keyspace) * index / Math.Max(1, slices));
        return Math.Min(start, keyspace - 1);
    }

    private static List<string> StripIncrementBounds(IReadOnlyList<string> args)
    {
        var result = new List<string>(args.Count);
        for (int i = 0; i < args.Count; i++)
        {
            if (args[i] is "--increment-min" or "--increment-max") { i++; continue; }
            result.Add(args[i]);
        }
        return result;
    }

    /// <summary>
    /// Lines from <paramref name="slices"/> places spread over the file. A slice starts no earlier than the end of the previous
    /// one, so a small file is read once from start to end instead of repeating words.
    /// </summary>
    internal static List<string> SampleLinesFromFile(string path, int slices, int linesPerSlice, CancellationToken ct)
    {
        var result = new List<string>(slices * linesPerSlice);
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536, FileOptions.RandomAccess);
        if (fs.Length == 0) return result;
        Span<byte> header = stackalloc byte[4];
        int hn = fs.Read(header);
        if (WordlistLengthCache.IsCompressed(header[..hn])) return result;
        // UTF-16 lists cannot be cut at byte offsets; hashcat reads them itself.
        if (hn >= 2 && (header[0] == 0xff && header[1] == 0xfe || header[0] == 0xfe && header[1] == 0xff)) return result;

        long step = Math.Max(1, fs.Length / slices);
        long previousEnd = 0;
        for (int i = 0; i < slices; i++)
        {
            ct.ThrowIfCancellationRequested();
            long offset = Math.Max(step * i, previousEnd);
            if (offset >= fs.Length) break;
            // Right after the previous slice a line starts; anywhere else the offset is inside a line, which is dropped.
            result.AddRange(ReadLines(fs, offset, skipPartialLine: offset > 0 && offset != previousEnd, linesPerSlice, out previousEnd));
        }
        return result;
    }

    private static List<string> ReadLines(FileStream fs, long offset, bool skipPartialLine, int maxLines, out long end)
    {
        const int MaxKeptLine = 65536;
        var lines = new List<string>(maxLines);
        fs.Position = offset;
        var bytes = new List<byte>(64);
        int b;
        if (skipPartialLine)
            while ((b = fs.ReadByte()) >= 0 && b != '\n') { }
        while (lines.Count < maxLines)
        {
            bytes.Clear();
            bool any = false;
            while ((b = fs.ReadByte()) >= 0)
            {
                any = true;
                if (b == '\n') break;
                if (bytes.Count < MaxKeptLine) bytes.Add((byte)b);
            }
            if (!any) break;
            if (bytes.Count > 0 && bytes[^1] == '\r') bytes.RemoveAt(bytes.Count - 1);
            if (offset == 0 && lines.Count == 0 && bytes.Count >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf) bytes.RemoveRange(0, 3);
            if (bytes.Count > 0) lines.Add(DecodeBytes(bytes.ToArray()));
        }
        end = fs.Position;
        return lines;
    }

    private static int FindFirstPositionalArgIndex(IReadOnlyList<string> args)
    {
        for (int i = 0; i < args.Count; i++)
        {
            string a = args[i];
            if (a is "-a" or "-r" or "-j" or "-k" or "--increment-min" or "--increment-max"
                || (a.Length == 2 && a[0] == '-' && a[1] is >= '1' and <= '8'))
            {
                i++;
                continue;
            }
            if (a.StartsWith('-')) continue;
            return i;
        }
        return -1;
    }

    internal static async Task<IReadOnlyList<string>> RunHashcatStdoutAsync(
        HashcatTool tool, IReadOnlyList<string> attackArgs, int count, CancellationToken ct)
    {
        if (!File.Exists(tool.Exe)) return [];
        var psi = tool.StartInfo(["--stdout", "--quiet", .. attackArgs]);

        using var proc = Process.Start(psi);
        if (proc is null) return [];
        HashcatTool.NoInput(proc);
        _ = proc.StandardError.ReadToEndAsync();
        using var reg = ct.Register(() => { try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { } });
        var list = new List<string>(Math.Min(count, 1024));
        try
        {
            while (list.Count < count)
            {
                string? line = await proc.StandardOutput.ReadLineAsync(ct);
                if (line is null)
                {
                    await proc.WaitForExitAsync(ct);
                    if (proc.ExitCode != 0) return [];
                    break;
                }
                list.Add(line);
            }
            if (!proc.HasExited) proc.WaitForExit(300);
            if (proc.HasExited && proc.ExitCode != 0) return [];
        }
        catch (OperationCanceledException) { throw; }
        finally
        {
            try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
        }
        return list;
    }
}
