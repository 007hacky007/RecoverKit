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

        var lines = await Task.Run(() => SampleLinesFromFile(wordPath, slices: 20, linesPerSlice: 30, ct), ct);
        if (lines.Count == 0) return null;

        string tempFile = Path.Combine(Path.GetTempPath(), $"rk-sample-{Guid.NewGuid():N}.txt");
        try
        {
            await File.WriteAllLinesAsync(tempFile, lines, new UTF8Encoding(false), ct);
            var args = prepared.Args.ToList();
            args[wordArgIndex] = tempFile;
            var mini = new PreparedAttack { Description = prepared.Description, Keyspace = prepared.Keyspace };
            mini.Args.AddRange(args);
            var all = await GenerateFromArgsAsync(mini, ctx, tool, Math.Max(count * 4, 4000), ct);
            if (all.Count <= count) return all;
            // Stride across the expanded candidates so rules at the end of the rule file are represented too.
            int stride = Math.Max(1, all.Count / count);
            var result = new List<string>(count);
            for (int i = 0; i < all.Count && result.Count < count; i += stride)
                result.Add(all[i]);
            return result;
        }
        finally
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); }
            catch (IOException) { }
        }
    }

    private static async Task<IReadOnlyList<string>?> TrySampleMaskWithHashcatAsync(
        PreparedAttack prepared, HashcatTool tool, int count, CancellationToken ct)
    {
        const int slices = 20;
        int perSlice = Math.Max(1, count / slices);
        BigInteger step = prepared.Keyspace / slices;
        if (step <= 0) return null;

        var result = new List<string>(count);
        for (int i = 0; i < slices && result.Count < count; i++)
        {
            ct.ThrowIfCancellationRequested();
            BigInteger skip = step * i;
            var args = new List<string>(prepared.Args) { "-s", skip.ToString(), "-l", perSlice.ToString() };
            var chunk = await RunHashcatStdoutAsync(tool, args, perSlice, ct);
            result.AddRange(chunk);
        }
        return result;
    }

    private static List<string> SampleLinesFromFile(string path, int slices, int linesPerSlice, CancellationToken ct)
    {
        var result = new List<string>(slices * linesPerSlice);
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536, FileOptions.RandomAccess);
        if (fs.Length == 0) return result;
        Span<byte> header = stackalloc byte[4];
        int hn = fs.Read(header);
        if (WordlistLengthCache.IsCompressed(header[..hn])) return result;
        fs.Position = 0;

        long step = Math.Max(1, fs.Length / slices);
        using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 16384, leaveOpen: true);
        for (int i = 0; i < slices; i++)
        {
            ct.ThrowIfCancellationRequested();
            long offset = Math.Min(fs.Length - 1, step * i);
            if (offset > 0)
            {
                fs.Position = offset;
                sr.DiscardBufferedData();
                sr.ReadLine(); // discard partial line at seek offset
            }
            for (int j = 0; j < linesPerSlice; j++)
            {
                string? line = sr.ReadLine();
                if (line is null) break;
                if (line.Length > 0) result.Add(line);
            }
        }
        return result;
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

    private static async Task<IReadOnlyList<string>> RunHashcatStdoutAsync(
        HashcatTool tool, IReadOnlyList<string> attackArgs, int count, CancellationToken ct)
    {
        if (!File.Exists(tool.Exe)) return [];
        var psi = new ProcessStartInfo(tool.Exe)
        {
            WorkingDirectory = tool.Directory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("--stdout");
        psi.ArgumentList.Add("--quiet");
        foreach (var arg in attackArgs) psi.ArgumentList.Add(arg);

        using var proc = Process.Start(psi);
        if (proc is null) return [];
        using var reg = ct.Register(() => { try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { } });
        var list = new List<string>(Math.Min(count, 1024));
        try
        {
            while (list.Count < count)
            {
                string? line = await proc.StandardOutput.ReadLineAsync(ct);
                if (line is null) break;
                list.Add(line);
            }
        }
        catch (OperationCanceledException) { throw; }
        finally
        {
            try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
        }
        return list;
    }
}
