using RecoverKit.Core.Attacks;
using RecoverKit.Core.Native;

namespace RecoverKit.Core.Hashcat;

/// <summary>
/// A candidate a running dictionary attack (-a 0 with or without rules, -a 1, -a 6, -a 7) tests at the position hashcat's
/// JSON status reports, which names no candidates. In these attacks a base word is a line of the (left) wordlist in every
/// hash mode, so "hashcat --stdout -s restore_point -l 1" prints the base word at the restore point with each amplifier
/// (rule, right word or mask) in the kernel's order; the amplifier step comes from <see cref="HashcatOrder.Position"/>.
/// The lookup runs in the background, one at a time and at most every <see cref="Interval"/>, so the candidate can lag a
/// little behind the attack. Nothing runs in a run's first <see cref="Interval"/> (a short run spawns no extra hashcat),
/// and <see cref="Dispose"/> at the end of the run cancels what is still running.
/// </summary>
internal sealed class DictionaryPosition : IDisposable
{
    /// <summary>The most amplifier lines read to reach a step; beyond it no candidate is shown.</summary>
    internal const int MaxAmplifierLines = 100_000;

    internal static readonly TimeSpan Interval = TimeSpan.FromSeconds(2);

    private readonly HashcatTool _tool;
    private readonly int _mode;
    private readonly List<string> _args;   // the attack without --skip / --limit
    private readonly long _skip;
    private readonly long? _limit;
    private readonly object _gate = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly DateTime _started = DateTime.UtcNow;
    private long? _end;                    // one past the last base word of the run, once known
    private bool _endAsked, _busy;
    private DateTime _lastLookup = DateTime.MinValue;
    private (long BaseWord, long Step)? _shown;

    /// <summary>A candidate looked up for a recent position, or null.</summary>
    public string? Current { get; private set; }

    private DictionaryPosition(HashcatTool tool, int mode, List<string> args, long skip, long? limit)
    {
        _tool = tool;
        _mode = mode;
        _args = args;
        _skip = skip;
        _limit = limit;
    }

    /// <summary>A tracker for an attack given by its hashcat attack arguments, or null when it is not a dictionary attack.</summary>
    public static DictionaryPosition? For(HashcatTool tool, int mode, IReadOnlyList<string> attackArgs)
    {
        var args = new List<string>(attackArgs.Count);
        long skip = 0;
        long? limit = null;
        string? attackMode = null;
        for (int i = 0; i < attackArgs.Count; i++)
        {
            string a = attackArgs[i];
            string? Value() => i + 1 < attackArgs.Count ? attackArgs[++i] : null;
            switch (a)
            {
                case "-s" or "--skip":
                    if (!long.TryParse(Value(), out skip) || skip < 0) return null;
                    continue;
                case "-l" or "--limit":
                    if (!long.TryParse(Value(), out long l) || l <= 0) return null;
                    limit = l;
                    continue;
                case "-a":
                    args.Add(a);
                    attackMode = Value();
                    if (attackMode is not null) args.Add(attackMode);
                    continue;
                // Options of the attack itself would change what --stdout prints or are not accepted by it.
                case "--stdout" or "-S" or "--slow-candidates":
                    return null;
            }
            if (a.StartsWith("--skip=", StringComparison.Ordinal) || a.StartsWith("--limit=", StringComparison.Ordinal)) return null;
            args.Add(a);
        }
        return attackMode is "0" or "1" or "6" or "7" ? new DictionaryPosition(tool, mode, args, skip, limit) : null;
    }

    /// <summary>Takes a status of the run; starts a lookup when the position moved. Returns <see cref="Current"/>.</summary>
    public string? Update(HashcatStatus status)
    {
        lock (_gate)
        {
            if (status.Status != 3 || _stop.IsCancellationRequested || DateTime.UtcNow - _started < Interval) return Current;
            if (_end is null)
            {
                if (_limit is { } l) _end = _skip + l;
                else if (!_endAsked)
                {
                    _endAsked = true;
                    _ = Task.Run(async () =>
                    {
                        long? count = null;
                        try { count = await _tool.KeyspaceAsync(_mode, _args, _stop.Token); }
                        catch (OperationCanceledException) { }
                        catch (Exception ex) when (ex is not OutOfMemoryException) { DebugLog.Info("Live candidate: keyspace failed: " + ex.Message); }
                        lock (_gate) if (count > 0) _end = count;
                    });
                }
                if (_end is null) return Current;
            }
            long baseWords = _end.Value - _skip;
            if (baseWords <= 0 || status.ProgressTotal <= 0 || status.ProgressTotal % baseWords != 0) return Current = null;
            long amplifier = status.ProgressTotal / baseWords;
            if (HashcatOrder.Position(_skip, _end.Value, amplifier, status.RestorePoint, status.ProgressDone) is not { } at
                || at.Step >= MaxAmplifierLines)
                return Current = null;
            if (at == _shown || _busy || DateTime.UtcNow - _lastLookup < Interval) return Current;
            _busy = true;
            _lastLookup = DateTime.UtcNow;
            _ = Task.Run(() => LookupAsync(at));
            return Current;
        }
    }

    private async Task LookupAsync((long BaseWord, long Step) at)
    {
        string? candidate = null;
        try
        {
            var args = new List<string>
            {
                "--session", "rk-live-" + Guid.NewGuid().ToString("N"), "--restore-disable", "--potfile-disable", "--logfile-disable",
            };
            args.AddRange(_args);
            args.AddRange(["-s", at.BaseWord.ToString(), "-l", "1"]);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            var lines = await CandidatePreview.RunHashcatStdoutAsync(_tool, args, (int)at.Step + 1, timeout.Token);
            // A rule that rejects a word prints nothing, so the last line read is the nearest step at or before it.
            if (lines.Count > 0) candidate = lines[^1];
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            DebugLog.Info("Live candidate: lookup failed: " + ex.Message);
        }
        lock (_gate)
        {
            _busy = false;
            _shown = at;
            Current = candidate;
        }
    }

    /// <summary>Ends the lookups: the run is over.</summary>
    public void Dispose()
    {
        lock (_gate) _stop.Cancel();
    }
}
