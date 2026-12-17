using System.Numerics;
using System.Text.Json;

namespace RecoverKit.Core.Hashcat;

public sealed class DeviceSpeed
{
    public int Id { get; init; }
    public string Name { get; init; } = "";
    public string Type { get; init; } = "";
    public double Speed { get; init; }
    public int Temperature { get; init; } = -1;
    public int Utilization { get; init; } = -1;

    public DeviceSpeed With(double? speed = null, int? temperature = null) => new()
    {
        Id = Id, Name = Name, Type = Type, Speed = speed ?? Speed, Temperature = temperature ?? Temperature, Utilization = Utilization,
    };
}

/// <summary>One line of hashcat --status-json output.</summary>
public sealed class HashcatStatus
{
    public int Status { get; init; }
    public string GuessBase { get; init; } = "";
    public string? GuessMod { get; init; }
    public double GuessBasePercent { get; init; }
    public int? MaskLength { get; init; }
    public long ProgressDone { get; init; }
    public long ProgressTotal { get; init; }
    public long RestorePoint { get; init; }
    /// <summary>Candidates already done before this run started (resumed attacks), excluded from the average speed.</summary>
    public long ResumedFrom { get; init; }
    public long Rejected { get; init; }
    public int RecoveredHashes { get; init; }
    public int TotalHashes { get; init; }
    public long TimeStart { get; init; }
    public long EstimatedStop { get; init; }
    public List<DeviceSpeed> Devices { get; init; } = new();

    /// <summary>
    /// A password candidate the engine tested at about this point of the attack, worked out from its position (hashcat
    /// reports no candidates in its JSON status), or null when the position cannot be turned into a candidate. It can lag
    /// a little: the engine may have tested it a moment ago, many others at the same time.
    /// </summary>
    public string? Candidate { get; init; }

    public double TotalSpeed => Devices.Sum(d => d.Speed);
    public double Fraction => ProgressTotal > 0 ? (double)ProgressDone / ProgressTotal : Status is 5 or 6 ? 1 : 0;

    /// <summary>
    /// What hashcat is working on: the mask or the wordlist (and rules), as its status reports it. hashcat
    /// does not report single candidates in its JSON status, so this never shows invented passwords.
    /// When a step feeds hashcat through stdin, hashcat reports no real base, so the step label stands in.
    /// </summary>
    public static string TryingText(HashcatStatus s, string? stepLabel)
    {
        static string Short(string v) => v.Contains('/') || v.Contains('\\') ? Path.GetFileName(v) : v;
        bool piped = s.GuessBase.Equals("stdin", StringComparison.OrdinalIgnoreCase) || s.GuessBase.Equals("pipe", StringComparison.OrdinalIgnoreCase);
        var b = piped ? stepLabel ?? "" : Short(s.GuessBase);
        if (s.GuessMod is { Length: > 0 } m) b = b.Length > 0 ? $"{b} + {Short(m)}" : Short(m);
        if (s.MaskLength is int ml && ml > 0) b = b.Length > 0 ? $"{b} ({ml})" : $"{ml} characters";
        return b.Length > 0 ? b : s.StatusText;
    }

    public string StatusText => Status switch
    {
        0 => "Initializing",
        1 => "Autotuning",
        2 => "Self-testing",
        3 => "Running",
        4 => "Paused",
        5 => "Exhausted",
        6 => "Cracked",
        7 => "Aborted",
        8 => "Quit",
        9 => "Bypass",
        10 => "Aborted (checkpoint)",
        11 => "Aborted (runtime)",
        12 => "Running (stop at checkpoint)",
        13 => "Error",
        14 => "Aborted (finish)",
        15 => "Autodetect",
        _ => $"Status {Status}",
    };

    /// <summary>A copy with other devices, status or start time (used by the GPU temperature guard).</summary>
    public HashcatStatus With(List<DeviceSpeed>? devices = null, int? status = null, long? timeStart = null, long? restorePoint = null, long? progressTotal = null, long? progressDone = null) => new()
    {
        Status = status ?? Status, GuessBase = GuessBase, GuessMod = GuessMod, GuessBasePercent = GuessBasePercent,
        MaskLength = MaskLength, ProgressDone = progressDone ?? ProgressDone, ProgressTotal = progressTotal ?? ProgressTotal, RestorePoint = restorePoint ?? RestorePoint,
        ResumedFrom = ResumedFrom, Rejected = Rejected, RecoveredHashes = RecoveredHashes, TotalHashes = TotalHashes,
        TimeStart = timeStart ?? TimeStart, EstimatedStop = EstimatedStop, Devices = devices ?? Devices, Candidate = Candidate,
    };

    /// <summary>This status with <see cref="Candidate"/> set to <paramref name="candidate"/> (null clears it).</summary>
    public HashcatStatus WithCandidate(string? candidate) => new()
    {
        Status = Status, GuessBase = GuessBase, GuessMod = GuessMod, GuessBasePercent = GuessBasePercent,
        MaskLength = MaskLength, ProgressDone = ProgressDone, ProgressTotal = ProgressTotal, RestorePoint = RestorePoint,
        ResumedFrom = ResumedFrom, Rejected = Rejected, RecoveredHashes = RecoveredHashes, TotalHashes = TotalHashes,
        TimeStart = TimeStart, EstimatedStop = EstimatedStop, Devices = Devices, Candidate = candidate,
    };

    /// <summary>
    /// Text for a candidate's bytes: UTF-8 when they are valid UTF-8, else one character per byte (Latin-1), as hashcat
    /// prints a $HEX[] candidate's bytes.
    /// </summary>
    public static string CandidateText(ReadOnlySpan<byte> bytes)
    {
        try { return new System.Text.UTF8Encoding(false, true).GetString(bytes); }
        catch (System.Text.DecoderFallbackException) { return System.Text.Encoding.Latin1.GetString(bytes); }
    }

    /// <summary>
    /// hashcat cannot know how many candidates arrive through stdin and reports the total equal to what it has
    /// done (a full bar, no time left). RecoverKit knows the count it feeds, so a running attack uses that.
    /// </summary>
    public HashcatStatus WithStdinTotal(BigInteger candidates)
        => candidates <= 0 || Status != 3 ? this
            : With(progressTotal: (long)BigInteger.Max(BigInteger.Min(candidates, long.MaxValue), ProgressDone));

    public static HashcatStatus? TryParse(string line)
    {
        if (!line.StartsWith('{')) return null;
        try
        {
            using var doc = JsonDocument.Parse(line);
            var r = doc.RootElement;
            var guess = r.TryGetProperty("guess", out var g) ? g : default;
            long[] Pair(string name) => r.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Array
                ? p.EnumerateArray().Select(x => x.GetInt64()).ToArray() : [0, 0];
            var progress = Pair("progress");
            var rec = Pair("recovered_hashes");
            var devs = new List<DeviceSpeed>();
            if (r.TryGetProperty("devices", out var da))
                foreach (var d in da.EnumerateArray())
                    devs.Add(new DeviceSpeed
                    {
                        Id = d.TryGetProperty("device_id", out var id) ? id.GetInt32() : 0,
                        Name = d.TryGetProperty("device_name", out var n) ? n.GetString() ?? "" : "",
                        Type = d.TryGetProperty("device_type", out var t) ? t.GetString() ?? "" : "",
                        Speed = d.TryGetProperty("speed", out var s) ? s.GetDouble() : 0,
                        Temperature = d.TryGetProperty("temp", out var te) ? te.GetInt32() : -1,
                        Utilization = d.TryGetProperty("util", out var u) ? u.GetInt32() : -1,
                    });
            string? Str(JsonElement e, string name) => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            return new HashcatStatus
            {
                Status = r.TryGetProperty("status", out var st) ? st.GetInt32() : 0,
                GuessBase = Str(guess, "guess_base") ?? "",
                GuessMod = Str(guess, "guess_mod"),
                GuessBasePercent = guess.ValueKind == JsonValueKind.Object && guess.TryGetProperty("guess_base_percent", out var gp) ? gp.GetDouble() : 0,
                // Dictionary attacks report 4294967295 (unsigned -1): no mask length.
                MaskLength = guess.ValueKind == JsonValueKind.Object && guess.TryGetProperty("guess_mask_length", out var ml) && ml.ValueKind == JsonValueKind.Number
                             && ml.TryGetInt32(out var mlv) ? mlv : null,
                ProgressDone = progress.ElementAtOrDefault(0),
                ProgressTotal = progress.ElementAtOrDefault(1),
                RestorePoint = r.TryGetProperty("restore_point", out var rp) ? rp.GetInt64() : 0,
                Rejected = r.TryGetProperty("rejected", out var rj) ? rj.GetInt64() : 0,
                RecoveredHashes = (int)rec.ElementAtOrDefault(0),
                TotalHashes = (int)rec.ElementAtOrDefault(1),
                TimeStart = r.TryGetProperty("time_start", out var ts) ? ts.GetInt64() : 0,
                EstimatedStop = r.TryGetProperty("estimated_stop", out var es) ? es.GetInt64() : 0,
                Devices = devs,
            };
        }
        catch (JsonException) { return null; }
        catch (InvalidOperationException) { return null; }
        catch (FormatException) { return null; }
    }
}
