using System.Globalization;
using System.Text.Json;
using RecoverKit.Core.Attacks;

namespace RecoverKit.Core.History;

/// <summary>Texts the history window and the log show for recorded runs.</summary>
public static class HistoryText
{
    /// <summary>The Result column: the password when found ("(empty)" for an empty one), otherwise the outcome.</summary>
    public static string ResultText(HistoryRun r)
    {
        if (r.EndedUtc is null || r.Outcome is null) return "Interrupted";
        return r.Outcome.Value switch
        {
            SessionOutcome.Found or SessionOutcome.FoundInCache => r.Password is { Length: > 0 } p ? p : r.Password is null ? "Found" : "(empty)",
            SessionOutcome.KeyRecovered => "Key recovered",
            SessionOutcome.NotFound => "Not found",
            SessionOutcome.Stopped => "Stopped",
            _ => "Error",
        };
    }

    /// <summary>"Tried before: 3 runs, last 28.11.2026, not found." (the date in the current culture).</summary>
    public static string TriedBeforeLine(IReadOnlyList<HistoryRun> runs)
    {
        if (runs.Count == 0) return "";
        var last = runs.MaxBy(r => r.StartedUtc)!;
        string date = last.StartedUtc.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);
        string count = runs.Count == 1 ? "1 run" : $"{runs.Count} runs";
        return $"Tried before: {count}, last {date}, {Outcome(last)}.";
    }

    private static string Date(DateTime utc) => utc.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);

    /// <summary>Log line for a step dropped because it already ran to the end on this file.</summary>
    public static string SkippedLine(AttackSpec step, ExhaustedStep earlier) =>
        $"Skipped: {step.Describe()}, already ran to the end on this file on {Date(earlier.AtUtc)} without finding the password.";

    /// <summary>The history reason of a step the repeat check skipped: "already ran to the end on this file on 28.11.2026".</summary>
    public static string SkippedReason(ExhaustedStep earlier) => $"already ran to the end on this file on {Date(earlier.AtUtc)}";

    /// <summary>"Tried before with other attacks, not found: a (date), b (date), and N more"; at most 5 listed, "" when empty.</summary>
    public static string OtherAttacksLine(IReadOnlyList<ExhaustedStep> others)
    {
        if (others.Count == 0) return "";
        string list = string.Join(", ", others.Take(5).Select(o => $"{o.Description} ({Date(o.AtUtc)})"));
        string more = others.Count > 5 ? $", and {others.Count - 5} more" : "";
        return $"Tried before with other attacks, not found: {list}{more}";
    }

    public const string AllTriedLine = "Every chosen attack already ran to the end on this file without finding the password. Tick \"Repeat attacks that already failed\" to run them again.";

    /// <summary>The outcome in lower case, without the password.</summary>
    private static string Outcome(HistoryRun r)
    {
        if (r.EndedUtc is null || r.Outcome is null) return "interrupted";
        return r.Outcome.Value switch
        {
            SessionOutcome.Found or SessionOutcome.FoundInCache => "password found",
            SessionOutcome.KeyRecovered => "key recovered",
            SessionOutcome.NotFound => "not found",
            SessionOutcome.Stopped => "stopped",
            _ => "error",
        };
    }

    /// <summary>The recorded settings on one line: "GPU only, workload 3, optimized kernels, devices: RTX 4090".</summary>
    public static string SettingsLine(string settingsJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(settingsJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return "";
            var parts = new List<string>();
            if (Str(root, "Strategy") is { } strategy)
                parts.Add(strategy switch
                {
                    nameof(DeviceStrategy.GpuOnly) => "GPU only",
                    nameof(DeviceStrategy.FastGpu) => "GPU, CPU as fallback",
                    nameof(DeviceStrategy.GpuAndCpu) => "GPU and CPU",
                    nameof(DeviceStrategy.CpuOnly) => "CPU only",
                    _ => strategy,
                });
            if (root.TryGetProperty("Workload", out var w) && w.ValueKind == JsonValueKind.Number) parts.Add("workload " + w.GetRawText());
            if (Flag(root, "OptimizedKernels")) parts.Add("optimized kernels");
            if (Flag(root, "GpuPowerLimit")) parts.Add("GPU power limit");
            if (Str(root, "Priority") is { } priority && priority != nameof(ProcessPriority.Normal))
                parts.Add(priority switch { nameof(ProcessPriority.BelowNormal) => "below normal", _ => priority.ToLowerInvariant() } + " priority");
            if (root.TryGetProperty("Devices", out var d) && d.ValueKind == JsonValueKind.Array)
            {
                var names = d.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToArray();
                if (names.Length > 0) parts.Add("devices: " + string.Join(", ", names));
            }
            return string.Join(", ", parts);
        }
        catch (JsonException) { return ""; }
    }

    private static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static bool Flag(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
}
