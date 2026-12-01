using RecoverKit.Core.Attacks;

namespace RecoverKit.Core.History;

/// <summary>The outcome of the repeat check: steps to run, steps skipped with the earlier run that covered them, and other failed attacks on the file.</summary>
public sealed record RepeatPlan(
    IReadOnlyList<AttackSpec> Kept,
    IReadOnlyList<(AttackSpec Step, ExhaustedStep Earlier)> Skipped,
    IReadOnlyList<ExhaustedStep> OtherFailures)
{
    public bool AllSkipped => Kept.Count == 0 && Skipped.Count > 0;
}

/// <summary>Drops steps that already ran to the end on the same file without finding the password.</summary>
public static class RepeatCheck
{
    public static RepeatPlan Apply(IReadOnlyList<AttackSpec> steps, string fileKey, HistoryStore store, PlannerContext context, bool repeatFailed)
    {
        var all = new RepeatPlan(steps, [], []);
        if (repeatFailed) return all;
        try
        {
            var exhausted = store.Exhausted(fileKey);
            if (exhausted.Count == 0) return all;
            var byFingerprint = new Dictionary<string, ExhaustedStep>();
            foreach (var e in exhausted)   // newest first: keep the newest per fingerprint
                if (e.Fingerprint.Length > 0) byFingerprint.TryAdd(e.Fingerprint, e);

            var kept = new List<AttackSpec>();
            var skipped = new List<(AttackSpec, ExhaustedStep)>();
            var matched = new HashSet<string>();
            foreach (var step in steps)
            {
                string fp = StepFingerprint.Eligible(step) ? StepFingerprint.Of(step, context, store.FileHash) : "";
                if (fp.Length > 0 && byFingerprint.TryGetValue(fp, out var earlier))
                {
                    skipped.Add((step, earlier));
                    matched.Add(fp);
                }
                else kept.Add(step);
            }
            var others = byFingerprint.Values
                .Where(e => !matched.Contains(e.Fingerprint))
                .OrderByDescending(e => e.AtUtc).ThenByDescending(e => e.RunId)
                .ToList();
            return new RepeatPlan(kept, skipped, others);
        }
        catch (Exception ex) when (ex is not (OutOfMemoryException or StackOverflowException or AccessViolationException))
        {
            DebugLog.Warn("Attack history could not be checked for repeats: " + ex.Message);
            return all;
        }
    }
}
