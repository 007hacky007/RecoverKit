using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;

namespace RecoverKit.Core.Folder;

/// <summary>Which steps a folder run uses for each file.</summary>
public static class FolderPlan
{
    public const string Automatic = "Automatic (each file's default scenario)";
    public const string Custom = "Custom steps";

    /// <summary>
    /// The steps for one file of the queue, cloned: the file format's default scenario (Automatic), the
    /// named scenario, or the custom steps without format-specific kinds. <paramref name="known"/> (the
    /// known passwords step) comes first when given. A scenario name that no longer exists falls back
    /// to the automatic choice; with no scenarios at all only the known step is returned.
    /// </summary>
    public static IReadOnlyList<AttackSpec> StepsFor(FolderQueue q, HashTarget target, IReadOnlyList<Scenario> scenarios, AttackSpec? known)
    {
        IEnumerable<AttackSpec> chosen;
        if (q.Choice == Custom)
            chosen = (q.CustomSteps ?? []).Where(s => s.Kind is not (AttackKind.KeySearch or AttackKind.StayZip));
        else
        {
            var scenario = q.Choice == Automatic ? null : scenarios.FirstOrDefault(s => s.Name == q.Choice);
            scenario ??= scenarios.FirstOrDefault(s => s.DefaultFor.Contains(target.FormatId)) ?? scenarios.FirstOrDefault();
            chosen = scenario?.Steps ?? [];
        }
        var steps = new List<AttackSpec>();
        if (known is not null) steps.Add(known);
        steps.AddRange(chosen);
        // Cloned without planner state, so no kernel plan is shared between files or with the scenario list.
        return steps.Select(s => { var c = s.Clone(); c.DictionaryKernel = null; return c; }).ToList();
    }

    /// <summary>
    /// True when both lists run the same steps, ignoring labelled ones (the known passwords step, whose count
    /// changes) and the passes the dictionary planner added after a step it split (the pure long-word pass
    /// and the expanded rules passes), so a saved session the planner expanded still matches its folder steps.
    /// </summary>
    public static bool SameSteps(IReadOnlyList<AttackSpec> a, IReadOnlyList<AttackSpec> b)
        => Compared(a).SequenceEqual(Compared(b), StringComparer.Ordinal);

    private static IEnumerable<string> Compared(IEnumerable<AttackSpec> steps)
        => steps.Where(s => s.Label is null && !PlannerAdded(s)).Select(s => s.Describe());

    /// <summary>A pass DictionaryKernelPlanner appended after the first pass of the step it came from.</summary>
    private static bool PlannerAdded(AttackSpec s) => s.DictionaryKernel is { Pass: 2 } or { RuleExpanded: true };
}
