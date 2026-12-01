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

    /// <summary>
    /// True when an interrupted session of the file (<paramref name="saved"/>) can continue: its steps, compared like
    /// <see cref="SameSteps"/>, are <paramref name="full"/> (the folder's steps for the file) in the same order with some of
    /// <paramref name="skipped"/> left out. Skipped steps are the repeat check's (instances of <paramref name="full"/>),
    /// proven to have run to the end without a find; a missing step that is not one of them means starting fresh.
    /// </summary>
    public static bool CanResume(IReadOnlyList<AttackSpec> saved, IReadOnlyList<AttackSpec> full, IReadOnlyCollection<AttackSpec> skipped)
    {
        var skip = new HashSet<AttackSpec>(skipped, ReferenceEqualityComparer.Instance);
        var a = Compared(saved).ToList();
        var b = full.Where(Counted).Select(s => (Text: s.Describe(), Optional: skip.Contains(s))).ToList();
        // can[i, j]: saved from i on matches full from j on.
        var can = new bool[a.Count + 1, b.Count + 1];
        can[a.Count, b.Count] = true;
        for (int j = b.Count - 1; j >= 0; j--) can[a.Count, j] = b[j].Optional && can[a.Count, j + 1];
        for (int i = a.Count - 1; i >= 0; i--)
            for (int j = b.Count - 1; j >= 0; j--)
                can[i, j] = string.Equals(a[i], b[j].Text, StringComparison.Ordinal) && can[i + 1, j + 1]
                            || b[j].Optional && can[i, j + 1];
        return can[0, 0];
    }

    /// <summary>The skipped steps an interrupted attack's saved steps do not include (compared by description, like <see cref="CanResume"/>).</summary>
    public static IReadOnlyList<(AttackSpec Step, History.ExhaustedStep Earlier)> NotIn(
        IReadOnlyList<(AttackSpec Step, History.ExhaustedStep Earlier)> skipped, IReadOnlyList<AttackSpec> saved)
    {
        var savedTexts = new HashSet<string>(Compared(saved), StringComparer.Ordinal);
        return skipped.Where(x => !savedTexts.Contains(x.Step.Describe())).ToList();
    }

    private static bool Counted(AttackSpec s) => s.Label is null && !PlannerAdded(s);

    private static IEnumerable<string> Compared(IEnumerable<AttackSpec> steps)
        => steps.Where(Counted).Select(s => s.Describe());

    /// <summary>A pass DictionaryKernelPlanner appended after the first pass of the step it came from.</summary>
    private static bool PlannerAdded(AttackSpec s) => s.DictionaryKernel is { Pass: 2 } or { RuleExpanded: true };
}
