using Xunit;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Folder;
using RecoverKit.Core.Formats;

namespace RecoverKit.Tests;

public sealed class FolderPlanTests
{
    private static readonly List<Scenario> Scenarios = ScenarioParser.LoadDefault();

    private static HashTarget Target(string id) => new()
    {
        FormatId = id, FormatName = id, Protection = "test", Modes = [10700], HashLines = "h",
    };

    private static FolderQueue Queue(string choice, List<AttackSpec>? custom = null) => new() { Folder = "x", Choice = choice, CustomSteps = custom };

    private static AttackSpec Dictionary => new() { Kind = AttackKind.Dictionary, Dictionaries = ["words.txt", null, null, null] };
    private static AttackSpec Mask => new() { Kind = AttackKind.Mask, HashcatMask = "?d?d?d?d" };
    private static AttackSpec Known(int n) => new() { Kind = AttackKind.Dictionary, Label = $"Passwords found earlier ({n})", Dictionaries = ["known.txt", null, null, null] };

    private static IEnumerable<string> Described(IEnumerable<AttackSpec> steps) => steps.Select(s => s.Describe());

    [Fact]
    public void AutomaticUsesTheFormatDefault()
    {
        var slow = Scenarios.Single(s => s.Name.StartsWith("Slow formats", StringComparison.Ordinal));
        var steps = FolderPlan.StepsFor(Queue(FolderPlan.Automatic), Target("PDF6"), Scenarios, null);
        Assert.Equal(Described(slow.Steps), Described(steps));
        Assert.DoesNotContain(steps, s => slow.Steps.Contains(s));
    }

    [Fact]
    public void AutomaticFallsBackToFirstScenario()
    {
        var steps = FolderPlan.StepsFor(Queue(FolderPlan.Automatic), Target("XXXX"), Scenarios, null);
        Assert.Equal(Described(Scenarios[0].Steps), Described(steps));
    }

    [Fact]
    public void NamedScenarioUsesItsSteps()
    {
        var quick = Scenarios.Single(s => s.Name.StartsWith("Quick brute force", StringComparison.Ordinal));
        var steps = FolderPlan.StepsFor(Queue(quick.Name), Target("PDF6"), Scenarios, null);
        Assert.Equal(Described(quick.Steps), Described(steps));
    }

    [Fact]
    public void CustomDropsFormatSpecificSteps()
    {
        var custom = new List<AttackSpec> { Dictionary, new() { Kind = AttackKind.StayZip }, new() { Kind = AttackKind.KeySearch }, Mask };
        var steps = FolderPlan.StepsFor(Queue(FolderPlan.Custom, custom), Target("ZIPC"), Scenarios, null);
        Assert.Equal([AttackKind.Dictionary, AttackKind.Mask], steps.Select(s => s.Kind));
        Assert.NotSame(custom[0], steps[0]);
    }

    [Fact]
    public void NoScenariosGivesOnlyTheKnownStep()
    {
        Assert.Equal(["Passwords found earlier (2)"], Described(FolderPlan.StepsFor(Queue(FolderPlan.Automatic), Target("PDF6"), [], Known(2))));
        Assert.Empty(FolderPlan.StepsFor(Queue("Gone"), Target("PDF6"), [], null));
    }

    [Fact]
    public void StepsCarryNoPlannerState()
    {
        var planned = Dictionary;
        planned.DictionaryKernel = new DictionaryKernelPass();
        var known = Known(1);
        known.DictionaryKernel = new DictionaryKernelPass();
        var steps = FolderPlan.StepsFor(Queue(FolderPlan.Custom, [planned]), Target("ZIPC"), Scenarios, known);
        Assert.All(steps, s => Assert.Null(s.DictionaryKernel));
        Assert.NotNull(planned.DictionaryKernel);
        Assert.NotSame(known, steps[0]);
    }

    [Fact]
    public void KnownStepComesFirst()
    {
        var steps = FolderPlan.StepsFor(Queue(FolderPlan.Custom, [Dictionary, Mask]), Target("ZIPC"), Scenarios, Known(3));
        Assert.Equal(["Passwords found earlier (3)", Dictionary.Describe(), Mask.Describe()], Described(steps));
    }

    [Fact]
    public void SameStepsIgnoresKnownPasswordsCount()
    {
        Assert.True(FolderPlan.SameSteps([Known(3), Dictionary], [Known(5), Dictionary]));
        Assert.True(FolderPlan.SameSteps([Known(3), Dictionary], [Dictionary]));
        Assert.False(FolderPlan.SameSteps([Dictionary], [Mask]));
        Assert.False(FolderPlan.SameSteps([Dictionary, Mask], [Mask, Dictionary]));
    }
    private static AttackSpec Planned(DictionaryKernelPass pass) { var s = Dictionary; s.DictionaryKernel = pass; return s; }

    [Fact]
    public void SameStepsMatchesASessionThePlannerSplit()
    {
        var split = new List<AttackSpec>
        {
            Mask,
            Planned(new DictionaryKernelPass { Optimized = true, Pass = 1 }),
            Planned(new DictionaryKernelPass { Optimized = false, Pass = 2 }),
        };
        Assert.True(FolderPlan.SameSteps(split, [Mask, Dictionary]));
        Assert.True(FolderPlan.SameSteps([Mask, Dictionary], split));
        var rescued = new List<AttackSpec>
        {
            Known(2), Mask,
            Planned(new DictionaryKernelPass { Optimized = false }),
            Planned(new DictionaryKernelPass { Pass = 3, RuleExpanded = true }),
        };
        Assert.True(FolderPlan.SameSteps(rescued, [Known(4), Mask, Dictionary]));
    }

    [Fact]
    public void SameStepsStillSeesADifferentList()
    {
        var split = new List<AttackSpec>
        {
            Mask,
            Planned(new DictionaryKernelPass { Optimized = true, Pass = 1 }),
            Planned(new DictionaryKernelPass { Optimized = false, Pass = 2 }),
        };
        Assert.False(FolderPlan.SameSteps(split, [Mask, Dictionary, Dictionary]));
        Assert.False(FolderPlan.SameSteps(split, [Mask]));
        Assert.False(FolderPlan.SameSteps(split, [Dictionary, Mask]));
    }
    private static AttackSpec Brute => new() { Kind = AttackKind.BruteForce, Digits = true, MinLength = 1, MaxLength = 4 };

    [Fact]
    public void CanResumeOnAnExactMatch()
    {
        List<AttackSpec> full = [Known(2), Dictionary, Mask, Brute];
        Assert.True(FolderPlan.CanResume([Known(3), Dictionary, Mask, Brute], full, [full[1]]));
    }

    [Fact]
    public void CanResumeWhenTheSavedRunLacksSkippedSteps()
    {
        List<AttackSpec> full = [Known(2), Dictionary, Mask, Brute];
        // The dictionary failed before the interrupted run started; that run then finished the mask before it was stopped.
        Assert.True(FolderPlan.CanResume([Known(2), Mask, Brute], full, [full[0], full[1], full[2]]));
        Assert.True(FolderPlan.CanResume([Mask, Brute], full, [full[1]]));
    }

    [Fact]
    public void CannotResumeWhenTheSavedRunLacksAStepThatWasNotSkipped()
    {
        List<AttackSpec> full = [Known(2), Dictionary, Mask, Brute];
        Assert.False(FolderPlan.CanResume([Known(2), Brute], full, [full[1]]));
        Assert.False(FolderPlan.CanResume([Dictionary, Mask], full, [full[1], full[2]]));
    }

    [Fact]
    public void CannotResumeAReorderedRun()
    {
        List<AttackSpec> full = [Dictionary, Mask, Brute];
        Assert.False(FolderPlan.CanResume([Brute, Mask], full, [full[0]]));
        Assert.False(FolderPlan.CanResume([Mask, Dictionary, Brute], full, [full[0], full[1]]));
    }

    [Fact]
    public void CanResumeWithoutSkippedStepsNeedsTheSameSteps()
    {
        List<AttackSpec> full = [Known(2), Dictionary, Mask];
        Assert.True(FolderPlan.CanResume([Known(4), Dictionary, Mask], full, []));
        Assert.False(FolderPlan.CanResume([Mask], full, []));
        Assert.False(FolderPlan.CanResume([Dictionary, Mask, Brute], full, []));
        // Skipped steps are matched by reference: an equal step that is not the skipped instance does not count.
        Assert.False(FolderPlan.CanResume([Mask], full, [Dictionary]));
    }
    [Fact]
    public void NotInKeepsOnlySkippedStepsTheSavedRunDoesNotInclude()
    {
        var earlier = new RecoverKit.Core.History.ExhaustedStep("fp", "x", DateTime.UtcNow, 1);
        List<AttackSpec> full = [Dictionary, Mask, Brute];
        // A fresh copy as loaded from the saved session: matched by description, not by reference.
        var left = FolderPlan.NotIn([(full[0], earlier), (full[1], earlier)], [Mask, Brute]);
        Assert.Same(full[0], Assert.Single(left).Step);
    }
}
