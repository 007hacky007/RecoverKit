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
}
