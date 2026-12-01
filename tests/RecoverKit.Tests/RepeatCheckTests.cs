using Microsoft.Data.Sqlite;
using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.History;
using Xunit;

namespace RecoverKit.Tests;

public sealed class RepeatCheckTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rk-repeat-" + Guid.NewGuid().ToString("N"))).FullName;
    private static readonly PlannerContext Ctx = new() { DataPath = Path.GetTempPath() };
    private static readonly DateTime At = new(2026, 11, 28, 12, 0, 0, DateTimeKind.Utc);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private HistoryStore Store() => new(Path.Combine(_dir, "history.db"));
    private static AttackSpec Mask(string m = "?l?l?d") => new() { Kind = AttackKind.Mask, HashcatMask = m, MinLength = 1, MaxLength = 3 };
    private static AttackSpec KeySearch() => new() { Kind = AttackKind.KeySearch };
    private static string Fp(HistoryStore s, AttackSpec a) => StepFingerprint.Of(a, Ctx, s.FileHash);

    private static void Mark(HistoryStore s, string key, AttackSpec a) =>
        s.MarkExhausted(1, key, StepFingerprint.Of(a, Ctx, s.FileHash), a.Describe(), At);

    [Fact]
    public void ExhaustedStepIsSkipped()
    {
        var store = Store();
        Mark(store, "k1", Mask());
        var other = Mask("?d?d");
        var plan = RepeatCheck.Apply([Mask(), other], "k1", store, Ctx, false);
        Assert.Equal([other], plan.Kept);
        Assert.Single(plan.Skipped);
        Assert.Equal(Fp(store, Mask()), plan.Skipped[0].Earlier.Fingerprint);
        Assert.False(plan.AllSkipped);
    }

    [Fact]
    public void OtherFileKeyDoesNotCount()
    {
        var store = Store();
        Mark(store, "k2", Mask());
        var plan = RepeatCheck.Apply([Mask()], "k1", store, Ctx, false);
        Assert.Single(plan.Kept);
        Assert.Empty(plan.Skipped);
    }

    [Fact]
    public void RepeatFailedKeepsEverything()
    {
        var store = Store();
        Mark(store, "k1", Mask());
        var plan = RepeatCheck.Apply([Mask()], "k1", store, Ctx, true);
        Assert.Single(plan.Kept);
        Assert.Empty(plan.Skipped);
        Assert.Empty(plan.OtherFailures);
    }

    [Fact]
    public void AllStepsExhaustedMeansAllSkipped()
    {
        var store = Store();
        Mark(store, "k1", Mask());
        var plan = RepeatCheck.Apply([Mask()], "k1", store, Ctx, false);
        Assert.Empty(plan.Kept);
        Assert.True(plan.AllSkipped);
    }

    [Fact]
    public void KeySearchIsNeverSkipped()
    {
        var store = Store();
        store.MarkExhausted(1, "k1", StepFingerprint.Of(KeySearch(), Ctx, store.FileHash), "key", At);
        store.MarkExhausted(1, "k1", "", "blank", At);
        var plan = RepeatCheck.Apply([KeySearch()], "k1", store, Ctx, false);
        Assert.Single(plan.Kept);
        Assert.Empty(plan.Skipped);
    }

    [Fact]
    public void UnmatchedRowsBecomeOtherFailures()
    {
        var store = Store();
        string dict = Path.Combine(_dir, "a.txt");
        File.WriteAllText(dict, "x\n");
        var a = new AttackSpec { Kind = AttackKind.Dictionary, Dictionaries = [dict, null, null, null] };
        Mark(store, "k1", a);
        Mark(store, "k1", a);
        var plan = RepeatCheck.Apply([Mask()], "k1", store, Ctx, false);
        Assert.Single(plan.Kept);
        Assert.Single(plan.OtherFailures);
        Assert.Equal(Fp(store, a), plan.OtherFailures[0].Fingerprint);
    }

    [Fact]
    public void BrokenDatabaseKeepsEverything()
    {
        string dir = Directory.CreateDirectory(Path.Combine(_dir, "isdir.db")).FullName;
        var plan = RepeatCheck.Apply([Mask()], "k1", new HistoryStore(dir), Ctx, false);
        Assert.Single(plan.Kept);
        Assert.Empty(plan.Skipped);
        Assert.Empty(plan.OtherFailures);
    }
}
