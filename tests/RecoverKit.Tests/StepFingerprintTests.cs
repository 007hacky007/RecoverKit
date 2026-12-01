using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.History;
using Xunit;

namespace RecoverKit.Tests;

public sealed class StepFingerprintTests
{
    private static AttackSpec Mask() => new() { Kind = AttackKind.Mask, HashcatMask = "?l?l?d", MinLength = 1, MaxLength = 3 };
    private static AttackSpec Dict(string p1 = "/tmp/a.txt") => new() { Kind = AttackKind.Dictionary, Dictionaries = [p1, "/tmp/b.txt", null, null] };
    private static readonly string RuleDir = MakeRuleDir();
    private static readonly PlannerContext Ctx = new() { DataPath = RuleDir };
    private static string MakeRuleDir()
    {
        string d = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rk-fp-rules-" + Guid.NewGuid().ToString("N"))).FullName;
        File.WriteAllText(Path.Combine(d, "best66.rule"), ":");
        File.WriteAllText(Path.Combine(d, "r.rule"), ":");
        return d;
    }
    private static string? Hash(string p) => "h:" + System.IO.Path.GetFileName(p);

    [Fact]
    public void SameSpecGivesSameFingerprint()
    {
        string a = StepFingerprint.Of(Mask(), Ctx, Hash);
        Assert.NotEmpty(a);
        Assert.Equal(a, StepFingerprint.Of(Mask(), Ctx, Hash));
    }

    [Fact]
    public void LabelAndKernelChoiceDoNotChangeIt()
    {
        var s = Mask();
        s.Label = "x";
        s.DictionaryKernel = new() { Pass = 2 };
        Assert.Equal(StepFingerprint.Of(Mask(), Ctx, Hash), StepFingerprint.Of(s, Ctx, Hash));
    }

    public static IEnumerable<object[]> Changes()
    {
        void Add(List<object[]> l, string name, Action<AttackSpec> change) => l.Add([name, change]);
        var l = new List<object[]>();
        Add(l, "Caps", s => s.Caps = !s.Caps);
        Add(l, "Smalls", s => s.Smalls = !s.Smalls);
        Add(l, "Digits", s => s.Digits = !s.Digits);
        Add(l, "Specials", s => s.Specials = !s.Specials);
        Add(l, "UseUserCharset", s => s.UseUserCharset = !s.UseUserCharset);
        Add(l, "UserCharset", s => s.UserCharset = "xyz");
        Add(l, "Alphabet", s => s.Alphabet = s.Alphabet + "x");
        Add(l, "MinLength", s => s.MinLength++);
        Add(l, "MaxLength", s => s.MaxLength++);
        Add(l, "Mask", s => s.Mask = "pass????");
        Add(l, "MaskSymbol", s => s.MaskSymbol = '#');
        Add(l, "CustomCharsets", s => s.CustomCharsets[0] = "abc");
        Add(l, "HashcatMask", s => s.HashcatMask = "?d?d?d");
        Add(l, "Increment", s => s.Increment = !s.Increment);
        Add(l, "Rules", s => s.Rules = RulesPreset.Simple);
        Add(l, "RulesFile", s => { s.Rules = RulesPreset.CustomFile; s.RulesFile = Path.Combine(RuleDir, "r.rule"); });
        Add(l, "Dictionaries1", s => s.Dictionaries[1] = "/tmp/c.txt");
        Add(l, "SkipShorterThan", s => s.SkipShorterThan = 4);
        Add(l, "SkipLongerThan", s => s.SkipLongerThan = 9);
        return l;
    }

    [Theory, MemberData(nameof(Changes))]
    public void EveryCandidateFieldChangesIt(string name, Action<AttackSpec> change)
    {
        var s = Dict();
        string before = StepFingerprint.Of(s, Ctx, Hash);
        change(s);
        string after = StepFingerprint.Of(s, Ctx, Hash);
        Assert.NotEmpty(after);
        Assert.True(before != after, name);
    }

    [Fact]
    public void BuiltBruteForceCharsetChangesIt()
    {
        // A change to the charset tables (same spec fields, other characters tried) must not match an earlier run.
        var s = new AttackSpec { Kind = AttackKind.BruteForce, Smalls = true, Alphabet = "Czech/Slovak", MinLength = 1, MaxLength = 4 };
        string real = StepFingerprint.Of(s, Ctx, Hash);
        Assert.Equal(real, StepFingerprint.Of(s, Ctx, Hash, Charsets.Build));
        Assert.NotEqual(real, StepFingerprint.Of(s, Ctx, Hash, a => Charsets.Build(a) + "q"));
        // Other kinds do not build a charset.
        Assert.Equal(StepFingerprint.Of(Mask(), Ctx, Hash), StepFingerprint.Of(Mask(), Ctx, Hash, _ => "x"));
    }

    [Fact]
    public void DictionaryContentChangesIt() =>
        Assert.NotEqual(StepFingerprint.Of(Dict(), Ctx, _ => "a"), StepFingerprint.Of(Dict(), Ctx, _ => "b"));

    [Fact]
    public void DictionaryPathDoesNotMatter() =>
        Assert.Equal(StepFingerprint.Of(Dict("/tmp/one.txt"), Ctx, _ => "same"), StepFingerprint.Of(Dict("/var/two.txt"), Ctx, _ => "same"));

    [Fact]
    public void UnreadableFileGivesEmpty()
    {
        Assert.Equal("", StepFingerprint.Of(Dict(), Ctx, _ => null));
        var s = Dict();
        s.Rules = RulesPreset.CustomFile;
        s.RulesFile = Path.Combine(RuleDir, "r.rule");
        Assert.Equal("", StepFingerprint.Of(s, Ctx, p => p.EndsWith(".rule") ? null : "h"));
    }

    [Fact]
    public void KeySearchAndStayAreNotEligible()
    {
        Assert.False(StepFingerprint.Eligible(new AttackSpec { Kind = AttackKind.KeySearch }));
        Assert.False(StepFingerprint.Eligible(new AttackSpec { Kind = AttackKind.StayZip }));
        Assert.True(StepFingerprint.Eligible(Dict()));
        Assert.True(StepFingerprint.Eligible(Mask()));
        Assert.True(StepFingerprint.Eligible(new AttackSpec { Kind = AttackKind.BruteForce }));
    }

    [Fact]
    public void StarNameAndFullPathGiveTheSameFingerprint()
    {
        string dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rk-fp-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            string f = Path.Combine(dir, "words.txt");
            File.WriteAllText(f, "x");
            var ctx = new PlannerContext { DataPath = dir };
            var byName = Dict("*words");
            var byPath = Dict(f);
            byName.Dictionaries[1] = byPath.Dictionaries[1] = f;
            string a = StepFingerprint.Of(byName, ctx, p => "h:" + Path.GetFileName(p));
            Assert.NotEmpty(a);
            Assert.Equal(a, StepFingerprint.Of(byPath, ctx, p => "h:" + Path.GetFileName(p)));
            Assert.Equal("", StepFingerprint.Of(Dict("*nothere"), ctx, Hash));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void PresetRuleFileContentChangesIt()
    {
        string dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rk-fp-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "best66.rule"), "x");
            var ctx = new PlannerContext { DataPath = dir };
            var s = Dict();
            s.Rules = RulesPreset.Simple;
            string a = StepFingerprint.Of(s, ctx, p => p.EndsWith(".rule") ? "r1" : "d");
            string b = StepFingerprint.Of(s, ctx, p => p.EndsWith(".rule") ? "r2" : "d");
            Assert.NotEmpty(a);
            Assert.NotEqual(a, b);
            Assert.Equal("", StepFingerprint.Of(s, new PlannerContext(), Hash));   // rule file not found
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void InvalidPathGivesEmpty() =>
        Assert.Equal("", StepFingerprint.Of(Dict("bad\0path"), Ctx, Hash));
}
