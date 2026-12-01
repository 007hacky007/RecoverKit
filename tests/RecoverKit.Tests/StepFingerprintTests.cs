using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.History;
using Xunit;

namespace RecoverKit.Tests;

public sealed class StepFingerprintTests
{
    private static AttackSpec Mask() => new() { Kind = AttackKind.Mask, HashcatMask = "?l?l?d", MinLength = 1, MaxLength = 3 };
    private static AttackSpec Dict(string p1 = "/tmp/a.txt") => new() { Kind = AttackKind.Dictionary, Dictionaries = [p1, "/tmp/b.txt", null, null] };
    private static string? Hash(string p) => "h:" + System.IO.Path.GetFileName(p);

    [Fact]
    public void SameSpecGivesSameFingerprint()
    {
        string a = StepFingerprint.Of(Mask(), Hash);
        Assert.NotEmpty(a);
        Assert.Equal(a, StepFingerprint.Of(Mask(), Hash));
    }

    [Fact]
    public void LabelAndKernelChoiceDoNotChangeIt()
    {
        var s = Mask();
        s.Label = "x";
        s.DictionaryKernel = new() { Pass = 2 };
        Assert.Equal(StepFingerprint.Of(Mask(), Hash), StepFingerprint.Of(s, Hash));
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
        Add(l, "RulesFile", s => { s.Rules = RulesPreset.CustomFile; s.RulesFile = "/tmp/r.rule"; });
        Add(l, "Dictionaries1", s => s.Dictionaries[1] = "/tmp/c.txt");
        Add(l, "SkipShorterThan", s => s.SkipShorterThan = 4);
        Add(l, "SkipLongerThan", s => s.SkipLongerThan = 9);
        return l;
    }

    [Theory, MemberData(nameof(Changes))]
    public void EveryCandidateFieldChangesIt(string name, Action<AttackSpec> change)
    {
        var s = Dict();
        string before = StepFingerprint.Of(s, Hash);
        change(s);
        string after = StepFingerprint.Of(s, Hash);
        Assert.NotEmpty(after);
        Assert.True(before != after, name);
    }

    [Fact]
    public void DictionaryContentChangesIt() =>
        Assert.NotEqual(StepFingerprint.Of(Dict(), _ => "a"), StepFingerprint.Of(Dict(), _ => "b"));

    [Fact]
    public void DictionaryPathDoesNotMatter() =>
        Assert.Equal(StepFingerprint.Of(Dict("/tmp/one.txt"), _ => "same"), StepFingerprint.Of(Dict("/var/two.txt"), _ => "same"));

    [Fact]
    public void UnreadableFileGivesEmpty()
    {
        Assert.Equal("", StepFingerprint.Of(Dict(), _ => null));
        var s = Dict();
        s.Rules = RulesPreset.CustomFile;
        s.RulesFile = "/tmp/r.rule";
        Assert.Equal("", StepFingerprint.Of(s, p => p.EndsWith(".rule") ? null : "h"));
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
}
