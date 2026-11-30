using Xunit;
using System.Text;
using RecoverKit.Core;
using RecoverKit.Core.Attacks;

namespace RecoverKit.Tests;

public sealed class KnownPasswordsTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rk-known-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private string Pot(string name, params string[] lines)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllText(path, string.Join("\n", lines) + "\n");
        return path;
    }

    private string Out => Directory.CreateDirectory(Path.Combine(_dir, "out")).FullName;

    private string Written(AttackSpec? step) => step!.Dictionaries[0]!;

    [Fact]
    public void PlainAfterEachColonAndHexDecoded()
    {
        var pot = Pot("a.potfile", "hash:with:colons:secret", "h2:$HEX[613a62]", "h3:$HEX[ff00fe]");
        var list = KnownPasswords.Read([pot]);
        Assert.Equal(["secret", "colons:secret", "with:colons:secret", "a:b"], list.Take(4).Select(Encoding.UTF8.GetString));
        Assert.Equal(new byte[] { 0xff, 0x00, 0xfe }, list[4]);
        Assert.Equal(5, list.Count);
    }

    [Fact]
    public void RawPasswordWithColonsIsACandidate()
    {
        // Lines written raw by older versions of the CPU engine: "hash:a:b" holds the password "a:b".
        var pot = Pot("a.potfile", "$pdf$5*6*256:a:b", "$pdf$x:pass:word", "h:$HEX[61]");
        var list = KnownPasswords.Read([pot]).Select(Encoding.Latin1.GetString).ToList();
        Assert.Contains("a:b", list);
        Assert.Contains("pass:word", list);
        Assert.Contains("a", list);
        Assert.Equal(list.Count, list.Distinct().Count());
    }

    [Fact]
    public void Deduplicates()
    {
        var a = Pot("a.potfile", "h1:same", "h2:same", "h3:other");
        var b = Pot("b.potfile", "h4:same", "h5:$HEX[73616d65]");
        var list = KnownPasswords.Read([a, b]);
        Assert.Equal(["same", "other"], list.Select(Encoding.UTF8.GetString));
    }

    [Fact]
    public void SkipsEmptyPlainsAndMissingFiles()
    {
        var pot = Pot("a.potfile", "h:");
        Assert.Empty(KnownPasswords.Read([pot, Path.Combine(_dir, "missing.potfile")]));
    }

    [Fact]
    public void LineBreakPasswordsAreWrittenHexEncoded()
    {
        var pot = Pot("a.potfile", "h1:one", "h2:$HEX[610a62]", "h3:$HEX[610d62]", "h4:two");
        var step = KnownPasswords.Step(new Settings(), Out, [pot]);
        Assert.NotNull(step);
        Assert.Equal("one\n$HEX[610a62]\n$HEX[610d62]\ntwo\n", File.ReadAllText(Written(step)));
        Assert.Equal("Passwords found earlier (4)", step!.Describe());
    }

    [Fact]
    public void LiteralHexLookingPasswordIsWrittenHexEncoded()
    {
        // The dictionary readers decode "$HEX[..]" lines, so the literal password must not be written raw.
        var pot = Pot("a.potfile", "h:$HEX[" + Convert.ToHexString("$HEX[24]"u8.ToArray()).ToLowerInvariant() + "]");
        var list = KnownPasswords.Read([pot]);
        Assert.Equal("$HEX[24]", Encoding.UTF8.GetString(list.Single()));
        var path = Written(KnownPasswords.Step(new Settings(), Out, [pot]));
        Assert.Equal("$HEX[" + Convert.ToHexString("$HEX[24]"u8.ToArray()).ToLowerInvariant() + "]\n", File.ReadAllText(path));
        Assert.Equal(list.Single(), RecoverKit.Core.Hashcat.PasswordConfirmation.PlainBytes(File.ReadAllText(path).TrimEnd('\n')));
    }

    [Fact]
    public void NonUtf8BytesAreWrittenHexEncoded()
    {
        var pot = Pot("a.potfile", "h:$HEX[ff00fe]");
        var path = Written(KnownPasswords.Step(new Settings(), Out, [pot]));
        Assert.Equal("$HEX[ff00fe]\n", File.ReadAllText(path));
    }

    [Fact]
    public void FileStaysReadableAsUtf8ByTheWordlistReaders()
    {
        var pot = Pot("a.potfile", "h1:$HEX[" + Convert.ToHexString("heslo\u20ac"u8.ToArray()) + "]", "h2:$HEX[c5beefbfbd]", "h3:$HEX[ffc3a9]",
            "h4:$HEX[efbbbf61]", "h5:$HEX[6100 62]".Replace(" ", ""), "h6:plain");
        var step = KnownPasswords.Step(new Settings(), Out, [pot]);
        var path = Written(step);
        Assert.True(Wordlists.HashcatCanReadDirectly(path));
        var expected = KnownPasswords.Read([pot]);
        var lines = File.ReadAllText(path).TrimEnd('\n').Split('\n');
        Assert.Equal(expected.Count, lines.Length);
        for (int i = 0; i < lines.Length; i++)
            Assert.Equal(expected[i], RecoverKit.Core.Hashcat.PasswordConfirmation.PlainBytes(lines[i]));
        Assert.Contains("heslo\u20ac", lines);
    }

    [Fact]
    public void SameListSamePathChangedListNewPathAndOldKept()
    {
        var a = Written(KnownPasswords.Step(new Settings(), Out, [Pot("a.potfile", "h:one")]));
        Assert.Equal(a, Written(KnownPasswords.Step(new Settings(), Out, [Pot("a.potfile", "h:one")])));
        var b = Written(KnownPasswords.Step(new Settings(), Out, [Pot("a.potfile", "h:one", "h2:two")]));
        Assert.NotEqual(a, b);
        Assert.True(File.Exists(a));
        Assert.True(File.Exists(b));
        Assert.Matches(@"^known-passwords-[0-9a-f]{16}\.txt$", Path.GetFileName(a));
    }

    [Fact]
    public void NoStepWhenCacheDisabled()
    {
        var pot = Pot("a.potfile", "h:one");
        Assert.Null(KnownPasswords.Step(new Settings { DontUsePasswordCache = true }, Out, [pot]));
    }

    [Fact]
    public void NoStepWhenNothingFound()
    {
        var pot = Pot("a.potfile");
        Assert.Null(KnownPasswords.Step(new Settings(), Out, [pot]));
    }

    [Fact]
    public void StepIsLabelledWithCount()
    {
        var pot = Pot("a.potfile", "h1:one", "h2:two", "h3:three");
        var step = KnownPasswords.Step(new Settings(), Out, [pot])!;
        Assert.Equal("Passwords found earlier (3)", step.Describe());
        Assert.Equal(Out, Path.GetDirectoryName(step.Dictionaries[0]));
        Assert.True(File.Exists(step.Dictionaries[0]));
        Assert.Equal(AttackKind.Dictionary, step.Kind);
        Assert.Equal(RulesPreset.AsIs, step.Rules);
    }

    [Fact]
    public void NullStepRemovesExistingFiles()
    {
        var old = Path.Combine(Out, "known-passwords.txt");
        var named = Path.Combine(Out, "known-passwords-0123456789abcdef.txt");
        File.WriteAllText(old, "old\n");
        File.WriteAllText(named, "old\n");
        Assert.Null(KnownPasswords.Step(new Settings { DontUsePasswordCache = true }, Out, [Pot("a.potfile", "h:one")]));
        Assert.False(File.Exists(old));
        Assert.False(File.Exists(named));
        File.WriteAllText(old, "old\n");
        Assert.Null(KnownPasswords.Step(new Settings(), Out, [Pot("b.potfile")]));
        Assert.False(File.Exists(old));
    }

    [Fact]
    public void DeleteRemovesAllListsAndIgnoresMissingDir()
    {
        File.WriteAllText(Path.Combine(Out, "known-passwords.txt"), "x\n");
        File.WriteAllText(Path.Combine(Out, "known-passwords-0123456789abcdef.txt"), "x\n");
        File.WriteAllText(Path.Combine(Out, "other.txt"), "x\n");
        KnownPasswords.Delete(Out);
        Assert.Equal(["other.txt"], Directory.GetFiles(Out).Select(Path.GetFileName));
        KnownPasswords.Delete(Path.Combine(_dir, "missing"));
    }

    [Fact]
    public void FileIsUserOnlyOnUnix()
    {
        if (OperatingSystem.IsWindows()) return;
        var path = Written(KnownPasswords.Step(new Settings(), Out, [Pot("a.potfile", "h:one")]));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
    }
    [Fact]
    public void CpuEngineWritesColonPasswordsHexEncoded()
    {
        Assert.Equal("$HEX[613a62]", RecoverKit.Core.Native.NativeRunner.PotfilePlain("a:b"u8.ToArray()));
        Assert.Equal("plain!", RecoverKit.Core.Native.NativeRunner.PotfilePlain("plain!"u8.ToArray()));
        Assert.Equal("$HEX[610a]", RecoverKit.Core.Native.NativeRunner.PotfilePlain("a\n"u8.ToArray()));
        // Every reader of the cache line gets the password back.
        const string hash = "$pdf$5*6*256*-1028*1*16*00";
        var pot = Pot("own.potfile", hash + ":" + RecoverKit.Core.Native.NativeRunner.PotfilePlain("a:b"u8.ToArray()));
        var own = RecoverKit.Core.Hashcat.PasswordConfirmation.OwnEntries(pot, hash);
        Assert.Equal("a:b"u8.ToArray(), RecoverKit.Core.Hashcat.PasswordConfirmation.PlainBytes(own.Single()));
        Assert.Equal("a:b", RecoverKit.Core.Hashcat.HashcatTool.DecodePlain(own.Single()));
        Assert.Equal(["a:b"], KnownPasswords.Read([pot]).Select(Encoding.UTF8.GetString));
    }
    [Fact]
    public void StaleTemporaryAndTruncatedFilesAreNotUsed()
    {
        var pot = Pot("a.potfile", "h1:one", "h2:two");
        var path = Written(KnownPasswords.Step(new Settings(), Out, [pot]));
        File.Delete(path);
        string stem = Path.GetFileNameWithoutExtension(path);
        File.WriteAllText(Path.Combine(Out, stem + ".0123456789abcdef0123456789abcdef.tmp.txt"), "o");
        File.WriteAllText(path + ".tmp", "o");
        Assert.Equal(path, Written(KnownPasswords.Step(new Settings(), Out, [pot])));
        Assert.Equal("one\ntwo\n", File.ReadAllText(path));
        File.WriteAllText(path, "one\n");
        Assert.Equal(path, Written(KnownPasswords.Step(new Settings(), Out, [pot])));
        Assert.Equal("one\ntwo\n", File.ReadAllText(path));
        KnownPasswords.Delete(Out);
        Assert.Empty(Directory.GetFiles(Out, "known-passwords*.txt"));
    }

    [Fact]
    public void FailedWriteLeavesNoFile()
    {
        var pot = Pot("a.potfile", "h1:one", "h2:two");
        var step = KnownPasswords.Step(new Settings(), Out, [pot], f =>
        {
            f.SetLength(2);
            throw new IOException("disk full");
        });
        Assert.Null(step);
        Assert.Empty(Directory.GetFiles(Out));
        var path = Written(KnownPasswords.Step(new Settings(), Out, [pot]));
        Assert.Equal("one\ntwo\n", File.ReadAllText(path));
        Assert.Single(Directory.GetFiles(Out));
    }
}
