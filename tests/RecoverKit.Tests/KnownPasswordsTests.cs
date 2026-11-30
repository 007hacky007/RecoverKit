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

    private string Out => Path.Combine(_dir, "known.txt");

    [Fact]
    public void PlainAfterLastColonAndHexDecoded()
    {
        var pot = Pot("a.potfile", "hash:with:colons:secret", "h2:$HEX[613a62]", "h3:$HEX[ff00fe]");
        var list = KnownPasswords.Read([pot]);
        Assert.Equal(["secret", "a:b"], list.Take(2).Select(Encoding.UTF8.GetString));
        Assert.Equal(new byte[] { 0xff, 0x00, 0xfe }, list[2]);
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
        Assert.Equal("one\n$HEX[610a62]\n$HEX[610d62]\ntwo\n", File.ReadAllText(Out));
        Assert.Equal("Passwords found earlier (4)", step!.Describe());
    }

    [Fact]
    public void LiteralHexLookingPasswordIsWrittenHexEncoded()
    {
        // The dictionary readers decode "$HEX[..]" lines, so the literal password must not be written raw.
        var pot = Pot("a.potfile", "h:$HEX[" + Convert.ToHexString("$HEX[24]"u8.ToArray()).ToLowerInvariant() + "]");
        var list = KnownPasswords.Read([pot]);
        Assert.Equal("$HEX[24]", Encoding.UTF8.GetString(list.Single()));
        KnownPasswords.Step(new Settings(), Out, [pot]);
        Assert.Equal("$HEX[" + Convert.ToHexString("$HEX[24]"u8.ToArray()).ToLowerInvariant() + "]\n", File.ReadAllText(Out));
        Assert.Equal(list.Single(), RecoverKit.Core.Hashcat.PasswordConfirmation.PlainBytes(File.ReadAllText(Out).TrimEnd('\n')));
    }

    [Fact]
    public void NonUtf8BytesAreWrittenRaw()
    {
        var pot = Pot("a.potfile", "h:$HEX[ff00fe]");
        KnownPasswords.Step(new Settings(), Out, [pot]);
        Assert.Equal(new byte[] { 0xff, 0x00, 0xfe, (byte)'\n' }, File.ReadAllBytes(Out));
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
        Assert.Equal(Out, step.Dictionaries[0]);
        Assert.Equal(AttackKind.Dictionary, step.Kind);
        Assert.Equal(RulesPreset.AsIs, step.Rules);
    }

    [Fact]
    public void NullStepRemovesExistingFile()
    {
        File.WriteAllText(Out, "old\n");
        Assert.Null(KnownPasswords.Step(new Settings { DontUsePasswordCache = true }, Out, [Pot("a.potfile", "h:one")]));
        Assert.False(File.Exists(Out));
        File.WriteAllText(Out, "old\n");
        Assert.Null(KnownPasswords.Step(new Settings(), Out, [Pot("b.potfile")]));
        Assert.False(File.Exists(Out));
    }

    [Fact]
    public void DeleteIgnoresMissingFile() => KnownPasswords.Delete(new Settings());

    [Fact]
    public void FileIsUserOnlyOnUnix()
    {
        if (OperatingSystem.IsWindows()) return;
        KnownPasswords.Step(new Settings(), Out, [Pot("a.potfile", "h:one")]);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Out));
    }
}
