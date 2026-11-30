using RecoverKit.Core.Hashcat;
using Xunit;
using static RecoverKit.Core.Hashcat.HashcatStatus;

namespace RecoverKit.Tests;

public class TryingTextTests
{
    [Theory]
    [InlineData("STDIN")] [InlineData("stdin")] [InlineData("Pipe")] [InlineData("pipe")]
    public void PipedBaseShowsTheStepLabel(string guessBase)
        => Assert.Equal("Dictionary: rockyou.txt, rules: Check words «as is»",
            TryingText(new HashcatStatus { GuessBase = guessBase, Status = 3 }, "Dictionary: rockyou.txt, rules: Check words «as is»"));

    [Fact]
    public void PipedBaseKeepsTheRules()
        => Assert.Equal("Dictionary: a.txt + best64.rule",
            TryingText(new HashcatStatus { GuessBase = "STDIN", GuessMod = "/x/best64.rule" }, "Dictionary: a.txt"));

    [Fact]
    public void FileBaseIsUnchanged()
        => Assert.Equal("rockyou.txt", TryingText(new HashcatStatus { GuessBase = "/w/rockyou.txt" }, "Dictionary: rockyou.txt"));

    [Fact]
    public void PipedBaseWithoutLabelFallsBackToStatus()
        => Assert.Equal("Running", TryingText(new HashcatStatus { GuessBase = "STDIN", Status = 3 }, null));
}
