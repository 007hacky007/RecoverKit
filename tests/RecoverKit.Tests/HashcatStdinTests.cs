using RecoverKit.Core.Hashcat;
using Xunit;

namespace RecoverKit.Tests;

public class HashcatStdinTests
{
    [Fact]
    public void HashcatNeverGetsTheConsoleAsStdin()
    {
        using var t = new TempDir();
        var tool = FakeTool(t.Path);
        Assert.True(tool.StartInfo(["-m", "0", "hash", "-a", "0", "words.txt"]).RedirectStandardInput);
        Assert.True(tool.StartInfo(["--stdout", "-a", "3", "?d"]).RedirectStandardInput);
    }

    [Fact]
    public async Task RunAsyncClosesStdinWhenItFeedsNothing()
    {
        if (OperatingSystem.IsWindows()) return;
        using var t = new TempDir();
        var tool = FakeTool(t.Path);
        var (code, output, _) = await tool.RunAsync(["-m", "0", "--show"], TimeSpan.FromSeconds(20));
        Assert.Equal(0, code);
        Assert.Equal("closed", output.Trim());
        (_, output, _) = await tool.RunAsync(["-m", "0", "--show"], TimeSpan.FromSeconds(20), stdin: "word\n");
        Assert.Equal("data", output.Trim());
    }

    private static HashcatTool FakeTool(string dir)
    {
        string exe = Path.Combine(dir, OperatingSystem.IsWindows() ? "hashcat.cmd" : "hashcat");
        File.WriteAllText(exe, OperatingSystem.IsWindows() ? "@echo v8.0.0\r\n" : """
            #!/bin/sh
            if [ "$1" = "--version" ]; then echo v8.0.0; exit; fi
            if [ -t 0 ]; then echo terminal; elif [ ! -p /dev/stdin ]; then echo inherited; elif read -r line; then echo data; else echo closed; fi
            """);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(exe, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return HashcatTool.Locate(exe, dir, dir)!;
    }

    private sealed class TempDir : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("rk-stdin").FullName;
        public void Dispose() => Directory.Delete(Path, true);
    }
}
