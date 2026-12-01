using System.Globalization;
using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.History;
using Xunit;

namespace RecoverKit.Tests;

public sealed class HistoryTextTests
{
    private static readonly DateTime Started = new(2026, 11, 28, 12, 0, 0, DateTimeKind.Utc);

    private static HistoryRun Run(SessionOutcome? outcome, string? password = null, DateTime? started = null, bool ended = true)
    {
        var start = started ?? Started;
        return new(0, "k1", "invoice.pdf", "/tmp/invoice.pdf", "PDF 1.7", start, ended ? start.AddMinutes(2) : null, outcome, null, false,
            password, null, "{}", []);
    }

    [Fact]
    public void FoundShowsThePassword() => Assert.Equal("Kaja1987", HistoryText.ResultText(Run(SessionOutcome.Found, "Kaja1987")));

    [Fact]
    public void EmptyPasswordIsMarked() => Assert.Equal("(empty)", HistoryText.ResultText(Run(SessionOutcome.Found, "")));

    [Fact]
    public void NotFoundText() => Assert.Equal("Not found", HistoryText.ResultText(Run(SessionOutcome.NotFound)));

    [Fact]
    public void UnfinishedRunIsInterrupted() => Assert.Equal("Interrupted", HistoryText.ResultText(Run(null, ended: false)));

    [Fact]
    public void OtherOutcomes()
    {
        Assert.Equal("Key recovered", HistoryText.ResultText(Run(SessionOutcome.KeyRecovered)));
        Assert.Equal("Stopped", HistoryText.ResultText(Run(SessionOutcome.Stopped)));
        Assert.Equal("Error", HistoryText.ResultText(Run(SessionOutcome.Error)));
    }

    [Fact]
    public void TriedBeforeSummary()
    {
        var culture = CultureInfo.CurrentCulture;
        var uiCulture = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = new CultureInfo("cs-CZ");
            var runs = new[]
            {
                Run(SessionOutcome.NotFound, started: Started),
                Run(SessionOutcome.Stopped, started: Started.AddDays(-1)),
                Run(SessionOutcome.Error, started: Started.AddDays(-2)),
            };
            Assert.Equal("Tried before: 3 runs, last 28.11.2026, not found.", HistoryText.TriedBeforeLine(runs));
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
            CultureInfo.CurrentUICulture = uiCulture;
        }
    }

    [Fact]
    public void SettingsLineReadsTheSnapshot()
    {
        const string json = """{"Strategy":"GpuOnly","Workload":3,"OptimizedKernels":true,"HybridCpuGpu":true,"GpuPowerLimit":false,"Priority":"Normal","Devices":["RTX 4090"]}""";
        Assert.Equal("GPU only, workload 3, optimized kernels, devices: RTX 4090", HistoryText.SettingsLine(json));
        Assert.Equal("", HistoryText.SettingsLine("not json"));
    }

    [Fact]
    public void SkippedLineText()
    {
        var step = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d?d", MinLength = 1, MaxLength = 2 };
        string date = Started.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);
        Assert.Equal($"Skipped: {step.Describe()}, already ran to the end on this file on {date} without finding the password.",
            HistoryText.SkippedLine(step, new ExhaustedStep("fp", "d", Started, 1)));
    }

    [Fact]
    public void OtherAttacksLineCapsAtFive()
    {
        Assert.Equal("", HistoryText.OtherAttacksLine([]));
        var rows = Enumerable.Range(1, 7).Select(i => new ExhaustedStep("f" + i, "attack " + i, Started, i)).ToList();
        string date = Started.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);
        string expected = "Tried before with other attacks, not found: " +
            string.Join(", ", Enumerable.Range(1, 5).Select(i => $"attack {i} ({date})")) + ", and 2 more";
        Assert.Equal(expected, HistoryText.OtherAttacksLine(rows));
        Assert.DoesNotContain("more", HistoryText.OtherAttacksLine(rows.Take(5).ToList()));
    }
}
