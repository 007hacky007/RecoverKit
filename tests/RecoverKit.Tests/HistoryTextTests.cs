using System.Globalization;
using RecoverKit.Core;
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
}
