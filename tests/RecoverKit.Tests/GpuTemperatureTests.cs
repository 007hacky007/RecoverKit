using RecoverKit.Core.Hashcat;
using Xunit;

namespace RecoverKit.Tests;

public class GpuTemperatureTests
{
    private sealed class Fixed(string name, int t) : ITemperatureSource
    {
        public string Name => name;
        public int ReadHottest() => t;
    }

    [Fact]
    public void CombinedSourceTakesHottestOfAnswering()
    {
        var c = new CombinedTemperatureSource([new Fixed("nvidia-smi", 60), new Fixed("intel", -1), new Fixed("intel2", 75)]);
        Assert.Equal(75, c.ReadHottest());
        Assert.Equal("nvidia-smi + intel + intel2", c.Name);
        Assert.Equal("a + b", new CombinedTemperatureSource([new Fixed("a", -1), new Fixed("b", -1)]).Name);
        Assert.Equal(-1, new CombinedTemperatureSource([new Fixed("a", -1), new Fixed("b", -1)]).ReadHottest());
    }

    [Fact]
    public void CombinedReadingsListEveryAnsweringSource()
    {
        var c = new CombinedTemperatureSource([new Fixed("nvidia-smi", 60), new Fixed("intel", -1)]);
        var r = Assert.Single(c.Read());
        Assert.Equal(new GpuReading("nvidia-smi", 60, -1.0, -1), r);
    }

    [Fact]
    public void WarmUpDetectsInTheBackground()
    {
        GpuTemperature.WarmUp();
        GpuTemperature.WarmUp();
        Assert.True(SpinWait.SpinUntil(() => GpuTemperature.Detected, TimeSpan.FromSeconds(30)));
    }

    [Fact]
    public void DetectOnThisMachineDoesNotThrow()
    {
        var ex = Record.Exception(() =>
        {
            _ = GpuTemperature.External;
            _ = GpuTemperature.Readings();
            _ = GpuTemperature.Current();
        });
        Assert.Null(ex);
        Assert.NotEmpty(GpuTemperature.DetectionLog);
    }
}
