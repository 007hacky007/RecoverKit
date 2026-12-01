using System.Runtime.InteropServices;
using RecoverKit.Core.Hashcat;
using Xunit;

namespace RecoverKit.Tests;

public class IntelTelemetryTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);

    /// <summary>Returns the queued samples one call at a time; the last one repeats.</summary>
    private sealed class FakeIntelApi(bool init, params IReadOnlyList<IntelDeviceSample>[] samples) : IIntelApi
    {
        private int _next;
        public int SampleCalls;
        public ManualResetEventSlim? Block;
        public string Name => "Intel Fake";
        public bool Init() => init;

        public IReadOnlyList<IntelDeviceSample> Sample()
        {
            SampleCalls++;
            Block?.Wait();
            var s = samples[Math.Min(_next, samples.Length - 1)];
            _next++;
            return s;
        }
    }

    private static IntelDeviceSample Dev(string name, double? t, double? joules = null, double seconds = 0, int? fan = null, string? error = null)
        => new(name, t, joules, T0.AddSeconds(seconds), fan, error);

    private static IntelGpuSource Source(IIntelApi api) => IntelGpuSource.TryCreate(api)!;

    [Fact]
    public void TemperatureIsReadFromSample()
    {
        var src = Source(new FakeIntelApi(true, [Dev("Intel(R) Arc(TM) A380 Graphics", 54.4, fan: 1200)]));
        Assert.Equal(54, src.ReadHottest());
        var r = Assert.Single(src.Read());
        Assert.Equal("Intel(R) Arc(TM) A380 Graphics", r.Device);
        Assert.Equal(54, r.TemperatureC);
        Assert.Equal(1200, r.FanRpm);
        Assert.Equal("Intel Fake", src.Name);
    }

    [Fact]
    public void ImplausibleValuesAreIgnored()
    {
        var src = Source(new FakeIntelApi(true, [Dev("a", -5), Dev("b", 0), Dev("c", 200), Dev("d", double.NaN), Dev("e", null)]));
        Assert.Equal(-1, src.ReadHottest());
        Assert.All(src.Read(), r => Assert.Equal(-1, r.TemperatureC));
    }

    [Fact]
    public void PowerComesFromEnergyDelta()
    {
        var src = Source(new FakeIntelApi(true, [Dev("arc", 50, 100, 0)], [Dev("arc", 50, 160, 2)]));
        Assert.Equal(-1.0, Assert.Single(src.Read()).PowerWatts);
        Assert.Equal(30.0, Assert.Single(src.Read()).PowerWatts, 6);
    }

    [Fact]
    public void EnergyCounterGoingBackwardsGivesNoPower()
    {
        var src = Source(new FakeIntelApi(true, [Dev("arc", 50, 100, 0)], [Dev("arc", 50, 40, 2)], [Dev("arc", 50, 60, 4)]));
        src.Read();
        Assert.Equal(-1.0, Assert.Single(src.Read()).PowerWatts);
        Assert.Equal(10.0, Assert.Single(src.Read()).PowerWatts, 6);   // the new counter base is used from then on
    }

    [Fact]
    public void PowerIsComputedOverAtLeastOneSecond()
    {
        // Readers a few milliseconds apart must not turn counter noise into a power reading or move the baseline.
        var src = Source(new FakeIntelApi(true,
            [Dev("arc", 50, 100, 0)],
            [Dev("arc", 50, 100.5, 0.01)],   // 50 W over 10 ms: too short, no power yet
            [Dev("arc", 50, 140, 2)],        // 20 W over 2 s from the first baseline
            [Dev("arc", 50, 140.9, 2.02)],   // 45 W over 20 ms: the last power is kept
            [Dev("arc", 50, 170, 3)]));      // 30 W over 1 s from the 2 s baseline
        Assert.Equal(-1.0, Assert.Single(src.Read()).PowerWatts);
        Assert.Equal(-1.0, Assert.Single(src.Read()).PowerWatts);
        Assert.Equal(20.0, Assert.Single(src.Read()).PowerWatts, 6);
        Assert.Equal(20.0, Assert.Single(src.Read()).PowerWatts, 6);
        Assert.Equal(30.0, Assert.Single(src.Read()).PowerWatts, 6);
    }

    [Fact]
    public void HottestDeviceWins()
    {
        var src = Source(new FakeIntelApi(true, [Dev("Intel(R) UHD Graphics", 48), Dev("Intel(R) Arc(TM) A380 Graphics", 71)]));
        Assert.Equal(71, src.ReadHottest());
        Assert.Equal(2, src.Read().Count);
    }

    [Fact]
    public void FailedInitGivesNoSource()
    {
        Assert.Null(IntelGpuSource.TryCreate(new FakeIntelApi(false, [Dev("arc", 50)])));
    }

    [Fact]
    public void SampleErrorsAreLoggedAndPartialValuesKept()
    {
        var src = Source(new FakeIntelApi(true, [Dev("arc", 52, error: "ctlPowerTelemetryGet returned 0x40000009")]));
        Assert.Equal(52, src.ReadHottest());
        Assert.Contains(GpuTemperature.DetectionLog, l => l.Contains("0x40000009"));
    }

    [Fact]
    public void SampleTimeoutsGiveNoReadingAndDisableTheSourceAfterThree()
    {
        using var block = new ManualResetEventSlim(false);
        var api = new FakeIntelApi(true, [Dev("arc", 60)]) { Block = block };
        var src = IntelGpuSource.TryCreate(api, TimeSpan.FromMilliseconds(50))!;
        Assert.Equal(-1, src.ReadHottest());
        Assert.Equal(-1, src.ReadHottest());
        Assert.Equal(-1, src.ReadHottest());
        Assert.True(src.Disabled);
        Assert.Equal(1, api.SampleCalls);                   // a hung call is waited for, never stacked
        block.Set();
        Thread.Sleep(100);
        Assert.Equal(-1, src.ReadHottest());                // disabled for the session
        Assert.Equal(1, api.SampleCalls);
    }

    [Fact]
    public void OnlyTimeoutsInARowDisableTheSource()
    {
        var gate = new SemaphoreSlim(0);
        var api = new FuncApi(() => { gate.Wait(); return [Dev("arc", 60)]; });
        var src = IntelGpuSource.TryCreate(api, TimeSpan.FromMilliseconds(300))!;
        Assert.Equal(-1, src.ReadHottest());
        Assert.Equal(-1, src.ReadHottest());                // two timeouts in a row
        gate.Release();
        Assert.Equal(60, src.ReadHottest());                // the stuck call finishes: the count resets
        Assert.Equal(-1, src.ReadHottest());
        Assert.Equal(-1, src.ReadHottest());
        Assert.False(src.Disabled);
        Assert.Equal(-1, src.ReadHottest());
        Assert.True(src.Disabled);
        gate.Release(10);
    }

    private sealed class FuncApi(Func<IReadOnlyList<IntelDeviceSample>> sample) : IIntelApi
    {
        public string Name => "Intel Func";
        public bool Init() => true;
        public IReadOnlyList<IntelDeviceSample> Sample() => sample();
    }

    [Fact]
    public void FailedZesInitNeverFallsBackToZeInit()
    {
        int ze = 0;
        Assert.Null(LevelZeroApi.ChooseInit(true, () => null, () => { ze++; return [(IntPtr)1]; }));
        Assert.Null(LevelZeroApi.ChooseInit(true, () => null, () => { ze++; return [(IntPtr)1]; }));
        Assert.Equal(0, ze);
        Assert.Single(LevelZeroApi.ChooseInit(false, () => throw new InvalidOperationException("zesInit must not run"), () => { ze++; return [(IntPtr)1]; })!);
        Assert.Equal(1, ze);
    }

    [Fact]
    public void ThrowingSampleGivesNoReading()
    {
        var src = Source(new ThrowingApi());
        Assert.Equal(-1, src.ReadHottest());
        Assert.Empty(src.Read());
    }

    private sealed class ThrowingApi : IIntelApi
    {
        public string Name => "Intel Throwing";
        public bool Init() => true;
        public IReadOnlyList<IntelDeviceSample> Sample() => throw new InvalidOperationException("boom");
    }

    // Sizes and offsets from igcl_api.h and zes_api.h/ze_api.h (checked with clang for x86_64-pc-windows-msvc).
    [Fact]
    public unsafe void IgclStructLayoutsMatchTheHeader()
    {
        Assert.Equal(16, sizeof(IntelNative.CtlApplicationId));
        Assert.Equal(36, sizeof(IntelNative.CtlInitArgs));
        Assert.Equal(8, (int)Marshal.OffsetOf<IntelNative.CtlInitArgs>("AppVersion"));
        Assert.Equal(12, (int)Marshal.OffsetOf<IntelNative.CtlInitArgs>("Flags"));
        Assert.Equal(16, (int)Marshal.OffsetOf<IntelNative.CtlInitArgs>("SupportedVersion"));
        Assert.Equal(20, (int)Marshal.OffsetOf<IntelNative.CtlInitArgs>("ApplicationUID"));

        Assert.Equal(320, sizeof(IntelNative.CtlDeviceAdapterProperties));
        Assert.Equal(8, (int)Marshal.OffsetOf<IntelNative.CtlDeviceAdapterProperties>("pDeviceID"));
        Assert.Equal(16, (int)Marshal.OffsetOf<IntelNative.CtlDeviceAdapterProperties>("device_id_size"));
        Assert.Equal(20, (int)Marshal.OffsetOf<IntelNative.CtlDeviceAdapterProperties>("device_type"));
        Assert.Equal(32, (int)Marshal.OffsetOf<IntelNative.CtlDeviceAdapterProperties>("driver_version"));
        Assert.Equal(64, (int)Marshal.OffsetOf<IntelNative.CtlDeviceAdapterProperties>("pci_vendor_id"));
        Assert.Equal(88, (int)Marshal.OffsetOf<IntelNative.CtlDeviceAdapterProperties>("name"));
        Assert.Equal(188, (int)Marshal.OffsetOf<IntelNative.CtlDeviceAdapterProperties>("graphics_adapter_properties"));
        Assert.Equal(204, (int)Marshal.OffsetOf<IntelNative.CtlDeviceAdapterProperties>("num_xe_cores"));
        Assert.Equal(208, (int)Marshal.OffsetOf<IntelNative.CtlDeviceAdapterProperties>("reserved"));

        Assert.Equal(24, sizeof(IntelNative.CtlOcTelemetryItem));
        Assert.Equal(4, (int)Marshal.OffsetOf<IntelNative.CtlOcTelemetryItem>("units"));
        Assert.Equal(8, (int)Marshal.OffsetOf<IntelNative.CtlOcTelemetryItem>("type"));
        Assert.Equal(16, (int)Marshal.OffsetOf<IntelNative.CtlOcTelemetryItem>("value"));
        Assert.Equal(56, sizeof(IntelNative.CtlPsuInfo));

        Assert.Equal(1024, sizeof(IntelNative.CtlPowerTelemetry));
        Assert.Equal(8, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("timeStamp"));
        Assert.Equal(32, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("gpuEnergyCounter"));
        Assert.Equal(104, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("gpuCurrentTemperature"));
        Assert.Equal(200, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("gpuPowerLimited"));
        Assert.Equal(208, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("vramEnergyCounter"));
        Assert.Equal(352, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("vramCurrentTemperature"));
        Assert.Equal(384, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("totalCardEnergyCounter"));
        Assert.Equal(408, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("psu0"));
        Assert.Equal(688, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("fanSpeed0"));
        Assert.Equal(808, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("gpuVrTemp"));
        Assert.Equal(1000, (int)Marshal.OffsetOf<IntelNative.CtlPowerTelemetry>("vramWriteBandwidth"));
    }

    [Fact]
    public unsafe void LevelZeroStructLayoutsMatchTheHeader()
    {
        Assert.Equal(368, sizeof(IntelNative.ZeDeviceProperties));
        Assert.Equal(16, (int)Marshal.OffsetOf<IntelNative.ZeDeviceProperties>("type"));
        Assert.Equal(40, (int)Marshal.OffsetOf<IntelNative.ZeDeviceProperties>("maxMemAllocSize"));
        Assert.Equal(80, (int)Marshal.OffsetOf<IntelNative.ZeDeviceProperties>("timerResolution"));
        Assert.Equal(96, (int)Marshal.OffsetOf<IntelNative.ZeDeviceProperties>("uuid"));
        Assert.Equal(112, (int)Marshal.OffsetOf<IntelNative.ZeDeviceProperties>("name"));

        Assert.Equal(776, sizeof(IntelNative.ZesDeviceProperties));
        Assert.Equal(16, (int)Marshal.OffsetOf<IntelNative.ZesDeviceProperties>("core"));
        Assert.Equal(384, (int)Marshal.OffsetOf<IntelNative.ZesDeviceProperties>("numSubdevices"));
        Assert.Equal(388, (int)Marshal.OffsetOf<IntelNative.ZesDeviceProperties>("serialNumber"));
        Assert.Equal(580, (int)Marshal.OffsetOf<IntelNative.ZesDeviceProperties>("modelName"));
        Assert.Equal(708, (int)Marshal.OffsetOf<IntelNative.ZesDeviceProperties>("driverVersion"));

        Assert.Equal(48, sizeof(IntelNative.ZesTempProperties));
        Assert.Equal(16, (int)Marshal.OffsetOf<IntelNative.ZesTempProperties>("type"));
        Assert.Equal(20, (int)Marshal.OffsetOf<IntelNative.ZesTempProperties>("onSubdevice"));
        Assert.Equal(24, (int)Marshal.OffsetOf<IntelNative.ZesTempProperties>("subdeviceId"));
        Assert.Equal(32, (int)Marshal.OffsetOf<IntelNative.ZesTempProperties>("maxTemperature"));
        Assert.Equal(42, (int)Marshal.OffsetOf<IntelNative.ZesTempProperties>("isThreshold2Supported"));

        Assert.Equal(40, sizeof(IntelNative.ZesPowerProperties));
        Assert.Equal(16, (int)Marshal.OffsetOf<IntelNative.ZesPowerProperties>("onSubdevice"));
        Assert.Equal(20, (int)Marshal.OffsetOf<IntelNative.ZesPowerProperties>("subdeviceId"));
        Assert.Equal(24, (int)Marshal.OffsetOf<IntelNative.ZesPowerProperties>("canControl"));
        Assert.Equal(28, (int)Marshal.OffsetOf<IntelNative.ZesPowerProperties>("defaultLimit"));
        Assert.Equal(36, (int)Marshal.OffsetOf<IntelNative.ZesPowerProperties>("maxLimit"));

        Assert.Equal(16, sizeof(IntelNative.ZesPowerEnergyCounter));
        Assert.Equal(8, (int)Marshal.OffsetOf<IntelNative.ZesPowerEnergyCounter>("timestamp"));
    }

    [Fact]
    public void TelemetryItemValuesFollowTheirDataType()
    {
        Assert.Equal(54.5, IntelNative.ItemValue(Item(9, BitConverter.DoubleToInt64Bits(54.5))));
        Assert.Equal(1.5, IntelNative.ItemValue(Item(8, BitConverter.SingleToInt32Bits(1.5f))));
        Assert.Equal(1200, IntelNative.ItemValue(Item(5, 1200)));
        Assert.Equal(-3, IntelNative.ItemValue(Item(4, unchecked((uint)-3))));
        Assert.Null(IntelNative.ItemValue(Item(9, BitConverter.DoubleToInt64Bits(54.5), supported: 0)));
        Assert.Null(IntelNative.ItemValue(Item(10, 65)));   // strings are not numbers
    }

    private static IntelNative.CtlOcTelemetryItem Item(uint type, long raw, byte supported = 1)
        => new() { bSupported = supported, type = type, value = unchecked((ulong)raw) };
}
