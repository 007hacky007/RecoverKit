using System.Globalization;
using static RecoverKit.Core.Hashcat.IntelNative;

namespace RecoverKit.Core.Hashcat;

/// <summary>One GPU as a sensor source sees it. Unknown values are -1 (-1.0 for power).</summary>
public sealed record GpuReading(string Device, int TemperatureC, double PowerWatts, int FanRpm);

/// <summary>A temperature source that can also list its devices with power and fan speed.</summary>
public interface IGpuTelemetrySource : ITemperatureSource
{
    /// <summary>A fresh reading of every device; an empty list when nothing can be read right now.</summary>
    IReadOnlyList<GpuReading> Read();
}

/// <summary>One Intel sensor API (IGCL or Level Zero). Implementations may block; <see cref="IntelGpuSource"/> runs them on a worker thread.</summary>
internal interface IIntelApi
{
    string Name { get; }
    /// <summary>Loads the library and enumerates the GPUs; false (with the reason logged) when it cannot be used.</summary>
    bool Init();
    /// <summary>One sample per GPU. Values the API does not report are null; a failed call sets <see cref="IntelDeviceSample.Error"/>.</summary>
    IReadOnlyList<IntelDeviceSample> Sample();
}

internal sealed record IntelDeviceSample(string Name, double? TemperatureC, double? EnergyJoules, DateTime At, int? FanRpm, string? Error);

/// <summary>
/// Intel GPU sensors through IGCL or Level Zero. Native calls run on a worker thread with a time
/// limit, so a driver that hangs never blocks the guard; after three timeouts the source stops trying
/// for the rest of the session. Power is the energy counter delta divided by the elapsed time.
/// </summary>
public sealed class IntelGpuSource : IGpuTelemetrySource, IDisposable
{
    public static readonly TimeSpan SampleTimeout = TimeSpan.FromSeconds(2);
    public static readonly TimeSpan InitTimeout = TimeSpan.FromSeconds(10);
    private const int MaxTimeouts = 3;

    private readonly IIntelApi _api;
    private readonly TimeSpan _timeout;
    private readonly object _lock = new();
    /// <summary>Energy baseline per device and the power last computed from it (-1 when none yet).</summary>
    private readonly Dictionary<(int, string), (double Joules, DateTime At, double Power)> _energy = [];
    /// <summary>
    /// Shortest interval the power is computed over. Several callers read the source, often milliseconds apart; a
    /// short delta of a coarse energy counter is noise, so in between the last computed power is returned.
    /// </summary>
    internal static readonly TimeSpan MinPowerInterval = TimeSpan.FromSeconds(1);
    private readonly HashSet<string> _noted = [];
    private Task<IReadOnlyList<IntelDeviceSample>?>? _pending;
    private int _timeouts;

    internal IntelGpuSource(IIntelApi api, TimeSpan? sampleTimeout = null)
    {
        _api = api;
        _timeout = sampleTimeout ?? SampleTimeout;
    }

    public string Name => _api.Name;

    /// <summary>True once the source gave up after repeated timeouts.</summary>
    public bool Disabled { get; private set; }

    /// <summary>Initializes the API on a worker thread; null when it fails or takes too long.</summary>
    internal static IntelGpuSource? TryCreate(IIntelApi api, TimeSpan? sampleTimeout = null, TimeSpan? initTimeout = null)
    {
        var init = Task.Factory.StartNew(() =>
        {
            try { return api.Init(); }
            catch (Exception ex)   // native interop: anything a driver does must stay inside the source
            {
                GpuTemperature.Note($"{api.Name}: init failed: {ex.GetType().Name}: {ex.Message}");
                return false;
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        var limit = initTimeout ?? InitTimeout;
        if (!init.Wait(limit))
        {
            GpuTemperature.Note($"{api.Name}: init did not finish within {limit.TotalSeconds:0} s");
            return null;
        }
        return init.Result ? new IntelGpuSource(api, sampleTimeout) : null;
    }

    public int ReadHottest()
    {
        int best = -1;
        foreach (var r in Read()) best = Math.Max(best, r.TemperatureC);
        return best;
    }

    public IReadOnlyList<GpuReading> Read()
    {
        lock (_lock)
        {
            if (Disabled) return [];
            // A call that is still running from last time is waited for again, never stacked.
            _pending ??= Task.Factory.StartNew(SampleSafely, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            if (!_pending.Wait(_timeout))
            {
                _timeouts++;
                GpuTemperature.Note($"{Name}: sample did not finish within {_timeout.TotalSeconds:0.#} s ({_timeouts} of {MaxTimeouts} in a row)");
                if (_timeouts >= MaxTimeouts)
                {
                    Disabled = true;
                    GpuTemperature.Note($"{Name}: disabled for this session after {MaxTimeouts} timeouts in a row");
                }
                return [];
            }
            var samples = _pending.Result;
            _pending = null;
            _timeouts = 0;   // only timeouts in a row disable the source
            return samples is null ? [] : ToReadings(samples);
        }
    }

    private IReadOnlyList<IntelDeviceSample>? SampleSafely()
    {
        try { return _api.Sample(); }
        catch (Exception ex)   // native interop: never throw out of a source
        {
            NoteOnce($"{Name}: sample failed: {ex.GetType().Name}: {ex.Message}");
            return null;
        }
    }

    private List<GpuReading> ToReadings(IReadOnlyList<IntelDeviceSample> samples)
    {
        var list = new List<GpuReading>(samples.Count);
        for (int i = 0; i < samples.Count; i++)
        {
            var s = samples[i];
            if (s.Error is not null) NoteOnce($"{Name}: {s.Name}: {s.Error}");
            double power = -1.0;
            if (s.EnergyJoules is double e && double.IsFinite(e))
            {
                var key = (i, s.Name);
                var dt = _energy.TryGetValue(key, out var prev) ? s.At - prev.At : TimeSpan.Zero;
                if (!_energy.ContainsKey(key) || dt < TimeSpan.Zero || e < prev.Joules)
                    _energy[key] = (e, s.At, -1.0);   // first sample, clock or counter went back: a new baseline
                else if (dt < MinPowerInterval)
                    power = prev.Power;               // too soon: keep the baseline and the last power
                else
                {
                    power = (e - prev.Joules) / dt.TotalSeconds;
                    _energy[key] = (e, s.At, power);
                }
            }
            list.Add(new GpuReading(s.Name, Plausible(s.TemperatureC), power, s.FanRpm is int f and >= 0 ? f : -1));
        }
        return list;
    }

    /// <summary>Degrees rounded to an integer when between 0 and 150 (exclusive), else -1.</summary>
    internal static int Plausible(double? t) => t is double v && v is > 0 and < 150 ? (int)Math.Round(v) : -1;

    private void NoteOnce(string line)
    {
        if (_noted.Add(line)) GpuTemperature.Note(line);
    }

    /// <summary>Closes the native API unless a call is still stuck in it.</summary>
    public void Dispose()
    {
        lock (_lock)
        {
            if (_pending is { IsCompleted: false }) return;
            if (_api is IDisposable d)
            {
                try { d.Dispose(); }
                catch (Exception ex) { GpuTemperature.Note($"{Name}: close failed: {ex.Message}"); }   // native interop
            }
        }
    }
}

/// <summary>Several sources as one: the hottest GPU of any source that answers counts.</summary>
public sealed class CombinedTemperatureSource(IReadOnlyList<ITemperatureSource> sources) : IGpuTelemetrySource
{
    public IReadOnlyList<ITemperatureSource> Sources => sources;

    public string Name => string.Join(" + ", sources.Select(s => s.Name));

    public int ReadHottest()
    {
        int best = -1;
        foreach (var s in sources) best = Math.Max(best, Safe(s.Name, s.ReadHottest, -1));
        return best;
    }

    public IReadOnlyList<GpuReading> Read()
    {
        var list = new List<GpuReading>();
        foreach (var s in sources)
        {
            if (s is IGpuTelemetrySource g) list.AddRange(Safe<IReadOnlyList<GpuReading>>(s.Name, g.Read, []));
            else if (Safe(s.Name, s.ReadHottest, -1) is var t and >= 0) list.Add(new GpuReading(s.Name, t, -1.0, -1));
        }
        return list;
    }

    private static T Safe<T>(string name, Func<T> read, T fallback)
    {
        try { return read(); }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or InvalidOperationException
                                       or System.ComponentModel.Win32Exception or IOException)
        {
            GpuTemperature.Note($"{name}: {ex.Message}");
            return fallback;
        }
    }
}

/// <summary>
/// Intel Graphics Control Library (ControlLib.dll, installed with the Arc and Iris Xe drivers):
/// ctlInit, ctlEnumerateDevices, ctlGetDeviceProperties, then ctlPowerTelemetryGet per graphics device.
/// </summary>
internal sealed unsafe class IgclApi : IIntelApi, IDisposable
{
    private const string Source = "Intel IGCL";
    public string Name => Source;

    private delegate* unmanaged[Cdecl]<CtlInitArgs*, IntPtr*, int> _init;
    private delegate* unmanaged[Cdecl]<IntPtr, int> _close;
    private delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int> _enumerate;
    private delegate* unmanaged[Cdecl]<IntPtr, CtlDeviceAdapterProperties*, int> _properties;
    private delegate* unmanaged[Cdecl]<IntPtr, CtlPowerTelemetry*, int> _telemetry;

    private IntPtr _api;
    private readonly List<Device> _devices = [];
    private readonly HashSet<string> _noted = [];

    private sealed class Device(IntPtr handle, string name)
    {
        public IntPtr Handle { get; } = handle;
        public string Name { get; } = name;
        public byte Version = 1;    // ctl_power_telemetry_t version; 0 when the driver refuses 1
        public bool Described;
    }

    public bool Init()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
        {
            GpuTemperature.Note($"{Source}: only tried on 64-bit Windows");
            return false;
        }
        IntPtr lib = LoadSystemLibrary("ControlLib.dll", Source);
        if (lib == IntPtr.Zero) return false;
        IntPtr init = Export(lib, "ctlInit", Source), close = Export(lib, "ctlClose", Source),
               enumerate = Export(lib, "ctlEnumerateDevices", Source), props = Export(lib, "ctlGetDeviceProperties", Source),
               telemetry = Export(lib, "ctlPowerTelemetryGet", Source);
        if (init == 0 || close == 0 || enumerate == 0 || props == 0 || telemetry == 0) return false;
        _init = (delegate* unmanaged[Cdecl]<CtlInitArgs*, IntPtr*, int>)init;
        _close = (delegate* unmanaged[Cdecl]<IntPtr, int>)close;
        _enumerate = (delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int>)enumerate;
        _properties = (delegate* unmanaged[Cdecl]<IntPtr, CtlDeviceAdapterProperties*, int>)props;
        _telemetry = (delegate* unmanaged[Cdecl]<IntPtr, CtlPowerTelemetry*, int>)telemetry;

        // Telemetry usually needs Level Zero inside IGCL; some builds only accept flags 0.
        foreach (uint flags in new[] { CtlInitFlagUseLevelZero, 0u })
        {
            var args = Alloc<CtlInitArgs>();
            try
            {
                args->Size = (uint)sizeof(CtlInitArgs);
                args->Version = 0;
                args->AppVersion = CtlImplVersion;
                args->Flags = flags;
                IntPtr h = IntPtr.Zero;
                int r = _init(args, &h);
                GpuTemperature.Note($"{Source}: ctlInit(AppVersion 0x{CtlImplVersion:x8}, flags {flags}) returned {Hex(r)}, supported version 0x{args->SupportedVersion:x8}");
                if (r == 0 && h != IntPtr.Zero) { _api = h; break; }
            }
            finally { Free(args); }
        }
        if (_api == IntPtr.Zero) return false;
        if (!EnumerateDevices()) { Dispose(); return false; }
        return true;
    }

    private bool EnumerateDevices()
    {
        uint count = 0;
        int r = _enumerate(_api, &count, null);
        if (r != 0 || count == 0)
        {
            GpuTemperature.Note($"{Source}: ctlEnumerateDevices returned {Hex(r)}, {count} device(s)");
            return false;
        }
        const int Capacity = 64;
        count = Math.Min(count, 32);
        var handles = (IntPtr*)NativeMemoryAllocZeroed(Capacity * sizeof(IntPtr));
        try
        {
            r = _enumerate(_api, &count, handles);
            GpuTemperature.Note($"{Source}: ctlEnumerateDevices returned {Hex(r)}, {count} device(s)");
            if (r != 0) return false;
            for (int i = 0; i < Math.Min(count, 32u); i++)
            {
                if (handles[i] == IntPtr.Zero) continue;
                var p = Alloc<CtlDeviceAdapterProperties>();
                var luid = NativeMemoryAllocZeroed(64);
                try
                {
                    p->Size = (uint)sizeof(CtlDeviceAdapterProperties);
                    p->Version = 2;
                    p->pDeviceID = (IntPtr)luid;
                    p->device_id_size = 8;   // sizeof(LUID)
                    r = _properties(handles[i], p);
                    if (r != 0)
                    {
                        // Keep it: the telemetry call tells whether it is a GPU.
                        GpuTemperature.Note($"{Source}: ctlGetDeviceProperties for device {i} returned {Hex(r)}");
                        _devices.Add(new Device(handles[i], $"Intel GPU {i}"));
                        continue;
                    }
                    string name = CString(p->name, CtlMaxDeviceNameLen);
                    if (name.Length == 0) name = $"Intel GPU {i}";
                    GpuTemperature.Note($"{Source}: device {i}: {name}, type {p->device_type}, PCI 0x{p->pci_vendor_id:x4}:0x{p->pci_device_id:x4}, flags 0x{p->graphics_adapter_properties:x}");
                    if (p->device_type == CtlDeviceTypeGraphics) _devices.Add(new Device(handles[i], name));
                }
                finally { Free(luid); Free(p); }
            }
        }
        finally { Free(handles); }
        if (_devices.Count == 0) GpuTemperature.Note($"{Source}: no graphics devices");
        return _devices.Count > 0;
    }

    private static void* NativeMemoryAllocZeroed(int bytes) => System.Runtime.InteropServices.NativeMemory.AllocZeroed((nuint)bytes);

    public IReadOnlyList<IntelDeviceSample> Sample()
    {
        var list = new List<IntelDeviceSample>(_devices.Count);
        foreach (var d in _devices)
        {
            var t = Alloc<CtlPowerTelemetry>();
            try
            {
                int r = Call(d, t);
                if (r != 0 && d.Version == 1)
                {
                    NoteOnce($"{Source}: {d.Name}: ctlPowerTelemetryGet (version 1) returned {Hex(r)}, trying version 0");
                    System.Runtime.InteropServices.NativeMemory.Clear(t, (nuint)sizeof(CtlPowerTelemetry));
                    d.Version = 0;
                    r = Call(d, t);
                    if (r != 0) d.Version = 1;
                }
                if (r != 0)
                {
                    list.Add(new IntelDeviceSample(d.Name, null, null, DateTime.UtcNow, null, $"ctlPowerTelemetryGet returned {Hex(r)}"));
                    continue;
                }
                list.Add(Parse(d, t));
            }
            finally { Free(t); }
        }
        return list;
    }

    private int Call(Device d, CtlPowerTelemetry* t)
    {
        t->Size = (uint)sizeof(CtlPowerTelemetry);
        t->Version = d.Version;
        return _telemetry(d.Handle, t);
    }

    private IntelDeviceSample Parse(Device d, CtlPowerTelemetry* t)
    {
        double? temp = t->gpuCurrentTemperature.units is CtlUnitsTemperatureCelsius or CtlUnitsUnknown ? ItemValue(t->gpuCurrentTemperature) : null;
        double? energy = Energy(t->totalCardEnergyCounter) ?? Energy(t->gpuEnergyCounter);
        int? fan = null;
        foreach (var item in new[] { t->fanSpeed0, t->fanSpeed1, t->fanSpeed2, t->fanSpeed3, t->fanSpeed4 })
            if (item.units == CtlUnitsAngularSpeedRpm && ItemValue(item) is double v && v >= 0 && v < 100_000)
                fan = Math.Max(fan ?? 0, (int)Math.Round(v));
        // timeStamp is seconds (millisecond accuracy); the wall clock is the fallback.
        var at = ItemValue(t->timeStamp) is double s && s > 0 && s < 1e11 ? DateTime.UnixEpoch.AddSeconds(s) : DateTime.UtcNow;
        if (!d.Described)
        {
            d.Described = true;
            GpuTemperature.Note($"{Source}: {d.Name}: telemetry version {d.Version}: temperature {Describe(t->gpuCurrentTemperature)}; " +
                                $"card energy {Describe(t->totalCardEnergyCounter)}; GPU energy {Describe(t->gpuEnergyCounter)}; " +
                                $"fan {Describe(t->fanSpeed0)}; timestamp {Describe(t->timeStamp)}");
        }
        return new IntelDeviceSample(d.Name, temp, energy, at, fan, null);
    }

    private static double? Energy(in CtlOcTelemetryItem item)
        => item.units is CtlUnitsEnergyJoules or CtlUnitsUnknown ? ItemValue(item) : null;

    private void NoteOnce(string line)
    {
        if (_noted.Add(line)) GpuTemperature.Note(line);
    }

    public void Dispose()
    {
        if (_api == IntPtr.Zero) return;
        int r = _close(_api);
        GpuTemperature.Note($"{Source}: ctlClose returned {Hex(r)}");
        _api = IntPtr.Zero;
        _devices.Clear();
    }
}

/// <summary>
/// Level Zero Sysman (ze_loader.dll, installed with the Intel GPU drivers): zesInit, zesDriverGet,
/// zesDeviceGet, then temperature sensors, the first power domain's energy counter and the fans.
/// Older loaders without zesInit use zeInit with ZES_ENABLE_SYSMAN=1 and the same device handles.
/// </summary>
internal sealed unsafe class LevelZeroApi : IIntelApi
{
    private const string Source = "Intel Level Zero";
    public string Name => Source;

    private delegate* unmanaged[Cdecl]<IntPtr, ZesDeviceProperties*, int> _deviceProperties;
    private delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int> _enumTemperature;
    private delegate* unmanaged[Cdecl]<IntPtr, ZesTempProperties*, int> _temperatureProperties;
    private delegate* unmanaged[Cdecl]<IntPtr, double*, int> _temperatureState;
    private delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int> _enumPower;
    private delegate* unmanaged[Cdecl]<IntPtr, IntPtr*, int> _cardPowerDomain;
    private delegate* unmanaged[Cdecl]<IntPtr, ZesPowerProperties*, int> _powerProperties;
    private delegate* unmanaged[Cdecl]<IntPtr, ZesPowerEnergyCounter*, int> _energyCounter;
    private delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int> _enumFans;
    private delegate* unmanaged[Cdecl]<IntPtr, int, int*, int> _fanState;

    private readonly List<Device> _devices = [];
    private readonly HashSet<string> _noted = [];

    private sealed class Device(string name, List<IntPtr> sensors, IntPtr power, List<IntPtr> fans)
    {
        public string Name { get; } = name;
        public List<IntPtr> Sensors { get; } = sensors;
        public IntPtr Power { get; } = power;
        public List<IntPtr> Fans { get; } = fans;
        public bool Described;
    }

    public bool Init()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
        {
            GpuTemperature.Note($"{Source}: only tried on 64-bit Windows");
            return false;
        }
        IntPtr lib = LoadSystemLibrary("ze_loader.dll", Source);
        if (lib == IntPtr.Zero) return false;
        IntPtr props = Export(lib, "zesDeviceGetProperties", Source), enumT = Export(lib, "zesDeviceEnumTemperatureSensors", Source),
               tProps = Export(lib, "zesTemperatureGetProperties", Source), tState = Export(lib, "zesTemperatureGetState", Source);
        if (props == 0 || enumT == 0 || tProps == 0 || tState == 0) return false;
        _deviceProperties = (delegate* unmanaged[Cdecl]<IntPtr, ZesDeviceProperties*, int>)props;
        _enumTemperature = (delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int>)enumT;
        _temperatureProperties = (delegate* unmanaged[Cdecl]<IntPtr, ZesTempProperties*, int>)tProps;
        _temperatureState = (delegate* unmanaged[Cdecl]<IntPtr, double*, int>)tState;
        IntPtr enumP = Export(lib, "zesDeviceEnumPowerDomains", Source, false), energy = Export(lib, "zesPowerGetEnergyCounter", Source, false);
        if (enumP != 0 && energy != 0)
        {
            _enumPower = (delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int>)enumP;
            _energyCounter = (delegate* unmanaged[Cdecl]<IntPtr, ZesPowerEnergyCounter*, int>)energy;
            IntPtr card = Export(lib, "zesDeviceGetCardPowerDomain", Source, false), pProps = Export(lib, "zesPowerGetProperties", Source, false);
            if (card != 0) _cardPowerDomain = (delegate* unmanaged[Cdecl]<IntPtr, IntPtr*, int>)card;
            if (pProps != 0) _powerProperties = (delegate* unmanaged[Cdecl]<IntPtr, ZesPowerProperties*, int>)pProps;
        }
        IntPtr enumF = Export(lib, "zesDeviceEnumFans", Source, false), fanState = Export(lib, "zesFanGetState", Source, false);
        if (enumF != 0 && fanState != 0)
        {
            _enumFans = (delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int>)enumF;
            _fanState = (delegate* unmanaged[Cdecl]<IntPtr, int, int*, int>)fanState;
        }

        IntPtr zesInit = Export(lib, "zesInit", Source, false), zesDriverGet = Export(lib, "zesDriverGet", Source, false),
               zesDeviceGet = Export(lib, "zesDeviceGet", Source, false);
        var devices = ChooseInit(zesInit != 0 && zesDriverGet != 0 && zesDeviceGet != 0,
            () => DevicesThroughZesInit(zesInit, zesDriverGet, zesDeviceGet), () => DevicesThroughZeInit(lib));
        if (devices is null || devices.Count == 0) return false;
        for (int i = 0; i < devices.Count; i++) AddDevice(devices[i], i);
        if (_devices.Count == 0) GpuTemperature.Note($"{Source}: no device with a readable sensor");
        return _devices.Count > 0;
    }

    /// <summary>
    /// zesInit when the loader has it, else the legacy zeInit path. Never both: once zesInit was called,
    /// a failure or zero devices ends Level Zero, since mixing the two init modes is unspecified.
    /// </summary>
    internal static List<IntPtr>? ChooseInit(bool hasZesInit, Func<List<IntPtr>?> viaZesInit, Func<List<IntPtr>?> viaZeInit)
        => hasZesInit ? viaZesInit() : viaZeInit();

    private static List<IntPtr>? DevicesThroughZesInit(IntPtr init, IntPtr driverGet, IntPtr deviceGet)
    {
        int r = ((delegate* unmanaged[Cdecl]<uint, int>)init)(0);
        GpuTemperature.Note($"{Source}: zesInit(0) returned {Hex(r)}");
        if (r != 0) return null;
        var d = Devices((delegate* unmanaged[Cdecl]<uint*, IntPtr*, int>)driverGet, (delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int>)deviceGet, "zesDriverGet", "zesDeviceGet");
        if (d.Count == 0) GpuTemperature.Note($"{Source}: zesInit found no devices");
        return d.Count > 0 ? d : null;
    }

    private List<IntPtr>? DevicesThroughZeInit(IntPtr lib)
    {
        IntPtr init = Export(lib, "zeInit", Source), driverGet = Export(lib, "zeDriverGet", Source), deviceGet = Export(lib, "zeDeviceGet", Source);
        if (init == 0 || driverGet == 0 || deviceGet == 0) return null;
        SetSysmanVariable(true);
        int r = ((delegate* unmanaged[Cdecl]<uint, int>)init)(0);
        SetSysmanVariable(false);   // read during zeInit only; hashcat and other children must not inherit it
        GpuTemperature.Note($"{Source}: zeInit(0) with ZES_ENABLE_SYSMAN=1 returned {Hex(r)}");
        if (r != 0) return null;
        return Devices((delegate* unmanaged[Cdecl]<uint*, IntPtr*, int>)driverGet, (delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int>)deviceGet, "zeDriverGet", "zeDeviceGet");
    }

    /// <summary>Sets ZES_ENABLE_SYSMAN=1, or removes it, in the Win32 environment and in the C runtime's copy, which getenv reads.</summary>
    private static void SetSysmanVariable(bool on)
    {
        Environment.SetEnvironmentVariable("ZES_ENABLE_SYSMAN", on ? "1" : null);
        IntPtr ucrt = LoadSystemLibrary("ucrtbase.dll", Source);
        if (ucrt == IntPtr.Zero) return;
        IntPtr putenv = Export(ucrt, "_putenv_s", Source, false);
        if (putenv == IntPtr.Zero) return;
        int r;
        fixed (byte* name = "ZES_ENABLE_SYSMAN\0"u8, value = on ? "1\0"u8 : "\0"u8)   // an empty value removes it
            r = ((delegate* unmanaged[Cdecl]<byte*, byte*, int>)putenv)(name, value);
        GpuTemperature.Note($"{Source}: _putenv_s(ZES_ENABLE_SYSMAN={(on ? "1" : "")}) returned {r}");
    }

    private static List<IntPtr> Devices(delegate* unmanaged[Cdecl]<uint*, IntPtr*, int> driverGet, delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int> deviceGet,
        string driverFn, string deviceFn)
    {
        var devices = new List<IntPtr>();
        foreach (var driver in Enumerate(null, driverGet, IntPtr.Zero, driverFn))
            devices.AddRange(Enumerate(deviceGet, null, driver, deviceFn));
        GpuTemperature.Note($"{Source}: {devices.Count} device(s)");
        return devices;
    }

    private static List<IntPtr> Enumerate(delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int> fn, IntPtr parent, string name)
        => Enumerate(fn, null, parent, name);

    /// <summary>
    /// The usual count-then-fill enumeration through either a child call (parent handle) or the driver
    /// call (no parent), capped at 32 handles in a 64-handle buffer.
    /// </summary>
    private static List<IntPtr> Enumerate(delegate* unmanaged[Cdecl]<IntPtr, uint*, IntPtr*, int> child,
        delegate* unmanaged[Cdecl]<uint*, IntPtr*, int> top, IntPtr parent, string name)
    {
        const int Capacity = 64;
        uint count = 0;
        int r = child != null ? child(parent, &count, null) : top(&count, null);
        if (r != 0)
        {
            GpuTemperature.Note($"{Source}: {name} returned {Hex(r)}");
            return [];
        }
        if (count == 0) return [];
        count = Math.Min(count, 32);
        var buf = (IntPtr*)System.Runtime.InteropServices.NativeMemory.AllocZeroed((nuint)(Capacity * sizeof(IntPtr)));
        try
        {
            r = child != null ? child(parent, &count, buf) : top(&count, buf);
            if (r != 0)
            {
                GpuTemperature.Note($"{Source}: {name} returned {Hex(r)}");
                return [];
            }
            var list = new List<IntPtr>();
            for (int i = 0; i < Math.Min(count, 32u); i++)
                if (buf[i] != IntPtr.Zero) list.Add(buf[i]);
            return list;
        }
        finally { Free(buf); }
    }

    private void AddDevice(IntPtr dev, int index)
    {
        string name = $"Intel GPU {index}";
        var p = Alloc<ZesDeviceProperties>();
        try
        {
            p->stype = ZesStructureTypeDeviceProperties;
            p->core.stype = ZeStructureTypeDeviceProperties;
            int r = _deviceProperties(dev, p);
            if (r == 0)
            {
                string core = CString(p->core.name, ZeMaxDeviceName), model = CString(p->modelName, ZesStringPropertySize);
                name = core.Length > 0 ? core : model.Length > 0 && model != "unknown" ? model : name;
                GpuTemperature.Note($"{Source}: device {index}: {name}, PCI 0x{p->core.vendorId:x4}:0x{p->core.deviceId:x4}, type {p->core.type}");
            }
            else GpuTemperature.Note($"{Source}: zesDeviceGetProperties for device {index} returned {Hex(r)}");
        }
        finally { Free(p); }

        var all = Enumerate(_enumTemperature, dev, "zesDeviceEnumTemperatureSensors");
        var gpu = new List<IntPtr>();
        var global = new List<IntPtr>();
        var types = new List<string>();
        foreach (var s in all)
        {
            var tp = Alloc<ZesTempProperties>();
            try
            {
                tp->stype = ZesStructureTypeTempProperties;
                int r = _temperatureProperties(s, tp);
                if (r != 0) { GpuTemperature.Note($"{Source}: {name}: zesTemperatureGetProperties returned {Hex(r)}"); continue; }
                types.Add(tp->type.ToString(CultureInfo.InvariantCulture));
                if (tp->type == ZesTempSensorsGpu) gpu.Add(s);
                else if (tp->type == ZesTempSensorsGlobal) global.Add(s);
            }
            finally { Free(tp); }
        }
        var sensors = gpu.Count > 0 ? gpu : global;
        IntPtr power = _enumPower != null ? PowerDomain(dev, name) : IntPtr.Zero;
        var fans = _enumFans != null ? Enumerate(_enumFans, dev, "zesDeviceEnumFans") : [];
        GpuTemperature.Note($"{Source}: {name}: {all.Count} temperature sensor(s) (types {string.Join(",", types)}), using {sensors.Count} {(gpu.Count > 0 ? "GPU" : "global")} sensor(s); " +
                            $"power domain {(power != IntPtr.Zero ? "found" : "none")}; {fans.Count} fan(s)");
        if (sensors.Count > 0 || power != IntPtr.Zero) _devices.Add(new Device(name, sensors, power, fans));
    }

    /// <summary>The card power domain when the loader has zesDeviceGetCardPowerDomain, else the first domain not on a sub-device, else the first.</summary>
    private IntPtr PowerDomain(IntPtr dev, string name)
    {
        if (_cardPowerDomain != null)
        {
            IntPtr card = IntPtr.Zero;
            int r = _cardPowerDomain(dev, &card);
            GpuTemperature.Note($"{Source}: {name}: zesDeviceGetCardPowerDomain returned {Hex(r)}");
            if (r == 0 && card != IntPtr.Zero) return card;
        }
        var domains = Enumerate(_enumPower, dev, "zesDeviceEnumPowerDomains");
        if (_powerProperties != null)
            foreach (var h in domains)
            {
                var p = Alloc<ZesPowerProperties>();
                try
                {
                    p->stype = ZesStructureTypePowerProperties;
                    int r = _powerProperties(h, p);
                    if (r != 0) { GpuTemperature.Note($"{Source}: {name}: zesPowerGetProperties returned {Hex(r)}"); continue; }
                    if (p->onSubdevice == 0) return h;
                }
                finally { Free(p); }
            }
        return domains.FirstOrDefault();
    }

    public IReadOnlyList<IntelDeviceSample> Sample()
    {
        var list = new List<IntelDeviceSample>(_devices.Count);
        foreach (var d in _devices)
        {
            string? error = null;
            double? temp = null;
            foreach (var s in d.Sensors)
            {
                double v = 0;
                int r = _temperatureState(s, &v);
                if (r != 0) error ??= $"zesTemperatureGetState returned {Hex(r)}";
                else if (double.IsFinite(v)) temp = Math.Max(temp ?? double.MinValue, v);
            }
            double? joules = null;
            var at = DateTime.UtcNow;
            if (d.Power != IntPtr.Zero)
            {
                var e = Alloc<ZesPowerEnergyCounter>();
                try
                {
                    int r = _energyCounter(d.Power, e);
                    if (r != 0) error ??= $"zesPowerGetEnergyCounter returned {Hex(r)}";
                    else
                    {
                        joules = e->energy / 1e6;
                        // The timestamp only serves deltas; microseconds on an arbitrary base.
                        if (e->timestamp is > 0 and < 100_000_000_000_000_000UL) at = DateTime.UnixEpoch.AddTicks((long)e->timestamp * 10);
                    }
                }
                finally { Free(e); }
            }
            int? fan = null;
            foreach (var f in d.Fans)
            {
                int rpm = -1;
                int r = _fanState(f, ZesFanSpeedUnitsRpm, &rpm);
                if (r != 0) error ??= $"zesFanGetState returned {Hex(r)}";
                else if (rpm is >= 0 and < 100_000) fan = Math.Max(fan ?? 0, rpm);
            }
            if (!d.Described)
            {
                d.Described = true;
                GpuTemperature.Note($"{Source}: {d.Name}: {(d.Sensors.Count > 0 ? "GPU sensor" : "no sensor")} {temp?.ToString("0.#", CultureInfo.InvariantCulture) ?? "?"} C, " +
                                    $"energy {joules?.ToString("0.###", CultureInfo.InvariantCulture) ?? "?"} J, fan {fan?.ToString(CultureInfo.InvariantCulture) ?? "?"} RPM" +
                                    (error is null ? "" : $" ({error})"));
            }
            list.Add(new IntelDeviceSample(d.Name, temp, joules, at, fan, error));
        }
        return list;
    }
}
