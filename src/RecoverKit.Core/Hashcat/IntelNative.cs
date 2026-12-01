using System.Runtime.InteropServices;
using System.Text;

namespace RecoverKit.Core.Hashcat;

/// <summary>
/// Struct layouts and helpers for the Intel Graphics Control Library (igcl_api.h,
/// github.com/intel/drivers.gpu.control-library) and Level Zero Sysman (zes_api.h and ze_api.h,
/// github.com/oneapi-src/level-zero). Every struct is blittable and laid out field by field as in the
/// headers (C bool is one byte); IntelTelemetryTests checks the sizes and offsets against the values
/// clang computes for x86_64-pc-windows-msvc. Output structs are always placed in a zeroed native
/// buffer much larger than the header size, so a driver that writes a newer, bigger struct version
/// cannot overwrite managed memory.
/// </summary>
internal static unsafe class IntelNative
{
    // ---- igcl_api.h ----

    public const uint CtlImplVersion = (1u << 16) | 1u;   // CTL_MAKE_VERSION(CTL_IMPL_MAJOR_VERSION 1, CTL_IMPL_MINOR_VERSION 1)
    public const uint CtlInitFlagUseLevelZero = 1;         // CTL_INIT_FLAG_USE_LEVEL_ZERO = CTL_BIT(0)
    public const uint CtlDeviceTypeGraphics = 1;           // CTL_DEVICE_TYPE_GRAPHICS
    public const uint CtlUnitsTemperatureCelsius = 5;
    public const uint CtlUnitsEnergyJoules = 6;
    public const uint CtlUnitsAngularSpeedRpm = 9;
    public const uint CtlUnitsPercent = 11;
    public const uint CtlUnitsUnknown = 0x4800FFFF;
    public const int CtlMaxDeviceNameLen = 100;            // CTL_MAX_DEVICE_NAME_LEN
    public const int CtlMaxReservedSize = 108;             // CTL_MAX_RESERVED_SIZE

    /// <summary>ctl_application_id_t, 16 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct CtlApplicationId
    {
        public uint Data1;
        public ushort Data2;
        public ushort Data3;
        public fixed byte Data4[8];
    }

    /// <summary>ctl_init_args_t, 36 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct CtlInitArgs
    {
        public uint Size;
        public byte Version;
        public uint AppVersion;          // ctl_version_info_t (uint32_t)
        public uint Flags;               // ctl_init_flags_t
        public uint SupportedVersion;    // [out]
        public CtlApplicationId ApplicationUID;
    }

    /// <summary>ctl_firmware_version_t, 24 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct CtlFirmwareVersion
    {
        public ulong major_version;
        public ulong minor_version;
        public ulong build_number;
    }

    /// <summary>ctl_adapter_bdf_t, 3 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct CtlAdapterBdf
    {
        public byte bus;
        public byte device;
        public byte function;
    }

    /// <summary>ctl_device_adapter_properties_t, 320 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct CtlDeviceAdapterProperties
    {
        public uint Size;
        public byte Version;
        public IntPtr pDeviceID;
        public uint device_id_size;
        public uint device_type;                     // ctl_device_type_t
        public uint supported_subfunction_flags;
        public ulong driver_version;
        public CtlFirmwareVersion firmware_version;
        public uint pci_vendor_id;
        public uint pci_device_id;
        public uint rev_id;
        public uint num_eus_per_sub_slice;
        public uint num_sub_slices_per_slice;
        public uint num_slices;
        public fixed byte name[CtlMaxDeviceNameLen];
        public uint graphics_adapter_properties;
        public uint Frequency;
        public ushort pci_subsys_id;
        public ushort pci_subsys_vendor_id;
        public CtlAdapterBdf adapter_bdf;
        public uint num_xe_cores;
        public fixed byte reserved[CtlMaxReservedSize];
    }

    /// <summary>ctl_oc_telemetry_item_t, 24 bytes. The ctl_data_value_t union is kept as its raw 8 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct CtlOcTelemetryItem
    {
        public byte bSupported;
        public uint units;       // ctl_units_t
        public uint type;        // ctl_data_type_t
        public ulong value;      // ctl_data_value_t
    }

    /// <summary>ctl_psu_info_t, 56 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct CtlPsuInfo
    {
        public byte bSupported;
        public uint psuType;
        public CtlOcTelemetryItem energyCounter;
        public CtlOcTelemetryItem voltage;
    }

    /// <summary>ctl_power_telemetry_t, 1024 bytes (CTL_PSU_COUNT and CTL_FAN_COUNT are 5).</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct CtlPowerTelemetry
    {
        public uint Size;
        public byte Version;
        public CtlOcTelemetryItem timeStamp;
        public CtlOcTelemetryItem gpuEnergyCounter;
        public CtlOcTelemetryItem gpuVoltage;
        public CtlOcTelemetryItem gpuCurrentClockFrequency;
        public CtlOcTelemetryItem gpuCurrentTemperature;
        public CtlOcTelemetryItem globalActivityCounter;
        public CtlOcTelemetryItem renderComputeActivityCounter;
        public CtlOcTelemetryItem mediaActivityCounter;
        public byte gpuPowerLimited;
        public byte gpuTemperatureLimited;
        public byte gpuCurrentLimited;
        public byte gpuVoltageLimited;
        public byte gpuUtilizationLimited;
        public CtlOcTelemetryItem vramEnergyCounter;
        public CtlOcTelemetryItem vramVoltage;
        public CtlOcTelemetryItem vramCurrentClockFrequency;
        public CtlOcTelemetryItem vramCurrentEffectiveFrequency;
        public CtlOcTelemetryItem vramReadBandwidthCounter;
        public CtlOcTelemetryItem vramWriteBandwidthCounter;
        public CtlOcTelemetryItem vramCurrentTemperature;
        public byte vramPowerLimited;
        public byte vramTemperatureLimited;
        public byte vramCurrentLimited;
        public byte vramVoltageLimited;
        public byte vramUtilizationLimited;
        public CtlOcTelemetryItem totalCardEnergyCounter;
        public CtlPsuInfo psu0, psu1, psu2, psu3, psu4;
        public CtlOcTelemetryItem fanSpeed0, fanSpeed1, fanSpeed2, fanSpeed3, fanSpeed4;
        public CtlOcTelemetryItem gpuVrTemp;
        public CtlOcTelemetryItem vramVrTemp;
        public CtlOcTelemetryItem saVrTemp;
        public CtlOcTelemetryItem gpuEffectiveClock;
        public CtlOcTelemetryItem gpuOverVoltagePercent;
        public CtlOcTelemetryItem gpuPowerPercent;
        public CtlOcTelemetryItem gpuTemperaturePercent;
        public CtlOcTelemetryItem vramReadBandwidth;
        public CtlOcTelemetryItem vramWriteBandwidth;
    }

    /// <summary>The numeric value of a telemetry item according to its ctl_data_type_t, or null when unsupported.</summary>
    public static double? ItemValue(in CtlOcTelemetryItem item)
    {
        if (item.bSupported == 0) return null;
        ulong v = item.value;
        return item.type switch
        {
            0 => (sbyte)(byte)v,                                     // CTL_DATA_TYPE_INT8
            1 => (byte)v,                                            // UINT8
            2 => (short)(ushort)v,                                   // INT16
            3 => (ushort)v,                                          // UINT16
            4 => (int)(uint)v,                                       // INT32
            5 => (uint)v,                                            // UINT32
            6 => (long)v,                                            // INT64
            7 => v,                                                  // UINT64
            8 => BitConverter.Int32BitsToSingle((int)(uint)v),       // FLOAT
            9 => BitConverter.Int64BitsToDouble((long)v),            // DOUBLE
            _ => null,
        };
    }

    public static string Describe(in CtlOcTelemetryItem item)
        => item.bSupported == 0 ? "unsupported" : $"units {item.units} type {item.type} value {ItemValue(item)?.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture) ?? "?"}";

    // ---- ze_api.h / zes_api.h ----

    public const uint ZeStructureTypeDeviceProperties = 0x3;    // ZE_STRUCTURE_TYPE_DEVICE_PROPERTIES
    public const uint ZesStructureTypeDeviceProperties = 0x1;   // ZES_STRUCTURE_TYPE_DEVICE_PROPERTIES
    public const uint ZesStructureTypeTempProperties = 0x14;    // ZES_STRUCTURE_TYPE_TEMP_PROPERTIES
    public const uint ZesStructureTypePowerProperties = 0xd;    // ZES_STRUCTURE_TYPE_POWER_PROPERTIES
    public const uint ZesTempSensorsGlobal = 0;                 // ZES_TEMP_SENSORS_GLOBAL
    public const uint ZesTempSensorsGpu = 1;                    // ZES_TEMP_SENSORS_GPU
    public const int ZesFanSpeedUnitsRpm = 0;                   // ZES_FAN_SPEED_UNITS_RPM
    public const int ZeMaxDeviceName = 256;                     // ZE_MAX_DEVICE_NAME
    public const int ZeMaxDeviceUuidSize = 16;                  // ZE_MAX_DEVICE_UUID_SIZE
    public const int ZesStringPropertySize = 64;                // ZES_STRING_PROPERTY_SIZE

    /// <summary>ze_device_properties_t, 368 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct ZeDeviceProperties
    {
        public uint stype;
        public IntPtr pNext;
        public uint type;
        public uint vendorId;
        public uint deviceId;
        public uint flags;
        public uint subdeviceId;
        public uint coreClockRate;
        public ulong maxMemAllocSize;
        public uint maxHardwareContexts;
        public uint maxCommandQueuePriority;
        public uint numThreadsPerEU;
        public uint physicalEUSimdWidth;
        public uint numEUsPerSubslice;
        public uint numSubslicesPerSlice;
        public uint numSlices;
        public ulong timerResolution;
        public uint timestampValidBits;
        public uint kernelTimestampValidBits;
        public fixed byte uuid[ZeMaxDeviceUuidSize];
        public fixed byte name[ZeMaxDeviceName];
    }

    /// <summary>zes_device_properties_t, 776 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct ZesDeviceProperties
    {
        public uint stype;
        public IntPtr pNext;
        public ZeDeviceProperties core;
        public uint numSubdevices;
        public fixed byte serialNumber[ZesStringPropertySize];
        public fixed byte boardNumber[ZesStringPropertySize];
        public fixed byte brandName[ZesStringPropertySize];
        public fixed byte modelName[ZesStringPropertySize];
        public fixed byte vendorName[ZesStringPropertySize];
        public fixed byte driverVersion[ZesStringPropertySize];
    }

    /// <summary>zes_temp_properties_t, 48 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct ZesTempProperties
    {
        public uint stype;
        public IntPtr pNext;
        public uint type;                    // zes_temp_sensors_t
        public byte onSubdevice;             // ze_bool_t
        public uint subdeviceId;
        public double maxTemperature;
        public byte isCriticalTempSupported;
        public byte isThreshold1Supported;
        public byte isThreshold2Supported;
    }

    /// <summary>zes_power_properties_t, 40 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct ZesPowerProperties
    {
        public uint stype;
        public IntPtr pNext;
        public byte onSubdevice;                 // ze_bool_t
        public uint subdeviceId;
        public byte canControl;
        public byte isEnergyThresholdSupported;
        public int defaultLimit;
        public int minLimit;
        public int maxLimit;
    }

    /// <summary>zes_power_energy_counter_t, 16 bytes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct ZesPowerEnergyCounter
    {
        public ulong energy;       // microjoules
        public ulong timestamp;    // microseconds
    }

    // ---- helpers ----

    /// <summary>A zeroed native block of at least 4 KiB (and at least four times the struct) for one output struct.</summary>
    public static T* Alloc<T>() where T : unmanaged
        => (T*)NativeMemory.AllocZeroed((nuint)Math.Max(4096, sizeof(T) * 4));

    public static void Free(void* p) => NativeMemory.Free(p);

    /// <summary>A NUL-terminated string from a fixed char buffer of the given capacity.</summary>
    public static string CString(byte* p, int capacity)
    {
        int n = 0;
        while (n < capacity && p[n] != 0) n++;
        return Encoding.UTF8.GetString(p, n).Trim();
    }

    public static string Hex(int code) => "0x" + ((uint)code).ToString("x8");

    /// <summary>Loads a DLL only from the Windows system directory, never through the search path.</summary>
    public static IntPtr LoadSystemLibrary(string fileName, string source)
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), fileName);
        if (!File.Exists(path))
        {
            GpuTemperature.Note($"{source}: {path} not found");
            return IntPtr.Zero;
        }
        if (!NativeLibrary.TryLoad(path, out IntPtr lib))
        {
            GpuTemperature.Note($"{source}: could not load {path}");
            return IntPtr.Zero;
        }
        GpuTemperature.Note($"{source}: loaded {path}");
        return lib;
    }

    /// <summary>An export of a loaded library, or zero (logged) when it is missing.</summary>
    public static IntPtr Export(IntPtr lib, string name, string source, bool required = true)
    {
        if (NativeLibrary.TryGetExport(lib, name, out IntPtr f)) return f;
        GpuTemperature.Note($"{source}: export {name} is missing" + (required ? "" : " (optional)"));
        return IntPtr.Zero;
    }
}
