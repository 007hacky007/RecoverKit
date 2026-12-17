using RecoverKit.Core.Hashcat;
using Xunit;

namespace RecoverKit.Tests;

/// <summary>
/// What a test needs from hashcat, shared by <see cref="HashcatFactAttribute"/> and <see cref="HashcatTheoryAttribute"/>. The
/// answer is computed once per process: xunit reads Skip while it discovers the tests.
/// </summary>
internal static class HashcatRequirement
{
    public const string PrivateVariable = "RECOVERKIT_TEST_HASHCAT";

    private static readonly Lazy<HashcatTool?> Installed = new(() => HashcatTool.Locate(null));
    private static readonly Lazy<bool> InstalledHasDevices = new(() =>
        Installed.Value is { } tool && tool.DevicesAsync().GetAwaiter().GetResult().Count > 0);

    /// <summary>
    /// Why the test cannot run here, or null. <paramref name="privateCopy"/>: the test needs the private, writable copy named by
    /// RECOVERKIT_TEST_HASHCAT, and fails (not skips) when that variable names no hashcat. Otherwise it needs a hashcat that
    /// <see cref="HashcatTool.Locate(string?)"/> finds, and with <paramref name="devices"/> one that lists a backend device.
    /// </summary>
    public static string? SkipReason(bool privateCopy, bool devices)
    {
        if (privateCopy)
            return string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(PrivateVariable))
                ? $"Set {PrivateVariable} to a private hashcat copy."
                : null;
        if (Installed.Value is null) return "hashcat is not installed (HashcatTool.Locate found none).";
        if (devices && !InstalledHasDevices.Value) return "hashcat lists no backend device.";
        return null;
    }
}

/// <summary>A fact that is reported as skipped, not passed, when the hashcat it needs is not available.</summary>
public sealed class HashcatFactAttribute : FactAttribute
{
    /// <summary>Needs the private copy named by RECOVERKIT_TEST_HASHCAT instead of an installed hashcat.</summary>
    public bool PrivateCopy { get; set; }

    /// <summary>Needs hashcat to list at least one backend device (it runs an attack).</summary>
    public bool NeedsDevices { get; set; }

    public override string? Skip
    {
        get => base.Skip ?? HashcatRequirement.SkipReason(PrivateCopy, NeedsDevices);
        set => base.Skip = value;
    }
}

/// <summary>A theory that is reported as skipped, not passed, when the hashcat it needs is not available.</summary>
public sealed class HashcatTheoryAttribute : TheoryAttribute
{
    /// <inheritdoc cref="HashcatFactAttribute.PrivateCopy"/>
    public bool PrivateCopy { get; set; }

    /// <inheritdoc cref="HashcatFactAttribute.NeedsDevices"/>
    public bool NeedsDevices { get; set; }

    public override string? Skip
    {
        get => base.Skip ?? HashcatRequirement.SkipReason(PrivateCopy, NeedsDevices);
        set => base.Skip = value;
    }
}
