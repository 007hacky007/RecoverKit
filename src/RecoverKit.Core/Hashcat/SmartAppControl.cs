using System.ComponentModel;

namespace RecoverKit.Core.Hashcat;

public enum SmartAppControlState { Unknown, Off, On, Evaluation }

/// <summary>
/// Windows 11 Smart App Control blocks every program that is neither signed by a known publisher nor
/// known to Microsoft, with no "run anyway". RecoverKit and its hashcat are not signed, so on a PC where it
/// is on, hashcat cannot start from any folder: copying or repairing it does not help, and antivirus
/// settings play no part (turning real-time protection off changes nothing).
/// </summary>
public static class SmartAppControl
{
    /// <summary>ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION: "An Application Control policy has blocked this file."</summary>
    internal const int PolicyViolation = 4551;
    /// <summary>ERROR_ACCESS_DISABLED_BY_POLICY: blocked by a software restriction or AppLocker policy.</summary>
    internal const int DisabledByPolicy = 1260;

    private const string PolicyKey = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Policy";

    /// <summary>Read on every call: the user may turn it off and click Check again.</summary>
    public static SmartAppControlState Current()
    {
        if (!OperatingSystem.IsWindows()) return SmartAppControlState.Off;
        try { return Parse(Microsoft.Win32.Registry.GetValue(PolicyKey, "VerifiedAndReputablePolicyState", null)); }
        catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException)
        {
            DebugLog.Warn("Smart App Control state unreadable: " + ex.Message);
            return SmartAppControlState.Unknown;
        }
    }

    internal static SmartAppControlState Parse(object? value) => value switch
    {
        0 => SmartAppControlState.Off,
        1 => SmartAppControlState.On,
        2 => SmartAppControlState.Evaluation,
        _ => SmartAppControlState.Unknown,
    };

    /// <summary>Windows refused to start the program because of an application control policy.</summary>
    internal static bool IsPolicyBlock(Exception? ex)
    {
        for (; ex is not null; ex = ex.InnerException)
            if (ex is Win32Exception { NativeErrorCode: PolicyViolation or DisabledByPolicy })
                return true;
        return false;
    }

    /// <summary>
    /// What to tell the user when hashcat failed to start with <paramref name="failure"/>, or null when
    /// neither Smart App Control nor another application control policy explains it.
    /// </summary>
    public static string? Explain(Exception failure, SmartAppControlState state, string folder)
    {
        bool policy = IsPolicyBlock(failure);
        bool startFailed = policy || failure is TimeoutException;
        if (state == SmartAppControlState.On && startFailed) return BlockedMessage;
        if (policy)
            return PolicyBlockedFragment + $" (Windows error {PolicyViolation} or {DisabledByPolicy}), " +
                   "so it cannot start from any folder and repairing it does not help. On a work or school PC, ask the administrator " +
                   $"to allow the hashcat folder {folder}.";
        return null;
    }

    /// <summary>Start of the message <see cref="Explain"/> gives for an application control policy other than Smart App Control.</summary>
    public const string PolicyBlockedFragment = "A Windows application control policy blocks hashcat";

    public const string BlockedMessage =
        "Windows Smart App Control is blocking hashcat. It only lets programs run that are signed by a known publisher " +
        "or already known to Microsoft, and RecoverKit and its hashcat are not signed. Repairing or copying hashcat again " +
        "does not help, and antivirus settings do not matter. To use RecoverKit on this PC, turn Smart App Control off in " +
        "Windows Security > App & browser control > Smart App Control settings. Note that on some Windows versions it " +
        "cannot be turned back on without reinstalling Windows.";
}
