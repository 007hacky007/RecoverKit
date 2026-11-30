using System.ComponentModel;
using RecoverKit.Core.Hashcat;
using Xunit;

namespace RecoverKit.Tests;

public class SmartAppControlTests
{
    private const string Folder = @"C:\Program Files\RecoverKit\hashcat";

    [Theory]
    [InlineData(0, SmartAppControlState.Off)]
    [InlineData(1, SmartAppControlState.On)]
    [InlineData(2, SmartAppControlState.Evaluation)]
    [InlineData(7, SmartAppControlState.Unknown)]
    [InlineData(null, SmartAppControlState.Unknown)]
    public void ReadsTheRegistryValue(object? value, SmartAppControlState expected)
        => Assert.Equal(expected, SmartAppControl.Parse(value));

    [Fact]
    public void BlockedLaunchWhileOnIsSmartAppControl()
    {
        var blocked = new Win32Exception(SmartAppControl.PolicyViolation);
        Assert.Equal(SmartAppControl.BlockedMessage, SmartAppControl.Explain(blocked, SmartAppControlState.On, Folder));
    }

    [Fact]
    public void TimeoutWhileOnIsSmartAppControl()
        => Assert.Equal(SmartAppControl.BlockedMessage,
            SmartAppControl.Explain(new HashcatStartTimeoutException("did not start"), SmartAppControlState.On, Folder));

    [Fact]
    public void WrappedPolicyBlockIsFound()
    {
        var wrapped = new InvalidOperationException("start failed", new Win32Exception(SmartAppControl.DisabledByPolicy));
        var message = SmartAppControl.Explain(wrapped, SmartAppControlState.Off, Folder);
        Assert.NotNull(message);
        Assert.Contains("application control policy", message);
        Assert.Contains(Folder, message);
        Assert.DoesNotContain("Smart App Control", message);
    }

    [Theory]
    [InlineData(SmartAppControlState.Off)]
    [InlineData(SmartAppControlState.Evaluation)]
    [InlineData(SmartAppControlState.Unknown)]
    public void TimeoutWithoutSmartAppControlIsNotExplained(SmartAppControlState state)
        => Assert.Null(SmartAppControl.Explain(new HashcatStartTimeoutException("did not start"), state, Folder));

    [Fact]
    public void OtherLaunchErrorsAreNotExplained()
        => Assert.Null(SmartAppControl.Explain(new Win32Exception(2), SmartAppControlState.On, Folder));

    [Fact]
    public void MessageNamesTheSettingAndUsesPlainHyphens()
    {
        Assert.Contains("Smart App Control settings", SmartAppControl.BlockedMessage);
        Assert.DoesNotContain("antivirus software may", SmartAppControl.BlockedMessage, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain('\u2014', SmartAppControl.BlockedMessage);
        Assert.DoesNotContain('\u2013', SmartAppControl.BlockedMessage);
    }
}
