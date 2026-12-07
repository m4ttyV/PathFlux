using PathFlux.Application;
using PathFlux.Domain;
using Xunit;

namespace PathFlux.Engine.Tests;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class WfpBlockSessionTests
{
    [Fact]
    public void ManagedStructsHaveExpectedWindowsX64Layout()
    {
        if (!OperatingSystem.IsWindows() || IntPtr.Size != 8) throw new PlatformNotSupportedException();
        WfpBlockSession.AssertNativeLayout();
    }

    [Fact]
    public void EmptyPlanIsNoOpWithoutOpeningWfp()
    {
        using var session = WfpBlockSession.Open(new(), 43210);
        Assert.Equal(0, session.FilterCount);
    }

    [Fact]
    public void RejectsProxyPlanBeforeNativeMutation()
    {
        var entry = new SelectiveTcpEntry("0100", Guid.NewGuid(), RouteAction.Proxy, Guid.NewGuid());
        Assert.Throws<InvalidOperationException>(() => WfpBlockSession.ValidateBlockPlan(new([entry], []), 43210));
    }

    [Theory]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("ZZ")]
    public void RejectsMalformedAppId(string appId)
    {
        var entry = new SelectiveTcpEntry(appId, Guid.NewGuid(), RouteAction.Block, null);
        Assert.Throws<InvalidOperationException>(() => WfpBlockSession.ValidateBlockPlan(new([entry], []), 43210));
    }

    [Fact]
    public void RejectsUnrestrictedPort()
        => Assert.Throws<InvalidOperationException>(() => WfpBlockSession.ValidateBlockPlan(new([], []), 0));
}
