using Xunit;

namespace PathFlux.Engine.Tests;

public sealed class WfpDriverInfoTests
{
    private static byte[] Valid() => [(byte)'P', (byte)'F', (byte)'C', (byte)'1', 1, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0, 0];

    [Fact]
    public void ReadOnlyCapabilityHandshakeMatchesAbi()
    {
        Assert.Equal(0x00126000u, WfpDriverInfo.QueryInfo);
        WfpDriverInfo.ValidateQueryOnly(Valid());
    }

    [Theory]
    [InlineData(0, 0)] [InlineData(4, 2)] [InlineData(6, 15)]
    [InlineData(8, 0)] [InlineData(8, 3)] [InlineData(12, 1)]
    public void InvalidOrUnexpectedCapabilitiesAreRejected(int offset, byte value)
    {
        var info = Valid(); info[offset] = value;
        Assert.Throws<IOException>(() => WfpDriverInfo.ValidateQueryOnly(info));
    }

    [Fact]
    public void ExactSizeIsRequired()
    {
        Assert.Throws<IOException>(() => WfpDriverInfo.ValidateQueryOnly(Valid()[..15]));
        Assert.Throws<IOException>(() => WfpDriverInfo.ValidateQueryOnly([.. Valid(), 0]));
    }
}
