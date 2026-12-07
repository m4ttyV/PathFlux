using PathFlux.NetworkLab;
using Xunit;

namespace PathFlux.Engine.Tests;

public sealed class DirectControlProbeTests
{
    [Theory]
    [InlineData(true, true, ControlOutcome.Preserved)]
    [InlineData(true, false, ControlOutcome.Regression)]
    [InlineData(false, true, ControlOutcome.BaselineUnavailable)]
    [InlineData(false, false, ControlOutcome.BaselineUnavailable)]
    public void MissingBaselineNeverCountsAsPreserved(bool baseline, bool observed, ControlOutcome expected)
        => Assert.Equal(expected, DirectControlProbe.Compare(new(baseline, "baseline"), new(observed, "observed")));

    [Fact]
    public async Task SystemResolverRejectsInvalidHostnameWithoutNetwork()
        => Assert.False((await DirectControlProbe.SystemDnsAsync("https://example.com/", default)).Success);

    [Fact]
    public async Task SystemResolverCanResolveLocalhost()
        => Assert.True((await DirectControlProbe.SystemDnsAsync("localhost", default)).Success);
}
