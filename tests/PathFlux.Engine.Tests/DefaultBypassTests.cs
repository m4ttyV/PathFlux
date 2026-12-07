using PathFlux.Agent;
using PathFlux.Application;
using PathFlux.Domain;
using Xunit;

namespace PathFlux.Engine.Tests;

public sealed class DefaultBypassTests
{
    [Theory]
    [InlineData(RouteAction.Direct, true, false)]
    [InlineData(RouteAction.Direct, false, false)]
    [InlineData(RouteAction.Proxy, false, false)]
    [InlineData(RouteAction.Block, false, false)]
    [InlineData(RouteAction.Proxy, true, true)]
    [InlineData(RouteAction.Block, true, true)]
    public void CaptureRequiredOnlyForEnabledProxyOrBlock(RouteAction action, bool enabled, bool expected)
    {
        var config = new ProxyConfiguration { Rules = [new RoutingRule { Action = action, Enabled = enabled }] };
        Assert.Equal(expected, CapturePolicy.RequiresCapture(config));
    }

    [Fact]
    public void EmptyPolicyDoesNotRequireCapture()
        => Assert.False(CapturePolicy.RequiresCapture(new()));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IdleAdapterDoesNotRequireEngineOrAgentAndRemainsEditable(bool directOnly)
    {
        var directory = Path.Combine(Path.GetTempPath(), "PathFlux-bypass-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "network-recovery.json");
        var config = new ProxyConfiguration
        {
            Rules = directOnly
                ? [new RoutingRule { Action = RouteAction.Direct }, new RoutingRule { Enabled = false }]
                : [],
            Settings = new() { EnginePath = Path.Combine(directory, "missing-sing-box.exe") }
        };
        await using var adapter = new SingBoxEngineAdapter(new NoSecrets(), Path.Combine(directory, "missing-agent.exe"), journal);
        var validation = await adapter.ValidateAsync(config, default);
        Assert.True(validation.IsValid);
        Assert.Contains(validation.Issues, issue => issue.Code == "capture.notRequired" && issue.IsWarning);
        await adapter.StartAsync(config, default);
        var status = await adapter.GetStatusAsync(default);
        Assert.Equal(EngineState.Stopped, status.State);
        Assert.Equal(CapturePolicy.BypassMessage, status.Message);
        Assert.Null(adapter.AgentPidForLaboratory);
        Assert.False(File.Exists(journal));
    }

    [Fact]
    public async Task AgentRefusesToStartCaptureForEmptyPolicy()
    {
        using var session = new EngineSession();
        var reply = await session.StartAsync(new(), [], default);
        Assert.False(reply.Success);
        Assert.Equal(EngineState.Stopped, reply.Status.State);
        Assert.Equal(CapturePolicy.BypassMessage, reply.Status.Message);
        Assert.Null(reply.Status.ProcessId);
    }

    [Fact]
    public async Task InvalidPolicyIsNotTreatedAsBypass()
    {
        await using var adapter = new SingBoxEngineAdapter(new NoSecrets());
        var result = await adapter.ValidateAsync(new() { DefaultAction = RouteAction.Block }, default);
        Assert.False(result.IsValid);
        Assert.DoesNotContain(result.Issues, issue => issue.Code == "capture.notRequired");
    }

    [Fact]
    public async Task ActiveBlockStillRequiresEngineValidation()
    {
        await using var adapter = new SingBoxEngineAdapter(new NoSecrets());
        var result = await adapter.ValidateAsync(new() { Rules = [new RoutingRule { Action = RouteAction.Block }] }, default);
        Assert.False(result.IsValid);
        Assert.DoesNotContain(result.Issues, issue => issue.Code == "capture.notRequired");
    }

    private sealed class NoSecrets : ISecretStore
    {
        public Task<ProxyCredentials?> GetAsync(string reference, CancellationToken ct) => throw new InvalidOperationException("Unexpected secret lookup.");
        public Task<string> StoreAsync(ProxyCredentials credentials, CancellationToken ct) => throw new NotSupportedException();
        public Task DeleteAsync(string reference, CancellationToken ct) => throw new NotSupportedException();
    }
}
