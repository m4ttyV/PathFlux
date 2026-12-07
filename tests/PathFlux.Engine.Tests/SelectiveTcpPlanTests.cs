using PathFlux.Application;
using PathFlux.Domain;
using Xunit;

namespace PathFlux.Engine.Tests;

public sealed class SelectiveTcpPlanTests
{
    private static readonly ProxyProfile Profile = new();
    private const string First = @"C:\Apps\First.exe";
    private const string Alias = @"D:\Alias\First.exe";
    private const string Second = @"C:\Apps\Second.exe";

    private static RoutingRule Rule(string path, RouteAction action, int priority = 100,
        NetworkTransport network = NetworkTransport.Tcp, bool enabled = true) => new()
    {
        Selector = new(SelectorKind.ExecutablePath, path), Action = action, Priority = priority,
        Network = network, Enabled = enabled, ProfileId = action == RouteAction.Proxy ? Profile.Id : null
    };
    private static ProxyConfiguration Config(params RoutingRule[] rules) => new() { Rules = [.. rules], Profiles = [Profile] };
    private static string? Resolve(string path) => path == First || path == Alias ? "APP-A" : path == Second ? "APP-B" : null;

    [Fact]
    public void EmptyAndDirectOnlyEmitNoFiltersOrIdentityLookups()
    {
        foreach (var config in new[] { Config(), Config(Rule(First, RouteAction.Direct)), Config(Rule(First, RouteAction.Proxy, enabled: false)) })
        {
            var plan = SelectiveTcpPlanCompiler.Compile(config, _ => throw new InvalidOperationException());
            Assert.True(plan.IsValid); Assert.Empty(plan.Entries);
        }
    }

    [Fact]
    public void DirectPriorityConsumesAliasesButDoesNotEmitPermit()
    {
        var block = Rule(Second, RouteAction.Block);
        var plan = SelectiveTcpPlanCompiler.Compile(Config(Rule(First, RouteAction.Proxy, 100),
            Rule(Alias, RouteAction.Direct, 1, NetworkTransport.Both), block), Resolve);
        Assert.True(plan.IsValid);
        var entry = Assert.Single(plan.Entries);
        Assert.Equal("APP-B", entry.AppId); Assert.Equal(RouteAction.Block, entry.Action); Assert.Equal(block.Id, entry.RuleId);
    }

    [Fact]
    public void FirstProxyWinsAndDisabledAndUdpDirectDoNotShadowTcp()
    {
        var proxy = Rule(First, RouteAction.Proxy, 10);
        var plan = SelectiveTcpPlanCompiler.Compile(Config(Rule(Alias, RouteAction.Block, 100), proxy,
            Rule(Alias, RouteAction.Direct, 1, enabled: false), Rule(Alias, RouteAction.Direct, 2, NetworkTransport.Udp)), Resolve);
        Assert.True(plan.IsValid);
        var entry = Assert.Single(plan.Entries);
        Assert.Equal("APP-A", entry.AppId); Assert.Equal(proxy.Id, entry.RuleId); Assert.Equal(Profile.Id, entry.ProfileId);
    }

    [Fact]
    public void UnsupportedActiveRuleRejectsWholePlanRatherThanProxyingWrongProcess()
    {
        var nameRule = Rule(Second, RouteAction.Direct, 1) with { Selector = new(SelectorKind.ProcessName, "Second.exe") };
        var plan = SelectiveTcpPlanCompiler.Compile(Config(Rule(First, RouteAction.Proxy), nameRule), Resolve);
        Assert.False(plan.IsValid); Assert.Empty(plan.Entries);
        Assert.Contains(plan.Issues, i => i.Code == "wfp.selector.unsupported");
    }

    [Theory]
    [InlineData(NetworkTransport.Both)]
    [InlineData(NetworkTransport.Udp)]
    public void UnsupportedProxyTransportRejectsWholePlan(NetworkTransport transport)
    {
        var plan = SelectiveTcpPlanCompiler.Compile(Config(Rule(First, RouteAction.Proxy), Rule(Second, RouteAction.Proxy, network: transport)), Resolve);
        Assert.False(plan.IsValid); Assert.Empty(plan.Entries);
        Assert.Contains(plan.Issues, i => i.Code == "wfp.transport.unsupported");
    }

    [Fact]
    public void UnresolvedAppIdRejectsWholePlan()
    {
        var plan = SelectiveTcpPlanCompiler.Compile(Config(Rule(First, RouteAction.Proxy), Rule(@"C:\Apps\Missing.exe", RouteAction.Block)), Resolve);
        Assert.False(plan.IsValid); Assert.Empty(plan.Entries);
        Assert.Contains(plan.Issues, i => i.Code == "wfp.appId.unavailable");
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void NativeIdentityLookupDistinguishesRealExecutablesWithoutInstallingFilters()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var first = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var second = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var a = WfpApplicationIdentity.Resolve(first);
        var b = WfpApplicationIdentity.Resolve(second);
        Assert.False(string.IsNullOrEmpty(a)); Assert.False(string.IsNullOrEmpty(b));
        Assert.NotEqual(a, b); Assert.Equal(a, WfpApplicationIdentity.Resolve(first));
        Assert.Null(WfpApplicationIdentity.Resolve("cmd.exe"));
    }
}
