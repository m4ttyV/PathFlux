using PathFlux.Domain;

namespace PathFlux.Application;

// Prototype only: no filters are installed by this compiler.
// AppId is an opaque key representing the exact native WFP ALE_APP_ID blob.
public sealed record SelectiveTcpEntry(string AppId, Guid RuleId, RouteAction Action, Guid? ProfileId);
public sealed record SelectiveTcpPlan(IReadOnlyList<SelectiveTcpEntry> Entries, IReadOnlyList<ValidationIssue> Issues)
{
    public bool IsValid => Issues.All(i => i.IsWarning);
}

/// <summary>Compiles exact application TCP capture before traffic enters a relay.</summary>
public static class SelectiveTcpPlanCompiler
{
    public static SelectiveTcpPlan Compile(ProxyConfiguration configuration, Func<string, string?> resolveAppId)
    {
        ArgumentNullException.ThrowIfNull(resolveAppId);
        var validation = ConfigurationValidator.ValidateEngineActivation(configuration);
        var issues = validation.Issues.ToList();
        if (!validation.IsValid || !CapturePolicy.RequiresCapture(configuration)) return new([], issues);

        var policy = new RuleCompiler(configuration.Settings.ExperimentalProcessTrees)
            .Compile(configuration.Rules, configuration.Profiles);
        if (!policy.IsValid) return new([], policy.Issues);
        // Reject the whole table rather than silently ignoring unsupported active rules
        // that may override another rule. Direct-only UDP cannot select a TCP flow.
        foreach (var rule in policy.Rules)
        {
            if (rule.Action == RouteAction.Direct && rule.Network == NetworkTransport.Udp) continue;
            if (rule.Selector.Kind != SelectorKind.ExecutablePath || rule.IncludeChildren)
                issues.Add(new("wfp.selector.unsupported", "Прототип WFP поддерживает только точный путь EXE.", rule.Id));
            if (rule.Action != RouteAction.Direct && rule.Network != NetworkTransport.Tcp)
                issues.Add(new("wfp.transport.unsupported", "Прототип WFP поддерживает только TCP Proxy/Block.", rule.Id));
        }
        if (issues.Any(i => !i.IsWarning)) return new([], issues);

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var entries = new List<SelectiveTcpEntry>();
        foreach (var rule in policy.Rules)
        {
            if (rule.Network == NetworkTransport.Udp) continue;
            var appId = resolveAppId(rule.Selector.Value);
            if (string.IsNullOrEmpty(appId))
            {
                issues.Add(new("wfp.appId.unavailable", "Не удалось получить точный идентификатор приложения WFP.", rule.Id));
                continue;
            }
            // Resolve aliases to native identity before deciding the first matching rule.
            if (!seen.Add(appId)) continue;
            // Direct consumes priority, but emits NO Permit filter. Unmatched apps
            // also emit no filter. Other Windows/VPN firewall policies remain in force.
            if (rule.Action == RouteAction.Direct) continue;
            entries.Add(new(appId, rule.Id, rule.Action, rule.ProfileId));
        }
        return issues.Any(i => !i.IsWarning) ? new([], issues) : new(entries, issues);
    }
}
