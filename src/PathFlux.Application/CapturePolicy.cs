using PathFlux.Domain;

namespace PathFlux.Application;

/// <summary>Evaluated only after configuration validation. Direct is the implicit default.</summary>
public static class CapturePolicy
{
    public const string BypassMessage = "Нет активных правил Proxy или Block. Перехват не запущен; используется обычная сеть Windows.";

    public static bool RequiresCapture(ProxyConfiguration configuration)
        => configuration.Rules.Any(r => r.Enabled && r.Action is RouteAction.Proxy or RouteAction.Block);
}
