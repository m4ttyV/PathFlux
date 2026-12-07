using System.Net;
using System.Net.Sockets;

namespace PathFlux.NetworkLab;

public enum ControlOutcome { Preserved, Regression, BaselineUnavailable }

public static class DirectControlProbe
{
    // Do not flush the user's DNS cache or change system resolver configuration.
    // This verifies resolution through the Windows API, not a fresh on-wire DNS query.
    public static async Task<ProbeResult> SystemDnsAsync(string host, CancellationToken ct)
    {
        if (Uri.CheckHostName(host) != UriHostNameType.Dns) return new(false, "InvalidDnsHost");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host, deadline.Token);
            return new(addresses.Length > 0, "SystemDnsResolution");
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            ct.ThrowIfCancellationRequested();
            return new(false, ex.GetType().Name);
        }
    }

    public static ControlOutcome Compare(ProbeResult baseline, ProbeResult observed)
        => !baseline.Success ? ControlOutcome.BaselineUnavailable
            : observed.Success ? ControlOutcome.Preserved : ControlOutcome.Regression;
}
