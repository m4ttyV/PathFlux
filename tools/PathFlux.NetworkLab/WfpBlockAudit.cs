using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using PathFlux.Domain;
using PathFlux.Engine;

namespace PathFlux.NetworkLab;

public static class WfpBlockAudit
{
    public static async Task<int> RunAsync(string output, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows() || !LabRunner.IsElevated() || Directory.Exists(output) || !Path.IsPathFullyQualified(output))
            throw new InvalidOperationException("ElevatedWindowsAndNewOutputRequired");
        Directory.CreateDirectory(output);
        string status = "Failed", error = "";
        var observations = new Dictionary<string, ProbeResult>();
        string[] recovery = [];
        int filters = 0;
        WindowsNetworkState? before = null;
        try
        {
            before = await WindowsNetworkState.CaptureAsync(ct);
            if (before.OwnedCleanupIssues(SingBoxConfigGenerator.InterfaceName).Length != 0 ||
                RecoveryJournal.HasPendingBaseline(RecoveryJournal.DefaultPath))
                throw new InvalidOperationException("PathFluxMustBeStopped");
            var selected = LabRunner.CloneProbe(Path.Combine(output, "selected"));
            var control = LabRunner.CloneProbe(Path.Combine(output, "control"));
            var selectedId = WfpApplicationIdentity.Resolve(selected);
            var controlId = WfpApplicationIdentity.Resolve(control);
            if (selectedId is null || controlId is null || selectedId == controlId)
                throw new InvalidOperationException("DistinctNativeAppIdentitiesRequired");
            await using var echo = new LabEchoServer();
            async Task<ProbeResult> Probe(string path, CancellationToken token) =>
                await LabChild.RunAsync(path, ["probe", IPAddress.Loopback.ToString(), echo.Endpoint.Port.ToString(),
                    Convert.ToBase64String(RandomNumberGenerator.GetBytes(64))], token);
            observations["SelectedBefore"] = await Probe(selected, ct);
            observations["ControlBefore"] = await Probe(control, ct);
            if (observations.Values.Any(x => !x.Success)) throw new InvalidOperationException("BaselineUnavailable");
            var rule = new RoutingRule { Action = RouteAction.Block, Network = NetworkTransport.Tcp,
                Selector = new(SelectorKind.ExecutablePath, selected) };
            var config = new ProxyConfiguration { Rules = [rule] };
            using (var session = WfpBlockSession.Open(config, checked((ushort)echo.Endpoint.Port)))
            {
                filters = session.FilterCount;
                if (filters != 2) throw new InvalidOperationException("UnexpectedFilterCount");
                session.ConfirmInstalled();
                observations["SelectedBlocked"] = await Probe(selected, ct);
                observations["ControlDuring"] = await Probe(control, ct);
                var during = await WindowsNetworkState.CaptureAsync(ct);
                recovery = before.RecoveryIssues(during, SingBoxConfigGenerator.InterfaceName);
                if (observations["SelectedBlocked"].Success || !observations["ControlDuring"].Success || recovery.Length != 0)
                    throw new InvalidOperationException("WfpIsolationFailed");
            }
            observations["SelectedAfter"] = await Probe(selected, ct);
            observations["ControlAfter"] = await Probe(control, ct);
            if (!observations["SelectedAfter"].Success || !observations["ControlAfter"].Success)
                throw new InvalidOperationException("WfpRecoveryProbeFailed");
            status = "PassedIpv4LocalTcpExactAppIsolation";
        }
        catch (Exception ex) { error = ex is InvalidOperationException ? ex.Message : ex.GetType().Name; }
        finally
        {
            if (before is not null)
            {
                try
                {
                    var after = await WindowsNetworkState.CaptureAsync(CancellationToken.None);
                    recovery = recovery.Concat(before.RecoveryIssues(after, SingBoxConfigGenerator.InterfaceName)).Distinct().ToArray();
                    if (recovery.Length != 0) status = "NetworkStateChanged";
                }
                catch { status = "NetworkStateUnconfirmed"; }
            }
            await File.WriteAllTextAsync(Path.Combine(output, "report.json"), JsonSerializer.Serialize(new
            {
                Status = status, ErrorCode = error, FilterCount = filters, Observations = observations, NetworkIssues = recovery,
                Scope = "Dynamic WFP block for one cloned EXE, TCP and one ephemeral port. Both layer filters installed; IPv4 loopback observed only. No TUN, proxy, DNS, IPv6 dataplane or VPN acceptance."
            }, new JsonSerializerOptions { WriteIndented = true }));
            Console.WriteLine(status);
        }
        return status == "PassedIpv4LocalTcpExactAppIsolation" ? 0 : 1;
    }
}
