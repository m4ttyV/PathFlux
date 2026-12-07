using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using PathFlux.Domain;
using PathFlux.Engine;

namespace PathFlux.NetworkLab;

/// <summary>Explicit opt-in production TUN audit; compares an unrelated EXE before, during and after capture.</summary>
public static class DefaultBypassAudit
{
    private sealed record ControlResult(string Probe, ProbeResult Baseline, ProbeResult During, ProbeResult After,
        ControlOutcome DuringOutcome, ControlOutcome AfterOutcome);
    private sealed record ScenarioResult(string Name, bool ExpectedSelected, ProbeResult Selected,
        int SelectedRequests, int SelectedForwards, int ControlRequests, int ControlForwards,
        bool RecoveryConfirmed, bool RouteEvidence, bool Passed, ControlResult[] Controls);

    public static async Task<int> RunAsync(string enginePath, string hash, string output, string agentPath, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(output) || Directory.Exists(output))
            throw new InvalidOperationException("WindowsAndNewOutputRequired");
        Directory.CreateDirectory(output);
        var scenarios = new List<ScenarioResult>();
        string status = "Failed", error = "";
        bool attempted = false;
        WindowsNetworkState? before = null;
        var baseline = new Dictionary<string, ProbeResult>();
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true };
        jsonOptions.Converters.Add(new JsonStringEnumConverter());
        try
        {
            foreach (var process in Process.GetProcessesByName("sing-box"))
                using (process) { if (!process.HasExited) throw new InvalidOperationException("ExistingEngineMustStopFirst"); }
            if (RecoveryJournal.HasPendingBaseline(RecoveryJournal.DefaultPath))
                throw new InvalidOperationException("PendingRecoveryMustBeResolvedFirst");
            using var binaryLock = new FileStream(enginePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            await EngineBinary.VerifyAsync(enginePath, hash, ct);
            const string host = "example.com";
            var addresses = await Dns.GetHostAddressesAsync(host, ct);
            var target = addresses.First(a => a.AddressFamily == AddressFamily.InterNetwork);
            var ipv6 = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetworkV6);
            IPAddress? stun = null;
            try
            {
                stun = (await Dns.GetHostAddressesAsync("stun.cloudflare.com", ct))
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
            }
            catch (SocketException) { }
            before = await WindowsNetworkState.CaptureAsync(ct);
            if (before.OwnedCleanupIssues(SingBoxConfigGenerator.InterfaceName).Length != 0 ||
                !(await NetworkSnapshot.CaptureAsync(ct)).CanStartLab(target.ToString()))
                throw new InvalidOperationException("LabAddressOrInterfaceAlreadyInUse");
            var selected = LabRunner.CloneProbe(Path.Combine(output, "selected"));
            var control = LabRunner.CloneProbe(Path.Combine(output, "control"));
            var probes = new Dictionary<string, string[]?>
            {
                ["TcpIpv4"] = ["probe-tls", target.ToString(), "443", host],
                ["SystemDns"] = ["probe-system-dns", host],
                ["DirectUdpDns"] = ["probe-dns", "1.1.1.1"],
                ["UdpStun"] = stun is null ? null : ["probe-stun", stun.ToString(), "3478"],
                ["TcpIpv6"] = ipv6 is null ? null : ["probe-tls", ipv6.ToString(), "443", host]
            };
            async Task<Dictionary<string, ProbeResult>> ProbeControls(CancellationToken token)
            {
                var results = new Dictionary<string, ProbeResult>();
                foreach (var (name, args) in probes)
                {
                    token.ThrowIfCancellationRequested();
                    results[name] = args is null ? new(false, "NoAddress")
                        : await LabChild.RunAsync(control, args, token);
                }
                return results;
            }
            baseline = await ProbeControls(ct);
            await SaveAsync();
            if (!baseline["TcpIpv4"].Success || !baseline["SystemDns"].Success)
            {
                status = "InconclusiveBaseline"; error = "RequiredDirectBaselineUnavailable";
                return 3;
            }

            await using var good = new SocksConnectObserver(target, 443);
            await using var bad = new SocksConnectObserver(target, 443, refuse: true);
            foreach (var name in new[] { "ProxyPath", "UpstreamRefused", "BlockPath" })
            {
                var profile = name == "UpstreamRefused" ? bad.Profile : good.Profile;
                var rule = new RoutingRule { Name = name, Selector = new(SelectorKind.ExecutablePath, selected),
                    Network = NetworkTransport.Tcp, Action = name == "BlockPath" ? RouteAction.Block : RouteAction.Proxy,
                    ProfileId = name == "BlockPath" ? null : profile.Id };
                var config = new ProxyConfiguration { Rules = [rule], Profiles = [good.Profile, bad.Profile],
                    Settings = new() { EnginePath = enginePath, EngineSha256 = hash } };
                bool expected = name == "ProxyPath";
                ProbeResult selectedResult;
                Dictionary<string, ProbeResult> during;
                bool routeEvidence;
                int selectedRequests, selectedForwards, controlRequests, controlForwards;
                int Requests() => good.Requests + bad.Requests;
                int Forwards() => good.Forwards + bad.Forwards;
                attempted = true;
                await using (var adapter = new SingBoxEngineAdapter(new RecoveryProbeSecrets(), agentPath))
                {
                    await adapter.StartAsync(config, ct);
                    var current = await WindowsNetworkState.CaptureAsync(ct);
                    var own = current.Adapters.FirstOrDefault(a => !a.Detached && a.Name == SingBoxConfigGenerator.InterfaceName);
                    string[] prefixes = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];
                    routeEvidence = own is not null && prefixes.All(prefix => current.Routes.Any(r =>
                        r.InterfaceIndex == own.InterfaceIndex && r.DestinationPrefix == prefix));
                    if (!routeEvidence) throw new InvalidOperationException("ProductionTunRoutesNotObserved");
                    int requests = Requests(), forwards = Forwards();
                    selectedResult = await LabChild.RunAsync(selected, probes["TcpIpv4"]!, ct);
                    selectedRequests = Requests() - requests;
                    selectedForwards = Forwards() - forwards;
                    requests = Requests(); forwards = Forwards();
                    during = await ProbeControls(ct);
                    controlRequests = Requests() - requests;
                    controlForwards = Forwards() - forwards;
                }
                bool recovered = await RecoveryConfirmedAsync(before, CancellationToken.None);
                var after = await ProbeControls(ct);
                var controls = baseline.Select(pair => new ControlResult(pair.Key, pair.Value, during[pair.Key], after[pair.Key],
                    DirectControlProbe.Compare(pair.Value, during[pair.Key]), DirectControlProbe.Compare(pair.Value, after[pair.Key]))).ToArray();
                bool selectedEvidence = name switch
                {
                    "ProxyPath" => selectedResult.Success && selectedRequests == 1 && selectedForwards == 1,
                    "UpstreamRefused" => !selectedResult.Success && selectedRequests == 1 && selectedForwards == 0,
                    _ => !selectedResult.Success && selectedRequests == 0 && selectedForwards == 0
                };
                bool passed = selectedEvidence && controlRequests == 0 && controlForwards == 0 && recovered &&
                    routeEvidence && controls.All(c => c.DuringOutcome != ControlOutcome.Regression && c.AfterOutcome != ControlOutcome.Regression);
                scenarios.Add(new(name, expected, selectedResult, selectedRequests, selectedForwards,
                    controlRequests, controlForwards, recovered, routeEvidence, passed, controls));
                await SaveAsync();
                if (!passed) throw new InvalidOperationException("ScenarioFailed_" + name);
            }
            status = baseline.Values.All(p => p.Success) ? "PassedObservedControls" : "InconclusiveOptionalBaselines";
        }
        catch (Exception ex) { error = ex is InvalidOperationException ? ex.Message : ex.GetType().Name; }
        finally
        {
            if (attempted && before is not null)
            {
                try { if (!await RecoveryConfirmedAsync(before, CancellationToken.None)) status = "RecoveryNotConfirmed"; }
                catch { status = "RecoveryNotConfirmed"; }
            }
            await SaveAsync();
            Console.WriteLine(status + ": " + Path.Combine(output, "report.json"));
        }
        return status == "PassedObservedControls" ? 0 : status == "InconclusiveOptionalBaselines" ? 3 : 1;

        Task SaveAsync() => File.WriteAllTextAsync(Path.Combine(output, "report.json"), JsonSerializer.Serialize(new
        {
            Status = status, ErrorCode = error, Baseline = baseline, Cases = scenarios,
            Scope = "Production TUN, path-selected TCP, unrelated process with fresh sockets; Docker SOCKS5 at 127.0.0.1:1080. Observer covers one IPv4 TLS destination only. System DNS may be cached; UDP and IPv6 require available baselines. This does not prove pre-TUN bypass or Steam compatibility."
        }, jsonOptions));
    }

    private static async Task<bool> RecoveryConfirmedAsync(WindowsNetworkState baseline, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 5; attempt++)
        {
            var current = await WindowsNetworkState.CaptureAsync(ct);
            if (baseline.RecoveryIssues(current, SingBoxConfigGenerator.InterfaceName).Length == 0 &&
                current.OwnedCleanupIssues(SingBoxConfigGenerator.InterfaceName).Length == 0 &&
                !RecoveryJournal.HasPendingBaseline(RecoveryJournal.DefaultPath)) return true;
            await Task.Delay(300, ct);
        }
        return false;
    }
}
