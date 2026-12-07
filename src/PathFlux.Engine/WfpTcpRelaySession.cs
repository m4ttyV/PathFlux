using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using PathFlux.Application;
using PathFlux.Domain;

namespace PathFlux.Engine;

internal sealed record WfpSocketMetadata(byte[] Context, byte[] Records);
internal interface IWfpSocketMetadata
{
    WfpSocketMetadata Read(Socket accepted);
    void Apply(Socket outgoing, byte[] records);
}

[SupportedOSPlatform("windows")]
internal sealed class NativeWfpSocketMetadata : IWfpSocketMetadata
{
    public WfpSocketMetadata Read(Socket accepted) =>
        new(WfpRedirectRecords.ReadContext(accepted), WfpRedirectRecords.ReadRecords(accepted));
    public void Apply(Socket outgoing, byte[] records) => WfpRedirectRecords.ApplyRecords(outgoing, records);
}

// A production implementation must use the authenticated companion driver,
// atomically consume a one-time claim and bind it to this accepted socket.
// No production implementation exists yet. Never implement this using only
// context bytes, client IP/PID or a caller-controlled assertion.
internal interface IWfpFlowAuthority
{
    ValueTask<WfpFlowClaim?> ConsumeAsync(Socket accepted, WfpRedirectContext context,
        byte[] redirectRecords, CancellationToken ct);
}

internal sealed record WfpRelayProfile(IPEndPoint Proxy, ProxyCredentials? Credentials);
internal sealed record WfpRelayStatistics(long Accepted, long Rejected, long Connected, long Completed, long Failed);

/// <summary>Experimental user-mode relay; not wired to the production agent or GUI.</summary>
internal sealed class WfpTcpRelaySession : IAsyncDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource stop = new();
    private readonly Task[] workers;
    private readonly Guid epoch;
    private readonly SelectiveTcpPlan plan;
    private readonly Dictionary<Guid, WfpRelayProfile> profiles;
    private readonly IWfpSocketMetadata metadata;
    private readonly IWfpFlowAuthority authority;
    private int disposed;
    private long accepted, rejected, connected, completed, failed;

    internal IPEndPoint EndPoint { get; }
    internal WfpRelayStatistics Snapshot() => new(Interlocked.Read(ref accepted), Interlocked.Read(ref rejected),
        Interlocked.Read(ref connected), Interlocked.Read(ref completed), Interlocked.Read(ref failed));

    internal WfpTcpRelaySession(Guid epoch, SelectiveTcpPlan plan,
        IReadOnlyDictionary<Guid, WfpRelayProfile> profiles, IWfpSocketMetadata metadata,
        IWfpFlowAuthority authority, int concurrency = 16)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(authority);
        if (epoch == Guid.Empty || !plan.IsValid || concurrency is < 1 or > 64 ||
            !plan.Entries.Any(e => e.Action == RouteAction.Proxy))
            throw new InvalidOperationException("RelayPolicyRequired");

        // Immutable session snapshot. Profile endpoints are copied; a later UI
        // change cannot switch the upstream for an already admitted connection.
        this.epoch = epoch;
        this.plan = new(plan.Entries.ToArray(), plan.Issues.ToArray());
        this.profiles = new();
        foreach (var e in this.plan.Entries.Where(e => e.Action == RouteAction.Proxy))
        {
            if (e.ProfileId is not { } id || id == Guid.Empty || !profiles.TryGetValue(id, out var profile) ||
                profile.Proxy.Port == 0)
                throw new InvalidOperationException("RelayProfileMissing");
            if (!this.profiles.ContainsKey(id))
            {
                var ip = profile.Proxy.Address;
                var copy = ip.AddressFamily == AddressFamily.InterNetworkV6
                    ? new IPAddress(ip.GetAddressBytes(), ip.ScopeId) : new IPAddress(ip.GetAddressBytes());
                this.profiles.Add(id, new(new(copy, profile.Proxy.Port), profile.Credentials));
            }
        }
        this.metadata = metadata;
        this.authority = authority;

        try
        {
            listener.Server.ExclusiveAddressUse = true;
            listener.Start(concurrency);
            EndPoint = (IPEndPoint)listener.LocalEndpoint;
            // Fixed workers bound both socket count and memory. No detached tasks.
            workers = Enumerable.Range(0, concurrency).Select(_ => WorkerAsync()).ToArray();
        }
        catch { listener.Stop(); stop.Dispose(); throw; }
    }

    private async Task WorkerAsync()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var socket = await listener.AcceptSocketAsync(stop.Token);
                Interlocked.Increment(ref accepted);
                await HandleAsync(socket);
            }
        }
        catch (Exception ex) when (stop.IsCancellationRequested &&
            ex is OperationCanceledException or SocketException or ObjectDisposedException) { }
    }

    private async Task HandleAsync(Socket socket)
    {
        bool admitted = false;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(10));
            // No destination or credentials are ever read from the application stream.
            var data = metadata.Read(socket);
            if (data.Records.Length is < 1 or > 65536) throw new IOException("RedirectRecordsMissing");
            var context = WfpRedirectContext.Parse(data.Context);
            var claim = await authority.ConsumeAsync(socket, context, data.Records, deadline.Token);
            var flow = WfpFlowAdmission.Validate(context, claim, epoch, plan);
            var profile = profiles[flow.ProfileId];
            if (flow.Destination.Equals(EndPoint) || profile.Proxy.Equals(EndPoint))
                throw new IOException("RelayEndpointLoop");
            admitted = true;
            using var upstream = await SelectiveSocksTcpTransport.ConnectAsync(profile.Proxy, flow.Destination,
                profile.Credentials, deadline.Token, outgoing => metadata.Apply(outgoing, data.Records));
            Interlocked.Increment(ref connected);
            // The handshake deadline ends here; long-lived TCP only ends on FIN,
            // transport failure or session stop. The caller owns both sockets.
            await SelectiveSocksTcpTransport.RelayAsync(socket, upstream, stop.Token);
            Interlocked.Increment(ref completed);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception)
        {
            // Fixed counters only, no exception text, IP addresses, tokens or payload.
            if (admitted) Interlocked.Increment(ref failed);
            else Interlocked.Increment(ref rejected);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        stop.Cancel();
        listener.Stop();
        try { await Task.WhenAll(workers); }
        finally { stop.Dispose(); }
    }
}
