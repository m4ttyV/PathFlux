using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using PathFlux.Application;
using PathFlux.Domain;
using Xunit;

namespace PathFlux.Engine.Tests;

public sealed class WfpTcpRelaySessionTests
{
    private static readonly Guid Epoch = Guid.NewGuid(), Rule = Guid.NewGuid(), Profile = Guid.NewGuid();
    private static readonly IPEndPoint Target = new(IPAddress.Parse("192.0.2.42"), 8443);
    private static SelectiveTcpPlan Plan() => new([new("APP-A", Rule, RouteAction.Proxy, Profile)], []);

    private sealed class TestMetadata(Guid token, Guid? epoch = null, bool applyFails = false) : IWfpSocketMetadata
    {
        private int applied;
        public int Applied => Volatile.Read(ref applied);
        public WfpSocketMetadata Read(Socket accepted)
        {
            byte[] context = new byte[80];
            "PFX1"u8.CopyTo(context);
            BinaryPrimitives.WriteUInt16LittleEndian(context.AsSpan(4), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(context.AsSpan(6), 80);
            (epoch ?? Epoch).TryWriteBytes(context.AsSpan(8, 16));
            Rule.TryWriteBytes(context.AsSpan(24, 16));
            token.TryWriteBytes(context.AsSpan(40, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(context.AsSpan(56), 1234);
            context[60] = 4; context[61] = 6;
            BinaryPrimitives.WriteUInt16BigEndian(context.AsSpan(62), 8443);
            Target.Address.GetAddressBytes().CopyTo(context, 64);
            return new(context, [0xAA, 0xBB]);
        }
        public void Apply(Socket outgoing, byte[] records)
        {
            Assert.False(outgoing.Connected);
            Assert.Equal(new byte[] { 0xAA, 0xBB }, records);
            Interlocked.Increment(ref applied);
            if (applyFails) throw new IOException("TestRecordApplicationFailed");
        }
    }

    // Test double only. A real authority must bind the token to the original
    // kernel flow, not infer provenance from bytes or TCP port.
    private sealed class OneShotAuthority(Guid token, bool allowed = true) : IWfpFlowAuthority
    {
        private int used;
        public ValueTask<WfpFlowClaim?> ConsumeAsync(Socket socket, WfpRedirectContext context,
            byte[] records, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult<WfpFlowClaim?>(allowed && context.FlowToken == token &&
                Interlocked.Exchange(ref used, 1) == 0
                ? new(Epoch, Rule, token, 1234, "APP-A", Target) : null);
        }
    }

    private static async Task<byte[]> Read(Stream stream, int length, CancellationToken ct)
    {
        var bytes = new byte[length]; await stream.ReadExactlyAsync(bytes, ct); return bytes;
    }

    private static async Task AssertClosed(Stream stream, CancellationToken ct)
    {
        try { Assert.Equal(0, await stream.ReadAsync(new byte[1], ct)); }
        catch (IOException ex) when (ex.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionReset }) { }
    }

    private static Dictionary<Guid, WfpRelayProfile> Profiles(TcpListener proxy)
        => new() { [Profile] = new((IPEndPoint)proxy.LocalEndpoint, null) };

    [Fact]
    public async Task AdmittedFlowReachesOnlyConfiguredSocksAndReplayIsRejected()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15)); var ct = timeout.Token;
        using var proxy = new TcpListener(IPAddress.Loopback, 0); proxy.Start();
        var token = Guid.NewGuid(); var metadata = new TestMetadata(token);
        await using var relay = new WfpTcpRelaySession(Epoch, Plan(), Profiles(proxy), metadata, new OneShotAuthority(token), 2);
        var server = Task.Run(async () =>
        {
            using var client = await proxy.AcceptTcpClientAsync(ct);
            var s = client.GetStream();
            Assert.Equal(new byte[] { 5, 1, 0 }, await Read(s, 3, ct));
            await s.WriteAsync(new byte[] { 5, 0 }, ct);
            Assert.Equal(new byte[] { 5, 1, 0, 1, 192, 0, 2, 42, 32, 251 }, await Read(s, 10, ct));
            await s.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, ct);
            var request = await Read(s, 4, ct);
            Assert.Equal(new byte[] { 1, 0, 255, 7 }, request);
            Assert.Equal(0, await s.ReadAsync(new byte[1], ct));
            await s.WriteAsync(new byte[] { 9, 8, 0, 255 }, ct);
            client.Client.Shutdown(SocketShutdown.Send);
        });
        using (var app = new TcpClient())
        {
            await app.ConnectAsync(relay.EndPoint, ct);
            var stream = app.GetStream();
            await stream.WriteAsync(new byte[] { 1, 0, 255, 7 }, ct);
            app.Client.Shutdown(SocketShutdown.Send);
            Assert.Equal(new byte[] { 9, 8, 0, 255 }, await Read(stream, 4, ct));
            Assert.Equal(0, await stream.ReadAsync(new byte[1], ct));
        }
        await server;
        using (var replay = new TcpClient())
        {
            await replay.ConnectAsync(relay.EndPoint, ct);
            await AssertClosed(replay.GetStream(), ct);
        }
        await relay.DisposeAsync();
        Assert.Equal(1, metadata.Applied);
        Assert.Equal(new WfpRelayStatistics(2, 1, 1, 1, 0), relay.Snapshot());
        Assert.False(proxy.Pending());
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task MissingAuthorityStaleEpochOrRecordFailureNeverContactsProxy(bool stale, bool applyFails)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10)); var ct = timeout.Token;
        using var proxy = new TcpListener(IPAddress.Loopback, 0); proxy.Start();
        var token = Guid.NewGuid();
        var metadata = new TestMetadata(token, stale ? Guid.NewGuid() : null, applyFails);
        await using var relay = new WfpTcpRelaySession(Epoch, Plan(), Profiles(proxy), metadata,
            new OneShotAuthority(token, stale || applyFails), 1);
        using var app = new TcpClient();
        await app.ConnectAsync(relay.EndPoint, ct);
        await AssertClosed(app.GetStream(), ct);
        await relay.DisposeAsync();
        Assert.Equal(applyFails ? 1 : 0, metadata.Applied);
        Assert.Equal(new WfpRelayStatistics(1, applyFails ? 0 : 1, 0, 0, applyFails ? 1 : 0), relay.Snapshot());
        Assert.False(proxy.Pending());
    }

    [Fact]
    public async Task StopCancelsActiveRelayAndClosesListener()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15)); var ct = timeout.Token;
        using var proxy = new TcpListener(IPAddress.Loopback, 0); proxy.Start();
        var token = Guid.NewGuid();
        await using var relay = new WfpTcpRelaySession(Epoch, Plan(), Profiles(proxy),
            new TestMetadata(token), new OneShotAuthority(token), 1);
        using var app = new TcpClient(); await app.ConnectAsync(relay.EndPoint, ct);
        using var upstream = await proxy.AcceptTcpClientAsync(ct); var stream = upstream.GetStream();
        await Read(stream, 3, ct); await stream.WriteAsync(new byte[] { 5, 0 }, ct);
        await Read(stream, 10, ct); await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, ct);
        while (relay.Snapshot().Connected == 0) await Task.Delay(10, ct);
        var endpoint = relay.EndPoint;
        await relay.DisposeAsync().AsTask().WaitAsync(ct);
        await AssertClosed(app.GetStream(), ct);
        await AssertClosed(stream, ct);
        using var next = new TcpClient();
        await Assert.ThrowsAsync<SocketException>(() => next.ConnectAsync(endpoint.Address, endpoint.Port));
    }

    [Fact]
    public void MissingProfilePreventsListenerStartup()
    {
        var token = Guid.NewGuid();
        Assert.Throws<InvalidOperationException>(() => new WfpTcpRelaySession(Epoch, Plan(),
            new Dictionary<Guid, WfpRelayProfile>(), new TestMetadata(token), new OneShotAuthority(token)));
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public async Task OrdinaryLoopbackSocketCannotSupplyNativeRedirectMetadata()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        using var client = new TcpClient(); await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, timeout.Token);
        using var socket = await listener.AcceptSocketAsync(timeout.Token);
        var error = Record.Exception(() => new NativeWfpSocketMetadata().Read(socket));
        Assert.True(error is IOException or SocketException, "Unredirected socket must not produce trusted metadata.");
    }
}
