using System.Net;
using System.Net.Sockets;
using System.Text;
using PathFlux.Domain;
using Xunit;

namespace PathFlux.Engine.Tests;

public sealed class SelectiveSocksTcpTransportTests
{
    private static async Task<byte[]> Read(Stream stream, int n, CancellationToken ct)
    { var bytes = new byte[n]; await stream.ReadExactlyAsync(bytes, ct); return bytes; }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public async Task ConnectPreservesDestinationAndStrictAuthentication(bool ipv6, bool auth)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = deadline.Token;
        using var proxy = new TcpListener(IPAddress.Loopback, 0); proxy.Start();
        var destination = new IPEndPoint(IPAddress.Parse(ipv6 ? "2001:db8::42" : "192.0.2.42"), 8443);
        ProxyCredentials? credentials = auth ? new("user", "secret") : null;
        var serve = Task.Run(async () =>
        {
            using var peer = await proxy.AcceptTcpClientAsync(ct);
            var stream = peer.GetStream();
            byte method = auth ? (byte)2 : (byte)0;
            Assert.Equal(new byte[] { 5, 1, method }, await Read(stream, 3, ct));
            await stream.WriteAsync(new byte[] { 5, method }, ct);
            if (auth)
            {
                Assert.Equal(new byte[] { 1, 4 }, await Read(stream, 2, ct));
                Assert.Equal("user", Encoding.UTF8.GetString(await Read(stream, 4, ct)));
                Assert.Equal(6, (await Read(stream, 1, ct))[0]);
                Assert.Equal("secret", Encoding.UTF8.GetString(await Read(stream, 6, ct)));
                await stream.WriteAsync(new byte[] { 1, 0 }, ct);
            }
            Assert.Equal(new byte[] { 5, 1, 0, ipv6 ? (byte)4 : (byte)1 }, await Read(stream, 4, ct));
            Assert.Equal(destination.Address.GetAddressBytes(), await Read(stream, ipv6 ? 16 : 4, ct));
            Assert.Equal(new byte[] { 32, 251 }, await Read(stream, 2, ct));
            // Fragment the SOCKS reply and follow it immediately with server-first application data.
            await stream.WriteAsync(new byte[] { 5, 0 }, ct);
            await stream.WriteAsync(new byte[] { 0, 3, 1, 65, 0, 1, 0xAB }, ct);
            Assert.Equal(new byte[] { 0, 255, 7 }, await Read(stream, 3, ct));
        });
        bool prepared = false;
        using var socket = await SelectiveSocksTcpTransport.ConnectAsync((IPEndPoint)proxy.LocalEndpoint,
            destination, credentials, ct, s => { Assert.False(s.Connected); prepared = true; });
        Assert.True(prepared);
        using var connected = new NetworkStream(socket, false);
        Assert.Equal(new byte[] { 0xAB }, await Read(connected, 1, ct));
        await connected.WriteAsync(new byte[] { 0, 255, 7 }, ct);
        await serve;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusalOrAuthDowngradeDoesNotConnectToReachableOriginalDestination(bool downgrade)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10)); var ct = deadline.Token;
        using var proxy = new TcpListener(IPAddress.Loopback, 0); proxy.Start();
        using var original = new TcpListener(IPAddress.Loopback, 0); original.Start();
        var serve = Task.Run(async () =>
        {
            using var peer = await proxy.AcceptTcpClientAsync(ct);
            var stream = peer.GetStream();
            Assert.Equal(new byte[] { 5, 1, downgrade ? (byte)2 : (byte)0 }, await Read(stream, 3, ct));
            await stream.WriteAsync(new byte[] { 5, 0 }, ct);
            if (!downgrade)
            {
                await Read(stream, 10, ct);
                await stream.WriteAsync(new byte[] { 5, 5, 0, 1, 0, 0, 0, 0, 0, 0 }, ct);
            }
            try { Assert.Equal(0, await stream.ReadAsync(new byte[1], ct)); }
            catch (IOException ex) when (ex.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionReset })
            { /* Windows may send RST when the client closes with unread SOCKS failure bytes. */ }
        });
        var error = await Assert.ThrowsAsync<IOException>(() => SelectiveSocksTcpTransport.ConnectAsync(
            (IPEndPoint)proxy.LocalEndpoint, (IPEndPoint)original.LocalEndpoint,
            downgrade ? new("user", "secret") : null, ct));
        Assert.Equal(downgrade ? "SocksMethodRejected" : "SocksConnectRejected_5", error.Message);
        await serve;
        Assert.False(original.Pending());
    }

    [Fact]
    public async Task FailureToPrepareSocketDoesNotOpenAnyConnection()
    {
        using var proxy = new TcpListener(IPAddress.Loopback, 0); proxy.Start();
        await Assert.ThrowsAsync<InvalidOperationException>(() => SelectiveSocksTcpTransport.ConnectAsync(
            (IPEndPoint)proxy.LocalEndpoint, new(IPAddress.Parse("192.0.2.42"), 443), null, default,
            _ => throw new InvalidOperationException("RedirectRecordsRejected")));
        Assert.False(proxy.Pending());
    }

    [Fact]
    public async Task HalfCloseDoesNotDiscardResponse()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10)); var ct = deadline.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        using var app = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await app.ConnectAsync(listener.LocalEndpoint, ct);
        using var appRelay = await listener.AcceptSocketAsync(ct);
        using var remoteRelay = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await remoteRelay.ConnectAsync(listener.LocalEndpoint, ct);
        using var remote = await listener.AcceptSocketAsync(ct);
        var relay = SelectiveSocksTcpTransport.RelayAsync(appRelay, remoteRelay, ct);
        using var a = new NetworkStream(app, false); using var r = new NetworkStream(remote, false);
        byte[] request = [1, 2, 0, 255], response = [3, 4, 128, 0];
        await a.WriteAsync(request, ct); app.Shutdown(SocketShutdown.Send);
        Assert.Equal(request, await Read(r, request.Length, ct));
        Assert.Equal(0, await r.ReadAsync(new byte[1], ct));
        await r.WriteAsync(response, ct); remote.Shutdown(SocketShutdown.Send);
        Assert.Equal(response, await Read(a, response.Length, ct));
        Assert.Equal(0, await a.ReadAsync(new byte[1], ct));
        await relay;
    }

    [Fact]
    public async Task CancellationInterruptsIncompleteHandshake()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        using var proxy = new TcpListener(IPAddress.Loopback, 0); proxy.Start();
        var connect = SelectiveSocksTcpTransport.ConnectAsync((IPEndPoint)proxy.LocalEndpoint,
            new(IPAddress.Parse("192.0.2.42"), 443), null, cancel.Token);
        using var peer = await proxy.AcceptTcpClientAsync(deadline.Token);
        Assert.Equal(new byte[] { 5, 1, 0 }, await Read(peer.GetStream(), 3, deadline.Token));
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connect);
        Assert.Equal(0, await peer.GetStream().ReadAsync(new byte[1], deadline.Token));
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void EmptyRedirectRecordsAreRejectedBeforeNativeCall()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        Assert.Throws<InvalidOperationException>(() => WfpRedirectRecords.ApplyRecords(socket, []));
    }
}
