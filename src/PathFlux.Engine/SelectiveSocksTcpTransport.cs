using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using PathFlux.Domain;

namespace PathFlux.Engine;

/// <summary>Internal transport for an already attributed TCP flow. No listener, capture, or Direct fallback.</summary>
internal static class SelectiveSocksTcpTransport
{
    internal static async Task<Socket> ConnectAsync(IPEndPoint proxy, IPEndPoint destination,
        ProxyCredentials? credentials, CancellationToken ct, Action<Socket>? prepareSocket = null)
    {
        ValidateEndpoint(proxy);
        ValidateEndpoint(destination);
        if (proxy.Equals(destination)) throw new InvalidOperationException("ProxyDestinationLoop");
        byte[]? auth = null;
        if (credentials is not null)
        {
            var user = Encoding.UTF8.GetBytes(credentials.Username);
            var password = Encoding.UTF8.GetBytes(credentials.Password);
            try
            {
                if (user.Length is < 1 or > 255 || password.Length is < 1 or > 255)
                    throw new InvalidOperationException("SocksCredentialsLength");
                auth = new byte[3 + user.Length + password.Length];
                auth[0] = 1; auth[1] = (byte)user.Length;
                user.CopyTo(auth, 2); auth[2 + user.Length] = (byte)password.Length;
                password.CopyTo(auth, 3 + user.Length);
            }
            finally { CryptographicOperations.ZeroMemory(user); CryptographicOperations.ZeroMemory(password); }
        }
        Socket? socket = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            var token = timeout.Token;
            token.ThrowIfCancellationRequested();
            socket = new Socket(proxy.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            // Future WFP integration attaches verified redirect records BEFORE connect.
            // If that fails, close the socket without attempting a new untracked connection.
            prepareSocket?.Invoke(socket);
            await socket.ConnectAsync(proxy, token);
            using var stream = new NetworkStream(socket, ownsSocket: false);
            byte method = auth is null ? (byte)0 : (byte)2;
            await stream.WriteAsync(new byte[] { 5, 1, method }, token);
            var selection = await ReadAsync(stream, 2, token);
            if (selection[0] != 5 || selection[1] != method) throw new IOException("SocksMethodRejected");
            if (auth is not null)
            {
                await stream.WriteAsync(auth, token);
                if (!(await ReadAsync(stream, 2, token)).AsSpan().SequenceEqual(new byte[] { 1, 0 }))
                    throw new IOException("SocksAuthRejected");
            }

            var address = destination.Address.GetAddressBytes();
            var request = new byte[6 + address.Length];
            request[0] = 5; request[1] = 1; request[3] = destination.AddressFamily == AddressFamily.InterNetwork ? (byte)1 : (byte)4;
            address.CopyTo(request, 4);
            BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(4 + address.Length), (ushort)destination.Port);
            await stream.WriteAsync(request, token);
            var reply = await ReadAsync(stream, 4, token);
            if (reply[0] != 5 || reply[2] != 0) throw new IOException("SocksInvalidReply");
            if (reply[1] != 0) throw new IOException("SocksConnectRejected_" + reply[1]);
            int length = reply[3] switch
            {
                1 => 4, 4 => 16, 3 => (await ReadAsync(stream, 1, token))[0],
                _ => throw new IOException("SocksInvalidAddressType")
            };
            if (length == 0) throw new IOException("SocksEmptyBoundAddress");
            await ReadAsync(stream, length + 2, token);
            var connected = socket; socket = null;
            return connected;
        }
        finally
        {
            socket?.Dispose();
            if (auth is not null) CryptographicOperations.ZeroMemory(auth);
        }
    }

    private static void ValidateEndpoint(IPEndPoint endpoint)
    {
        var address = endpoint.Address;
        if (endpoint.Port == 0 || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast) || address.IsIPv6Multicast ||
            address.AddressFamily == AddressFamily.InterNetwork && address.GetAddressBytes()[0] >= 224 ||
            address.AddressFamily == AddressFamily.InterNetworkV6 && (address.ScopeId != 0 || address.IsIPv4MappedToIPv6))
            throw new InvalidOperationException("UnsupportedTcpEndpoint");
    }

    private static async Task<byte[]> ReadAsync(Stream stream, int length, CancellationToken ct)
    {
        var buffer = new byte[length];
        await stream.ReadExactlyAsync(buffer, ct);
        return buffer;
    }

    // Socket ownership stays with caller. Normal FIN in one direction must not
    // cancel the other direction: request/response protocols may depend on half-close.
    internal static async Task RelayAsync(Socket application, Socket upstream, CancellationToken ct)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var app = new NetworkStream(application, ownsSocket: false);
        using var remote = new NetworkStream(upstream, ownsSocket: false);
        async Task Pump(Stream input, Stream output, Socket destination)
        {
            await input.CopyToAsync(output, 32768, lifetime.Token);
            destination.Shutdown(SocketShutdown.Send);
        }
        var outgoing = Pump(app, remote, upstream);
        var incoming = Pump(remote, app, application);
        try
        {
            await await Task.WhenAny(outgoing, incoming);
            await Task.WhenAll(outgoing, incoming);
        }
        finally
        {
            lifetime.Cancel();
            try { await Task.WhenAll(outgoing, incoming); }
            catch { /* Preserve original failure; caller closes both sockets. */ }
        }
    }
}
