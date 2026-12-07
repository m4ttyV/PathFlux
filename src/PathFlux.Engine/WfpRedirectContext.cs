using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace PathFlux.Engine;

/// <summary>Proposed v1 wire format. Parsing does not establish provenance or authorization.</summary>
internal sealed record WfpRedirectContext(Guid Epoch, Guid RuleId, Guid FlowToken, uint ProcessId, IPEndPoint Destination)
{
    internal const int WireSize = 80;
    internal const uint Magic = 0x31584650; // PFX1, little endian
    internal static WfpRedirectContext Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != WireSize || BinaryPrimitives.ReadUInt32LittleEndian(bytes) != Magic ||
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[4..]) != 1 ||
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[6..]) != WireSize)
            throw new IOException("RedirectContextVersionOrSize");
        var epoch = new Guid(bytes.Slice(8, 16));
        var rule = new Guid(bytes.Slice(24, 16));
        var token = new Guid(bytes.Slice(40, 16));
        if (epoch == Guid.Empty || rule == Guid.Empty || token == Guid.Empty)
            throw new IOException("RedirectContextIdentity");
        var pid = BinaryPrimitives.ReadUInt32LittleEndian(bytes[56..]);
        if (pid <= 4 || bytes[61] != 6) throw new IOException("RedirectContextProcessOrProtocol");
        int port = BinaryPrimitives.ReadUInt16BigEndian(bytes[62..]);
        if (port == 0) throw new IOException("RedirectContextPort");
        var addressBytes = bytes.Slice(64, 16);
        IPAddress address;
        if (bytes[60] == 4)
        {
            foreach (byte value in addressBytes[4..])
                if (value != 0) throw new IOException("RedirectContextPadding");
            address = new(addressBytes[..4]);
            if (addressBytes[0] == 0 || addressBytes[0] >= 224)
                throw new IOException("RedirectContextAddress");
        }
        else if (bytes[60] == 6)
        {
            address = new(addressBytes);
            if (address.Equals(IPAddress.IPv6Any) || address.IsIPv6Multicast ||
                address.IsIPv4MappedToIPv6 || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal)
                throw new IOException("RedirectContextAddress");
        }
        else throw new IOException("RedirectContextFamily");
        return new(epoch, rule, token, pid, new(address, port));
    }
}
