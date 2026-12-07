using System.Net.Sockets;
using System.Runtime.Versioning;

namespace PathFlux.Engine;

/// <summary>Native Winsock redirect metadata helpers. No listener or driver registration.
/// Context is untrusted until checked against a future companion driver's ABI and active policy.</summary>
[SupportedOSPlatform("windows")]
internal static class WfpRedirectRecords
{
    // mstcpip.h: _WSAIOW(IOC_VENDOR, 220/221/222).
    private const int QueryRecords = unchecked((int)0x980000DC);
    private const int QueryContext = unchecked((int)0x980000DD);
    private const int SetRecords = unchecked((int)0x980000DE);
    private const int Limit = 65536;

    internal static byte[] ReadRecords(Socket accepted) => ReadRequired(accepted, QueryRecords);
    internal static byte[] ReadContext(Socket accepted) => ReadRequired(accepted, QueryContext);

    private static byte[] ReadRequired(Socket accepted, int code)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (!accepted.Connected || accepted.SocketType != SocketType.Stream)
            throw new InvalidOperationException("ConnectedTcpRequired");
        // Bounded allocation; any failed or empty query is rejected, never treated as Direct.
        var buffer = new byte[Limit];
        int length = accepted.IOControl(code, null, buffer);
        if (length <= 0 || length > buffer.Length) throw new IOException("WfpRedirectMetadataMissing");
        return buffer.AsSpan(0, length).ToArray();
    }

    internal static void ApplyRecords(Socket outgoing, byte[] records)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (outgoing.Connected || outgoing.SocketType != SocketType.Stream)
            throw new InvalidOperationException("UnconnectedTcpRequired");
        if (records.Length is < 1 or > Limit) throw new InvalidOperationException("WfpRedirectRecordSize");
        outgoing.IOControl(SetRecords, records, null);
    }
}
