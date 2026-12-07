using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace PathFlux.Engine;

/// <summary>Read-only diagnostic handshake. Does not install or activate a driver.</summary>
internal static class WfpDriverInfo
{
    internal const uint QueryInfo = 0x00126000; // CTL_CODE(0x12, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
    internal const int WireSize = 16;

    internal static void ValidateQueryOnly(ReadOnlySpan<byte> info)
    {
        if (info.Length != WireSize || !info[..4].SequenceEqual("PFC1"u8) ||
            BinaryPrimitives.ReadUInt16LittleEndian(info[4..]) != 1 ||
            BinaryPrimitives.ReadUInt16LittleEndian(info[6..]) != WireSize ||
            BinaryPrimitives.ReadUInt32LittleEndian(info[8..]) != 1 ||
            BinaryPrimitives.ReadUInt32LittleEndian(info[12..]) != 0)
            throw new IOException("WfpDriverInfoUnsupported");
    }

    [SupportedOSPlatform("windows")]
    internal static void QueryRegistrationPrototype()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var handle = CreateFileW(@"\\.\PathFluxWfpLab", 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (handle.IsInvalid) throw new IOException("WfpDriverOpenFailed_" + Marshal.GetLastPInvokeError());
        var buffer = new byte[WireSize];
        if (!DeviceIoControl(handle, QueryInfo, IntPtr.Zero, 0, buffer, (uint)buffer.Length, out uint returned, IntPtr.Zero))
            throw new IOException("WfpDriverQueryFailed_" + Marshal.GetLastPInvokeError());
        if (returned != WireSize) throw new IOException("WfpDriverInfoSize");
        ValidateQueryOnly(buffer);
    }

    // Returns only absence, never treats access denied or an incompatible device as absence.
    [SupportedOSPlatform("windows")]
    internal static bool IsDeviceAbsent()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var handle = CreateFileW(@"\\.\PathFluxWfpLab", 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (!handle.IsInvalid) return false;
        int error = Marshal.GetLastPInvokeError();
        if (error is 2 or 3) return true;
        throw new IOException("WfpDriverPresenceUnconfirmed_" + error);
    }

    [SupportedOSPlatform("windows")]
    internal static void VerifyReadOnlyContract()
    {
        QueryRegistrationPrototype();
        using var handle = CreateFileW(@"\\.\PathFluxWfpLab", 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (handle.IsInvalid) throw new IOException("WfpDriverOpenFailed_" + Marshal.GetLastPInvokeError());
        // Small bounded requests only; no policy/flow operation.
        if (DeviceIoControl(handle, QueryInfo, IntPtr.Zero, 0, new byte[15], 15, out _, IntPtr.Zero))
            throw new IOException("WfpDriverAcceptedShortOutput");
        uint unknown = QueryInfo + 4;
        if (DeviceIoControl(handle, unknown, IntPtr.Zero, 0, new byte[WireSize], WireSize, out _, IntPtr.Zero))
            throw new IOException("WfpDriverAcceptedUnknownCommand");
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint control, IntPtr input,
        uint inputSize, [Out] byte[] output, uint outputSize, out uint returned, IntPtr overlapped);
}
