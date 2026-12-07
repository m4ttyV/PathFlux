using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace PathFlux.Engine;

/// <summary>Read-only native identity lookup. Does not open a filter-engine session or change Windows networking.</summary>
[SupportedOSPlatform("windows")]
public static class WfpApplicationIdentity
{
    [StructLayout(LayoutKind.Sequential)]
    private struct ByteBlob
    {
        public uint Size;
        public IntPtr Data;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern void FwpmFreeMemory0(ref IntPtr memory);

    public static string? Resolve(string executablePath)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (!Path.IsPathFullyQualified(executablePath)) return null;
        IntPtr native = IntPtr.Zero;
        try
        {
            if (FwpmGetAppIdFromFileName0(executablePath, out native) != 0 || native == IntPtr.Zero) return null;
            var blob = Marshal.PtrToStructure<ByteBlob>(native);
            if (blob.Size is 0 or > 65536 || blob.Data == IntPtr.Zero) return null;
            var bytes = new byte[checked((int)blob.Size)];
            Marshal.Copy(blob.Data, bytes, 0, bytes.Length);
            // Preserve the full opaque identifier, including terminating bytes.
            return Convert.ToHexString(bytes);
        }
        finally
        {
            if (native != IntPtr.Zero) FwpmFreeMemory0(ref native);
        }
    }
}
