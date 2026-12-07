using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using PathFlux.Application;
using PathFlux.Domain;

namespace PathFlux.Engine;

/// <summary>Lab-only dynamic exact-app TCP block; never installs Permit, Proxy, or persistent filters.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WfpBlockSession : IDisposable
{
    private static readonly Guid ConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid ConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid AppIdField = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid ProtocolField = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid RemotePortField = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private const uint Dynamic = 1, RpcAuthWinnt = 10, ActionBlock = 0x1001, FilterNotFound = 0x80320003,
        SublayerNotFound = 0x80320007;
    private const uint Uint8 = 1, Uint16 = 2, ByteBlobType = 12;
    private readonly List<Guid> keys = [];
    private readonly Guid sublayer = Guid.NewGuid();
    private IntPtr engine;
    private bool installed;

    public int FilterCount => keys.Count;

    // The port restriction is deliberate: this stage only exercises controlled local probes.
    // Runtime-wide policy, loopback/LAN semantics and Proxy redirects are not implemented.
    public static WfpBlockSession Open(ProxyConfiguration configuration, ushort labPort)
    {
        if (!OperatingSystem.IsWindows() || IntPtr.Size != 8) throw new PlatformNotSupportedException("WFP lab requires Windows x64.");
        AssertNativeLayout();
        var plan = SelectiveTcpPlanCompiler.Compile(configuration, WfpApplicationIdentity.Resolve);
        ValidateBlockPlan(plan, labPort);
        if (configuration.Settings.BypassLan) throw new InvalidOperationException("WfpLabLanPolicyUnsupported");
        var result = new WfpBlockSession();
        if (plan.Entries.Count == 0) return result;
        try { result.Install(plan, labPort); return result; }
        catch { result.Dispose(); throw; }
    }

    internal static void ValidateBlockPlan(SelectiveTcpPlan plan, ushort port)
    {
        if (!plan.IsValid || port == 0 || plan.Entries.Any(e => e.Action != RouteAction.Block || e.ProfileId is not null))
            throw new InvalidOperationException("WfpLabBlockOnlyPlanRequired");
        foreach (var e in plan.Entries)
        {
            if (string.IsNullOrEmpty(e.AppId) || e.AppId.Length > 131072 || e.AppId.Length % 2 != 0 ||
                !e.AppId.All(Uri.IsHexDigit)) throw new InvalidOperationException("InvalidNativeAppIdentity");
        }
    }

    private void Install(SelectiveTcpPlan plan, ushort port)
    {
        var name = Marshal.StringToHGlobalUni("PathFlux transient TCP isolation lab");
        try
        {
            var session = new Session { Flags = Dynamic, Timeout = 5000, Display = new() { Name = name } };
            Check(FwpmEngineOpen0(IntPtr.Zero, RpcAuthWinnt, IntPtr.Zero, ref session, out engine), "Open");
            Check(FwpmTransactionBegin0(engine, 0), "Begin");
            try
            {
                var layer = new Sublayer { Key = sublayer, Display = new() { Name = name }, Weight = 0x100 };
                Check(FwpmSubLayerAdd0(engine, ref layer, IntPtr.Zero), "Sublayer");
                foreach (var entry in plan.Entries)
                {
                    AddFilter(Convert.FromHexString(entry.AppId), ConnectV4, port, name);
                    AddFilter(Convert.FromHexString(entry.AppId), ConnectV6, port, name);
                }
                Check(FwpmTransactionCommit0(engine), "Commit");
                installed = true;
            }
            catch { _ = FwpmTransactionAbort0(engine); throw; }
        }
        finally { Marshal.FreeHGlobal(name); }
    }

    private void AddFilter(byte[] appId, Guid layer, ushort port, IntPtr name)
    {
        IntPtr bytes = IntPtr.Zero, blob = IntPtr.Zero, conditions = IntPtr.Zero;
        try
        {
            bytes = Marshal.AllocHGlobal(appId.Length); Marshal.Copy(appId, 0, bytes, appId.Length);
            blob = Marshal.AllocHGlobal(Marshal.SizeOf<Blob>());
            Marshal.StructureToPtr(new Blob { Size = (uint)appId.Length, Data = bytes }, blob, false);
            var items = new[]
            {
                new Condition { Field = AppIdField, Value = new() { Type = ByteBlobType, Data = blob } },
                new Condition { Field = ProtocolField, Value = new() { Type = Uint8, Data = (IntPtr)6 } },
                new Condition { Field = RemotePortField, Value = new() { Type = Uint16, Data = (IntPtr)port } }
            };
            int stride = Marshal.SizeOf<Condition>();
            conditions = Marshal.AllocHGlobal(stride * items.Length);
            for (int i = 0; i < items.Length; i++) Marshal.StructureToPtr(items[i], IntPtr.Add(conditions, stride * i), false);
            var filter = new Filter { Key = Guid.NewGuid(), Display = new() { Name = name }, Layer = layer,
                Sublayer = sublayer, Count = (uint)items.Length, Conditions = conditions, Action = new() { Type = ActionBlock } };
            Check(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _), "FilterAdd");
            keys.Add(filter.Key);
        }
        finally
        {
            Marshal.FreeHGlobal(conditions); Marshal.FreeHGlobal(blob); Marshal.FreeHGlobal(bytes);
        }
    }

    public void ConfirmInstalled()
    {
        if (!installed || engine == IntPtr.Zero) throw new InvalidOperationException("WfpNotInstalled");
        foreach (var key in keys) CheckPresent(engine, key, true);
    }

    public void Dispose()
    {
        if (engine == IntPtr.Zero) return;
        Check(FwpmEngineClose0(engine), "Close");
        engine = IntPtr.Zero;
        if (!installed) return;
        // A separate read session proves these exact dynamic objects are gone. Never delete foreign objects.
        var session = new Session { Flags = Dynamic, Timeout = 5000 };
        Check(FwpmEngineOpen0(IntPtr.Zero, RpcAuthWinnt, IntPtr.Zero, ref session, out var query), "VerifyOpen");
        try
        {
            foreach (var key in keys) CheckPresent(query, key, false);
            var sublayerKey = sublayer;
            uint code = FwpmSubLayerGetByKey0(query, ref sublayerKey, out var value);
            if (value != IntPtr.Zero) FwpmFreeMemory0(ref value);
            if (code != SublayerNotFound) throw new InvalidOperationException($"WfpSublayerCleanupUnconfirmed_0x{code:X8}");
        }
        finally { Check(FwpmEngineClose0(query), "VerifyClose"); }
        installed = false;
    }

    private static void CheckPresent(IntPtr handle, Guid key, bool expected)
    {
        uint code = FwpmFilterGetByKey0(handle, ref key, out var value);
        if (value != IntPtr.Zero) FwpmFreeMemory0(ref value);
        if (expected ? code != 0 : code != FilterNotFound)
            throw new InvalidOperationException($"WfpFilterPresenceUnconfirmed_0x{code:X8}");
    }

    private static void Check(uint code, string stage)
    {
        if (code != 0) throw new InvalidOperationException($"Wfp{stage}_0x{code:X8}");
    }

    // x64 Windows SDK ABI. All nested structures are blittable; unions use pointer-sized or 16-byte storage.
    [StructLayout(LayoutKind.Sequential)] private struct Display { public IntPtr Name, Description; }
    [StructLayout(LayoutKind.Sequential)] private struct Blob { public uint Size; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)] private struct Session
    {
        public Guid Key; public Display Display; public uint Flags, Timeout, Pid;
        public IntPtr Sid, Username; public int KernelMode;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Sublayer
    {
        public Guid Key; public Display Display; public uint Flags; public IntPtr Provider;
        public Blob ProviderData; public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Value { public uint Type; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)] private struct Condition { public Guid Field; public uint Match; public Value Value; }
    [StructLayout(LayoutKind.Sequential)] private struct Action { public uint Type; public Guid Key; }
    [StructLayout(LayoutKind.Explicit)] private struct Context
    {
        [FieldOffset(0)] public ulong Raw; [FieldOffset(0)] public Guid Provider;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Filter
    {
        public Guid Key; public Display Display; public uint Flags; public IntPtr Provider;
        public Blob ProviderData; public Guid Layer, Sublayer; public Value Weight;
        public uint Count; public IntPtr Conditions; public Action Action; public Context Context;
        public IntPtr Reserved; public ulong Id; public Value EffectiveWeight;
    }

    internal static void AssertNativeLayout()
    {
        static void Size<T>(int size) where T : struct
        { if (Marshal.SizeOf<T>() != size) throw new InvalidOperationException("WfpAbiSize_" + typeof(T).Name); }
        static void Offset<T>(string field, int offset) where T : struct
        { if (Marshal.OffsetOf<T>(field).ToInt32() != offset) throw new InvalidOperationException("WfpAbiOffset_" + field); }
        Size<Session>(72); Size<Sublayer>(72); Size<Blob>(16); Size<Value>(16); Size<Condition>(40); Size<Action>(20); Size<Filter>(200);
        Offset<Filter>(nameof(Filter.Conditions), 120); Offset<Filter>(nameof(Filter.Action), 128);
        Offset<Filter>(nameof(Filter.Context), 152); Offset<Filter>(nameof(Filter.EffectiveWeight), 184);
        Offset<Condition>(nameof(Condition.Value), 24);
    }

    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr identity, ref Session session, out IntPtr engine);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer layer, IntPtr security);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr security, out ulong id);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr layer);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern void FwpmFreeMemory0(ref IntPtr value);
}
