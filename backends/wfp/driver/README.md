# PathFlux WFP driver — B4 registration-only prototype

**Not deployable.** This project is isolated from the .NET solution and portable release. It has no INF, signing, installer, service creation or management callout/filter registration. The only IOCTL is a privileged read-only version/capability query. Do not load it on a production machine.

The x64 WDM entry point creates an ACL-protected named device, registers two private version-1 WFP runtime callouts, rolls back a partial initialization, and unregisters them on unload. The ABI header is compiled with the native target. Filter additions are rejected by the notify callback; classify never redirects or overrides another filter's decision. There are no flow contexts. This establishes only the native registration/build foundation, not transparent proxying.

Build from the repository root with VS 2022 C++ tools, matching WDK/SDK 10.0.26100.0 and the WDK VS integration:

```powershell
.\scripts\build-wfp-driver.ps1
```

The dedicated Windows 2022 CI job compiles only, and deliberately does not publish an unsigned driver binary. A compile pass is not proof of load/unload, WFP callback behavior or cleanup under real conditions.

Next acceptance gates:
1. Verify native build and static analysis. Review the lifetime/unregister assumptions; the current registration-only driver has no associated flows and rejects filter additions.
2. Establish an appropriately signed test driver and disposable Windows VM; prove startup/rollback/unload without network changes. Never disable security features on the user's PC.
3. Add a protected, versioned control channel and real flow ownership/one-time claim lifecycle. No raw user-provided destination may be trusted.
4. Only then add actual ALE_CONNECT_REDIRECT classification for a narrow test case, loop prevention/redirect records, bounded flow lifetime, and native relay integration. Validate failures without direct fallback while filters are active.
5. Extend to IPv6, UDP, VPN coexistence and production GUI only after separate evidence.

References: [callout registration](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fwpsk/nf-fwpsk-fwpscalloutregister1), [redirect requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection), [unload](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/unloading-a-callout-driver), [WDK build](https://learn.microsoft.com/en-us/windows-hardware/drivers/develop/building-a-driver).

## B5 — control channel capability handshake

The first WDK compile (47727198022) found missing NDIS 6 declarations and SDK header warnings. Explicit NDIS 6.30 declarations and header ordering address the missing types. Anonymous union/alignment warnings are scoped to WDK includes; project /W4 /WX remains.

The named lab device uses IoCreateDeviceSecure with a private class GUID, SYSTEM full access and Administrators read access (no general Users ACE). FILE_DEVICE_SECURE_OPEN and a check for nonempty trailing device names restrict opens. Only METHOD_BUFFERED QUERY_INFO with FILE_READ_ACCESS is implemented; exact input length and bounded output are checked, output is zeroed and unknown commands rejected. The fixed 16-byte capability record explicitly reports query-only. The link is created only after both runtime callouts register and removed on rollback/unload. No runtime network modification, driver install or claim verification is implemented. ACL and native IOCTL behavior require signed disposable VM testing.

## B6 — native build corrections and read-only VM diagnostic

Run 47728012342 reached the driver source but failed on user-mode vcruntime/stdint conflicts and on pointer typedefs declared as functions. B6 removes those invalid declarations and uses byte-only ABI structures (unsigned char on Windows) without including the user CRT from kernel code. Native compile-time layout assertions are retained using WDK C_ASSERT/FIELD_OFFSET. No changes to classify, notification, or access-control behavior.

Once a correctly signed prototype is loaded on an isolated test VM, the portable network lab supports the read-only command:

```powershell
.\network-lab\PathFlux.NetworkLab.exe wfp-driver-info
```

Exit 0 means the exact query-only v1 capability record was received; an absent/incompatible device fails. This command never loads a driver, registers a service, creates filters or requests elevation automatically. Native load/unload, ACL behavior and the handshake still require the VM test.

## B7 — signed registration lifecycle acceptance

Native WDK build passed in run 47729384099. The build remains unsigned and must not be loaded. An opt-in acceptance script is available for a disposable Windows VM with a previously signed, kernel-policy-valid registration-only binary and matching portable NetworkLab:

```powershell
.\scripts\test-wfp-driver-vm.ps1 -DriverPath C:\lab\PathFlux.WfpDriver.sys -ExpectedSha256 <trusted-sha256> -NetworkLabPath C:\lab\network-lab\PathFlux.NetworkLab.exe -ReportPath C:\lab\registration-report.json -DisposableVm
```

This tests a temporary service, actual driver capability IOCTL, rejected short output/unknown commands, and removal. It compares network configuration throughout. The script does not sign a driver, change trust, load on hosted CI, activate filters or prove any redirect. The switch is an operator assertion, not automated VM detection. Use a snapshot; do not run on the user's normal workstation. Runtime evidence and actual device ACL checks with an unprivileged user are still required.
