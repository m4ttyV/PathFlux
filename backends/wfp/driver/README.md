# PathFlux WFP driver — B4 registration-only prototype

**Not deployable.** This project is isolated from the .NET solution and portable release. It has no INF, signing, installer, service creation, management callout/filter registration or user-mode IOCTL. Do not load it on a production machine.

The x64 WDM entry point creates an unnamed device, registers two private version-1 WFP runtime callouts, rolls back a partial initialization, and unregisters them on unload. The ABI header is compiled with the native target. Filter additions are rejected by the notify callback; classify never redirects or overrides another filter's decision. There are no flow contexts. This establishes only the native registration/build foundation, not transparent proxying.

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
