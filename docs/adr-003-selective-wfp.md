# ADR 003 — selective capture before the relay (proposed)

Status: proposed, offline TCP policy prototype only. No driver, WFP filter, listener or route is installed by this code. The existing sing-box backend remains unchanged.

## Why

With Windows TUN, route.final=direct means a new connection through the engine, not absence of interception. The system routes apply to all applications. We need an exact app identity decision before redirecting any socket.

## Prototype in this commit

SelectiveTcpPlanCompiler consumes the existing validated first-match rule order. WfpApplicationIdentity uses FwpmGetAppIdFromFileName0 to resolve exact native application identity (opaque blob). An earlier Direct consumes priority but emits no filter, including for aliases resolving to the same native identity. No rule means no capture entry. Explicit Proxy and Block are the only emitted actions. Unsupported active selectors, non-TCP Proxy/Block and unresolved app identities invalidate the whole plan. Nothing silently falls back to TUN or Direct.

This is a plan, not a complete policy installer. It must not be wired to the UI/agent until the remaining invariants are implemented and verified. In particular, relay/agent exemptions, loopback and BypassLan, native filter arbitration, IPv4/IPv6 behavior, connection ownership, driver capabilities, DNS and failure handling are not implemented by the planner. Native lookup is read-only and tested separately.

## Proposed runtime architecture

- Reuse Avalonia, existing profiles, RuleCompiler, secret storage, and the UAC agent. Introduce a separate selectable backend, never silently replace the existing one.
- Phase A: WFP dynamic session, own provider/sublayer, transactionally install only exact application TCP Block filters at ALE_AUTH_CONNECT_V4/V6. No catch-all permit or block, no edits to third-party filters, no routes/TUN/DNS changes. Validate original network and filters before and after. Dynamic objects are removed on session close; verify cleanup and distinguish it from a kill switch.
- Phase B: a small signed WDK callout driver at ALE_CONNECT_REDIRECT_V4/V6 with exact app ID/TCP scope and separate local relay. Start relay before enabling redirect. Authenticate and validate original destination/context and carry WFP redirect records onto outbound sockets. Respect other redirectors and avoid own-process recursion via FwpsQueryConnectionRedirectState0; do not override existing firewall/VPN blocks. Use existing SOCKS5/HTTP transport only where it can preserve these semantics; an ordinary SOCKS listener is not automatically a WFP redirect receiver.
- Direct/no match: no filter entry, never send a packet to PathFlux relay. Block: fail closed for selected connections only. Proxy: if upstream unavailable, close the selected connection without direct retry. Distinguish loss of filter session/driver from upstream failure; do not promise a system kill switch.
- Install/remove filters transactionally; access control for device and relay, validated bounded context, no user payload or secrets in diagnostics. Test on disposable Windows VM with signed driver. No disabling Defender, Secure Boot or unrelated VPN filters.
- Later: process-name/PID/tree (actual socket attribution, PID reuse), UDP connected and connectionless separately, DNS ownership. Do not silently downgrade these semantics to path rules.

## Acceptance gates

1. Zero global route/DNS changes, no TUN and no listener traffic from unrelated EXE; explicit Direct produces no permit override.
2. Same-name binaries in different paths; alias/case behavior verified through native app IDs; first-match Direct/Block/Proxy; disabled rules do not matter.
3. Compare selected and control TCP through real relay; refused upstream must fail selected only; independent control remains reachable. Both IPv4 and IPv6; coexist with OpenVPN/Docker.
4. Existing VPN/firewall rules remain in force; loopback, LAN, other redirectors, service restart, driver/relay crash, Stop/uninstall and transactional rollback.
5. UDP and DNS not declared supported until separate acceptance. Connected UDP has known WFP caveats, so TCP acceptance cannot be reused.

## Sources

- [ALE](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)
- [App identity](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)
- [Dynamic sessions](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0)
- [Filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)
- [Connect redirection](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection)
- [Redirect tracking](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-proxied-connections-tracking)
- [Connected UDP caveat](https://learn.microsoft.com/en-us/troubleshoot/windows-hardware/drivers/redirection-connected-udp-traffic-local-proxy-fail)
- [Driver signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-)

## Phase A1: laboratory implementation

WfpBlockSession implements a dynamic session and transaction for exact ALE_APP_ID + IPPROTO_TCP + one nonzero laboratory destination port, with separate ALE_AUTH_CONNECT_V4/V6 filters. Only Block plans accepted; empty plans create no session. Proxy and unsupported LAN behavior are rejected rather than silently downgraded. No Permit, persistent filters, third-party changes, driver or TUN. Dedicated temporary sublayer; provider registration and production policy integration are deferred. Managed Windows x64 ABI checks run before native calls. Normal Stop closes the session and independently checks the filter and sublayer GUIDs are absent.

NetworkLab wfp-block-lab <new absolute report directory> --allow-wfp must run elevated. It clones two distinct paths, verifies both baseline IPv4 loopback echoes, blocks the selected clone only, verifies the other clone, checks installed filters, closes the session, verifies removal and repeats both probes. All sockets are new. No external server or Docker required. CI runs the lab once on the Windows runner using the 1.14.3 build; a failed test is a failure, not a skipped result. It does not prove IPv6 packet behavior, crash cleanup, real VPN coexistence or general outbound TCP blocking. The lab is not exposed as a production backend.

## Phase B1: transport groundwork (no driver)

The previous real WFP lab passed on Windows CI (run 47723014177, 1.14.3 job, result PassedIpv4LocalTcpExactAppIsolation). The separate UDP lifecycle assertion failed on 1.13.21 and was rerun without changing the test. This is not a WFP regression diagnosis.

SelectiveSocksTcpTransport opens exactly one connection to the configured SOCKS5 endpoint, preserving the original literal IPv4/IPv6 address and port in CONNECT. It does not resolve or connect to the target directly. Authentication cannot silently downgrade; all negotiation is bounded and refused requests close the socket. Bidirectional copying preserves half-close and arbitrary bytes, including server-first protocols. No SNI parsing, TLS termination, or system proxy. No public listener or user-mode API accepts untrusted destination requests. Tests exercise actual local sockets, fake SOCKS5 peers, credentials, refusal with a reachable direct target, cancellation and FIN.

WfpRedirectRecords provides bounded WinSock IOControl helpers to query the opaque redirect records and driver context, and apply records to an unconnected outbound socket. ConnectAsync has a pre-connect hook; failure to apply metadata prevents any connection. The native helpers are not connected to a live redirector: no driver, no trusted context ABI, no listener, no filter/agent integration. Never accept arbitrary local clients or treat absent/invalid metadata as a trusted flow. A future relay must verify context version, policy epoch, rule/profile, source identity and original destination from the companion driver before opening the upstream socket. The exact ABI and trusted flow lifetime must be agreed with the driver; no guessing or fallback.

Next: WDK callout, versioned driver/relay protocol, genuine redirected-flow acceptance on a disposable signed-driver test environment. HTTP CONNECT, UDP, process tree, DNS and VPN coexistence remain separate. Existing TUN backend unchanged.

## Phase B2: proposed context ABI and offline admission

Native WFP block lab run 47723014177 finished successfully after retrying the unrelated UDP failure. Transport run 47724041804 failed because a new test expected graceful EOF after refusal; Windows may instead reset a socket with unread reply bytes. Accept only that specific reset (not arbitrary exceptions), preserve exact SOCKS refusal assertion and independent direct-target listener check. Two jobs additionally reported the existing StrictSocksUdpTests automatic UDP relay failure; its cause has not been established. No production UDP settings or tests weakened.

The proposed fixed 80-byte wire contract is in backends/wfp/redirect_context.h. The managed parser rejects invalid magic/version/length, empty identifiers, invalid PID/protocol, zero port, noncanonical IPv4 padding and unsupported addresses. IPv6 link-local/scoped and mapped addresses are deferred. WfpFlowAdmission compares the context with an independently authenticated claim from the companion driver and a current validated policy epoch. A profile is obtained only from the active rule. Context alone is never authorization.

No actual driver claim channel or replay prevention is implemented here. A production driver must atomically consume a one-time token bound to the accepted socket's original flow, source process instance, rule, epoch and destination; a PID or context token alone is insufficient. Driver lifecycle, secure device ACL, rundown, bounds, signed installation, redirect records and cross-redirector arbitration must be verified before wiring the relay. The header and tests are preparatory only; no listener, driver, native filter, or global route is added by this phase.

## Phase B3: user-mode relay session

Run 47724505039: three matrix jobs pass (including real WFP block lab). The only failing job reports an older UDP DropResponses/Auto test with zero observed echo packets instead of three. All new TCP/context tests pass in every job. No old UDP assertions were changed.

WfpTcpRelaySession now combines metadata, admission and SOCKS transport in a bounded loopback-only listener with a fixed worker pool and session-owned sockets. It snapshots active policy and proxy endpoints, never reads destination requests from application bytes, rejects missing/stale claims before dialing, applies redirect records before CONNECT, and stops all workers and sockets on disposal. The only diagnostic data are counters. No direct retry. NativeWfpSocketMetadata uses actual Winsock IOCTLs; an ordinary socket is tested for rejection. The relay has NO production authority implementation, is not registered with the agent or UI, and cannot redirect Windows traffic by itself.

The real socket tests inject explicit fake metadata and a one-shot test authority. They verify SOCKS destination bytes, bidirectional payload/FIN, replay rejection, missing authority, stale epoch, redirect record application failure, and disposal. Test doubles are not a security or driver acceptance proof. Real authority still needs secure kernel flow-token consumption, endpoint/instance binding and crash/epoch lifecycle. First driver milestone must be a buildable WDK callout with opt-in disposable VM testing; do not install it or change the Windows trust policy in ordinary CI.

## Phase B4: native build and registration groundwork

Run 47725825989 passed all new relay tests on the four matrix configurations; two jobs failed older UDP assertions (StrictSocksUdpTests and AgentUdpLifecycleTests). They remain unresolved, not hidden.

A separate x64 WDM WDK project under backends/wfp/driver now contains actual DriverEntry, runtime callout registration (version 1), partial-init rollback and unload. It is intentionally registration-only: filter additions are rejected, no policy/filter installation or redirect is implemented, no user-accessible control channel exists. Dedicated compile-only CI uses windows-2022 and the installed WDK 26100. No unsigned .sys is packaged or published and no driver is installed or loaded. Native compilation, signed VM load/unload, secure authority and actual ALE redirect remain separate gates. See the driver README.

## Phase B5: read-only privileged device handshake

First WDK compile failed on NDIS header declarations and C4201 under /WX; existing managed matrix had one old UDP lifecycle failure, not a native driver test. B5 fixes NDIS include configuration and adds IoCreateDeviceSecure, a private lab device link, a buffered read-only capability query, and strict managed response validation. No writable IOCTL or real flow authority exists yet. The driver still refuses filter attachment. The device ACL/IOCTL and unload behavior are not runtime-verified. Signed VM testing is still mandatory.

## Phase B6: repair build and improve UDP failure evidence

Run 47728012342 failed on vcruntime/stdint and the two FWPS pointer-typedef declarations; NDIS declarations were resolved. Removed the invalid declarations and removed user-mode CRT includes from the kernel ABI; retained compile-time sizes and offsets. NetworkLab now offers wfp-driver-info, a read-only query of a previously loaded prototype. No activation or new IOCTL.

Managed run 47728012337 had two old UDP integration failures; one explicitly timed out. Changed only the affected integration-test deadlines (1/2 seconds to 5 seconds) and enriched assertion failures with probe/bridge/relay/echo counters. Retained all existing success, packet count, fragmentation and endpoint assertions; added explicit probe/bridge send and reply counts. No production timeout, UDP policy, retry, skip or fallback changes. Scheduling-related timeout remains a hypothesis, not a proven root cause. Native compile and managed CI must be checked before progressing to redirect implementation.

## Phase B7: native compile passed; signed registration acceptance gate

Run 47729384099 completed successfully: actual WDK x64 compilation/linking, not just header checks. Managed run 47729384068 passed three jobs and failed only LostPacketsTimeOutWithoutReplayAndSubsequentDatagramsStillWork on 1.12.12: the fifth datagram had already been received by the test client but the bridge counter was 2 rather than 3. SendAsync completion and the counter update can race the receiver; add bounded accounting wait after receipt, retain exact counts and no replay. This is a plausible explanation, pending CI.

Added read-only native device presence and negative IOCTL contract probes, and scripts/test-wfp-driver-vm.ps1 for an explicitly disposable, elevated Windows VM with an already signed and trusted matching driver. It checks SHA-256 and kernel signing, rejects existing device, starts only its own uniquely named demand-start service, verifies the capability response and rejects undersized output/unknown command, compares routes/DNS/adapters/addresses before/during/after, stops and deletes only its own service and verifies device absence. No trust-policy changes, signing, filter activation, auto installation or CI loading. Failed cleanup is reported and the service preserved if stop is unconfirmed. This harness has not been executed: GitHub's successful build is unsigned and no signed VM is available. The next real gate is signed registration lifecycle acceptance; do not activate any callout filters before that.

## Phase B8: native bounded flow ledger (not wired)

Both previous runs 47732280385 and 47732280433 passed. The native driver still refuses filter attachment and offers only QUERY_INFO. B8 adds a fixed-capacity C ledger, compiled in the WDK target and exercised in a separate portable C CI job with strict warnings and undefined-behavior checks. It is not called by DriverEntry, classify, or an IOCTL. No filters or device capabilities change.

An epoch-scoped record holds the exact 80-byte redirect context, independently obtained opaque process-instance and connection-instance identities, and a monotonic expiry (maximum 10 seconds). It rejects mismatches, replay, stale epochs, malformed addresses, duplicate claims, backwards time and overflow; full capacity rejects issuance instead of evicting live claims. Consumed/revoked entries are tombstones until expiration. The caller must serialize every operation under one lock and supply independently authenticated identities and never-reused unpredictable tokens. No kernel object identity derivation, random generation, synchronization, socket proof or process reference lifetime is implemented. No user-controlled issuance is permitted. The 64-slot limit is a conservative lab bound, not a production throughput choice. A future adapter must bind the actual accepted socket/flow, maintain references and expiry, handle redirect failure and revoke, and protect the active policy snapshot. Until the signed VM gate and these integrations are verified, do not enable capture or expose a claim-consumption IOCTL.

### B8 build correction

Run 47738726020: portable native ledger tests passed; the WDK compile failed with C4117/C2220 because the project explicitly defined MSVC's reserved _KERNEL_MODE macro. Run 47738725948 passed all four managed matrix jobs. Use the existing project-owned PATHFLUX_WDK flag explicitly for flow_ledger.c instead; do not redefine compiler-reserved macros. Strict /W4 /WX, portable C test settings and the ledger's implementation are unchanged. Recheck both native jobs; this correction does not change runtime driver capabilities or establish signed VM acceptance.
