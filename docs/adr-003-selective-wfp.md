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
