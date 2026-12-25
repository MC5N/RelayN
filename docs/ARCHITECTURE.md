# Relay architecture

Relay is a Windows desktop proxy-routing client built with Rust and GPUI. Its compact main window follows a familiar connection-monitoring and rule-management workflow. The UI, profile model, and routing components are implemented independently.

## Product surface

| Area | Scope | Main code |
|---|---|---|
| Proxy endpoints | HTTP CONNECT, TLS-to-proxy, SOCKS4, SOCKS5, saved credential references, health checks | `model::ProxyEndpoint`, `core::proxy_service` |
| Rule engine | Ordered process, host, and port conditions with direct, block, proxy, and chain actions | `model::RouteRule`, `flow_router`, `rule_engine` |
| Rule routing | Wintun-based TCP/UDP capture, per-flow rule selection, traffic totals | `rule_engine.rs`, `rule_udp.rs`, `transparent_net.rs` |
| System Proxy | WinINet endpoint selection and recovery snapshot | `platform/windows.rs`, `platform::TrafficRouter` |
| Global Tunnel | Per-family split routes, interface-bound TCP/UDP through one SOCKS5 node | `tunnel.rs`, `transparent_net.rs`, `vendor/tun2proxy` |
| Connection observation | Windows connection ownership and ETW events with a fallback to TCP connections and local UDP bindings | `observer.rs`, `net_events.rs`, `rule_udp.rs` |
| Profiles | Atomic JSON profile writes and restricted Proxifier PPX interchange | `storage/profile_store.rs`, `storage/ppx.rs` |
| UI | Classic-style workspace, configuration dialogs, activity output, bilingual labels | `desktop.rs`, `controls.rs`, `i18n.rs` |

## Runtime model

```text
GPUI desktop process
  ├─ ProfileStore and ordered rule model
  ├─ RuleEngine → Wintun interface → per-flow direct, proxy, block, or chain route
  ├─ Windows service IPC → proxy health checks and service lifecycle
  ├─ System Proxy → WinINet registry settings and saved recovery state
  └─ Global Tunnel → tun2proxy runner and its Wintun interface
```

System Proxy, rule routing, and Global Tunnel have separate controls and runtime state. System Proxy updates WinINet settings locally. The desktop RuleEngine applies rule edits to new flows. Global Tunnel forwards TCP and UDP through one SOCKS5 endpoint and follows its DNS mode. The separate diagnostic CLI in `src/bin/relay-tunnel.rs` uses the upstream setup path.

## Data flow

1. `ProfileStore` loads `AppState` from `%APPDATA%\\Relay\\profiles\\default.json`.
2. The UI applies ordered rule edits to the live `RuleEngine` policy snapshot.
3. Windows connection observation supplies process ownership and connection state. When ETW fails, polling shows TCP connections and local UDP bindings. The latter do not contribute to active or processed connection counts.
4. Rule routing captures new flows through Wintun, selects the first matching rule, and records the selected route and byte totals.
5. The UI combines observed connections and routed flow records for the connection table. The routed-only view filters displayed rows while preserving traffic totals.
6. Profile import creates a backup before replacing the current profile. Credentials remain referenced through Windows Credential Manager and are omitted from portable profiles.

## Platform boundaries

- Rule routing requires a Wintun interface and administrator permissions. Windows keeps loopback and more-specific local routes on their normal paths.
- UDP proxy actions require a SOCKS5 endpoint that supports UDP ASSOCIATE. Proxy chains follow the selected chain policy.
- Rule routing uses visible HTTP Host and TLS SNI first. `flow_dns.rs` pairs forwarded UDP DNS replies with pending queries and caches unambiguous address hints for up to five minutes. Hints can select a proxy or block a flow. They cannot replace the actual destination, lift an IP block or change a proxy route to direct. The optional unknown-domain guard blocks otherwise direct web flows when an earlier domain restriction could apply.
- Both desktop capture modes snapshot the original egress interfaces and add two temporary /1 routes per family with an active default. The desktop tunnel uses a separate Wintun adapter for its synthetic DNS listener and virtual address pool. System DNS mode leaves DNS settings unchanged. The runner binds outbound TCP and UDP sockets to the original interfaces before connecting.
- Global Tunnel uses one SOCKS5 node and has no per-process or destination rules. Existing more-specific routes can stay direct. Restart after changing networks. Forced termination still requires validation in a disposable Windows VM. See [`TESTING-TRAFFIC.md`](TESTING-TRAFFIC.md).
- PPX interchange supports common proxy and rule fields. Relay JSON is required for Relay-only settings and unsupported PPX structures.

## Validation

`cargo test --all-targets` runs offline-capable unit tests. The feature-gated GPUI test renders the main window and configuration dialogs with a headless renderer. Separate ETW and Wintun tests require an elevated, disposable Windows guest and are ignored in the ordinary test run. Neither unit tests nor off-screen rendering verify real administrator permissions, GPU behavior, route restoration, or upstream proxy compatibility.
