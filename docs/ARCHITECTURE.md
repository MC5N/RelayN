# Relay architecture

Relay is a Windows desktop proxy-routing client built with Rust and GPUI. Its compact main window follows a familiar connection-monitoring and rule-management workflow. The UI, profile model, and routing components are implemented independently.

## Product surface

| Area | Scope | Main code |
|---|---|---|
| Proxy endpoints | HTTP CONNECT, TLS-to-proxy, SOCKS4, SOCKS5, saved credential references, health checks | `model::ProxyEndpoint`, `core::proxy_service` |
| Rule engine | Ordered process, host, and port conditions with direct, block, proxy, and chain actions | `model::RouteRule`, `flow_router`, `rule_engine` |
| Rule routing | Wintun-based TCP/UDP capture, per-flow rule selection, traffic totals | `rule_engine.rs`, `rule_udp.rs`, `transparent_net.rs` |
| System Proxy | WinINet endpoint selection and recovery snapshot | `platform/windows.rs`, `platform::TrafficRouter` |
| Global Tunnel | Separate `tun2proxy` runner for IPv4 TCP/UDP through SOCKS5 | `tunnel.rs`, `src/bin/relay-tunnel.rs` |
| Connection observation | Windows connection ownership, ETW events, and TCP-table sampling fallback | `observer.rs`, `net_events.rs` |
| Profiles | Atomic JSON profile writes and restricted Proxifier PPX interchange | `storage/profile_store.rs`, `storage/ppx.rs` |
| UI | Classic-style workspace, configuration dialogs, activity output, bilingual labels | `desktop.rs`, `controls.rs`, `i18n.rs` |

## Runtime model

```text
GPUI desktop process
  ├─ ProfileStore and ordered rule model
  ├─ RuleEngine → Wintun interface → per-flow direct, proxy, block, or chain route
  ├─ Windows service IPC → proxy health checks and routing-policy snapshot
  ├─ System Proxy → WinINet registry settings and saved recovery state
  └─ Global Tunnel → tun2proxy runner and its Wintun interface
```

System Proxy, rule routing, and Global Tunnel have separate controls and runtime state. System Proxy updates WinINet settings for applications that follow them. Rule routing captures new flows and applies the current Relay rules. Global Tunnel sends IPv4 TCP/UDP through one selected SOCKS5 endpoint and follows its DNS mode. Stop an active mode through Relay's controls so its state can be restored cleanly.

## Data flow

1. `ProfileStore` loads `AppState` from `%APPDATA%\\Relay\\profiles\\default.json`.
2. The UI applies ordered rule edits to the live `RuleEngine` policy snapshot.
3. Windows connection observation supplies process ownership and connection state. ETW provides event data when available, with TCP-table sampling as a fallback.
4. Rule routing captures new flows through Wintun, selects the first matching rule, and records the selected route and byte totals.
5. The UI combines observed connections and routed flow records for the connection table. The routed-only view filters displayed rows while preserving traffic totals.
6. Profile import creates a backup before replacing the current profile. Credentials remain referenced through Windows Credential Manager and are omitted from portable profiles.

## Platform boundaries

- Rule routing requires a Wintun interface and administrator permissions. Windows keeps loopback and more-specific local routes on their normal paths.
- UDP proxy actions require a SOCKS5 endpoint that supports UDP ASSOCIATE. Proxy chains follow the selected chain policy.
- Global Tunnel currently accepts SOCKS5 endpoints, captures IPv4 TCP/UDP, and does not apply the per-process or destination rules from the Rules view.
- Forced termination during Global Tunnel setup or teardown does not have full crash recovery. Use a disposable Windows VM for route-changing tests and follow [`TESTING-TRAFFIC.md`](TESTING-TRAFFIC.md).
- PPX interchange supports common proxy and rule fields. Relay JSON is required for Relay-only settings and unsupported PPX structures.

## Validation

`cargo test --all-targets` runs offline-capable unit tests. The feature-gated GPUI test renders the main window and configuration dialogs with a headless renderer. Separate ETW and Wintun tests require an elevated, disposable Windows guest and are ignored in the ordinary test run. Neither unit tests nor off-screen rendering verify real administrator permissions, GPU behavior, route restoration, or upstream proxy compatibility.
