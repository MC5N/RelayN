# <img src="src/icons/relayn.svg" width="36" alt=""> RelayN

RelayN 是用 Rust 和 GPUI 开发的 Windows 代理分流客户端。你可以在同一个窗口里查看哪些应用正在联网、为它们指定代理，并核对新连接实际命中了哪条规则。

**例如，只让浏览器走代理。** 在「代理服务器」中添加并测试节点，然后在「代理规则」中为浏览器进程（如 `msedge.exe`）指定该节点，将默认规则保留为直连。启动分流后，重新建立浏览器连接，在「规则 : 代理」列查看结果。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/relayn-dark.png">
  <img src="docs/images/relayn-light.png" alt="RelayN 主窗口，显示应用连接、命中规则、实时流量与日志">
</picture>

*界面预览使用模拟连接数据。* [浅色界面](docs/images/relayn-light.png) · [深色界面](docs/images/relayn-dark.png)

## 使用方式

| 模式 | 适用场景 | 条件与范围 |
| --- | --- | --- |
| 规则分流 | 按进程、域名、IP 或端口选择直连、代理或拦截 | 需要管理员权限和 Wintun。按顺序匹配，新连接采用第一条命中的规则 |
| 系统代理 | 为遵循 Windows 系统代理设置的应用指定一个节点 | 通过 WinINet 生效，应用可以选择忽略系统设置 |
| 全局隧道 | 通过一个 SOCKS5 节点转发 IPv4 TCP 和 UDP | 需要管理员权限和 Wintun。此模式不应用分流规则，也不接管 IPv6 |

RelayN 支持 HTTP、HTTPS、SOCKS4 和 SOCKS5 节点，支持导入和导出 JSON 配置及部分 Proxifier PPX 配置。密码保存在 Windows 凭据管理器中。界面提供简体中文和英文，可选浅色、深色或跟随系统。

**从源码运行**　在 Windows x64 上安装 Git、Rust 的 MSVC 工具链、Visual Studio C++ 构建工具和 Windows SDK，在仓库根目录执行以下命令。

```powershell
cargo build --locked --release --bins
.\target\release\relay.exe
```

查看连接和编辑配置可以直接启动主程序。启用规则分流或全局隧道前，请将 [Wintun 0.14.1](https://www.wintun.net/builds/wintun-0.14.1.zip) 中的 `bin/amd64/wintun.dll` 放在 `relay.exe` 旁。全局隧道会改变系统路由，建议先在带快照的虚拟机中按[测试指南](docs/TESTING-TRAFFIC.md)验证。

[示例配置](examples/profile.example.json) · [架构说明](docs/ARCHITECTURE.md) · [界面与快捷键](docs/DESIGN.md) · [进程间通信](docs/IPC.md)

## Desktop interface

RelayN is a Windows proxy client built with Rust and GPUI. Monitor live connections, route new connections by process, host or port, and check which rule and proxy each routed connection used.

The main window groups the connection table, traffic and statistics panels, and an activity/output pane in one workspace. The menu bar and toolbar open proxy, rule, name-resolution, chain, history, settings, and tunnel views. Panel visibility and splitter positions are saved with the profile. The connection filter narrows the visible rows, while **Routed only** filters the table to connections with a rule-routing decision.

Useful keyboard commands include **Ctrl+N** for a new profile, **Ctrl+O** to load one, **Ctrl+S** to save a copy, **Ctrl+M** to open the profile folder, **Ctrl+F** or **F3** to search, **Space** to pause connection monitoring, and **Delete** to disconnect the selected routed connection. **Ctrl+C** copies the selected connection details.

RelayN's screens use Chinese or English labels from the locale setting. Proxy, rule, chain, DNS, history, and settings editors use the same profile-backed state as the connection view.

On Windows, the notification area icon opens the main window on click. Its context menu shows the current routing status and can pause connection-list updates or exit RelayN cleanly. **Settings** can hide the window when minimized and can make the close button hide it to the tray. The close-to-tray option is off by default. If Windows Explorer cannot register the icon, RelayN stays visible on the taskbar.

## Appearance / 外观

Launching RelayN again restores its existing window, including any open editor. Hover over a menu to open it or over a toolbar button for a tip. Right-click the main window or notification icon for theme, Windows startup, minimize-to-tray and close-to-tray options.

RelayN 运行时再次启动，会唤回原窗口并保留当前编辑内容。鼠标悬停在菜单栏可展开菜单，在工具按钮上停留可查看提示。右键单击主界面或系统托盘图标，可直接切换主题、开机自启动、最小化到托盘及关闭时收起到托盘。启用关闭到托盘后，可用托盘菜单的「退出 RelayN」完全退出。

On Windows, the two menus immediately to the left of the minimize button show the current theme and language. Hover over or click either menu to choose **System**, **Light** or **Dark**, or switch between **简体中文** and **English**. Changes take effect immediately and are saved locally. The theme defaults to the Windows setting and is also available under **Profile → Preferences → App theme**.

Windows 标题栏右上角、最小化按钮左侧依次显示当前主题和语言。悬停或点击即可展开菜单，选择 **跟随系统**、**浅色** 或 **深色**，或在 **简体中文** 和 **English** 之间切换。两项设置均立即生效并自动保存。主题默认跟随 Windows，也可在 **配置文件 → 首选项 → 应用主题** 中更改。

## 查看连接和按应用分流

1. 打开 `relay.exe`，在「连接」中查看应用、目标和状态。普通权限下若 Windows 网络事件跟踪不可用，程序会定期读取 IPv4 / IPv6 TCP 连接表，可能漏掉短连接。
2. 在「代理服务器」中添加并测试节点。在「代理规则」中指定进程、域名或 IP 和目标端口，选择直连、拦截或代理。将具体规则放在默认规则之前。
3. 以管理员身份运行后，点击工具栏的「启动分流」。重新发起连接，在连接表中查看命中的规则和出口。修改规则对新连接生效。若要取消下次启动时自动恢复分流，请点击「停止分流」。

连接记录按套接字或 UDP 端点对显示。HTTP/2 等协议可以在一个连接上复用多个请求。域名规则使用 TCP 80 的 HTTP Host 或 TCP 443 中可见的 TLS SNI，名称不可见时仍可匹配目标 IP、端口和进程。UDP 代理规则需要支持 UDP ASSOCIATE 的 SOCKS5 节点。

## Windows quick start

1. Extract the release archive to a permanent folder.
2. Start `relay.exe`. The app starts the adjacent `relay-service.exe` in the background. Ordinary profile management and WinINet mode do not require elevation.
3. Open **Proxy Servers**, add an endpoint, optionally save credentials into Windows Credential Manager, then run **Checker**.
4. Add rules in **Proxification Rules**, then click **Start Routing** as administrator with `wintun.dll` beside the executable. Rule routing uses per-family split routes on Wintun. Loopback, on-link LAN traffic and more-specific existing routes stay on their Windows routes. **System Proxy** is a separate single-node WinINet mode for applications that follow that setting.
5. For full-system testing, run RelayN **as administrator**, place the official `wintun.dll` beside `relay.exe`, stop System Proxy, then use **Tunnel → Start global tunnel** and confirm the route-change notice. Follow [`docs/TESTING-TRAFFIC.md`](docs/TESTING-TRAFFIC.md); test in a disposable VM only.

The app stores its profile at `%APPDATA%\Relay\profiles\default.json`. Use **Settings → Import profile / Export profile** to move JSON profiles. Passwords are not included in profiles; re-enter credentials on each Windows account or machine.

JSON is RelayN's complete profile format. PPX import and export support common Proxifier proxy entries and direct, block, and proxy rules, including enabled states and basic process, host, and port conditions. PPX files do not carry proxy passwords. RelayN rejects PPX chains, TLS connections to upstream proxies, and custom UDP policies on export because those settings cannot be represented reliably in the supported PPX subset. The Default rule must remain last.

## Release contents

- `relay.exe` — GPUI desktop UI.
- `relay-service.exe` — per-user named-pipe service host, launched by the UI.
- `relay-tunnel.exe` — tunnel helper.
- `wintun.dll` and `vcruntime140.dll` — Windows runtime dependencies.
- `README.md` — setup, operation, and supported-scope notes.
- `examples\profile.example.json` — importable starter profile.

The release is a portable ZIP; no administrator install is required for ordinary profile management. The startup preference writes the current executable path into the current user's Windows Run key. Keep the app in its final folder before enabling that option.

## Feature scope

- HTTP, HTTPS, SOCKS4, and SOCKS5 proxy entries; SOCKS5 and HTTP CONNECT health checks; TCP host resolution; Windows Credential Manager storage for saved passwords.
- Ordered process-name / host glob / port rules with direct, block and per-node proxy actions. New captured connections use the current rules immediately.
- WinINet system-proxy switching with a disk-backed recovery snapshot under `%APPDATA%\Relay\system-proxy-snapshot.json`.
- Profile persistence, import/export, bilingual labels, DNS and loopback preferences, current-user startup registration, and searchable local activity records.
- Proxifier PPX import/export for the supported subset described above. JSON remains the format for RelayN-only settings such as proxy chains.
- Global Tunnel mode: IPv4 TCP/UDP through the selected SOCKS5 node and tun2proxy DNS strategy. UDP requires upstream SOCKS5 UDP ASSOCIATE. Global mode is separate from WinINet and must be stopped cleanly.

## Windows routing boundary

Rule routing creates a dedicated Wintun interface for TCP/UDP with IPv4 and, when a default IPv6 route exists, IPv6. Outbound sockets select the original egress interface. Windows keeps more-specific routes, including on-link LAN and loopback. Use the Connections page to distinguish observed connections from actual rule decisions. Event tracking and rule routing keep bounded in-memory histories. Repeated UDP events for the same endpoints are grouped. In TCP sampling mode connections that start and finish between samples can be missed. The global single-node tunnel and WinINet modes keep their own routing behavior and run separately from rule routing.

## Global tunnel scope

The GPUI **Tunnel** page now starts/stops the embedded `tun2proxy` runner. It currently accepts SOCKS5 nodes only, requires Windows administrator rights and the official Wintun `wintun.dll` beside `relay.exe`, and forwards IPv4 TCP/UDP with the selected DNS mode. Upstream SOCKS5 must support UDP ASSOCIATE for UDP tests. Process/host rules, IPv6 capture, crash recovery after forced termination, and telemetry are not implemented. Use the UI Stop action for normal shutdown and restore the VM snapshot if tunnel setup or teardown is interrupted. See [`docs/TESTING-TRAFFIC.md`](docs/TESTING-TRAFFIC.md).

## Build from source

On Windows x64, install Git, the MSVC Rust toolchain, Visual Studio C++ Build Tools and the Windows SDK. Build all three executables from the repository root.

```powershell
cargo build --locked --release --bins
```

The GPUI dependency is pinned in `Cargo.toml` and `Cargo.lock`. The Windows UI auto-starts the adjacent service binary. On non-Windows targets the service adapter is unavailable.

To package a portable ZIP, place the official Wintun 0.14.1 amd64 DLL at `target/release/wintun.dll`. The script checks its SHA-256 digest and the signature of the Visual C++ runtime. Use a fresh package name because the script replaces any previous output with that name.

```powershell
./scripts/package-release.ps1 -Name RelayN-Portable
```

The output archive is `dist/RelayN-Portable-windows-x64.zip`. If automatic runtime detection fails, pass `-VcRuntime` with the path to a signed x64 `vcruntime140.dll`.

## Tests

```powershell
cargo fmt --check
cargo test --locked --release --all-targets --features ui-tests -- --test-threads=1
```

The UI tests use simulated traffic. Tests requiring a live Windows shell, elevated event tracing or route changes are skipped by default.
