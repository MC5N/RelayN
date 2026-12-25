# <img src="src/icons/relayn.svg" width="36" alt=""> RelayN

[中文图文使用说明](docs/guide.html) · 在程序内按 **F1** 打开离线手册 · 开发者 **MC-5N**

RelayN 是用 Rust 和 GPUI 开发的 Windows 代理分流客户端。你可以在同一个窗口里查看哪些应用正在联网、为它们指定代理，并核对新连接实际命中了哪条规则。

**例如，只让浏览器走代理。** 在「代理服务器」中添加并测试节点，然后在「代理规则」中为浏览器进程（如 `msedge.exe`）指定该节点，将默认规则保留为直连。启动分流后，重新建立浏览器连接，在「规则 : 代理」列查看结果。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/relayn-dark.png">
  <img src="docs/images/relayn-light.png" alt="RelayN 主窗口，显示应用连接、命中规则、实时流量与日志">
</picture>

*界面预览使用模拟连接数据。* [浅色界面](docs/images/relayn-light.png) · [深色界面](docs/images/relayn-dark.png)

## 连接列表

- 首次使用默认显示「智能、TCP、全部动作、近期」。模式、协议、动作和时间范围会自动保存，重启后恢复上次选择。搜索内容、指定进程或目标等临时筛选不会跨会话恢复。需要查看 UDP 时可选择「全部协议」或「UDP」。
- **智能**是默认视图。规则分流期间只显示规则引擎处理的连接，包括直连、代理、阻止、失败和传输中断。其他时间显示系统 TCP 记录，隐藏监听、本机回环、链路本地、组播、受限广播和指向规则虚拟网卡的观察记录。需要检查局域网、系统代理回环或未接管 UDP 时，可选**全部**。
- **已分流**只看规则引擎记录。未启动规则分流时可能为空。**全部**默认包含当前内存中的历史记录。点击标题旁的**查看全部**还能清除搜索和临时筛选并展开分组。切换视图保留暂停状态。
- **近期**保留正常关闭记录 3 秒、阻止 15 秒、失败和中断 30 秒。ETW 单独观察到的 UDP 在空闲 5 秒后从近期视图消失。可切换到**活动**、**已关闭**或**含历史**。历史由各数据源的有限缓冲区提供。显示时长不改变流量统计的采样或网络行为。
- **近期**会把同一应用、目标、协议、分流决策和错误的重复失败或中断分别合并显示，例如「连接超时 × 8」。收发量属于当前显示的那一次。选择**含历史**可逐条查看，输出和统计保留每次尝试。悬停在错误状态或输出行上可查看完整原因，也可搜索系统错误码。
- 规则分流的 TCP 会话空闲时限为 300 秒，建连和握手共用 30 秒上限。本地会话空闲回收显示为「空闲关闭」，手动断开或停止分流导致的关闭显示为「主动关闭」，两者均不计入失败或中断。无法确定所属 PID 时显示「未知进程」。
- TCP 双向均已传输数据后发生重置（10054）时显示橙色「连接中断」。向客户端写入时遇到已关闭的连接（BrokenPipe）显示橙色「客户端连接已关闭」。两者都单独计入「传输中断」，可在「全部动作」中筛选。建连超时、拒绝连接、未双向传输就发生的重置、传输超时和本机中止（10053）仍标红并计入失败。
- 规则分流中，明文 TCP 53 连接的目标列展示查询类型、域名和 DNS 服务器。查询只用于诊断，复制目标、创建规则和分流仍使用服务器地址。连接复用时显示最近一条未应答查询，全部应答后显示最近一次查询。仅跟踪每条连接最近 64 条待应答请求。加密 DNS 和尚未写出完整请求的连接没有查询信息。
- 「客户端侧重置」和「上游侧重置」指 RelayN 在哪一侧的套接字观察到重置，不能据此认定重置由哪台设备发起。查询仍未应答时，状态列显示从完整写出请求到转发报错的毫秒数。悬停查看读写操作和系统错误，选中一行按 Ctrl+C 复制详情。「含历史」可逐条查看，分享日志前请注意其中的域名。
- 支持按协议和动作筛选，选择**仅观察**自动切换到全部模式。按 Ctrl+F 搜索，右键按进程实例或目标域名/IP 精确筛选。**分组**按应用文件名合并多个 PID，单击组名折叠或展开。点击列标题依次升序、降序、恢复默认排序。
- 在**视图 → 连接显示设置**中可调整显示秒数，按进程名、通配符、PID、IP 或 CIDR 排除智能模式中的观察记录，也可开启有发送量的 UDP 观察记录。UDP 发现端口 1900、5353、5355 仍会隐藏。模式、分组开关和自定义设置随 JSON 配置保存。

拖动连接表头的分隔线调整相邻两列的宽度。列宽比例随配置保存，双击分隔线恢复默认列宽。连接列表和输出面板右侧各有独立的滚动条，可拖动滑块或单击轨道定位。向上滚动查看旧日志时暂停自动跟随，回到底部后继续跟随新输出。

## 输出日志

普通级别包含橙色传输中断，默认按事件发生时的分流状态应用智能降噪，并使用当前设置里的 UDP 选项、进程和 IP 排除条件。仅错误保留阻止、失败及系统异常。详细可查看所有连接事件，调试额外显示端点、字节等明细。

在输出工具栏、日志菜单或输出右键菜单中勾选 **跟随连接列表筛选**，各级别的连接事件会再按当前模式、进程实例、目标、协议、动作和连接搜索词筛选。活动和已关闭按事件发生时的状态判断。近期不限制日志时长，折叠分组也不隐藏日志。系统消息独立于连接筛选。关闭跟随后选择详细或调试可检查完整记录。

开关默认关闭，随配置保存。F3 搜索在上述结果内生效，复制输出只复制当前筛选结果。清空输出会清空整个输出缓冲区，包括隐藏行。缓冲区最多保留 3000 行，与操作记录分开。

## 使用方式

| 模式 | 适用场景 | 条件与范围 |
| --- | --- | --- |
| 规则分流 | 按进程、域名、IP 或端口选择直连、代理或拦截 | 需要管理员权限和 Wintun。按顺序匹配，新连接采用第一条命中的规则 |
| 系统代理 | 为遵循 Windows 系统代理设置的应用指定一个节点 | 通过 WinINet 生效，应用可以选择忽略系统设置 |
| 全局隧道 | 通过一个 SOCKS5 节点转发 TCP 和 UDP | 需要管理员权限和 Wintun。按启动时的默认路由接管 IPv4 和 IPv6，更具体的路由可能直连。此模式不应用分流规则 |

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

RelayN 运行时再次启动，会唤回原窗口并保留当前编辑内容。Windows 标题栏中，RelayN 右侧依次排列「文件」「配置文件」「日志」「视图」「帮助」。悬停或单击可展开菜单，拖动中间的空白区域可移动窗口。将鼠标停在工具按钮上可查看提示。右键单击主界面或系统托盘图标，可直接切换主题、开机自启动、最小化到托盘及关闭时收起到托盘。启用关闭到托盘后，可用托盘菜单的「退出 RelayN」完全退出。

On Windows, the two menus immediately to the left of the minimize button show the current theme and language. Hover over or click either menu to choose **System**, **Light** or **Dark**, or switch between **简体中文** and **English**. Changes take effect immediately and are saved locally. The theme defaults to the Windows setting and is also available under **Profile → Preferences → App theme**.

Windows 标题栏右上角、最小化按钮左侧依次显示当前主题和语言。悬停或点击即可展开菜单，选择 **跟随系统**、**浅色** 或 **深色**，或在 **简体中文** 和 **English** 之间切换。两项设置均立即生效并自动保存。主题默认跟随 Windows，也可在 **配置文件 → 首选项 → 应用主题** 中更改。

## 查看连接和按应用分流

1. 打开 `relay.exe`，在「连接」中查看应用、目标和状态。Windows 网络事件跟踪不可用时，程序会定期读取 IPv4 / IPv6 TCP 连接表和 UDP 本地端点表，可能漏掉短连接。UDP 绑定记录不代表活动连接，无法由此确定远端或流量。
2. 在「代理服务器」中添加并测试节点。在「代理规则」中指定进程、域名或 IP 和目标端口，选择直连、拦截或代理。将具体规则放在默认规则之前。
3. 以管理员身份运行后，点击工具栏的「启动分流」。重新发起连接，在连接表中查看命中的规则和出口。修改规则对新连接生效。若要取消下次启动时自动恢复分流，请点击「停止分流」。

在主工具栏点击「UDP 分流」可切换为「UDP 直连」。直连时 UDP 单播（包括使用 UDP 的 DNS 和 QUIC）跳过代理和阻止规则，仍经虚拟网卡转发和统计。再次点击恢复上次 UDP 策略。切换时已有 UDP 会话会结束，现有 TCP 连接不受影响。开关随 JSON 配置保存，新配置默认开启。此功能仅作用于规则分流，与连接列表的协议筛选相互独立。

规则分流与全局隧道均忽略虚拟网卡上的组播和广播副本，避免 LLMNR、mDNS 等局域网发现报文回流。规则分流还会排除自身 UDP 转发套接字的回流。UDP 53 会话空闲 10 秒后释放，其他 UDP 会话仍为 30 秒。

连接记录按套接字或 UDP 端点对显示。HTTP/2 等协议可以在一个连接上复用多个请求。UDP 代理规则需要支持 UDP ASSOCIATE 的 SOCKS5 节点。规则分流保留所有活动连接和最近 2,000 条已结束记录。正在建立和转发的会话合计上限为 8,192，达到上限后会阻止新会话。「输出」首次立即提示，随后每 10 秒汇总新增的阻止数量，停止分流时补报。客户端结束发送后，上游连续 60 秒未返回更多数据时回收该半关闭连接。普通 TCP 空闲时限仍为 300 秒。

当外部进程的连接被送往它自己监听的回环代理端口时，程序会阻止该次回送并标记「本地代理循环」。检查范围包括代理节点、顺序链首跳和故障转移候选节点。故障转移会优先排除循环节点并保留其他候选节点。检查依赖 Windows 提供的进程和监听信息，无法识别跨进程循环。

规则分流优先使用可见的 HTTP Host 或 TLS SNI。遇到相关域名规则时，最多等待 2 秒收集首段数据。没有可见名称时，程序会参考本次分流转发的 UDP 53 查询和应答，按 DNS 有效期缓存，最长 5 分钟。已发现多个名称共用的地址不参与推断。加密 DNS、未经过分流的查询和共享地址可能导致域名缺失或误判。推断结果不会改写目标地址。

「配置文件 → 域名未知时阻止网页直连」默认关闭。开启后，如果 TCP 80、TCP 443 或 UDP 443 没有可见域名，且当前进程和端口可能命中比直连更优先的域名代理或阻止规则，程序将阻止该直连。DNS 推断仍可选中代理。更优先的显式直连规则和「UDP 直连」继续生效。此选项需使用 JSON 保存。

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

- HTTP, HTTPS, SOCKS4, and SOCKS5 proxy entries with CONNECT health checks. SOCKS checks request a connection to `1.1.1.1:443`. HTTP and HTTPS checks use `example.com:443`. Saved passwords use Windows Credential Manager.
- Ordered process-name / host glob / port rules with direct, block and per-node proxy actions. New captured connections use the current rules immediately.
- WinINet system-proxy switching with a disk-backed recovery snapshot under `%APPDATA%\Relay\system-proxy-snapshot.json`.
- Profile persistence, import/export, bilingual labels, DNS preferences, current-user startup registration, and searchable local activity records.
- Proxifier PPX import/export for the supported subset described above. JSON remains the format for RelayN-only settings such as proxy chains.
- Desktop Global Tunnel forwards TCP and UDP through a single SOCKS5 node for each address family with a default route at startup. UDP requires SOCKS5 UDP ASSOCIATE.

## Windows routing boundary

Rule routing creates a dedicated Wintun interface for TCP/UDP with IPv4 and, when a default IPv6 route exists, IPv6. Outbound sockets select the original egress interface. Windows keeps more-specific routes, including on-link LAN and loopback. Use the Connections page to distinguish observed connections from actual rule decisions. Event tracking and rule routing keep bounded in-memory histories. Repeated UDP events for the same endpoints are grouped. In TCP sampling mode connections that start and finish between samples can be missed. The global single-node tunnel and WinINet modes keep their own routing behavior and run separately from rule routing.

## Global tunnel scope

The desktop **Tunnel** page uses a dedicated Wintun adapter. It adds split routes for IPv4 and IPv6 when the corresponding default route exists. Original default routes and physical adapter DNS settings stay in place. More specific routes can remain direct. Restart the tunnel after changing networks. Windows may still query other DNS interfaces. Use **Stop** for normal shutdown. Forced termination and DNS behavior require verification in an isolated Windows VM. See [`docs/TESTING-TRAFFIC.md`](docs/TESTING-TRAFFIC.md). The standalone `relay-tunnel.exe` diagnostic CLI uses the upstream setup path and has separate routing behavior.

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
