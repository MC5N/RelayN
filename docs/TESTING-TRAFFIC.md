# Relay 全局隧道：Windows 手动验收

本文用于测试 `relay.exe` 中的 **全局隧道** 页面。该功能已把 `tun2proxy` 运行器接入界面，可从 Relay 启动和停止；它与 **系统代理**（WinINet）是两种不同模式。全局隧道会修改系统路由和 DNS 处理方式，只能在带快照的 Windows 10/11 隔离虚拟机中测试，并需要管理员权限。

## 1. 准备程序和恢复环境

在项目根目录执行构建：

```powershell
cargo build --release --bin relay --bin relay-service
```

用于测试的文件夹内应有 `relay.exe`、`relay-service.exe`，并将官方来源的 `wintun.dll` 放在 `relay.exe` 同一目录。请从 [wintun.net](https://www.wintun.net/) 获取，不要使用第三方镜像的 DLL。记录构建版本、工具链和 Wintun 来源/版本。

测试前先创建虚拟机快照，再记录当前网络配置：

```powershell
Get-NetIPConfiguration | Format-List *
Get-NetRoute -AddressFamily IPv4 | Sort-Object DestinationPrefix | Format-Table -AutoSize
Get-NetRoute -AddressFamily IPv6 | Sort-Object DestinationPrefix | Format-Table -AutoSize
Get-DnsClientServerAddress | Format-Table -AutoSize
```

**以管理员身份运行 `relay.exe`。** 启动隧道前，界面会再次说明路由变更并要求确认。如果启动失败，请保留界面显示的完整错误，不要自行猜测路由删除命令；若网络状态不确定，请恢复虚拟机快照。

## 2. 配置测试节点

1. 打开 **代理**，添加一个可连接的 **SOCKS5** 节点，启用并点击“测试”。
2. 测 UDP 时，SOCKS5 服务端必须支持 `UDP ASSOCIATE`。全局隧道目前不接受 HTTP 代理或 SOCKS4 节点。
3. 如果 **系统代理** 模式已启动，先将其停止。
4. 打开 **隧道 → 启动全局隧道**，阅读并确认路由变更提示。隧道会使用当前已启用的节点和当前 DNS 模式。

启动后复查路由表。对启动时有默认路由的每个地址族，专用 Wintun 网卡应增加两条临时路由。IPv4 为 `0.0.0.0/1` 和 `128.0.0.0/1`，IPv6 为 `::/1` 和 `8000::/1`。原有默认路由和物理网卡的 DNS 应保持不变。局域网及更具体的路由仍可能直连。全局隧道不执行规则页的进程、域名和端口规则。

## 3. 验收项目

隧道状态显示运行后，在另一个 PowerShell 窗口执行以下检查。保存命令的完整输出和退出码。仅看到“隧道已启动”不代表流量已经正确转发。

### A. 透明 TCP

```powershell
curl.exe -4 --noproxy "*" --connect-timeout 10 -I https://example.com/
curl.exe -6 --noproxy "*" --connect-timeout 10 -I https://example.com/
```

分别测试有默认路由的地址族。通过条件为 HTTPS 请求成功，并能在测试代理端确认相应目标连接。远程解析模式使用虚拟 IPv4 地址池，验证 IPv6 时请使用系统或自定义 DNS 并确认目标有 AAAA 记录。也可使用受控的 IPv6 地址验证转发。切换网络后请重启隧道。

### B. UDP 转发

在一台受控、可访问的服务器上运行 `iperf3 -s`，然后在测试机运行：

```powershell
iperf3.exe -c <IPERF3_SERVER_IP> -u -b 1M -t 10
```

通过标准：服务端报告收到 UDP 数据报，客户端显示非零传输量。如果 TCP 成功而 UDP 失败，先确认所选 SOCKS5 服务端支持 UDP ASSOCIATE。保存客户端和服务端两边的输出。

### C. DNS 解析和泄漏检查

使用 **远程解析** 模式时执行：

```powershell
Clear-DnsClientCache
nslookup.exe example.com
```

通过标准：返回有效解析结果。再使用 Wireshark 在物理网卡抓包，并发起新的 DNS 查询；确认测试域名查询没有直接发往隧道启动前使用的本地 DNS。`nslookup` 成功本身不能证明没有 DNS 泄漏。代理节点地址可能在隧道建立前由本机解析；检查时要区分这类启动前解析和测试域名查询。

使用 **系统 DNS** 模式时，按设计会直接使用系统解析器，不应将其视为防泄漏模式。**自定义 DNS** 可在首选项中编辑多个 IPv4 或 IPv6 解析器。全局隧道会通过 TCP 查询，并在当前解析器失败时依次尝试后备解析器。

### D. 正常停止和网络恢复

在 Relay 中点击 **停止全局隧道**，等待状态变成“已停止”，然后执行：

```powershell
curl.exe --noproxy "*" --connect-timeout 10 -I https://example.com/
nslookup.exe example.com
Get-NetRoute -AddressFamily IPv4 | Sort-Object DestinationPrefix | Format-Table -AutoSize
Get-NetRoute -AddressFamily IPv6 | Sort-Object DestinationPrefix | Format-Table -AutoSize
Get-DnsClientServerAddress | Format-Table -AutoSize
```

停止后应能正常访问网络并解析域名。核对临时网卡、分段路由、虚拟地址池及专用 DNS 路由已移除，原默认路由和物理网卡 DNS 与测试前一致。

### E. 异常退出

仅在有快照的隔离虚拟机中，分别在启动中、运行中和停止中强制结束桌面进程。重复 D 中的检查，记录 Wintun 网卡及其路由是否消失。若有残留或网络异常，请记录差异并恢复快照。不能根据正常停止的结果推断强制退出也能恢复。

## 4. 测试记录模板

```text
Windows 版本/Build：
Relay 源码版本或构建标识：
relay.exe SHA-256：
relay-service.exe SHA-256：
Wintun DLL 版本/来源：
代理协议（不要记录账号或密码）：
DNS 模式：
界面隧道状态/错误：
TCP 结果 + curl 退出码：
UDP 结果 + iperf 客户端/服务端输出：
DNS 结果 + 物理网卡抓包结果：
停止和网络恢复结果：
隧道日志（如包含节点信息请先脱敏）：
```

## 5. 当前已知范围

- 全局隧道仅支持 SOCKS5 节点，需要 Windows 管理员权限，并依赖单独提供的 Wintun DLL。
- 按启动时存在的默认路由接管 IPv4 和 IPv6 的 TCP/UDP。UDP 转发要求上游 SOCKS5 服务支持 UDP ASSOCIATE。
- 当前全局隧道不处理 Relay 的进程、域名和端口规则，也没有独立的实时流量遥测。
- 全局隧道和 WinINet 系统代理不能同时运行，界面会阻止这种组合。
- 正常停止请使用 Relay 的“停止全局隧道”按钮。验收期间若程序被强制结束，使用虚拟机快照恢复网络。
