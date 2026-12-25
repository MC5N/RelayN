use crate::flow_router::{proxy_password, socks5_authenticate, SelectedRoute};
use crate::model::{ProxyEndpoint, ProxyProtocol};
use crate::rule_engine::Transfer;
use crate::transparent_net::Egress;
use anyhow::{bail, ensure, Context as _, Result};
use ipstack::IpStackUdpStream;
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_SUPPORTED},
    NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

// Match only live forwarding sockets, not other requests made by this process.
// A captured IP packet carries no IPv6 scope or flow ID.
type Endpoints = (SocketAddr, SocketAddr);

#[derive(Default)]
pub(crate) struct Senders(Mutex<HashSet<Endpoints>>);

struct Registration<'a> {
    senders: &'a Senders,
    pair: Endpoints,
}

impl Senders {
    fn register(&self, socket: &UdpSocket) -> Result<Registration<'_>> {
        let raw = |a: SocketAddr| SocketAddr::new(a.ip(), a.port());
        let pair = (raw(socket.local_addr()?), raw(socket.peer_addr()?));
        ensure!(
            self.0.lock().unwrap().insert(pair),
            "Duplicate UDP forwarding socket"
        );
        Ok(Registration {
            senders: self,
            pair,
        })
    }

    pub(crate) fn contains(&self, src: SocketAddr, dst: SocketAddr) -> bool {
        self.0.lock().unwrap().contains(&(src, dst))
    }
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.senders.0.lock().unwrap().remove(&self.pair);
    }
}

/// Windows reports a local endpoint for UDP. Attribute it only if all sockets
/// that could have sent this datagram belong to the same process.
pub(crate) fn unique_pid(
    source: SocketAddr,
    bindings: impl IntoIterator<Item = (SocketAddr, u32)>,
) -> Option<u32> {
    let mut pid = None;
    for (local, candidate) in bindings {
        if local.port() == source.port()
            && (local.ip() == source.ip() || local.ip().is_unspecified())
        {
            if candidate == 0 || pid.is_some_and(|other| other != candidate) {
                return None;
            }
            pid = Some(candidate);
        }
    }
    pid
}

pub(crate) fn bindings(ipv6: bool) -> std::io::Result<Vec<(SocketAddr, u32)>> {
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    let invalid =
        || std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid Windows UDP table");
    let mut table = vec![0u32; 256];
    loop {
        let mut size = (table.len() * 4) as u32;
        let status = unsafe {
            GetExtendedUdpTable(
                table.as_mut_ptr().cast(),
                &mut size,
                0,
                family.into(),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER {
            table.resize((size as usize).div_ceil(4) + 256, 0);
            continue;
        }
        if status == ERROR_NOT_SUPPORTED && ipv6 {
            return Ok(Vec::new());
        }
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        if size < 4 || size as usize > table.len() * 4 {
            return Err(invalid());
        }
        let count = table[0] as usize;
        let mut result = Vec::with_capacity(count);
        let mut add = |ip: IpAddr, port: u32, pid: u32, scope: u32| {
            let local = crate::observer::owner_endpoint(ip, port, scope);
            result.push((local, pid));
        };
        if !ipv6 {
            let off = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
            if count
                > (size as usize).checked_sub(off).ok_or_else(invalid)?
                    / size_of::<MIB_UDPROW_OWNER_PID>()
            {
                return Err(invalid());
            }
            let rows = unsafe {
                std::slice::from_raw_parts(
                    table
                        .as_ptr()
                        .cast::<u8>()
                        .add(off)
                        .cast::<MIB_UDPROW_OWNER_PID>(),
                    count,
                )
            };
            for row in rows {
                add(
                    Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).into(),
                    row.dwLocalPort,
                    row.dwOwningPid,
                    0,
                );
            }
        } else {
            let off = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
            if count
                > (size as usize).checked_sub(off).ok_or_else(invalid)?
                    / size_of::<MIB_UDP6ROW_OWNER_PID>()
            {
                return Err(invalid());
            }
            let rows = unsafe {
                std::slice::from_raw_parts(
                    table
                        .as_ptr()
                        .cast::<u8>()
                        .add(off)
                        .cast::<MIB_UDP6ROW_OWNER_PID>(),
                    count,
                )
            };
            for row in rows {
                add(
                    Ipv6Addr::from(row.ucLocalAddr).into(),
                    row.dwLocalPort,
                    row.dwOwningPid,
                    row.dwLocalScopeId,
                );
            }
        }
        return Ok(result);
    }
}

fn header(target: SocketAddr) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0];
    match target.ip() {
        IpAddr::V4(ip) => {
            bytes.push(1);
            bytes.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes.push(4);
            bytes.extend(ip.octets());
        }
    }
    bytes.extend(target.port().to_be_bytes());
    bytes
}

async fn association(egress: &Egress, endpoint: &ProxyEndpoint) -> Result<(UdpSocket, TcpStream)> {
    ensure!(
        endpoint.protocol == ProxyProtocol::Socks5,
        "UDP requires a SOCKS5 node with UDP ASSOCIATE"
    );
    let mut last = None;
    let mut control = None;
    for addr in lookup_host((endpoint.host.as_str(), endpoint.port)).await? {
        match egress.tcp(addr).await {
            Ok(io) => {
                control = Some(io);
                break;
            }
            Err(error) => last = Some(error),
        }
    }
    let mut control = control
        .ok_or_else(|| last.unwrap_or_else(|| anyhow::anyhow!("No SOCKS5 server address")))?;
    let password = proxy_password(endpoint)?;
    socks5_authenticate(
        &mut control,
        endpoint.username.as_deref().unwrap_or(""),
        password.as_deref(),
    )
    .await?;
    // RFC 1928 permits all zeros when the client does not know its UDP endpoint.
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut reply = [0; 4];
    control.read_exact(&mut reply).await?;
    ensure!(
        reply[..3] == [5, 0, 0],
        "SOCKS5 UDP ASSOCIATE rejected (code {})",
        reply[1]
    );
    let host = match reply[3] {
        1 => {
            let mut b = [0; 4];
            control.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            control.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        3 => {
            let mut b = vec![0; control.read_u8().await? as usize];
            control.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        _ => bail!("Invalid SOCKS5 UDP relay address"),
    };
    let port = control.read_u16().await?;
    ensure!(port != 0, "SOCKS5 UDP relay returned port zero");
    let relays = if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
        let mut peer = control.peer_addr()?;
        peer.set_port(port);
        vec![peer]
    } else {
        lookup_host((host.as_str(), port))
            .await?
            .collect::<Vec<_>>()
    };
    let socket = try_udp_relay_candidates(relays, |relay| egress.udp(relay)).await?;
    Ok((socket, control))
}

async fn try_udp_relay_candidates<F, Fut>(
    candidates: impl IntoIterator<Item = SocketAddr>,
    mut attempt: F,
) -> Result<UdpSocket>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<UdpSocket>>,
{
    let mut last_error = None;
    for candidate in candidates {
        match attempt(candidate).await {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("No UDP relay addresses")))
}

pub async fn forward(
    mut stream: IpStackUdpStream,
    target: SocketAddr,
    route: SelectedRoute,
    egress: &Egress,
    meter: &crate::traffic::Meter,
    dns: &crate::flow_dns::DnsHints,
) -> Result<()> {
    let (socket, mut control, prefix) = match route {
        SelectedRoute::Direct => (egress.udp(target).await?, None, Vec::new()),
        SelectedRoute::Chain(_, _, _) => bail!("Sequential and failover chains require TCP"),
        SelectedRoute::Block => bail!("UDP flow blocked"),
        SelectedRoute::Proxy(endpoint) => {
            let (socket, control) =
                tokio::time::timeout(Duration::from_secs(15), association(egress, &endpoint))
                    .await??;
            (socket, Some(control), header(target))
        }
    };
    let _sender = egress.udp_senders.register(&socket)?;
    // ipstack may truncate a datagram to the supplied buffer. Read one extra
    // byte to detect oversize payloads, never forward a truncated datagram.
    let max_payload =
        crate::rule_engine::RULE_MTU as usize - if target.is_ipv4() { 28 } else { 48 };
    let frame_size = max_payload + prefix.len() + 1;
    let mut outbound = vec![0; frame_size];
    outbound[..prefix.len()].copy_from_slice(&prefix);
    let mut inbound = vec![0; frame_size];
    let mut questions = (target.port() == 53).then(crate::flow_dns::Questions::default);
    // Invalid relay datagrams must not keep a dead association alive.
    let idle = idle_timeout(target.port());
    let deadline = tokio::time::sleep(idle);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            read = stream.read(&mut outbound[prefix.len()..]) => {
                let count = match read {
                    // `IpStackUdpStream` models UDP datagrams through `AsyncRead`.
                    // A zero-byte read is a valid empty datagram, not stream EOF.
                    Ok(n) => n,
                    Err(error) if error.kind()==std::io::ErrorKind::TimedOut => return Ok(()),
                    Err(error)=>return Err(error.into()),
                };
                ensure!(count <= max_payload, "UDP request exceeds tunnel MTU");
                socket.send(&outbound[..prefix.len()+count]).await.context(Transfer("UDP"))?;
                if let Some(q) = &mut questions {
                    q.sent(&outbound[prefix.len()..prefix.len()+count]);
                }
                meter.sent(count);
                deadline.as_mut().reset(tokio::time::Instant::now()+idle);
            }
            read = socket.recv(&mut inbound) => {
                let count = read.context(Transfer("UDP"))?;
                // The connected socket validates the relay's IP and port. Check
                // the encapsulated peer too; fragment reassembly is unsupported.
                if let Some(data) = inbound[..count].strip_prefix(prefix.as_slice()) {
                    // ipstack truncates payloads larger than the configured TUN
                    // MTU. Reject them before exposing a damaged datagram.
                    ensure!(data.len() <= max_payload, "UDP reply exceeds tunnel MTU");
                    if let Some(q) = &mut questions {
                        q.received(data, dns, std::time::Instant::now());
                    }
                    ensure!(stream.write(data).await.context(Transfer("UDP"))? == data.len(), "UDP reply exceeds tunnel MTU");
                    meter.received(data.len());
                    deadline.as_mut().reset(tokio::time::Instant::now()+idle);
                }
            }
            closed = async {
                match control.as_mut() {
                    Some(io) => io.read_u8().await.map(|_| ()),
                    None => std::future::pending().await,
                }
            } => {
                match closed {
                    Ok(()) => bail!("Unexpected data on SOCKS5 UDP control channel"),
                    Err(error) if error.kind()==std::io::ErrorKind::UnexpectedEof => return Ok(()),
                    Err(error) => return Err(error).context(Transfer("UDP")),
                }
            }
            _ = &mut deadline => return Ok(()),
        }
    }
}

fn idle_timeout(port: u16) -> Duration {
    // Short-lived DNS requests otherwise hold a socket per source port for 30s.
    Duration::from_secs(if port == 53 { 10 } else { 30 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[test]
    fn shorter_idle_only_for_dns() {
        assert_eq!(idle_timeout(53), Duration::from_secs(10));
        for port in [443, 5355, 1234] {
            assert_eq!(idle_timeout(port), Duration::from_secs(30));
        }
    }

    #[tokio::test]
    async fn udp_loop_guard_is_scoped_to_live_forwarding_endpoints() -> Result<()> {
        let senders = Senders::default();
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let dst = peer.local_addr()?;
        socket.connect(dst).await?;
        let src = socket.local_addr()?;
        let guard = senders.register(&socket)?;
        assert!(senders.contains(src, dst));
        assert!(!senders.contains(dst, src));
        assert!(!senders.contains(src, "127.0.0.2:53".parse()?));
        drop(guard);
        assert!(!senders.contains(src, dst));
        Ok(())
    }

    #[tokio::test]
    async fn udp_relay_address_selection_retries_after_socket_setup_failure() -> Result<()> {
        let first: SocketAddr = "192.0.2.1:1080".parse()?;
        let second: SocketAddr = "127.0.0.1:1080".parse()?;
        let attempted = Arc::new(Mutex::new(Vec::new()));
        let observed = attempted.clone();
        let socket = try_udp_relay_candidates([first, second], move |candidate| {
            let observed = observed.clone();
            async move {
                observed.lock().unwrap().push(candidate);
                if candidate == first {
                    anyhow::bail!("no route to first relay address");
                }
                Ok(UdpSocket::bind("127.0.0.1:0").await?)
            }
        })
        .await?;

        assert!(socket.local_addr()?.is_ipv4());
        assert_eq!(*attempted.lock().unwrap(), [first, second]);
        Ok(())
    }
    #[tokio::test]
    async fn transfers_real_datagrams_through_direct_and_socks5_routes() -> Result<()> {
        let egress = Arc::new(Egress::snapshot()?);
        for (via_proxy, dns_query, ipv6) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            let server = UdpSocket::bind("127.0.0.1:0").await?;
            let control = TcpListener::bind("127.0.0.1:0").await?;
            let destination = "2001:db8::7".parse()?;
            let (query, reply) = if dns_query {
                crate::flow_dns::tests::exchange("media.example.test.", destination)
            } else {
                let max = if ipv6 { 1452 } else { 1472 };
                (vec![0xab; max], vec![0xcd; max])
            };
            let target = if dns_query {
                "192.0.2.42:53".parse()?
            } else if ipv6 {
                "[2001:db8::1]:1234".parse()?
            } else if via_proxy {
                "192.0.2.42:1234".parse()?
            } else {
                server.local_addr()?
            };
            let route = if via_proxy {
                SelectedRoute::Proxy(ProxyEndpoint {
                    id: "test".into(),
                    name: "test".into(),
                    host: "127.0.0.1".into(),
                    port: control.local_addr()?.port(),
                    protocol: ProxyProtocol::Socks5,
                    enabled: true,
                    username: None,
                    password_ref: None,
                    health: crate::model::Health::Unknown,
                    latency_ms: None,
                })
            } else {
                SelectedRoute::Direct
            };
            let (packets, mut responses) = tokio::sync::mpsc::unbounded_channel();
            let client = IpStackUdpStream::new(
                if ipv6 { "[::1]:9876" } else { "127.0.0.1:9876" }.parse()?,
                target,
                query.clone(),
                packets,
                1500,
                Duration::from_secs(15),
                None,
            );
            let network = egress.clone();
            let hints = Arc::new(crate::flow_dns::DnsHints::default());
            let cache = hints.clone();
            let task = tokio::spawn(async move {
                forward(client, target, route, &network, &Default::default(), &cache).await
            });
            let exercise = async {
                let _control = if via_proxy {
                    let (mut peer, _) = control.accept().await?;
                    let mut greeting = [0; 3];
                    peer.read_exact(&mut greeting).await?;
                    assert_eq!(greeting, [5, 1, 0]);
                    peer.write_all(&[5, 0]).await?;
                    let mut request = [0; 10];
                    peer.read_exact(&mut request).await?;
                    assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                    let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0];
                    reply.extend(server.local_addr()?.port().to_be_bytes());
                    peer.write_all(&reply).await?;
                    Some(peer)
                } else {
                    None
                };
                let mut received = [0; 1500];
                let (size, sender) = server.recv_from(&mut received).await?;
                assert!(egress.udp_senders.contains(sender, server.local_addr()?));
                let mut frame = if via_proxy {
                    header(target)
                } else {
                    Vec::new()
                };
                assert_eq!(
                    received[..size].strip_prefix(frame.as_slice()),
                    Some(query.as_slice())
                );
                if via_proxy {
                    let mut unexpected = header("192.0.2.43:1234".parse()?);
                    unexpected.extend(b"wrong peer");
                    server.send_to(&unexpected, sender).await?;
                }
                frame.extend(&reply);
                server.send_to(&frame, sender).await?;
                let packet = responses.recv().await.context("No reply")?;
                assert_eq!(packet.src_addr(), target);
                assert!(packet.to_bytes()?.ends_with(&reply));
                let name = hints.lookup(destination, std::time::Instant::now());
                assert_eq!(name.as_deref(), dns_query.then_some("media.example.test"));
                Ok::<_, anyhow::Error>(())
            };
            let result = tokio::time::timeout(Duration::from_secs(5), exercise).await;
            task.abort();
            let _ = task.await;
            result??;
            assert!(egress.udp_senders.0.lock().unwrap().is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn oversized_udp_is_rejected_before_sending_a_partial_datagram() -> Result<()> {
        let egress = Egress::snapshot()?;
        let server = UdpSocket::bind("127.0.0.1:0").await?;
        let dst = server.local_addr()?;
        let (packets, _rx) = tokio::sync::mpsc::unbounded_channel();
        let stream = IpStackUdpStream::new(
            "127.0.0.1:9876".parse()?,
            dst,
            vec![0; 2000],
            packets,
            1500,
            Duration::from_secs(1),
            None,
        );
        let error = forward(
            stream,
            dst,
            SelectedRoute::Direct,
            &egress,
            &Default::default(),
            &Default::default(),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("MTU"));
        assert!(server.try_recv(&mut [0; 1500]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn forwards_zero_length_direct_udp_datagrams() -> Result<()> {
        let egress = Arc::new(Egress::snapshot()?);
        let server = UdpSocket::bind("127.0.0.1:0").await?;
        let target = server.local_addr()?;
        let (packets, _responses) = tokio::sync::mpsc::unbounded_channel();
        let client = IpStackUdpStream::new(
            "127.0.0.1:9876".parse()?,
            target,
            Vec::new(),
            packets,
            1500,
            Duration::from_secs(15),
            None,
        );
        let task = tokio::spawn(async move {
            forward(
                client,
                target,
                SelectedRoute::Direct,
                &egress,
                &Default::default(),
                &Default::default(),
            )
            .await
        });
        let mut received = [0; 16];
        let (size, _) =
            tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut received))
                .await
                .context("zero-length UDP datagram was not forwarded")??;
        task.abort();
        let _ = task.await;

        assert_eq!(size, 0);
        Ok(())
    }

    #[test]
    fn family_specific_udp_ownership() {
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let socket = std::net::UdpSocket::bind(local).unwrap();
            let addr = socket.local_addr().unwrap();
            let pid = unique_pid(addr, bindings(addr.is_ipv6()).unwrap()).unwrap();
            assert_eq!(pid, std::process::id());
            assert_eq!(unique_pid(addr, [(addr, pid), (addr, pid + 1)]), None);
        }
    }

    #[test]
    fn encapsulated_reply_must_match_target_and_be_unfragmented() {
        for target in ["192.0.2.1:3300", "[2001:db8::2]:9000"] {
            let expected = header(target.parse().unwrap());
            let mut frame = expected.clone();
            frame.extend(b"payload");
            assert_eq!(
                frame.strip_prefix(expected.as_slice()),
                Some(b"payload".as_slice())
            );
            frame[2] = 1;
            assert!(frame.strip_prefix(expected.as_slice()).is_none());
            frame[2] = 0;
            frame[expected.len() - 1] ^= 1;
            assert!(frame.strip_prefix(expected.as_slice()).is_none());
        }
    }
}
