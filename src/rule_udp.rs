use crate::flow_router::{proxy_password, socks5_authenticate, SelectedRoute};
use crate::model::{ProxyEndpoint, ProxyProtocol};
use crate::transparent_net::Egress;
use anyhow::{bail, ensure, Context, Result};
use ipstack::IpStackUdpStream;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

/// Windows reports a local endpoint for UDP. Attribute it only if all sockets
/// that could have sent this datagram belong to the same process.
pub fn owner(source: SocketAddr) -> Option<(u32, String)> {
    let family = if source.is_ipv4() { AF_INET } else { AF_INET6 };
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
            table.resize((size as usize).div_ceil(4), 0);
            continue;
        }
        if status != 0 || size < 4 {
            return None;
        }
        let count = table[0] as usize;
        let mut pid = None;
        let mut consider = |ip: IpAddr, port: u32, candidate: u32| -> Option<()> {
            if u16::from_be(port as u16) == source.port()
                && (ip == source.ip() || ip.is_unspecified())
            {
                if candidate == 0 || pid.is_some_and(|other| other != candidate) {
                    return None;
                }
                pid = Some(candidate);
            }
            Some(())
        };
        if source.is_ipv4() {
            let off = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
            if count > (size as usize).checked_sub(off)? / size_of::<MIB_UDPROW_OWNER_PID>() {
                return None;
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
                consider(
                    Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).into(),
                    row.dwLocalPort,
                    row.dwOwningPid,
                )?;
            }
        } else {
            let off = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
            if count > (size as usize).checked_sub(off)? / size_of::<MIB_UDP6ROW_OWNER_PID>() {
                return None;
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
                consider(
                    Ipv6Addr::from(row.ucLocalAddr).into(),
                    row.dwLocalPort,
                    row.dwOwningPid,
                )?;
            }
        }
        let pid = pid?;
        return Some((pid, crate::observer::process_path(pid).unwrap_or_default()));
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
    let relay = if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
        let mut peer = control.peer_addr()?;
        peer.set_port(port);
        peer
    } else {
        lookup_host((host.as_str(), port))
            .await?
            .next()
            .context("No UDP relay address")?
    };
    Ok((egress.udp(relay).await?, control))
}

pub async fn forward(
    mut stream: IpStackUdpStream,
    target: SocketAddr,
    route: SelectedRoute,
    egress: &Egress,
    meter: &crate::traffic::Meter,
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
    let mut outbound = vec![0; 65535 + prefix.len()];
    outbound[..prefix.len()].copy_from_slice(&prefix);
    let mut inbound = vec![0; 65535];
    loop {
        tokio::select! {
            read = stream.read(&mut outbound[prefix.len()..]) => {
                let count = match read {
                    Ok(0) => return Ok(()),
                    Ok(n) => n,
                    Err(error) if error.kind()==std::io::ErrorKind::TimedOut => return Ok(()),
                    Err(error)=>return Err(error.into()),
                };
                socket.send(&outbound[..prefix.len()+count]).await?;
                meter.sent(count);
            }
            read = socket.recv(&mut inbound) => {
                let count = read?;
                // The connected socket validates the relay's IP and port. Check
                // the encapsulated peer too; fragment reassembly is unsupported.
                if let Some(data) = inbound[..count].strip_prefix(prefix.as_slice()) {
                    // ipstack truncates payloads larger than the configured TUN
                    // MTU. Reject them before exposing a damaged datagram.
                    let overhead = if target.is_ipv4() { 28 } else { 48 };
                    ensure!(data.len() <= crate::rule_engine::RULE_MTU as usize - overhead, "UDP reply exceeds tunnel MTU");
                    ensure!(stream.write(data).await? == data.len(), "UDP reply exceeds tunnel MTU");
                    meter.received(data.len());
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
                    Err(error) => return Err(error.into()),
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(120)) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn transfers_real_datagrams_through_direct_and_socks5_routes() -> Result<()> {
        let egress = Arc::new(Egress::snapshot()?);
        for via_proxy in [false, true] {
            let server = UdpSocket::bind("127.0.0.1:0").await?;
            let control = TcpListener::bind("127.0.0.1:0").await?;
            let target = if via_proxy {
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
                "127.0.0.1:9876".parse()?,
                target,
                b"one query".to_vec(),
                packets,
                1500,
                Duration::from_secs(15),
                None,
            );
            let network = egress.clone();
            let task = tokio::spawn(async move {
                forward(client, target, route, &network, &Default::default()).await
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
                let mut received = [0; 256];
                let (size, sender) = server.recv_from(&mut received).await?;
                let mut frame = if via_proxy {
                    header(target)
                } else {
                    Vec::new()
                };
                assert_eq!(
                    received[..size].strip_prefix(frame.as_slice()),
                    Some(b"one query".as_slice())
                );
                if via_proxy {
                    let mut unexpected = header("192.0.2.43:1234".parse()?);
                    unexpected.extend(b"wrong peer");
                    server.send_to(&unexpected, sender).await?;
                }
                frame.extend(b"one reply");
                server.send_to(&frame, sender).await?;
                let packet = responses.recv().await.context("No reply")?;
                assert_eq!(packet.src_addr(), target);
                assert!(packet.to_bytes()?.ends_with(b"one reply"));
                Ok::<_, anyhow::Error>(())
            };
            let result = tokio::time::timeout(Duration::from_secs(5), exercise).await;
            task.abort();
            let _ = task.await;
            result??;
        }
        Ok(())
    }
    #[test]
    fn family_specific_udp_ownership() {
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let socket = std::net::UdpSocket::bind(local).unwrap();
            let (pid, name) = owner(socket.local_addr().unwrap()).unwrap();
            assert_eq!(pid, std::process::id());
            assert!(!name.is_empty());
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
