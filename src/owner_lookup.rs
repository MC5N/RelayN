//! Coalesce concurrent owner lookups without reusing socket ownership across batches.
use super::{platform, tcp_owner, SocketOwner};
use crate::{
    flow_router::SelectedRoute,
    model::{ChainKind, ProxyEndpoint},
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, Mutex};

type Owner = (u32, String, SocketAddr, SocketAddr);
struct Request {
    src: SocketAddr,
    dst: SocketAddr,
    reply: oneshot::Sender<Option<Owner>>,
}

pub(crate) struct Lookup {
    queues: [mpsc::Sender<Request>; 4],
    listeners: Mutex<Option<(Instant, Vec<SocketOwner>)>>,
}

impl Lookup {
    pub fn new() -> Self {
        let queues = std::array::from_fn(|index| {
            let (tx, mut rx) = mpsc::channel(512);
            tokio::spawn(async move {
                while let Some(first) = rx.recv().await {
                    tokio::task::yield_now().await;
                    let mut batch = vec![first];
                    while batch.len() < 256 {
                        let Ok(request) = rx.try_recv() else { break };
                        batch.push(request);
                    }
                    if let Err(e) = tokio::task::spawn_blocking(move || {
                        resolve(batch, index >= 2, index % 2 == 1)
                    })
                    .await
                    {
                        tracing::warn!(%e, "socket owner lookup failed");
                    }
                }
            });
            tx
        });
        Self {
            queues,
            listeners: Mutex::default(),
        }
    }

    pub async fn owner(&self, src: SocketAddr, dst: SocketAddr, udp: bool) -> Option<Owner> {
        let queue = &self.queues[2 * usize::from(udp) + usize::from(src.is_ipv6())];
        for attempt in 0..2 {
            // The first packet may precede publication of the Windows socket table row.
            if attempt != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let (reply, result) = oneshot::channel();
            queue.send(Request { src, dst, reply }).await.ok()?;
            if let Some(owner) = result.await.ok()? {
                return Some(owner);
            }
        }
        None
    }

    pub async fn prevent_loop(&self, pid: Option<u32>, route: &mut SelectedRoute) -> bool {
        let Some(pid) = pid.filter(|&p| p != 0 && p != std::process::id()) else {
            return false;
        };
        let candidates = match route {
            SelectedRoute::Proxy(node) => std::slice::from_ref(node),
            SelectedRoute::Chain(_, ChainKind::Sequential, nodes) => &nodes[..nodes.len().min(1)],
            SelectedRoute::Chain(_, _, nodes) => nodes.as_slice(),
            _ => return false,
        };
        if !candidates.iter().any(local_proxy) {
            return false;
        }
        let mut cache = self.listeners.lock().await;
        if cache
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= Duration::from_millis(500))
        {
            let listeners = tokio::task::spawn_blocking(|| {
                [false, true]
                    .into_iter()
                    .flat_map(|v6| platform::tcp_table(v6, true).unwrap_or_default())
                    .map(|(o, _)| o)
                    .filter(|o| o.local.ip().is_loopback() || o.local.ip().is_unspecified())
                    .collect()
            })
            .await
            .unwrap_or_default();
            *cache = Some((Instant::now(), listeners));
        }
        protect(route, pid, &cache.as_ref().unwrap().1)
    }
}

fn resolve(batch: Vec<Request>, udp: bool, v6: bool) {
    let mut names = HashMap::new();
    let rows = if udp {
        crate::rule_udp::bindings(v6)
            .unwrap_or_default()
            .into_iter()
            .map(|(local, pid)| {
                (
                    SocketOwner {
                        local,
                        remote: None,
                        pid,
                    },
                    "BOUND",
                )
            })
            .collect()
    } else {
        platform::family_connections(v6).unwrap_or_default()
    };
    // Index only requested ports for large bursts. Preserve every candidate,
    // including ambiguous wildcard bindings and IPv6 scope IDs.
    let mut ports = HashMap::<u16, Vec<_>>::new();
    if batch.len() > 8 {
        for req in &batch {
            ports.entry(req.src.port()).or_default();
        }
        for row in &rows {
            if let Some(bucket) = ports.get_mut(&row.0.local.port()) {
                bucket.push(*row);
            }
        }
    }
    for Request { src, dst, reply } in batch {
        if reply.is_closed() {
            continue;
        }
        let candidates = ports.get(&src.port()).unwrap_or(&rows).iter().copied();
        let owner = if udp {
            crate::rule_udp::unique_pid(src, candidates.map(|(o, _)| (o.local, o.pid)))
                .map(|pid| (pid, src, dst))
        } else {
            tcp_owner(src, dst, candidates).map(|o| (o.pid, o.local, o.remote.unwrap()))
        };
        let _ = reply.send(owner.map(|(pid, local, remote)| {
            let path = names
                .entry(pid)
                .or_insert_with(|| platform::process_path(pid).unwrap_or_default());
            (pid, path.clone(), local, remote)
        }));
    }
}

fn local_proxy(p: &ProxyEndpoint) -> bool {
    p.host.eq_ignore_ascii_case("localhost")
        || p.host.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
}

fn protect(route: &mut SelectedRoute, pid: u32, listeners: &[SocketOwner]) -> bool {
    let recursive = |node: &ProxyEndpoint| {
        if !local_proxy(node) {
            return false;
        }
        let ip = node.host.parse::<IpAddr>().ok();
        listeners.iter().any(|o| {
            o.pid == pid
                && o.local.port() == node.port
                && match ip {
                    Some(ip) => {
                        ip == o.local.ip()
                            || (ip.is_ipv4() == o.local.is_ipv4() && o.local.ip().is_unspecified())
                    }
                    None => {
                        o.local.ip().is_unspecified()
                            || o.local.ip() == std::net::Ipv4Addr::LOCALHOST
                            || o.local.ip() == std::net::Ipv6Addr::LOCALHOST
                    }
                }
        })
    };
    let block = match route {
        SelectedRoute::Proxy(node) => recursive(node),
        // Only the first hop is dialed locally for sequential chains.
        SelectedRoute::Chain(_, ChainKind::Sequential, nodes) => {
            nodes.first().is_some_and(recursive)
        }
        SelectedRoute::Chain(_, _, nodes) => {
            nodes.retain(|node| !recursive(node));
            nodes.is_empty()
        }
        _ => false,
    };
    if block {
        *route = SelectedRoute::Block;
    }
    block
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Health, ProxyProtocol};
    use std::net::{TcpListener, TcpStream, UdpSocket};

    fn node(host: &str, port: u16) -> ProxyEndpoint {
        ProxyEndpoint {
            id: "test".into(),
            name: "test".into(),
            host: host.into(),
            port,
            protocol: ProxyProtocol::Socks5,
            enabled: true,
            username: None,
            password_ref: None,
            health: Health::Unknown,
            latency_ms: None,
        }
    }

    #[tokio::test]
    async fn batched_owners_and_listeners_use_windows_endpoints() -> anyhow::Result<()> {
        let lookup = Lookup::new();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(bind)?;
            let dst = listener.local_addr()?;
            let client = TcpStream::connect(dst)?;
            let (_server, _) = listener.accept()?;
            let src = client.local_addr()?;
            let pid = std::process::id();
            assert_eq!(lookup.owner(src, dst, false).await.unwrap().0, pid);
            let sockets = (0..32)
                .map(|_| UdpSocket::bind(bind))
                .collect::<std::io::Result<Vec<_>>>()?;
            let mut replies = Vec::new();
            let batch = sockets
                .iter()
                .map(|s| {
                    let (reply, rx) = oneshot::channel();
                    let src = s.local_addr().unwrap();
                    replies.push((src, rx));
                    Request { src, dst, reply }
                })
                .collect();
            resolve(batch, true, dst.is_ipv6());
            for (src, result) in replies {
                let (owner, path, local, remote) = result.await?.unwrap();
                assert_eq!((owner, local, remote), (pid, src, dst));
                assert!(!path.is_empty());
            }
            let listeners = platform::tcp_table(dst.is_ipv6(), true)?
                .into_iter()
                .map(|(o, _)| o)
                .collect::<Vec<_>>();
            let mut route = SelectedRoute::Proxy(node(&dst.ip().to_string(), dst.port()));
            assert!(!protect(&mut route, pid + 1, &listeners));
            assert!(protect(&mut route, pid, &listeners));
            assert_eq!(route, SelectedRoute::Block);
        }
        Ok(())
    }

    #[test]
    fn loop_guard_respects_address_family_and_chain_order() {
        let listeners = [SocketOwner {
            pid: 99,
            local: "0.0.0.0:7892".parse().unwrap(),
            remote: None,
        }];
        for p in [
            node("::1", 7892),
            node("127.0.0.1", 7893),
            node("192.0.2.1", 7892),
        ] {
            assert!(!protect(&mut SelectedRoute::Proxy(p), 99, &listeners));
        }
        let local = node("localhost", 7892);
        let remote = node("192.0.2.1", 7892);
        let chain = |kind, nodes| SelectedRoute::Chain("chain".into(), kind, nodes);
        assert!(protect(
            &mut chain(ChainKind::Sequential, vec![local.clone(), remote.clone()]),
            99,
            &listeners
        ));
        assert!(!protect(
            &mut chain(ChainKind::Sequential, vec![remote.clone(), local.clone()]),
            99,
            &listeners
        ));
        let mut failover = chain(ChainKind::Failover, vec![local, remote.clone()]);
        assert!(!protect(&mut failover, 99, &listeners));
        assert_eq!(failover, chain(ChainKind::Failover, vec![remote]));
    }
}
