use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, SystemTime},
};

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const CLOSED_LIMIT: usize = 2000;

#[cfg(windows)]
#[path = "owner_lookup.rs"]
pub(crate) mod lookup;

#[derive(Clone, Debug)]
pub struct ObservedConnection {
    pub pid: u32,
    pub process: String,
    pub executable: Option<std::sync::Arc<str>>,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub state: &'static str,
    pub ended: bool,
    pub first_seen: SystemTime,
    pub closed_at: Option<SystemTime>,
}

#[derive(Default)]
pub struct ConnectionSnapshot {
    pub rows: Vec<ObservedConnection>,
    pub error: Option<String>,
}

pub struct ConnectionObserver {
    latest: Arc<Mutex<Arc<ConnectionSnapshot>>>,
    poll_udp: Arc<AtomicBool>,
    // Dropping the sender wakes the worker and ends polling.
    _stop: mpsc::Sender<()>,
}

impl ConnectionObserver {
    #[cfg(all(test, feature = "ui-tests", windows))]
    pub fn idle(snapshot: ConnectionSnapshot) -> Self {
        Self {
            latest: Arc::new(Mutex::new(Arc::new(snapshot))),
            poll_udp: Default::default(),
            _stop: mpsc::channel().0,
        }
    }

    pub fn start() -> Self {
        let latest = Arc::new(Mutex::new(Arc::new(ConnectionSnapshot::default())));
        let output = latest.clone();
        let poll_udp = Arc::new(AtomicBool::new(false));
        let udp = poll_udp.clone();
        let (stop, signal) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("relay-connection-monitor".into())
            .spawn(move || {
                let mut history = History::default();
                loop {
                    let snapshot = match platform::connections(udp.load(Ordering::Relaxed)) {
                        Ok(mut rows) => {
                            // The UI never displays RelayN's own forwarding sockets.
                            let me = std::process::id();
                            rows.retain(|(owner, _)| owner.pid != me);
                            history.update(rows, SystemTime::now());
                            history.snapshot(None)
                        }
                        Err(error) => history.snapshot(Some(error.to_string())),
                    };
                    *output.lock().unwrap() = Arc::new(snapshot);
                    if signal.recv_timeout(POLL_INTERVAL) != Err(mpsc::RecvTimeoutError::Timeout) {
                        break;
                    }
                }
            });
        if let Err(error) = worker {
            *latest.lock().unwrap() = Arc::new(ConnectionSnapshot {
                rows: vec![],
                error: Some(error.to_string()),
            });
        }
        Self {
            latest,
            poll_udp,
            _stop: stop,
        }
    }

    pub fn set_udp_polling(&self, enabled: bool) {
        self.poll_udp.store(enabled, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Arc<ConnectionSnapshot> {
        self.latest.lock().unwrap().clone()
    }
}

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
struct SocketOwner {
    local: SocketAddr,
    remote: Option<SocketAddr>,
    pid: u32,
}

#[derive(Default)]
struct History {
    active: HashMap<SocketOwner, ObservedConnection>,
    closed: VecDeque<ObservedConnection>,
}

impl History {
    fn update(&mut self, sockets: Vec<(SocketOwner, &'static str)>, now: SystemTime) {
        let mut previous = std::mem::take(&mut self.active);
        let mut names = HashMap::new();
        for (owner, state) in sockets {
            let mut row = previous.remove(&owner).unwrap_or_else(|| {
                let (process, executable) = names
                    .entry(owner.pid)
                    .or_insert_with(|| process_identity(owner.pid));
                ObservedConnection {
                    pid: owner.pid,
                    process: process.clone(),
                    executable: executable.clone(),
                    local: owner.local,
                    remote: owner.remote,
                    state,
                    ended: false,
                    first_seen: now,
                    closed_at: None,
                }
            });
            row.state = state;
            row.ended = matches!(state, "TIME_WAIT" | "CLOSED" | "DELETE_TCB");
            if row.ended {
                row.closed_at.get_or_insert(now);
            } else {
                row.closed_at = None;
            }
            self.active.insert(owner, row);
        }
        for mut row in previous.into_values() {
            row.ended = true;
            row.closed_at.get_or_insert(now);
            row.state = "CLOSED";
            self.closed.push_front(row);
        }
        self.closed.truncate(CLOSED_LIMIT);
    }

    fn snapshot(&self, error: Option<String>) -> ConnectionSnapshot {
        let rows: Vec<_> = self
            .active
            .values()
            .chain(self.closed.iter())
            .cloned()
            .collect();
        ConnectionSnapshot { rows, error }
    }
}

// Windows TCP/UDP owner tables store ports in network order and IPv6
// interface indices in host order. The index is already a Winsock scope ID.
#[cfg(windows)]
pub(crate) fn owner_endpoint(ip: std::net::IpAddr, port: u32, scope: u32) -> SocketAddr {
    let mut addr = SocketAddr::new(ip, u16::from_be(port as u16));
    if let SocketAddr::V6(v6) = &mut addr {
        v6.set_scope_id(scope);
    }
    addr
}

fn endpoint_matches(packet: SocketAddr, socket: SocketAddr) -> bool {
    packet == socket
        || matches!((packet, socket), (SocketAddr::V6(a), SocketAddr::V6(b))
        if a.ip().is_unicast_link_local() && a.ip() == b.ip() && a.port() == b.port()
            && a.scope_id() == 0)
}

fn tcp_owner(
    local: SocketAddr,
    remote: SocketAddr,
    rows: impl IntoIterator<Item = (SocketOwner, &'static str)>,
) -> Option<SocketOwner> {
    let mut matches = rows.into_iter().map(|(owner, _)| owner).filter(|owner| {
        owner.pid != 0
            && endpoint_matches(local, owner.local)
            && owner
                .remote
                .is_some_and(|addr| endpoint_matches(remote, addr))
    });
    let owner = matches.next()?;
    // Two adapters can have the same link-local addresses and port pair.
    matches.all(|other| other == owner).then_some(owner)
}

#[cfg(test)]
pub fn tcp_process(
    local: SocketAddr,
    remote: SocketAddr,
) -> Option<(u32, String, SocketAddr, SocketAddr)> {
    let owner = tcp_owner(
        local,
        remote,
        platform::family_connections(local.is_ipv6()).ok()?,
    )?;
    #[cfg(windows)]
    let name = platform::process_path(owner.pid).unwrap_or_default();
    #[cfg(not(windows))]
    let name = platform::process_name(owner.pid).unwrap_or_default();
    Some((owner.pid, name, owner.local, owner.remote?))
}

pub(crate) fn process_identity(pid: u32) -> (String, Option<Arc<str>>) {
    #[cfg(windows)]
    let path = platform::process_path(pid);
    #[cfg(not(windows))]
    let path = platform::process_name(pid);
    split_executable(path.unwrap_or_else(|| format!("PID {pid}")))
}

pub(crate) fn split_executable(path: String) -> (String, Option<Arc<str>>) {
    let name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_owned();
    let executable = std::path::Path::new(&path)
        .is_absolute()
        .then(|| Arc::from(path));
    (name, executable)
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        mem::{offset_of, size_of},
        net::{Ipv4Addr, Ipv6Addr, SocketAddrV4},
        os::windows::ffi::OsStringExt,
        path::PathBuf,
    };
    use windows::{
        core::PWSTR,
        Win32::{
            Foundation::{
                CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_SUPPORTED, ERROR_SUCCESS,
            },
            NetworkManagement::IpHelper::{
                GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
                MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
                TCP_TABLE_OWNER_PID_LISTENER,
            },
            Networking::WinSock::{AF_INET, AF_INET6},
            System::Threading::{
                OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    };

    pub(super) fn connections(poll_udp: bool) -> io::Result<Vec<(SocketOwner, &'static str)>> {
        let mut rows = family_connections(false)?;
        rows.extend(family_connections(true)?);
        if poll_udp {
            for ipv6 in [false, true] {
                match crate::rule_udp::bindings(ipv6) {
                    Ok(bindings) => rows.extend(bindings.into_iter().map(|(local, pid)| {
                        (
                            SocketOwner {
                                local,
                                remote: None,
                                pid,
                            },
                            "BOUND",
                        )
                    })),
                    Err(error) => tracing::debug!(%error, "Could not poll UDP bindings"),
                }
            }
        }
        Ok(rows)
    }

    pub(super) fn family_connections(v6: bool) -> io::Result<Vec<(SocketOwner, &'static str)>> {
        tcp_table(v6, false)
    }

    pub(super) fn tcp_table(
        v6: bool,
        listeners: bool,
    ) -> io::Result<Vec<(SocketOwner, &'static str)>> {
        let family = if v6 { AF_INET6 } else { AF_INET };
        // Both owner table headers and their row types are DWORD-aligned.
        let mut storage = vec![0u32; 1024];
        loop {
            let mut size = (storage.len() * size_of::<u32>()) as u32;
            let status = unsafe {
                GetExtendedTcpTable(
                    Some(storage.as_mut_ptr().cast()),
                    &mut size,
                    false,
                    family.0 as u32,
                    if listeners {
                        TCP_TABLE_OWNER_PID_LISTENER
                    } else {
                        TCP_TABLE_OWNER_PID_CONNECTIONS
                    },
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                storage.resize((size as usize).div_ceil(size_of::<u32>()) + 512, 0);
                continue;
            }
            if status == ERROR_NOT_SUPPORTED.0 && v6 {
                return Ok(Vec::new());
            }
            if status != ERROR_SUCCESS.0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let count = storage[0] as usize;
            let (offset, row_size) = if v6 {
                (
                    offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
                    size_of::<MIB_TCP6ROW_OWNER_PID>(),
                )
            } else {
                (
                    offset_of!(MIB_TCPTABLE_OWNER_PID, table),
                    size_of::<MIB_TCPROW_OWNER_PID>(),
                )
            };
            if count > (storage.len() * size_of::<u32>() - offset) / row_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid Windows TCP owner table",
                ));
            }
            let bytes = storage.as_ptr().cast::<u8>();
            // The API initialized count rows of the specific family requested. Bounds were
            // checked against the allocation, and offset_of accounts for header padding.
            let rows = if v6 {
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        bytes.add(offset).cast::<MIB_TCP6ROW_OWNER_PID>(),
                        count,
                    )
                };
                rows.iter()
                    .map(|row| {
                        let local = owner_endpoint(
                            Ipv6Addr::from(row.ucLocalAddr).into(),
                            row.dwLocalPort,
                            row.dwLocalScopeId,
                        );
                        let remote = owner_endpoint(
                            Ipv6Addr::from(row.ucRemoteAddr).into(),
                            row.dwRemotePort,
                            row.dwRemoteScopeId,
                        );
                        (
                            SocketOwner {
                                pid: row.dwOwningPid,
                                local,
                                remote: Some(remote),
                            },
                            state_name(row.dwState),
                        )
                    })
                    .collect()
            } else {
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        bytes.add(offset).cast::<MIB_TCPROW_OWNER_PID>(),
                        count,
                    )
                };
                rows.iter()
                    .map(|row| {
                        let local = SocketAddrV4::new(
                            Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
                            port(row.dwLocalPort),
                        );
                        let remote = SocketAddrV4::new(
                            Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()),
                            port(row.dwRemotePort),
                        );
                        (
                            SocketOwner {
                                pid: row.dwOwningPid,
                                local: local.into(),
                                remote: Some(remote.into()),
                            },
                            state_name(row.dwState),
                        )
                    })
                    .collect()
            };
            return Ok(rows);
        }
    }

    fn port(value: u32) -> u16 {
        u16::from_be(value as u16)
    }

    fn state_name(state: u32) -> &'static str {
        match state {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RECEIVED",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT_1",
            7 => "FIN_WAIT_2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN",
        }
    }

    pub(super) fn process_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        if pid == 4 {
            return Some("System".into());
        }
        let mut buffer = vec![0u16; 512];
        let mut used = buffer.len() as u32;
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let result = loop {
                let result = QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    PWSTR(buffer.as_mut_ptr()),
                    &mut used,
                );
                if buffer.len() == 512
                    && result
                        .as_ref()
                        .is_err_and(|e| e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult())
                {
                    buffer.resize(32768, 0);
                    used = buffer.len() as u32;
                    continue;
                }
                break result;
            };
            let _ = CloseHandle(handle);
            result.ok()?;
        }
        let path = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..used as usize]));
        Some(path.to_string_lossy().into_owned())
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;
    pub(super) fn connections(_: bool) -> io::Result<Vec<(SocketOwner, &'static str)>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows TCP observation is unavailable",
        ))
    }
    pub(super) fn family_connections(_: bool) -> io::Result<Vec<(SocketOwner, &'static str)>> {
        connections(false)
    }
    pub(super) fn process_name(_: u32) -> Option<String> {
        None
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn unscoped_tcp_packet_recovers_only_a_unique_link_local_owner() {
        let local = "[fe80::1]:30001".parse().unwrap();
        let dst = "[fe80::2]:53".parse().unwrap();
        let row = |scope, pid| {
            (
                SocketOwner {
                    local: format!("[fe80::1%{scope}]:30001").parse().unwrap(),
                    remote: Some(format!("[fe80::2%{scope}]:53").parse().unwrap()),
                    pid,
                },
                "ESTABLISHED",
            )
        };
        let wlan = row(15, 23);
        let lan = row(8, 42);
        assert_eq!(tcp_owner(local, dst, vec![wlan]), Some(wlan.0));
        assert_eq!(tcp_owner(local, dst, vec![wlan, lan]), None);
        assert_eq!(tcp_owner(local, wlan.0.remote.unwrap(), vec![lan]), None);
        assert_eq!(tcp_owner(local, dst, vec![row(15, 0)]), None);
    }

    #[test]
    fn polling_finds_bound_udp_endpoints_without_etw() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let socket = std::net::UdpSocket::bind(host).unwrap();
            let local = socket.local_addr().unwrap();
            let mut history = History::default();
            history.update(platform::connections(true).unwrap(), SystemTime::now());
            assert!(history.snapshot(None).rows.iter().any(|row| {
                row.pid == std::process::id()
                    && row.local == local
                    && row.remote.is_none()
                    && row.state == "BOUND"
            }));
        }
    }

    #[test]
    fn observes_real_socket_owners_and_retains_closed_history() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(host).unwrap();
            let remote = listener.local_addr().unwrap();
            let client = TcpStream::connect(remote).unwrap();
            let (_server, _) = listener.accept().unwrap();
            let local = client.local_addr().unwrap();
            let pid = std::process::id();
            let process = std::env::current_exe().unwrap();
            let name = process.file_name().unwrap().to_string_lossy();
            assert_eq!(
                tcp_process(local, remote),
                Some((pid, process.to_string_lossy().into_owned(), local, remote))
            );

            let mut history = History::default();
            history.update(platform::connections(true).unwrap(), SystemTime::now());
            let sample = history.snapshot(None);
            let active = sample
                .rows
                .iter()
                .find(|row| row.local == local && row.remote == Some(remote))
                .unwrap();
            assert_eq!(
                (
                    active.pid,
                    active.process.as_str(),
                    active.state,
                    active.ended
                ),
                (pid, name.as_ref(), "ESTABLISHED", false)
            );
            history.update(Vec::new(), SystemTime::now());
            let sample = history.snapshot(None);
            let closed = sample
                .rows
                .iter()
                .find(|row| row.local == local && row.remote == Some(remote))
                .unwrap();
            assert!(closed.ended);
            assert_eq!(closed.first_seen, active.first_seen);
        }
    }
}
