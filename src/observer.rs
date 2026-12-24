use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, SystemTime},
};

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const CLOSED_LIMIT: usize = 2000;

#[derive(Clone, Debug)]
pub struct ObservedConnection {
    pub pid: u32,
    pub process: String,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: &'static str,
    pub ended: bool,
    pub first_seen: SystemTime,
}

#[derive(Default)]
pub struct ConnectionSnapshot {
    pub rows: Vec<ObservedConnection>,
    pub error: Option<String>,
}

pub struct ConnectionObserver {
    latest: Arc<Mutex<Arc<ConnectionSnapshot>>>,
    // Dropping the sender wakes the worker and ends polling.
    _stop: mpsc::Sender<()>,
}

impl ConnectionObserver {
    #[cfg(all(test, feature = "ui-tests", windows))]
    pub fn idle() -> Self {
        Self {
            latest: Default::default(),
            _stop: mpsc::channel().0,
        }
    }

    pub fn start() -> Self {
        let latest = Arc::new(Mutex::new(Arc::new(ConnectionSnapshot::default())));
        let output = latest.clone();
        let (stop, signal) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("relay-connection-monitor".into())
            .spawn(move || {
                let mut history = History::default();
                loop {
                    let snapshot = match platform::connections() {
                        Ok(rows) => {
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
            _stop: stop,
        }
    }

    pub fn snapshot(&self) -> Arc<ConnectionSnapshot> {
        self.latest.lock().unwrap().clone()
    }
}

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
struct SocketOwner {
    local: SocketAddr,
    remote: SocketAddr,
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
                let process = names.entry(owner.pid).or_insert_with(|| {
                    platform::process_name(owner.pid)
                        .unwrap_or_else(|| format!("PID {}", owner.pid))
                });
                ObservedConnection {
                    pid: owner.pid,
                    process: process.clone(),
                    local: owner.local,
                    remote: owner.remote,
                    state,
                    ended: false,
                    first_seen: now,
                }
            });
            row.state = state;
            self.active.insert(owner, row);
        }
        for mut row in previous.into_values() {
            row.ended = true;
            row.state = "CLOSED";
            self.closed.push_front(row);
        }
        self.closed.truncate(CLOSED_LIMIT);
    }

    fn snapshot(&self, error: Option<String>) -> ConnectionSnapshot {
        let mut rows: Vec<_> = self
            .active
            .values()
            .chain(self.closed.iter())
            .cloned()
            .collect();
        rows.sort_unstable_by_key(|row| {
            (
                std::cmp::Reverse(row.first_seen),
                row.pid,
                row.local,
                row.remote,
            )
        });
        ConnectionSnapshot { rows, error }
    }
}

pub fn tcp_process(local: SocketAddr, remote: SocketAddr) -> Option<(u32, String)> {
    let (owner, _) = platform::family_connections(local.is_ipv6())
        .ok()?
        .into_iter()
        .find(|(owner, _)| owner.local == local && owner.remote == remote && owner.pid != 0)?;
    #[cfg(windows)]
    let name = platform::process_path(owner.pid).unwrap_or_default();
    #[cfg(not(windows))]
    let name = platform::process_name(owner.pid).unwrap_or_default();
    Some((owner.pid, name))
}

#[cfg(windows)]
pub(crate) fn process_path(pid: u32) -> Option<String> {
    platform::process_path(pid)
}
#[cfg(windows)]
pub(crate) fn process_name(pid: u32) -> Option<String> {
    platform::process_name(pid)
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        mem::{offset_of, size_of},
        net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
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
            },
            Networking::WinSock::{AF_INET, AF_INET6},
            System::Threading::{
                OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    };

    pub(super) fn connections() -> io::Result<Vec<(SocketOwner, &'static str)>> {
        let mut rows = family_connections(false)?;
        rows.extend(family_connections(true)?);
        Ok(rows)
    }

    pub(super) fn family_connections(v6: bool) -> io::Result<Vec<(SocketOwner, &'static str)>> {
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
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                storage.resize((size as usize).div_ceil(size_of::<u32>()) + 64, 0);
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
                        let local = SocketAddrV6::new(
                            Ipv6Addr::from(row.ucLocalAddr),
                            port(row.dwLocalPort),
                            0,
                            u32::from_be(row.dwLocalScopeId),
                        );
                        let remote = SocketAddrV6::new(
                            Ipv6Addr::from(row.ucRemoteAddr),
                            port(row.dwRemotePort),
                            0,
                            u32::from_be(row.dwRemoteScopeId),
                        );
                        (
                            SocketOwner {
                                pid: row.dwOwningPid,
                                local: local.into(),
                                remote: remote.into(),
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
                                remote: remote.into(),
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

    pub(super) fn process_name(pid: u32) -> Option<String> {
        let path = process_path(pid)?;
        Some(
            std::path::Path::new(&path)
                .file_name()?
                .to_string_lossy()
                .into_owned(),
        )
    }
    pub(super) fn process_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        if pid == 4 {
            return Some("System".into());
        }
        let mut buffer = vec![0u16; 32768];
        let mut used = buffer.len() as u32;
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let result = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buffer.as_mut_ptr()),
                &mut used,
            );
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
    pub(super) fn connections() -> io::Result<Vec<(SocketOwner, &'static str)>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows TCP observation is unavailable",
        ))
    }
    pub(super) fn family_connections(_: bool) -> io::Result<Vec<(SocketOwner, &'static str)>> {
        connections()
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
                Some((pid, process.to_string_lossy().into_owned()))
            );

            let mut history = History::default();
            history.update(platform::connections().unwrap(), SystemTime::now());
            let sample = history.snapshot(None);
            let active = sample
                .rows
                .iter()
                .find(|row| row.local == local && row.remote == remote)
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
                .find(|row| row.local == local && row.remote == remote)
                .unwrap();
            assert!(closed.ended);
            assert_eq!(closed.first_seen, active.first_seen);
        }
    }
}
