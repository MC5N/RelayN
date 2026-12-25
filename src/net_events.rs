//! Manifest-based Windows network events. The connection table also runs independently.
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::SystemTime,
};

#[derive(Clone, Debug)]
pub struct NetworkEvent {
    pub at: SystemTime,
    pub first: SystemTime,
    pub bytes: [u64; 2],
    pub pid: u32,
    pub process: String,
    pub executable: Option<std::sync::Arc<str>>,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub protocol: &'static str,
}

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
struct Key {
    pid: u32,
    source: SocketAddr,
    destination: SocketAddr,
    protocol: &'static str,
}

#[derive(Default)]
struct History {
    by_key: HashMap<Key, u64>,
    recent: BTreeMap<u64, (Key, NetworkEvent)>,
    sequence: u64,
    // Display only. Never use cached PIDs for policy decisions.
    identities: HashMap<u32, (String, Option<Arc<str>>)>,
    cached_at: Option<std::time::Instant>,
    ignore_pid: Option<u32>,
    bytes: [u64; 2],
    error: Option<String>,
}

#[cfg(windows)]
impl History {
    fn record(&mut self, key: Key, at: SystemTime, delta: [u64; 2], connect: bool) {
        if Some(key.pid) == self.ignore_pid {
            return;
        }
        let existing = self
            .by_key
            .remove(&key)
            .and_then(|id| self.recent.remove(&id));
        let mut row = existing
            .filter(|_| !connect)
            .map(|(_, row)| row)
            .unwrap_or_else(|| {
                if self.identities.len() >= 512
                    || self
                        .cached_at
                        .is_none_or(|at| at.elapsed() >= std::time::Duration::from_secs(1))
                {
                    self.identities.clear();
                    self.cached_at = Some(std::time::Instant::now());
                }
                let (process, executable) = self
                    .identities
                    .entry(key.pid)
                    .or_insert_with(|| crate::observer::process_identity(key.pid))
                    .clone();
                NetworkEvent {
                    at,
                    first: at,
                    bytes: [0; 2],
                    pid: key.pid,
                    process,
                    executable,
                    source: key.source,
                    destination: key.destination,
                    protocol: key.protocol,
                }
            });
        for (i, n) in delta.into_iter().enumerate() {
            row.bytes[i] += n;
            if key.pid != std::process::id() {
                self.bytes[i] += n;
            }
        }
        row.at = at;
        self.sequence += 1;
        self.by_key.insert(key, self.sequence);
        self.recent.insert(self.sequence, (key, row));
        if self.recent.len() > 2000 {
            if let Some((_, (old, _))) = self.recent.pop_first() {
                self.by_key.remove(&old);
            }
        }
    }
}

pub struct NetEvents {
    history: Arc<Mutex<History>>,
    #[cfg(windows)]
    _session: Option<windows::Session>,
}

impl NetEvents {
    #[cfg(all(test, feature = "ui-tests", windows))]
    pub fn idle(error: Option<String>) -> Self {
        Self {
            history: Arc::new(Mutex::new(History {
                error,
                ..Default::default()
            })),
            _session: None,
        }
    }

    pub fn start() -> Self {
        Self::start_with_filter(Some(std::process::id()))
    }
    fn start_with_filter(ignore_pid: Option<u32>) -> Self {
        let history = Arc::new(Mutex::new(History {
            ignore_pid,
            ..Default::default()
        }));
        #[cfg(windows)]
        let session = windows::Session::start(history.clone())
            .map_err(|e| {
                history.lock().unwrap().error = Some(e.to_string());
            })
            .ok();
        Self {
            history,
            #[cfg(windows)]
            _session: session,
        }
    }

    pub fn bytes(&self) -> [u64; 2] {
        self.history.lock().unwrap().bytes
    }
    pub fn snapshot(&self) -> (Vec<NetworkEvent>, Option<String>) {
        let history = self.history.lock().unwrap();
        (
            history
                .recent
                .values()
                .rev()
                .map(|(_, row)| row.clone())
                .collect(),
            history.error.clone(),
        )
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{
        io,
        net::{Ipv4Addr, Ipv6Addr},
        ptr,
        sync::atomic::{AtomicU64, Ordering},
        thread::{self, JoinHandle},
        time::{Duration, UNIX_EPOCH},
    };
    use windows_sys::{core::GUID, Win32::System::Diagnostics::Etw::*};

    const PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    #[repr(C)]
    struct Properties {
        props: EVENT_TRACE_PROPERTIES,
        name: [u16; 128],
    }

    impl Properties {
        fn new() -> Self {
            let mut p = Self {
                props: EVENT_TRACE_PROPERTIES::default(),
                name: [0; 128],
            };
            p.props.Wnode.BufferSize = size_of::<Self>() as u32;
            p.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            p.props.Wnode.ClientContext = 1;
            p.props.LogFileMode =
                EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
            p.props.FlushTimer = 1;
            p.props.LoggerNameOffset = std::mem::offset_of!(Self, name) as u32;
            p
        }
    }

    pub struct Session {
        controller: CONTROLTRACE_HANDLE,
        worker: Option<JoinHandle<()>>,
    }

    fn check(code: u32) -> io::Result<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    }

    impl Session {
        pub fn start(history: Arc<Mutex<History>>) -> io::Result<Self> {
            let session_name = format!(
                "Relay-Network-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            );
            let mut wide: Vec<u16> = session_name.encode_utf16().chain([0]).collect();
            let mut controller = CONTROLTRACE_HANDLE::default();
            let mut properties = Properties::new();
            unsafe {
                check(StartTraceW(
                    &mut controller,
                    wide.as_ptr(),
                    &mut properties.props,
                ))?;
            }
            let mut session = Self {
                controller,
                worker: None,
            };
            // Manifest v0: TCP connect, TCP/UDP send and receive, for IPv4 and IPv6.
            #[repr(C)]
            struct EventIds {
                include: u8,
                reserved: u8,
                count: u16,
                ids: [u16; 10],
            }
            let ids = EventIds {
                include: 1,
                reserved: 0,
                count: 10,
                ids: [10, 11, 12, 26, 27, 28, 42, 43, 58, 59],
            };
            let mut filter = EVENT_FILTER_DESCRIPTOR {
                Ptr: ptr::from_ref(&ids) as usize as u64,
                Size: size_of::<EventIds>() as u32,
                Type: EVENT_FILTER_TYPE_EVENT_ID,
            };
            let params = ENABLE_TRACE_PARAMETERS {
                Version: 2,
                EnableFilterDesc: &mut filter,
                FilterDescCount: 1,
                ..Default::default()
            };
            unsafe {
                check(EnableTraceEx2(
                    controller,
                    &PROVIDER,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    5,
                    0x30,
                    0,
                    0,
                    &params,
                ))?;
            }
            let mut config = EVENT_TRACE_LOGFILEW {
                LoggerName: wide.as_mut_ptr(),
                Context: Arc::as_ptr(&history).cast_mut().cast(),
                ..Default::default()
            };
            config.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            config.Anonymous2.EventRecordCallback = Some(on_event);
            let trace = unsafe { OpenTraceW(&mut config) };
            if trace.Value == u64::MAX {
                return Err(io::Error::last_os_error());
            }
            let worker = thread::Builder::new()
                .name("relay-network-events".into())
                .spawn(move || {
                    // Both the logger name and callback context stay alive through ProcessTrace.
                    let _logger_name = wide;
                    let result = unsafe { ProcessTrace(&trace, 1, ptr::null(), ptr::null()) };
                    unsafe {
                        CloseTrace(trace);
                    }
                    if result != 0 && result != 1223 {
                        history.lock().unwrap().error =
                            Some(io::Error::from_raw_os_error(result as i32).to_string());
                    }
                });
            match worker {
                Ok(worker) => session.worker = Some(worker),
                Err(error) => {
                    unsafe {
                        CloseTrace(trace);
                    }
                    return Err(error);
                }
            }
            Ok(session)
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            let mut props = Properties::new();
            unsafe {
                ControlTraceW(
                    self.controller,
                    ptr::null(),
                    &mut props.props,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
        let Some(record) = record.as_ref() else {
            return;
        };
        if record.UserData.is_null()
            || record.UserContext.is_null()
            || record.EventHeader.EventDescriptor.Version != 0
        {
            return;
        }
        // ProcessTrace also supplies trace-header events independently of the provider.
        let provider = &record.EventHeader.ProviderId;
        if provider.data1 != PROVIDER.data1
            || provider.data2 != PROVIDER.data2
            || provider.data3 != PROVIDER.data3
            || provider.data4 != PROVIDER.data4
        {
            return;
        }
        let data = std::slice::from_raw_parts(
            record.UserData.cast::<u8>(),
            record.UserDataLength as usize,
        );
        let id = record.EventHeader.EventDescriptor.Id;
        let Some((key, delta)) = decode(id, data) else {
            return;
        };
        // With no RAW_TIMESTAMP flag, ProcessTrace supplies a UTC FILETIME in 100-ns units.
        let at = (record.EventHeader.TimeStamp as u64)
            .checked_sub(116_444_736_000_000_000)
            .and_then(|ticks| {
                UNIX_EPOCH.checked_add(Duration::new(
                    ticks / 10_000_000,
                    ((ticks % 10_000_000) * 100) as u32,
                ))
            })
            .unwrap_or_else(SystemTime::now);
        let history = &*record.UserContext.cast::<Mutex<History>>();
        if let Ok(mut history) = history.lock() {
            history.record(key, at, delta, matches!(id, 12 | 28));
        }
    }

    fn decode(id: u16, data: &[u8]) -> Option<(Key, [u64; 2])> {
        let protocol = match id {
            10..=12 | 26..=28 => "TCP",
            42 | 43 | 58 | 59 => "UDP",
            _ => return None,
        };
        let pid = u32::from_le_bytes(data.get(..4)?.try_into().ok()?);
        let (dst, src, ports): (std::net::IpAddr, std::net::IpAddr, usize) = match id {
            10..=12 | 42 | 43 => (
                Ipv4Addr::from(<[u8; 4]>::try_from(data.get(8..12)?).ok()?).into(),
                Ipv4Addr::from(<[u8; 4]>::try_from(data.get(12..16)?).ok()?).into(),
                16,
            ),
            _ => (
                Ipv6Addr::from(<[u8; 16]>::try_from(data.get(8..24)?).ok()?).into(),
                Ipv6Addr::from(<[u8; 16]>::try_from(data.get(24..40)?).ok()?).into(),
                40,
            ),
        };
        let dport = u16::from_be_bytes(data.get(ports..ports + 2)?.try_into().ok()?);
        let sport = u16::from_be_bytes(data.get(ports + 2..ports + 4)?.try_into().ok()?);
        let size = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?) as u64;
        let incoming = matches!(id, 11 | 27 | 43 | 59);
        let mut key = Key {
            pid,
            protocol,
            source: SocketAddr::new(src, sport),
            destination: SocketAddr::new(dst, dport),
        };
        let delta = if incoming {
            std::mem::swap(&mut key.source, &mut key.destination);
            [0, size]
        } else if matches!(id, 12 | 28) {
            [0; 2]
        } else {
            [size, 0]
        };
        Some((key, delta))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::{
        net::{TcpListener, TcpStream, UdpSocket},
        thread,
        time::{Duration, Instant},
    };

    #[test]
    fn display_cache_skips_own_events_and_keeps_external_totals() {
        let mut history = History {
            ignore_pid: Some(std::process::id()),
            ..Default::default()
        };
        let mut key = Key {
            pid: std::process::id(),
            source: "127.0.0.1:10101".parse().unwrap(),
            destination: "127.0.0.1:53".parse().unwrap(),
            protocol: "UDP",
        };
        history.record(key, SystemTime::now(), [99, 10], false);
        assert!(history.identities.is_empty() && history.recent.is_empty());
        key.pid = 4;
        for port in 10000..10032 {
            key.source.set_port(port);
            history.record(key, SystemTime::now(), [5, 3], false);
        }
        assert_eq!(history.identities.len(), 1);
        assert_eq!(history.bytes, [160, 96]);
        assert_eq!(history.recent.len(), 32);
    }

    #[test]
    #[ignore = "requires permission to start a real-time ETW session"]
    fn receives_short_lived_tcp_and_udp_with_actual_process_and_ports() {
        let monitor = NetEvents::start_with_filter(None);
        assert!(monitor.snapshot().1.is_none(), "{:?}", monitor.snapshot().1);
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            exercise(&monitor, bind);
        }
    }

    fn exercise(monitor: &NetEvents, bind: &str) {
        let tcp = TcpListener::bind(bind).unwrap();
        let tcp_dst = tcp.local_addr().unwrap();
        let outgoing = TcpStream::connect(tcp_dst).unwrap();
        let tcp_src = outgoing.local_addr().unwrap();
        drop(outgoing);
        drop(tcp.accept().unwrap());
        let udp = UdpSocket::bind(bind).unwrap();
        let receiver = UdpSocket::bind(bind).unwrap();
        let udp_dst = receiver.local_addr().unwrap();
        let udp_src = udp.local_addr().unwrap();
        udp.send_to(b"test", udp_dst).unwrap();
        let mut buf = [0; 4];
        receiver.recv_from(&mut buf).unwrap();
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let (events, err) = monitor.snapshot();
            assert!(err.is_none(), "{err:?}");
            let found = |protocol: &str, src, dst| {
                events.iter().any(|e| {
                    e.pid == std::process::id()
                        && e.protocol == protocol
                        && e.source == src
                        && e.destination == dst
                })
            };
            let received = events.iter().any(|e| {
                e.pid == std::process::id()
                    && e.protocol == "UDP"
                    && e.source == udp_dst
                    && e.destination == udp_src
                    && e.bytes[1] >= 4
            });
            if found("TCP", tcp_src, tcp_dst) && found("UDP", udp_src, udp_dst) && received {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "Loopback events absent: TCP {}, UDP {}, received={received}, send={udp_src}, listener={udp_dst}, events={:?}",
                found("TCP", tcp_src, tcp_dst),
                found("UDP", udp_src, udp_dst),
                events.iter().filter(|e| e.pid == std::process::id() && e.protocol == "UDP").collect::<Vec<_>>()
            );
            thread::sleep(Duration::from_millis(100));
        }
    }
}
