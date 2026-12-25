use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};

use crate::model::{Health, ProxyEndpoint, ProxyProtocol};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResult {
    pub health: Health,
    pub latency_ms: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    pub username: String,
    pub password: String,
}

pub trait CredentialProvider: Send + Sync {
    fn resolve(&self, reference: &str) -> Option<ProxyCredentials>;
}

pub struct NoCredentials;

impl CredentialProvider for NoCredentials {
    fn resolve(&self, _reference: &str) -> Option<ProxyCredentials> {
        None
    }
}

pub struct ProxyService {
    timeout: Duration,
}

impl ProxyService {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    pub fn check(&self, endpoint: &ProxyEndpoint) -> HealthResult {
        self.check_with_credentials(endpoint, &NoCredentials)
    }

    pub fn check_with_credentials<P: CredentialProvider>(
        &self,
        endpoint: &ProxyEndpoint,
        credentials: &P,
    ) -> HealthResult {
        match endpoint.protocol {
            ProxyProtocol::Socks4 | ProxyProtocol::Socks5 => {
                self.check_socks(endpoint, credentials)
            }
            ProxyProtocol::Http | ProxyProtocol::Https => {
                self.check_http_connect(endpoint, credentials)
            }
        }
    }

    fn check_socks<P: CredentialProvider>(
        &self,
        endpoint: &ProxyEndpoint,
        credentials: &P,
    ) -> HealthResult {
        let started = Instant::now();
        let deadline = deadline_after(self.timeout);
        let mut stream = match connect_endpoint(endpoint, deadline) {
            Ok(stream) => stream,
            Err(error) => {
                return HealthResult {
                    health: Health::Offline,
                    latency_ms: None,
                    error: Some(error.to_string()),
                }
            }
        };
        let mut probe = || -> anyhow::Result<()> {
            let username = endpoint.username.as_deref().unwrap_or("");
            // A numeric IPv4 destination also works with classic SOCKS4.
            // Both checks request a TCP connection to 1.1.1.1:443.
            let port = 443u16.to_be_bytes();
            if endpoint.protocol == ProxyProtocol::Socks4 {
                anyhow::ensure!(!username.contains('\0'), "Invalid SOCKS4 user ID");
                let mut request = vec![4, 1, port[0], port[1], 1, 1, 1, 1];
                request.extend_from_slice(username.as_bytes());
                request.push(0);
                write_all_until(&mut stream, &request, deadline)?;
                let mut reply = [0; 8];
                read_exact_until(&mut stream, &mut reply, deadline)?;
                anyhow::ensure!(
                    reply[..2] == [0, 90],
                    "SOCKS4 CONNECT rejected ({})",
                    reply[1]
                );
                return Ok(());
            }
            let secret = match (&endpoint.username, &endpoint.password_ref) {
                (None, None) => None,
                (Some(_), Some(reference)) => Some(
                    credentials
                        .resolve(reference)
                        .ok_or_else(|| anyhow::anyhow!("Proxy credentials are unavailable"))?,
                ),
                _ => anyhow::bail!("Incomplete SOCKS5 credentials"),
            };
            let method = if secret.is_some() { 2 } else { 0 };
            write_all_until(&mut stream, &[5, 1, method], deadline)?;
            let mut response = [0; 2];
            read_exact_until(&mut stream, &mut response, deadline)?;
            anyhow::ensure!(
                response == [5, method],
                "SOCKS5 authentication method rejected"
            );
            if let Some(secret) = secret {
                let password = secret.password.as_bytes();
                anyhow::ensure!(
                    (1..=255).contains(&username.len()) && (1..=255).contains(&password.len()),
                    "Invalid SOCKS5 credential length"
                );
                let mut request = vec![1, username.len() as u8];
                request.extend_from_slice(username.as_bytes());
                request.push(password.len() as u8);
                request.extend_from_slice(password);
                write_all_until(&mut stream, &request, deadline)?;
                read_exact_until(&mut stream, &mut response, deadline)?;
                anyhow::ensure!(response == [1, 0], "SOCKS5 authentication rejected");
            }
            write_all_until(
                &mut stream,
                &[5, 1, 0, 1, 1, 1, 1, 1, port[0], port[1]],
                deadline,
            )?;
            let mut reply = [0; 4];
            read_exact_until(&mut stream, &mut reply, deadline)?;
            anyhow::ensure!(
                reply[..3] == [5, 0, 0],
                "SOCKS5 CONNECT rejected ({})",
                reply[1]
            );
            let addr_len = match reply[3] {
                1 => 4,
                4 => 16,
                3 => {
                    let mut length = [0];
                    read_exact_until(&mut stream, &mut length, deadline)?;
                    anyhow::ensure!(length[0] > 0, "Empty SOCKS5 reply address");
                    usize::from(length[0])
                }
                _ => anyhow::bail!("Invalid SOCKS5 reply address"),
            };
            read_exact_until(&mut stream, &mut vec![0; addr_len + 2], deadline)?;
            Ok(())
        };
        match probe() {
            Ok(()) => HealthResult {
                health: Health::Online,
                latency_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
                error: None,
            },
            Err(error) => HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some(error.to_string()),
            },
        }
    }

    fn check_http_connect<P: CredentialProvider>(
        &self,
        endpoint: &ProxyEndpoint,
        credentials: &P,
    ) -> HealthResult {
        let started = Instant::now();
        let deadline = deadline_after(self.timeout);
        let auth_header = match self.basic_auth_header(endpoint, credentials) {
            Ok(header) => header,
            Err(error) => {
                return HealthResult {
                    health: Health::Degraded,
                    latency_ms: None,
                    error: Some(error.to_string()),
                }
            }
        };
        let stream = match connect_endpoint(endpoint, deadline) {
            Ok(value) => value,
            Err(error) => {
                return HealthResult {
                    health: Health::Offline,
                    latency_ms: None,
                    error: Some(error.to_string()),
                }
            }
        };
        let mut stream: Box<dyn ReadWrite> = if endpoint.protocol == ProxyProtocol::Https {
            let connector = match native_tls::TlsConnector::new() {
                Ok(connector) => connector,
                Err(error) => {
                    return HealthResult {
                        health: Health::Offline,
                        latency_ms: None,
                        error: Some(error.to_string()),
                    }
                }
            };
            if let Err(error) =
                remaining(deadline).and_then(|timeout| stream.set_io_timeout(timeout))
            {
                return HealthResult {
                    health: Health::Offline,
                    latency_ms: None,
                    error: Some(error.to_string()),
                };
            }
            match connector.connect(&endpoint.host, stream) {
                Ok(stream) => Box::new(stream),
                Err(error) => {
                    return HealthResult {
                        health: Health::Offline,
                        latency_ms: None,
                        error: Some(error.to_string()),
                    }
                }
            }
        } else {
            Box::new(stream)
        };
        let mut request = String::from(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: Keep-Alive\r\n",
        );
        if let Some(header) = auth_header {
            request.push_str(&format!("Proxy-Authorization: Basic {header}\r\n"));
        }
        request.push_str("\r\n");
        if let Err(error) = write_all_until(&mut *stream, request.as_bytes(), deadline) {
            return HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some(error.to_string()),
            };
        }

        let mut response = Vec::with_capacity(256);
        let mut chunk = [0u8; 256];
        while response.len() < 4096 && !response.windows(4).any(|part| part == b"\r\n\r\n") {
            let read_size = chunk.len().min(4096 - response.len());
            if let Err(error) =
                remaining(deadline).and_then(|timeout| stream.set_io_timeout(timeout))
            {
                return HealthResult {
                    health: Health::Degraded,
                    latency_ms: None,
                    error: Some(error.to_string()),
                };
            }
            match stream.read(&mut chunk[..read_size]) {
                Ok(0) => break,
                Ok(size) => {
                    response.extend_from_slice(&chunk[..size]);
                }
                Err(error) => {
                    return HealthResult {
                        health: Health::Degraded,
                        latency_ms: None,
                        error: Some(error.to_string()),
                    }
                }
            }
        }
        let status = parse_http_connect_status(&response);
        match status {
            Ok(code) if (200..300).contains(&code) => HealthResult {
                health: Health::Online,
                latency_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
                error: None,
            },
            Ok(code) => HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some(format!("HTTP CONNECT returned {code}")),
            },
            Err(error) => HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some(error),
            },
        }
    }

    fn basic_auth_header<P: CredentialProvider>(
        &self,
        endpoint: &ProxyEndpoint,
        credentials: &P,
    ) -> anyhow::Result<Option<String>> {
        match (
            endpoint.username.as_deref(),
            endpoint.password_ref.as_deref(),
        ) {
            (None, None) => Ok(None),
            (Some(username), Some(reference)) => {
                let secret = credentials
                    .resolve(reference)
                    .ok_or_else(|| anyhow::anyhow!("Proxy credentials are unavailable"))?;
                let raw = format!("{username}:{}", secret.password);
                Ok(Some(STANDARD.encode(raw)))
            }
            _ => anyhow::bail!("Incomplete proxy credentials"),
        }
    }
}

trait SocketIoTimeout {
    fn set_io_timeout(&self, timeout: Duration) -> std::io::Result<()>;
}

impl SocketIoTimeout for TcpStream {
    fn set_io_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))
    }
}

impl SocketIoTimeout for native_tls::TlsStream<TcpStream> {
    fn set_io_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.get_ref().set_io_timeout(timeout)
    }
}

trait ReadWrite: Read + Write + Send + SocketIoTimeout {}
impl<T: Read + Write + Send + SocketIoTimeout> ReadWrite for T {}

fn deadline_after(timeout: Duration) -> Instant {
    Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(365 * 24 * 60 * 60))
}

fn remaining(deadline: Instant) -> std::io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "proxy check timed out",
        ))
    } else {
        Ok(remaining)
    }
}

fn read_exact_until<T: Read + SocketIoTimeout + ?Sized>(
    stream: &mut T,
    buffer: &mut [u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        stream.set_io_timeout(remaining(deadline)?)?;
        let read = stream.read(&mut buffer[offset..])?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "proxy closed the connection",
            ));
        }
        offset += read;
    }
    Ok(())
}

fn write_all_until<T: Write + SocketIoTimeout + ?Sized>(
    stream: &mut T,
    buffer: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        stream.set_io_timeout(remaining(deadline)?)?;
        let written = stream.write(&buffer[offset..])?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "proxy accepted no request bytes",
            ));
        }
        offset += written;
    }
    Ok(())
}

fn connect_endpoint(endpoint: &ProxyEndpoint, deadline: Instant) -> std::io::Result<TcpStream> {
    if let Ok(ip) = endpoint.host.parse() {
        return TcpStream::connect_timeout(
            &std::net::SocketAddr::new(ip, endpoint.port),
            remaining(deadline)?,
        );
    }
    connect_proxy_until((endpoint.host.clone(), endpoint.port), deadline)
}

fn connect_proxy_until(
    addresses: impl ToSocketAddrs + Send + 'static,
    deadline: Instant,
) -> std::io::Result<TcpStream> {
    use std::io::{Error, ErrorKind};
    use std::sync::mpsc::{sync_channel, RecvTimeoutError};

    // The system resolver may keep running after the caller times out. Limit
    // outstanding lookups and never start a late connection on its thread.
    static RESOLVERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
    remaining(deadline)?;
    let permit = RESOLVERS
        .try_acquire()
        .map_err(|_| Error::new(ErrorKind::WouldBlock, "DNS resolver busy"))?;
    let (tx, rx) = sync_channel(1);
    std::thread::Builder::new()
        .name("relay-health-dns".into())
        .spawn(move || {
            let _permit = permit;
            let _ = tx.send(
                addresses
                    .to_socket_addrs()
                    .map(|iter| iter.collect::<Vec<_>>()),
            );
        })?;
    let resolved = rx
        .recv_timeout(remaining(deadline)?)
        .map_err(|error| match error {
            RecvTimeoutError::Timeout => {
                Error::new(ErrorKind::TimedOut, "proxy DNS lookup timed out")
            }
            RecvTimeoutError::Disconnected => Error::other("proxy DNS resolver stopped"),
        })??;
    dial_addresses(resolved, deadline)
}

fn dial_addresses(
    resolved: impl IntoIterator<Item = std::net::SocketAddr>,
    deadline: Instant,
) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::other("host resolved to no addresses");
    for address in resolved {
        match TcpStream::connect_timeout(&address, remaining(deadline)?) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn parse_http_connect_status(response: &[u8]) -> Result<u16, String> {
    let header_end = response
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or_else(|| "incomplete HTTP proxy response headers".to_string())?;
    let header = std::str::from_utf8(&response[..header_end])
        .map_err(|_| "invalid HTTP proxy response encoding".to_string())?;
    let status_line = header
        .split("\r\n")
        .next()
        .ok_or_else(|| "invalid HTTP proxy response".to_string())?;
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts.next();
    let code = parts.next();
    if !matches!(version, Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err("invalid HTTP proxy status line".into());
    }
    let code = code.ok_or_else(|| "missing HTTP proxy status code".to_string())?;
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid HTTP proxy status code".into());
    }
    code.parse()
        .map_err(|_| "invalid HTTP proxy status code".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Health, ProxyProtocol};
    use std::net::TcpListener;
    use std::thread;

    struct StaticCredentials;

    #[test]
    fn proxy_check_stops_waiting_for_a_slow_resolver() {
        struct Slow;
        impl ToSocketAddrs for Slow {
            type Iter = std::iter::Empty<std::net::SocketAddr>;
            fn to_socket_addrs(&self) -> std::io::Result<Self::Iter> {
                thread::sleep(Duration::from_millis(600));
                Ok(std::iter::empty())
            }
        }
        let start = Instant::now();
        let error = connect_proxy_until(Slow, start + Duration::from_millis(40)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_millis(400));
    }

    #[test]
    fn proxy_dial_tries_remaining_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let available = listener.local_addr().unwrap();
        let addresses = [std::net::SocketAddr::new(available.ip(), 0), available];
        let socket = dial_addresses(addresses, deadline_after(Duration::from_secs(1))).unwrap();
        assert_eq!(socket.peer_addr().unwrap(), available);
    }

    impl CredentialProvider for StaticCredentials {
        fn resolve(&self, reference: &str) -> Option<ProxyCredentials> {
            (reference == "local-secret").then(|| ProxyCredentials {
                username: "ignored-by-endpoint".into(),
                password: "s3cret".into(),
            })
        }
    }

    fn endpoint(port: u16, protocol: ProxyProtocol) -> ProxyEndpoint {
        ProxyEndpoint {
            id: "local".into(),
            name: "Local".into(),
            protocol,
            host: "127.0.0.1".into(),
            port,
            username: None,
            password_ref: None,
            enabled: true,
            health: Health::Unknown,
            latency_ms: None,
        }
    }

    #[test]
    fn socks_checks_require_complete_successful_connect_replies() {
        fn probe(protocol: ProxyProtocol, reply: &[u8]) -> Health {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            thread::scope(|scope| {
                scope.spawn(move || {
                    let (mut stream, _) = listener.accept().unwrap();
                    if protocol == ProxyProtocol::Socks5 {
                        let mut greeting = [0; 3];
                        stream.read_exact(&mut greeting).unwrap();
                        assert_eq!(greeting, [5, 1, 0]);
                        stream.write_all(&[5, 0]).unwrap();
                        let mut request = [0; 10];
                        stream.read_exact(&mut request).unwrap();
                        assert_eq!(request, [5, 1, 0, 1, 1, 1, 1, 1, 1, 187]);
                    } else {
                        let mut request = [0; 9];
                        stream.read_exact(&mut request).unwrap();
                        assert_eq!(request, [4, 1, 1, 187, 1, 1, 1, 1, 0]);
                    }
                    stream.write_all(reply).unwrap();
                });
                ProxyService::new(Duration::from_secs(1))
                    .check(&endpoint(port, protocol))
                    .health
            })
        }
        for protocol in [ProxyProtocol::Socks4, ProxyProtocol::Socks5] {
            assert_eq!(probe(protocol, &[]), Health::Degraded);
        }
        assert_eq!(probe(ProxyProtocol::Socks4, b"HTTP/1.1"), Health::Degraded);
        assert_eq!(
            probe(ProxyProtocol::Socks4, &[0, 90, 0, 0, 0, 0, 0, 0]),
            Health::Online
        );
        assert_eq!(
            probe(ProxyProtocol::Socks5, &[5, 0, 0, 1]),
            Health::Degraded
        );
        assert_eq!(
            probe(ProxyProtocol::Socks5, &[5, 5, 0, 1]),
            Health::Degraded
        );
        assert_eq!(
            probe(ProxyProtocol::Socks5, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
            Health::Online
        );
    }

    #[test]
    fn http_connect_check_sends_basic_auth() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 256];
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                let size = stream.read(&mut chunk).unwrap();
                request.extend_from_slice(&chunk[..size]);
            }
            let request = String::from_utf8_lossy(&request);
            assert!(request.contains("CONNECT example.com:443 HTTP/1.1"));
            assert!(request.contains("Proxy-Authorization: Basic dXNlcjpzM2NyZXQ="));
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
        });
        let mut endpoint = endpoint(port, ProxyProtocol::Http);
        endpoint.username = Some("user".into());
        endpoint.password_ref = Some("local-secret".into());
        let result = ProxyService::new(Duration::from_secs(1))
            .check_with_credentials(&endpoint, &StaticCredentials);
        assert_eq!(result.health, Health::Online, "{result:?}");
        worker.join().unwrap();
    }

    #[test]
    fn http_check_does_not_report_online_when_credentials_are_unavailable() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut endpoint = endpoint(port, ProxyProtocol::Http);
        endpoint.username = Some("user".into());
        endpoint.password_ref = Some("missing-secret".into());

        let result = ProxyService::new(Duration::from_secs(1)).check(&endpoint);

        assert_eq!(result.health, Health::Degraded);
        assert!(result
            .error
            .as_deref()
            .is_some_and(|error| error.contains("credentials")));
    }

    #[test]
    fn http_check_rejects_success_status_without_complete_headers() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 512];
            let _ = stream.read(&mut request);
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n")
                .unwrap();
        });

        let result =
            ProxyService::new(Duration::from_secs(1)).check(&endpoint(port, ProxyProtocol::Http));

        assert_eq!(result.health, Health::Degraded);
        worker.join().unwrap();
    }

    #[test]
    fn http_check_uses_one_deadline_for_incremental_response_reads() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 512];
            let _ = stream.read(&mut request);
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n")
                .unwrap();
            thread::sleep(Duration::from_millis(70));
            let _ = stream.write_all(b"X-Test: ok\r\n");
            thread::sleep(Duration::from_millis(70));
            let _ = stream.write_all(b"\r\n");
        });
        let started = Instant::now();

        let result = ProxyService::new(Duration::from_millis(100))
            .check(&endpoint(port, ProxyProtocol::Http));

        assert_eq!(result.health, Health::Degraded);
        assert!(started.elapsed() < Duration::from_millis(250));
        worker.join().unwrap();
    }
}
