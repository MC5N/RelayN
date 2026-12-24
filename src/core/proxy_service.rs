use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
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
            ProxyProtocol::Socks5 => self.check_socks5(endpoint, credentials),
            ProxyProtocol::Http | ProxyProtocol::Https => {
                self.check_http_connect(endpoint, credentials)
            }
            ProxyProtocol::Socks4 => self.check_tcp(endpoint),
        }
    }

    pub fn check_tcp(&self, endpoint: &ProxyEndpoint) -> HealthResult {
        let addresses = match (endpoint.host.as_str(), endpoint.port).to_socket_addrs() {
            Ok(value) => value.collect::<Vec<_>>(),
            Err(error) => {
                return HealthResult {
                    health: Health::Offline,
                    latency_ms: None,
                    error: Some(error.to_string()),
                }
            }
        };
        if addresses.is_empty() {
            return HealthResult {
                health: Health::Offline,
                latency_ms: None,
                error: Some("host resolved to no addresses".into()),
            };
        }
        let started = Instant::now();
        let mut last_error = None;
        for address in addresses {
            match TcpStream::connect_timeout(&address, self.timeout) {
                Ok(stream) => {
                    drop(stream);
                    return HealthResult {
                        health: Health::Online,
                        latency_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
                        error: None,
                    };
                }
                Err(error) => last_error = Some(error.to_string()),
            }
        }
        HealthResult {
            health: Health::Offline,
            latency_ms: None,
            error: last_error,
        }
    }

    fn check_socks5<P: CredentialProvider>(
        &self,
        endpoint: &ProxyEndpoint,
        credentials: &P,
    ) -> HealthResult {
        let parsed = match (endpoint.host.as_str(), endpoint.port).to_socket_addrs() {
            Ok(mut addresses) => match addresses.next() {
                Some(address) => address,
                None => {
                    return HealthResult {
                        health: Health::Offline,
                        latency_ms: None,
                        error: Some("host resolved to no addresses".into()),
                    }
                }
            },
            Err(error) => {
                return HealthResult {
                    health: Health::Offline,
                    latency_ms: None,
                    error: Some(error.to_string()),
                }
            }
        };
        let started = Instant::now();
        let mut stream = match TcpStream::connect_timeout(&parsed, self.timeout) {
            Ok(value) => value,
            Err(error) => {
                return HealthResult {
                    health: Health::Offline,
                    latency_ms: None,
                    error: Some(error.to_string()),
                }
            }
        };
        let _ = stream.set_read_timeout(Some(self.timeout));
        let password = endpoint
            .password_ref
            .as_deref()
            .and_then(|reference| credentials.resolve(reference));
        let username = endpoint.username.as_deref();
        let authenticated = password.is_some() && username.is_some();
        let greeting: &[u8] = if authenticated {
            &[0x05, 0x02, 0x00, 0x02]
        } else {
            &[0x05, 0x01, 0x00]
        };
        if let Err(error) = stream.write_all(greeting) {
            return HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some(error.to_string()),
            };
        }
        let mut response = [0u8; 2];
        if let Err(error) = stream.read_exact(&mut response) {
            return HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some(error.to_string()),
            };
        }
        if response[0] != 0x05 {
            return HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some("invalid SOCKS5 method response".into()),
            };
        }
        match response[1] {
            0x00 => {}
            0x02 if authenticated => {
                let username = username.unwrap().as_bytes();
                let password = password.as_ref().unwrap().password.as_bytes();
                if username.len() > u8::MAX as usize || password.len() > u8::MAX as usize {
                    return HealthResult {
                        health: Health::Degraded,
                        latency_ms: None,
                        error: Some("SOCKS5 credentials exceed the protocol length limit".into()),
                    };
                }
                let mut request = Vec::with_capacity(username.len() + password.len() + 3);
                request.extend_from_slice(&[0x01, username.len() as u8]);
                request.extend_from_slice(username);
                request.push(password.len() as u8);
                request.extend_from_slice(password);
                if let Err(error) = stream.write_all(&request) {
                    return HealthResult {
                        health: Health::Degraded,
                        latency_ms: None,
                        error: Some(error.to_string()),
                    };
                }
                let mut auth_response = [0u8; 2];
                if let Err(error) = stream.read_exact(&mut auth_response) {
                    return HealthResult {
                        health: Health::Degraded,
                        latency_ms: None,
                        error: Some(error.to_string()),
                    };
                }
                if auth_response != [0x01, 0x00] {
                    return HealthResult {
                        health: Health::Degraded,
                        latency_ms: None,
                        error: Some("SOCKS5 authentication rejected".into()),
                    };
                }
            }
            0xff => {
                return HealthResult {
                    health: Health::Degraded,
                    latency_ms: None,
                    error: Some("SOCKS5 proxy has no acceptable authentication method".into()),
                };
            }
            method => {
                return HealthResult {
                    health: Health::Degraded,
                    latency_ms: None,
                    error: Some(format!("unsupported SOCKS5 authentication method {method}")),
                };
            }
        }
        HealthResult {
            health: Health::Online,
            latency_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
            error: None,
        }
    }

    fn check_http_connect<P: CredentialProvider>(
        &self,
        endpoint: &ProxyEndpoint,
        credentials: &P,
    ) -> HealthResult {
        let parsed = match resolve_socket_addr(&endpoint.host, endpoint.port) {
            Ok(value) => value,
            Err(error) => {
                return HealthResult {
                    health: Health::Offline,
                    latency_ms: None,
                    error: Some(error),
                }
            }
        };
        let started = Instant::now();
        let stream = match TcpStream::connect_timeout(&parsed, self.timeout) {
            Ok(value) => value,
            Err(error) => {
                return HealthResult {
                    health: Health::Offline,
                    latency_ms: None,
                    error: Some(error.to_string()),
                }
            }
        };
        let _ = stream.set_read_timeout(Some(self.timeout));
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
        if let Some(header) = self.basic_auth_header(endpoint, credentials) {
            request.push_str(&format!("Proxy-Authorization: Basic {header}\r\n"));
        }
        request.push_str("\r\n");
        if let Err(error) = stream.write_all(request.as_bytes()) {
            return HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some(error.to_string()),
            };
        }

        let mut response = Vec::with_capacity(256);
        let mut chunk = [0u8; 256];
        while response.len() < 4096 {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(size) => {
                    response.extend_from_slice(&chunk[..size]);
                    if response.windows(4).any(|part| part == b"\r\n\r\n") {
                        break;
                    }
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
        let status = response
            .split(|byte| *byte == b'\n')
            .next()
            .and_then(|line| {
                String::from_utf8_lossy(line)
                    .split_whitespace()
                    .nth(1)
                    .map(str::to_owned)
            })
            .and_then(|code| code.parse::<u16>().ok());
        match status {
            Some(code) if (200..300).contains(&code) => HealthResult {
                health: Health::Online,
                latency_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
                error: None,
            },
            Some(code) => HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some(format!("HTTP CONNECT returned {code}")),
            },
            None => HealthResult {
                health: Health::Degraded,
                latency_ms: None,
                error: Some("invalid HTTP proxy response".into()),
            },
        }
    }

    fn basic_auth_header<P: CredentialProvider>(
        &self,
        endpoint: &ProxyEndpoint,
        credentials: &P,
    ) -> Option<String> {
        let username = endpoint.username.as_deref()?;
        let reference = endpoint.password_ref.as_deref()?;
        let secret = credentials.resolve(reference)?;
        let raw = format!("{username}:{}", secret.password);
        Some(STANDARD.encode(raw))
    }
}

trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWrite for T {}

fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|error| error.to_string())?
        .next()
        .ok_or_else(|| "host resolved to no addresses".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Health, ProxyProtocol};
    use std::net::TcpListener;
    use std::thread;

    struct StaticCredentials;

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
    fn tcp_check_reports_online_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = thread::spawn(move || {
            let _ = listener.accept();
        });
        let result = ProxyService::new(Duration::from_secs(1))
            .check_tcp(&endpoint(port, ProxyProtocol::Socks5));
        worker.join().unwrap();
        assert_eq!(result.health, Health::Online);
        assert!(result.latency_ms.is_some());
    }

    #[test]
    fn socks5_check_accepts_no_auth() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).unwrap();
        });
        let result =
            ProxyService::new(Duration::from_secs(1)).check(&endpoint(port, ProxyProtocol::Socks5));
        worker.join().unwrap();
        assert_eq!(result.health, Health::Online);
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
        worker.join().unwrap();
        assert_eq!(result.health, Health::Online);
    }
}
