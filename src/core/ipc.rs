use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{
    core::proxy_service::{HealthResult, ProxyService},
    model::{ProxyEndpoint, RouteRule},
};

pub const IPC_VERSION: u16 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Envelope<T> {
    pub version: u16,
    pub request_id: String,
    pub body: T,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Command {
    Ping,
    SetRunning { running: bool },
    ApplyRules { rules: Vec<RouteRule> },
    CheckProxy { endpoint: ProxyEndpoint },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Reply {
    Pong,
    Accepted,
    Health(HealthResult),
    Error { message: String },
}

pub fn encode<T: Serialize>(message: &Envelope<T>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(message)
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<Envelope<T>> {
    serde_json::from_slice(bytes)
}

pub fn check_proxy_command(endpoint: &ProxyEndpoint) -> Reply {
    Reply::Health(ProxyService::new(std::time::Duration::from_secs(3)).check(endpoint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Health, ProxyProtocol};

    #[test]
    fn command_envelope_round_trips() {
        let message = Envelope {
            version: IPC_VERSION,
            request_id: "req-1".into(),
            body: Command::SetRunning { running: true },
        };
        let encoded = encode(&message).unwrap();
        let decoded: Envelope<Command> = decode(&encoded).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn health_reply_keeps_wire_shape() {
        let reply = Reply::Health(HealthResult {
            health: Health::Online,
            latency_ms: Some(12),
            error: None,
        });
        let encoded = serde_json::to_vec(&reply).unwrap();
        let decoded: Reply = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, reply);
        let _ = ProxyProtocol::Socks5;
    }
}
