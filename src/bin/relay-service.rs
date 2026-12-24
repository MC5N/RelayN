//! Minimal local routing-service host.
//!
//! It owns the named-pipe endpoint and the mutable service-side policy snapshot.
//! A production WFP callout can replace the `ServiceState` actions without
//! changing the GPUI client or the IPC schema.

#[path = "../core/mod.rs"]
mod core;
#[path = "../model.rs"]
mod model;
#[path = "../platform/mod.rs"]
mod platform;

#[cfg(windows)]
use core::ipc::{Command, Reply};
#[cfg(windows)]
use platform::windows_ipc::NamedPipeServer;

#[cfg(windows)]
#[derive(Default)]
struct ServiceState {
    running: bool,
    shutdown: bool,
    rules: Vec<model::RouteRule>,
}

#[cfg(windows)]
fn main() {
    tracing_subscriber::fmt()
        .with_env_filter("relay_service=info")
        .init();

    let mut state = ServiceState::default();
    while !state.shutdown {
        let server = match NamedPipeServer::bind() {
            Ok(server) => server,
            Err(error) => {
                tracing::error!(%error, "failed to bind routing named pipe");
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
        };

        if let Err(error) = server.serve_once(|command| handle_command(&mut state, command)) {
            tracing::warn!(%error, "routing request failed");
        }
    }
}

#[cfg(windows)]
fn handle_command(state: &mut ServiceState, command: Command) -> Reply {
    match command {
        Command::Ping => Reply::Pong,
        Command::SetRunning { running } => {
            state.running = running;
            Reply::Accepted
        }
        Command::ApplyRules { rules } => {
            state.rules = rules;
            Reply::Accepted
        }
        Command::CheckProxy { endpoint } => Reply::Health(
            core::proxy_service::ProxyService::new(std::time::Duration::from_secs(3))
                .check_with_credentials(
                    &endpoint,
                    &platform::credentials::WindowsCredentialProvider,
                ),
        ),
        Command::Shutdown => {
            state.running = false;
            state.shutdown = true;
            Reply::Accepted
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("relay-service requires a Windows target");
}
