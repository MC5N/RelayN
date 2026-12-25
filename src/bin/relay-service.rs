//! Local proxy-health and lifecycle IPC. The desktop owns live routing.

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
    shutdown: bool,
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
        Command::SetRunning { .. } | Command::ApplyRules { .. } => Reply::Error {
            message: "Routing is managed by the desktop RuleEngine. This service cannot change it."
                .into(),
        },
        Command::CheckProxy { endpoint } => Reply::Health(
            core::proxy_service::ProxyService::new(std::time::Duration::from_secs(3))
                .check_with_credentials(
                    &endpoint,
                    &platform::credentials::WindowsCredentialProvider,
                ),
        ),
        Command::Shutdown => {
            state.shutdown = true;
            Reply::Accepted
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("relay-service requires a Windows target");
}

#[cfg(all(test, windows))]
#[test]
fn service_does_not_acknowledge_routing_it_cannot_apply() {
    let mut state = ServiceState::default();
    for command in [
        Command::SetRunning { running: true },
        Command::ApplyRules {
            rules: vec![model::localhost_rule()],
        },
    ] {
        assert!(matches!(
            handle_command(&mut state, command),
            Reply::Error { .. }
        ));
    }
    assert_eq!(handle_command(&mut state, Command::Ping), Reply::Pong);
    assert!(!state.shutdown);
    assert_eq!(
        handle_command(&mut state, Command::Shutdown),
        Reply::Accepted
    );
    assert!(state.shutdown);
}
