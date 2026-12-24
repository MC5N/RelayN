//! Full-system tunnel runner used while the privileged capture backend is
//! validated independently from the GPUI client.
//!
//! On Windows this uses Wintun through `tun2proxy`; run elevated and keep the
//! proxy endpoint reachable outside the tunnel to avoid a routing loop.

use clap::Parser;
use tun2proxy::{general_run_async, Args, CancellationToken, DEFAULT_MTU};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("relay_tunnel=info,tun2proxy=info")
        .init();

    let args = Args::parse();
    let stop = CancellationToken::new();
    let signal = stop.clone();
    tokio::spawn(async move {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::warn!(%error, "failed to register Ctrl+C handler");
        }
        signal.cancel();
    });

    let sessions = general_run_async(args, DEFAULT_MTU, false, stop).await?;
    tracing::info!(sessions, "RelayN tunnel stopped cleanly");
    Ok(())
}
