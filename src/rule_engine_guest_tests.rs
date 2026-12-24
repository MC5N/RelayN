use crate::flow_router::SelectedRoute;
use crate::model::{AppState, Health, ProxyEndpoint, ProxyProtocol, RouteAction, RouteRule};
use crate::rule_engine::{RuleEngine, Status};
use anyhow::{ensure, Context, Result};
use std::{net::SocketAddr, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// A normal Windows UDP socket sends two datagrams to a TEST-NET address. The
/// loopback proxy must receive both in SOCKS5 frames and return both responses.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a disposable elevated Windows guest with Wintun"]
async fn wintun_udp_reaches_selected_socks5_node() -> Result<()> {
    ensure!(
        std::env::var("RELAY_DISPOSABLE_ROUTE_TEST").as_deref() == Ok("1"),
        "Guest test not enabled"
    );
    let endpoint = TcpListener::bind("127.0.0.1:0").await?;
    let relay = UdpSocket::bind("127.0.0.1:0").await?;
    let target: SocketAddr = "203.0.113.82:12345".parse()?;
    let mut profile = AppState::default();
    profile.proxies.push(ProxyEndpoint {
        id: "udp-node".into(),
        name: "Loopback SOCKS5".into(),
        host: "127.0.0.1".into(),
        port: endpoint.local_addr()?.port(),
        protocol: ProxyProtocol::Socks5,
        enabled: true,
        username: None,
        password_ref: None,
        latency_ms: None,
        health: Health::Unknown,
    });
    profile.rules.push(RouteRule {
        name: String::new(),
        id: "udp-test".into(),
        order: 1,
        enabled: true,
        process_pattern: Some(
            std::env::current_exe()?
                .file_name()
                .context("Missing executable name")?
                .to_string_lossy()
                .into_owned(),
        ),
        host_pattern: Some(target.ip().to_string()),
        ports: vec![],
        action: RouteAction::Proxy,
        proxy_id: Some("udp-node".into()),
    });

    let mut engine = RuleEngine::new(&profile);
    engine.start()?;
    tokio::time::timeout(Duration::from_secs(45), async {
        while engine.status() == Status::Starting {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await?;
    ensure!(engine.status() == Status::Running, "{:?}", engine.status());

    // The peer stays alive until the client acknowledges the final response.
    let (finished, wait) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let (mut control, _) = endpoint.accept().await?;
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).await?;
        ensure!(greeting == [5, 1, 0], "Unexpected greeting");
        control.write_all(&[5, 0]).await?;
        let mut request = [0; 10];
        control.read_exact(&mut request).await?;
        ensure!(request[..4] == [5, 3, 0, 1], "Expected UDP ASSOCIATE");
        let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
        reply.extend(relay.local_addr()?.port().to_be_bytes());
        control.write_all(&reply).await?;
        let mut message = [0; 128];
        let expected = [0, 0, 0, 1, 203, 0, 113, 82, 0x30, 0x39];
        for expected_body in [b"a".as_slice(), b"second datagram"] {
            let (n, client) = relay.recv_from(&mut message).await?;
            ensure!(n == expected.len() + expected_body.len());
            ensure!(&message[..10] == expected.as_slice());
            ensure!(&message[10..n] == expected_body);
            message[10] = b'!';
            ensure!(relay.send_to(&message[..n], client).await? == n);
        }
        wait.await?;
        Ok::<_, anyhow::Error>(())
    });
    let client = UdpSocket::bind("0.0.0.0:0").await?;
    client.connect(target).await?;
    let actual = tokio::time::timeout(Duration::from_secs(12), async {
        let mut buffer = [0; 64];
        for (request, response) in [
            (b"a".as_slice(), b"!".as_slice()),
            (b"second datagram", b"!econd datagram"),
        ] {
            ensure!(client.send(request).await? == request.len());
            let n = client.recv(&mut buffer).await?;
            ensure!(&buffer[..n] == response, "Unexpected UDP response");
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
    let _ = finished.send(());
    if !matches!(actual, Ok(Ok(()))) {
        peer.abort();
    }
    actual.context("Transparent UDP timed out")??;
    peer.await??;
    ensure!(
        engine.records().iter().any(|r| {
            r.protocol == "UDP"
                && r.rule == Some(1)
                && r.destination == target
                && r.pid == Some(std::process::id())
                && matches!(&r.route, SelectedRoute::Proxy(p) if p.id=="udp-node")
        }),
        "No UDP decision attributed to sending process"
    );
    engine.stop();
    Ok(())
}
