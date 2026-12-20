use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

use network::{
    GossipMessage, GossipRouter, NatTraversalConfig, P2PService, PeerIdentity, PeerStore,
    PeerStoreConfig, RelayConfig,
};
use rand::random;
use std::path::PathBuf;
use tokio::sync::broadcast;
use tokio::time::{Instant, sleep, timeout};

const TCP_GOSSIP_DEADLINE: Duration = Duration::from_secs(20);
const TCP_GOSSIP_POLL: Duration = Duration::from_millis(250);

fn local_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind temp socket")
        .local_addr()
        .expect("local addr")
}

fn peer_store(tag: &str) -> PeerStore {
    let mut path = std::env::temp_dir();
    path.push(format!("p2p_integration_{}_{}.bin", tag, random::<u64>()));
    PeerStore::new(PeerStoreConfig::with_path(path))
}

fn peer_store_at(path: PathBuf) -> PeerStore {
    PeerStore::new(PeerStoreConfig::with_path(path))
}

fn public_advertised_addr(octet: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([8, 8, 8, octet], port))
}

async fn recv_matching<F>(
    rx: &mut broadcast::Receiver<GossipMessage>,
    per_attempt_timeout: Duration,
    mut matches: F,
) -> Option<()>
where
    F: FnMut(&GossipMessage) -> bool,
{
    timeout(per_attempt_timeout, async {
        loop {
            match rx.recv().await {
                Ok(message) if matches(&message) => return,
                Ok(_) => continue,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    })
    .await
    .ok()
}

async fn retry_broadcast_until<F>(
    mut broadcast_once: impl FnMut() -> bool,
    rx: &mut broadcast::Receiver<GossipMessage>,
    matches: F,
    expectation: &str,
) where
    F: FnMut(&GossipMessage) -> bool,
{
    let deadline = Instant::now() + TCP_GOSSIP_DEADLINE;
    let mut matches = matches;
    loop {
        let sent = broadcast_once();
        if sent
            && recv_matching(rx, TCP_GOSSIP_POLL, &mut matches)
                .await
                .is_some()
        {
            return;
        }
        assert!(Instant::now() < deadline, "{expectation}");
        sleep(TCP_GOSSIP_POLL).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gossip_crosses_tcp_boundary() {
    let router_a = GossipRouter::new(32);
    let router_b = GossipRouter::new(32);

    let addr_a = local_addr();
    let addr_b = local_addr();

    let identity_a = PeerIdentity::generate(b"p2p-integration-a");
    let identity_b = PeerIdentity::generate(b"p2p-integration-b");

    let service_a = P2PService::new(
        identity_a,
        addr_a,
        vec![],
        Vec::new(),
        router_a.handle(),
        64,
        peer_store("a"),
        RelayConfig::default(),
        NatTraversalConfig::disabled(addr_a),
    );
    let service_b = P2PService::new(
        identity_b,
        addr_b,
        vec![addr_a.to_string()],
        Vec::new(),
        router_b.handle(),
        64,
        peer_store("b"),
        RelayConfig::default(),
        NatTraversalConfig::disabled(addr_b),
    );

    let task_a = tokio::spawn(service_a.run());
    let task_b = tokio::spawn(service_b.run());

    let payload = b"integration-payload".to_vec();
    let tx_handle = router_a.handle();
    let mut rx = router_b.handle().subscribe();
    retry_broadcast_until(
        || tx_handle.broadcast_transaction(payload.clone()).is_ok(),
        &mut rx,
        |message| matches!(message, GossipMessage::Transaction(bytes) if bytes == &payload),
        "remote router received message",
    )
    .await;

    task_a.abort();
    task_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unverified_suggestion_stays_local_across_authenticated_tcp_sessions() {
    use network::p2p::{Connection, CoordinationMessage, WireMessage};
    use tokio::net::TcpStream;

    async fn sync_messages(peer: &mut Connection<TcpStream>) {
        peer.send(WireMessage::Ping).await.unwrap();
        loop {
            match peer.recv().await.unwrap().unwrap() {
                WireMessage::Pong => return,
                WireMessage::Ping => peer.send(WireMessage::Pong).await.unwrap(),
                WireMessage::Coordinate(
                    CoordinationMessage::GetAddr { .. }
                    | CoordinationMessage::RelayRegistration { .. },
                ) => {}
                message => panic!("unexpected forwarding: {message:?}"),
            }
        }
    }

    let addr = local_addr();
    let path = std::env::temp_dir().join(format!("p2p_addr_{}.bin", random::<u64>()));
    let id = PeerIdentity::generate(b"hub");
    let hub = id.peer_id();
    // Keep both slots occupied so this loopback test never dials the public hint.
    let service = P2PService::new(
        id,
        addr,
        vec![],
        vec![],
        GossipRouter::new(8).handle(),
        2,
        peer_store_at(path.clone()),
        RelayConfig::default(),
        NatTraversalConfig::disabled(addr),
    );
    let task = tokio::spawn(service.run());
    timeout(TCP_GOSSIP_DEADLINE, async {
        let mut peers = vec![];
        for n in [1u8, 2] {
            let socket = loop {
                if let Ok(s) = TcpStream::connect(addr).await {
                    break s;
                }
                sleep(Duration::from_millis(10)).await;
            };
            let mut peer = Connection::new(socket);
            assert_eq!(
                peer.handshake_initiator(&PeerIdentity::generate(&[n; 32]))
                    .await
                    .unwrap(),
                hub
            );
            sync_messages(&mut peer).await;
            peers.push(peer);
        }
        let hint = public_advertised_addr(3, 30333);
        peers[0]
            .send(WireMessage::Coordinate(CoordinationMessage::Addr {
                addrs: vec![hint.into()],
            }))
            .await
            .unwrap();
        sync_messages(&mut peers[0]).await;
        peers[1]
            .send(WireMessage::Coordinate(CoordinationMessage::GetAddr {
                limit: 16,
            }))
            .await
            .unwrap();
        sync_messages(&mut peers[1]).await;
        assert!(
            !path.exists(),
            "unverified suggestion written to peer store"
        );
        task.abort();
    })
    .await
    .expect("authenticated exchange did not finish");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_gossip_is_imported_and_relayed_to_non_origin() {
    let router_a = GossipRouter::new(32);
    let router_b = GossipRouter::new(32);
    let router_c = GossipRouter::new(32);

    let addr_a = local_addr();
    let addr_b = local_addr();
    let addr_c = local_addr();

    let identity_a = PeerIdentity::generate(b"block-gossip-a");
    let identity_b = PeerIdentity::generate(b"block-gossip-b");
    let identity_c = PeerIdentity::generate(b"block-gossip-c");

    let service_a = P2PService::new(
        identity_a,
        addr_a,
        vec![],
        Vec::new(),
        router_a.handle(),
        64,
        peer_store("block-a"),
        RelayConfig::default(),
        NatTraversalConfig::disabled(addr_a),
    );
    let service_b = P2PService::new(
        identity_b,
        addr_b,
        vec![addr_a.to_string()],
        Vec::new(),
        router_b.handle(),
        64,
        peer_store("block-b"),
        RelayConfig::default(),
        NatTraversalConfig::disabled(addr_b),
    );
    let service_c = P2PService::new(
        identity_c,
        addr_c,
        vec![addr_b.to_string()],
        Vec::new(),
        router_c.handle(),
        64,
        peer_store("block-c"),
        RelayConfig::default(),
        NatTraversalConfig::disabled(addr_c),
    );

    let task_a = tokio::spawn(service_a.run());
    let task_b = tokio::spawn(service_b.run());
    let task_c = tokio::spawn(service_c.run());

    let payload = b"block-gossip-regossip".to_vec();
    let handle_a = router_a.handle();
    let handle_b = router_b.handle();
    let mut rx_b = router_b.handle().subscribe();
    let mut rx_c = router_c.handle().subscribe();
    let ready_payload = b"block-gossip-b-c-ready".to_vec();

    retry_broadcast_until(
        || {
            handle_b
                .broadcast_transaction(ready_payload.clone())
                .is_ok()
        },
        &mut rx_c,
        |message| matches!(message, GossipMessage::Transaction(bytes) if bytes == &ready_payload),
        "node C to receive readiness message from node B",
    )
    .await;

    retry_broadcast_until(
        || handle_a.broadcast_block(payload.clone()).is_ok(),
        &mut rx_b,
        |message| matches!(message, GossipMessage::Block(block) if block == &payload),
        "node B to receive block",
    )
    .await;

    retry_broadcast_until(
        || handle_a.broadcast_block(payload.clone()).is_ok(),
        &mut rx_c,
        |message| matches!(message, GossipMessage::Block(block) if block == &payload),
        "node C to receive block relayed by node B",
    )
    .await;

    task_a.abort();
    task_b.abort();
    task_c.abort();
}
