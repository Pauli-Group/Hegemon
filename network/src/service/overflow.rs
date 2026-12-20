//! One authenticated address reply for a caller that cannot get a live slot.
//! This path owns no peer session, protocol queues, or command sender.
use super::{
    CompactAddress, Connection, CoordinationMessage, NetworkError, P2PService, PeerIdentity,
    REFERRAL_LIMIT, WireMessage,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout, timeout_at};

const MAX_ACTIVE: usize = 32;
const STARTS_PER_SECOND: usize = 32;
const IP_COOLDOWN: Duration = Duration::from_secs(5);
const MAX_TRACKED_IPS: usize = STARTS_PER_SECOND * IP_COOLDOWN.as_secs() as usize;
const DEADLINE: Duration = Duration::from_secs(5);
// HNW1 + both enum tags + a varint u16 + the secure channel's tag fit easily.
const MAX_REQUEST_BYTES: usize = 64;

#[derive(Default)]
pub(super) struct Overflow {
    active: HashMap<IpAddr, JoinHandle<()>>,
    starts: HashMap<IpAddr, Instant>,
}

impl Drop for Overflow {
    fn drop(&mut self) {
        for task in self.active.values() {
            task.abort();
        }
    }
}

impl Overflow {
    // Only the listener calls this. Finished tasks no longer cost a slot, but
    // their starts still count, including fast failures and empty lookups.
    fn admit(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.active.retain(|_, task| !task.is_finished());
        if self.active.len() >= MAX_ACTIVE || self.active.contains_key(&ip) {
            return false;
        }
        self.starts
            .retain(|_, start| now.duration_since(*start) < IP_COOLDOWN);
        if self.starts.contains_key(&ip)
            || self.starts.len() >= MAX_TRACKED_IPS
            || self
                .starts
                .values()
                .filter(|&&start| now.duration_since(start) < Duration::from_secs(1))
                .count()
                >= STARTS_PER_SECOND
        {
            return false;
        }
        self.starts.insert(ip, now);
        true
    }

    pub(super) fn try_refer(
        &mut self,
        service: &P2PService,
        socket: TcpStream,
        addr: SocketAddr,
    ) -> bool {
        let now = Instant::now();
        let ip = addr.ip().to_canonical();
        if service.loopback_seeds_only || !self.admit(ip, now) {
            return false;
        }
        let referrals = service.verified_referrals(addr, REFERRAL_LIMIT);
        if referrals.is_empty() {
            return false;
        }
        let task = tokio::spawn(serve_until(
            now + DEADLINE,
            socket,
            service.identity.clone(),
            referrals,
        ));
        self.active.insert(ip, task);
        true
    }
}

async fn serve_until(
    deadline: Instant,
    socket: TcpStream,
    identity: PeerIdentity,
    referrals: Vec<SocketAddr>,
) {
    // One absolute deadline covers scheduling, handshake, request and write.
    // Any failure, cancellation or timeout drops the entire connection.
    let _ = timeout_at(deadline, refer_once(socket, identity, referrals)).await;
}

async fn refer_once(
    mut socket: TcpStream,
    identity: PeerIdentity,
    referrals: Vec<SocketAddr>,
) -> Result<(), NetworkError> {
    let mut connection = Connection::new(&mut socket);
    if connection.handshake_responder(&identity).await? == identity.peer_id() {
        return Ok(());
    }
    let Some(WireMessage::Coordinate(CoordinationMessage::GetAddr { limit })) =
        connection.recv_bounded(MAX_REQUEST_BYTES).await?
    else {
        return Ok(());
    };
    if limit == 0 {
        return Ok(());
    }
    let addrs = referrals
        .into_iter()
        .take(usize::from(limit).min(REFERRAL_LIMIT))
        .map(CompactAddress::from)
        .collect();
    connection
        .send(WireMessage::Coordinate(CoordinationMessage::Addr { addrs }))
        .await?;
    drop(connection);

    // Existing peers pipeline Addr and registration after GetAddr. Send FIN
    // first and discard a bounded tail to avoid resetting an unread reply.
    // No subsequent bytes are decoded or dispatched.
    socket.shutdown().await?;
    let _ = timeout(
        Duration::from_millis(100),
        tokio::io::copy(&mut socket.take(4096), &mut tokio::io::sink()),
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::test_service;
    use super::*;
    use tokio::net::TcpListener;

    async fn sockets() -> (TcpStream, TcpStream, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, addr) = listener.accept().await.unwrap();
        (client, server, addr)
    }

    fn fixture() -> P2PService {
        let mut service = test_service("overflow", 32);
        service.identity = PeerIdentity::generate_for_network(b"overflow-server", [9; 32]);
        for i in 1..=32 {
            let addr = SocketAddr::from(([8, 8, 8, i], 30333));
            let (tx, _rx) = tokio::sync::mpsc::channel(1);
            service
                .peer_manager
                .try_add_peer([i; 32], addr, tx, u64::from(i), true);
            service
                .outbound_since
                .insert(addr, std::time::Instant::now());
        }
        service
            .learned_addresses
            .insert("1.1.1.1:30333".parse().unwrap());
        assert!(!service.can_start_inbound_handshake(0));
        service
    }

    #[tokio::test]
    async fn full_service_answers_once_without_admitting_or_dispatching() {
        let service = fixture();
        let caller = PeerIdentity::generate_for_network(b"overflow-client", [9; 32]);
        for (limit, expected) in [(16, 16), (u16::MAX, 32)] {
            let mut overflow = Overflow::default();
            let (client, server, addr) = sockets().await;
            assert!(overflow.try_refer(&service, server, addr));
            let mut connection = Connection::new(client);
            assert_eq!(
                connection.handshake_initiator(&caller).await.unwrap(),
                service.identity.peer_id()
            );
            let hint = CompactAddress::from(SocketAddr::from(([0; 4], 30333)));
            for msg in [
                CoordinationMessage::GetAddr { limit },
                CoordinationMessage::Addr {
                    addrs: vec![hint.clone()],
                },
                CoordinationMessage::RelayRegistration {
                    reachable: vec![hint],
                },
            ] {
                connection.send(WireMessage::Coordinate(msg)).await.unwrap();
            }
            let Some(WireMessage::Coordinate(CoordinationMessage::Addr { addrs })) =
                connection.recv().await.unwrap()
            else {
                panic!("missing overflow reply");
            };
            assert_eq!(addrs.len(), expected);
            assert!(
                addrs
                    .iter()
                    .all(|a| service.outbound_since.contains_key(&a.to_socket_addr()))
            );
            assert!(connection.recv().await.unwrap().is_none());
            assert_eq!(service.peer_manager.peer_count(), 32);
            assert!(
                service
                    .peer_manager
                    .peer_address(&caller.peer_id())
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn overflow_requires_matching_network_nonself_and_getaddr_first() {
        let service = fixture();
        for (caller, first) in [
            (
                PeerIdentity::generate_for_network(b"other-net", [8; 32]),
                None,
            ),
            (service.identity.clone(), None),
            (
                PeerIdentity::generate_for_network(b"wrong-message", [9; 32]),
                Some(WireMessage::Ping),
            ),
        ] {
            let mut overflow = Overflow::default();
            let (client, server, addr) = sockets().await;
            assert!(overflow.try_refer(&service, server, addr));
            let mut connection = Connection::new(client);
            let result = connection.handshake_initiator(&caller).await;
            if caller.peer_id() != service.identity.peer_id() && first.is_none() {
                assert!(result.is_err());
                continue;
            }
            result.unwrap();
            if let Some(msg) = first {
                connection.send(msg).await.unwrap();
            }
            assert!(connection.recv().await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn overflow_rejects_large_prefix_without_waiting_for_body() {
        let service = fixture();
        let mut overflow = Overflow::default();
        let (mut client, server, addr) = sockets().await;
        assert!(overflow.try_refer(&service, server, addr));
        Connection::new(&mut client)
            .handshake_initiator(&PeerIdentity::generate_for_network(b"large", [9; 32]))
            .await
            .unwrap();
        client
            .write_u32(MAX_REQUEST_BYTES as u32 + 1)
            .await
            .unwrap();
        let n = timeout(Duration::from_secs(1), client.read(&mut [0]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn stalled_handshake_closes_at_deadline_and_releases_slot() {
        let service = fixture();
        let mut overflow = Overflow::default();
        let (mut client, server, addr) = sockets().await;
        let now = Instant::now();
        let task = tokio::spawn(serve_until(
            now + Duration::from_millis(25),
            server,
            service.identity.clone(),
            service.verified_referrals(addr, 1),
        ));
        overflow.active.insert(addr.ip(), task);
        assert!(!overflow.admit(addr.ip(), now));
        let n = timeout(Duration::from_secs(1), client.read(&mut [0]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        assert!(overflow.admit(addr.ip(), Instant::now()));
    }

    #[tokio::test]
    async fn no_overflow_for_rehearsals_or_unverified_candidates() {
        let mut service = fixture();
        let mut overflow = Overflow::default();
        service.loopback_seeds_only = true;
        let (_client, server, addr) = sockets().await;
        assert!(!overflow.try_refer(&service, server, addr));
        assert!(overflow.starts.is_empty());
        service.loopback_seeds_only = false;
        service.outbound_since.clear();
        let (_client, server, addr) = sockets().await;
        assert!(!overflow.try_refer(&service, server, addr));
        assert!(overflow.active.is_empty());
    }

    #[tokio::test]
    async fn active_slots_survive_rate_expiry_and_reject_mapped_aliases() {
        let service = fixture();
        let mut overflow = Overflow::default();
        let (_first, server, addr) = sockets().await;
        assert!(overflow.try_refer(&service, server, addr));
        let (_other, server, _) = sockets().await;
        let alias = "[::ffff:127.0.0.1]:49152".parse().unwrap();
        assert!(!overflow.try_refer(&service, server, alias));
        for i in 1..MAX_ACTIVE {
            let ip = IpAddr::from([10, 0, 0, i as u8]);
            overflow
                .active
                .insert(ip, tokio::spawn(std::future::pending()));
        }
        let later = Instant::now() + IP_COOLDOWN;
        assert!(!overflow.admit(IpAddr::from([10, 0, 0, 99]), later));
        assert_eq!(overflow.active.len(), MAX_ACTIVE);
    }

    #[test]
    fn starts_are_capped_across_rolling_windows_and_retained_ips_are_bounded() {
        let mut overflow = Overflow::default();
        let start = Instant::now();
        let first = IpAddr::from([10, 0, 0, 0]);
        for second in 0..IP_COOLDOWN.as_secs() {
            let now = start + Duration::from_secs(second);
            if second != 0 {
                assert!(!overflow.admit(first, now));
            }
            for i in 0..STARTS_PER_SECOND {
                assert!(overflow.admit(IpAddr::from([10, 0, second as u8, i as u8]), now));
            }
            assert!(!overflow.admit(
                IpAddr::from([10, 0, 0, 99]),
                now + Duration::from_millis(999),
            ));
        }
        assert_eq!(overflow.starts.len(), MAX_TRACKED_IPS);
        assert!(overflow.admit(first, start + IP_COOLDOWN));
        assert!(overflow.starts.len() < MAX_TRACKED_IPS);
    }
}
