mod bootstrap;
mod candidates;
mod dns;
mod overflow;
mod referrals;
mod retired;

use crate::nat::{NatTraversal, NatTraversalConfig, NatTraversalResult};
use crate::p2p::{CompactAddress, Connection, CoordinationMessage, WireMessage};
use crate::peer_manager::{
    AddPeerResult, PeerManager, PeerQueueError, PeerSessionId, PreparedPeerSend, QueuedWireMessage,
};
use crate::peer_store::PeerStore;
use crate::queue_budget::{ByteBudget, BytePermit};
use crate::{
    GossipHandle, GossipMessage, NetworkError, PeerId, PeerIdentity, ProtocolId, ProtocolMessage,
    wire,
};
use crypto::hashes::sha256;
use futures::future::BoxFuture;
use futures::stream::{BoxStream, FuturesUnordered, SelectAll, StreamExt as FuturesStreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{debug, error, info, warn};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectedPeerSnapshot {
    pub peer_id: PeerId,
    pub addr: SocketAddr,
}

pub struct ProtocolHandle {
    protocol_id: ProtocolId,
    outbound: ProtocolSender,
    inbound: mpsc::Receiver<QueuedInboundProtocolMessage>,
}

impl ProtocolHandle {
    /// Real bounded protocol queues without a transport identity or sockets.
    #[cfg(feature = "protocol-test-support")]
    pub fn isolated_for_test(protocol_id: ProtocolId) -> (impl Sized, Self) {
        let mut mux = ProtocolMultiplexer::new();
        let handle = mux.register(protocol_id);
        (mux, handle)
    }

    pub fn protocol_id(&self) -> ProtocolId {
        self.protocol_id
    }

    pub fn sender(&self) -> ProtocolSender {
        self.outbound.clone()
    }

    pub async fn send(&self, payload: Vec<u8>) -> Result<(), ProtocolQueueError> {
        self.outbound
            .send(DirectedProtocolMessage {
                target: None,
                message: ProtocolMessage {
                    protocol: self.protocol_id,
                    payload,
                },
            })
            .await
    }

    pub async fn send_to(
        &self,
        peer_id: PeerId,
        payload: Vec<u8>,
    ) -> Result<(), ProtocolQueueError> {
        self.outbound
            .send(DirectedProtocolMessage {
                target: Some(peer_id),
                message: ProtocolMessage {
                    protocol: self.protocol_id,
                    payload,
                },
            })
            .await
    }

    pub async fn recv(&mut self) -> Option<(PeerId, ProtocolMessage)> {
        self.inbound.recv().await.map(|queued| queued.message)
    }
}

#[derive(Clone)]
pub struct DirectedProtocolMessage {
    pub target: Option<PeerId>,
    pub message: ProtocolMessage,
}

#[derive(Clone)]
pub struct ProtocolSender {
    outbound: mpsc::Sender<QueuedDirectedProtocolMessage>,
    budget: ByteBudget,
}

#[derive(Debug)]
pub enum ProtocolQueueError {
    Full,
    Closed,
}

impl fmt::Display for ProtocolQueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => f.write_str("protocol queue full"),
            Self::Closed => f.write_str("protocol queue closed"),
        }
    }
}

impl std::error::Error for ProtocolQueueError {}

impl ProtocolSender {
    pub async fn send(&self, message: DirectedProtocolMessage) -> Result<(), ProtocolQueueError> {
        let queued = self.queue_message(message)?;
        self.outbound
            .send(queued)
            .await
            .map_err(|_| ProtocolQueueError::Closed)
    }

    pub fn try_send(&self, message: DirectedProtocolMessage) -> Result<(), ProtocolQueueError> {
        let queued = self.queue_message(message)?;
        self.outbound.try_send(queued).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => ProtocolQueueError::Full,
            mpsc::error::TrySendError::Closed(_) => ProtocolQueueError::Closed,
        })
    }

    fn queue_message(
        &self,
        message: DirectedProtocolMessage,
    ) -> Result<QueuedDirectedProtocolMessage, ProtocolQueueError> {
        let permit = self
            .budget
            .try_acquire(directed_protocol_message_queue_bytes(&message))
            .ok_or(ProtocolQueueError::Full)?;
        Ok(QueuedDirectedProtocolMessage {
            message,
            _permit: permit,
        })
    }
}

struct QueuedDirectedProtocolMessage {
    message: DirectedProtocolMessage,
    _permit: BytePermit,
}

// Preserve FIFO order within each session without allowing a slow peer's queue
// to suspend the service loop. Retained deliveries keep both byte permits, and
// intake stops before dequeueing at the global cap. A smaller per-peer cap
// rejects local excess work so one stalled target cannot occupy every slot.
const MAX_PENDING_PEER_DELIVERIES: usize = 64;
const MAX_PENDING_DELIVERIES_PER_PEER: usize = 8;
const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_INBOUND_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

type PeerDeliveryResult = (PeerId, PeerSessionId, Result<(), PeerQueueError>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerDeliveryAdmissionError {
    GlobalFull,
    PeerFull,
}

#[derive(Default)]
struct PendingPeerDeliveries {
    queued: HashMap<PeerId, VecDeque<(PreparedPeerSend, BytePermit)>>,
    active: HashSet<PeerId>,
    completions: FuturesUnordered<BoxFuture<'static, PeerDeliveryResult>>,
    retained: usize,
}

impl PendingPeerDeliveries {
    fn has_capacity(&self) -> bool {
        self.retained < MAX_PENDING_PEER_DELIVERIES
    }

    fn enqueue(
        &mut self,
        send: PreparedPeerSend,
        permit: BytePermit,
    ) -> Result<(), PeerDeliveryAdmissionError> {
        if !self.has_capacity() {
            return Err(PeerDeliveryAdmissionError::GlobalFull);
        }
        let peer = send.peer_id;
        let retained_for_peer = self.queued.get(&peer).map_or(0, VecDeque::len)
            + usize::from(self.active.contains(&peer));
        if retained_for_peer >= MAX_PENDING_DELIVERIES_PER_PEER {
            // Dropping both arguments releases both byte reservations. Local
            // overload neither attributes a fault to the peer nor disconnects it.
            return Err(PeerDeliveryAdmissionError::PeerFull);
        }
        self.queued
            .entry(peer)
            .or_default()
            .push_back((send, permit));
        self.retained += 1;
        self.start_next(peer);
        Ok(())
    }

    fn start_next(&mut self, peer: PeerId) {
        if self.active.contains(&peer) {
            return;
        }
        let Some((send, permit)) = self.queued.get_mut(&peer).and_then(VecDeque::pop_front) else {
            self.queued.remove(&peer);
            return;
        };
        self.active.insert(peer);
        self.completions.push(Box::pin(async move {
            let session = send.session_id;
            let _protocol_permit = permit;
            let result = timeout(PEER_WRITE_TIMEOUT, send.send())
                .await
                .unwrap_or(Err(PeerQueueError::Full));
            (peer, session, result)
        }));
    }

    fn finish(&mut self, peer: PeerId, failed_session: Option<PeerSessionId>) {
        self.active.remove(&peer);
        self.retained -= 1;
        if let Some(session) = failed_session {
            if let Some(queue) = self.queued.get_mut(&peer) {
                let before = queue.len();
                queue.retain(|(send, _)| send.session_id != session);
                self.retained -= before - queue.len();
            }
        }
        self.start_next(peer);
    }
}

struct QueuedInboundProtocolMessage {
    message: (PeerId, ProtocolMessage),
    _permit: BytePermit,
}

struct QueuedP2PMessage {
    peer_id: PeerId,
    session_id: PeerSessionId,
    msg: WireMessage,
    _permit: BytePermit,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RelayConfig {
    pub allow_relay: bool,
    pub relays: Vec<String>,
}

struct ProtocolMultiplexer {
    handlers: HashMap<ProtocolId, mpsc::Sender<QueuedInboundProtocolMessage>>,
    outbound: SelectAll<BoxStream<'static, QueuedDirectedProtocolMessage>>,
    outbound_budget: ByteBudget,
    inbound_budget: ByteBudget,
}

impl ProtocolMultiplexer {
    fn new() -> Self {
        Self {
            handlers: HashMap::new(),
            outbound: SelectAll::new(),
            outbound_budget: ByteBudget::new(MAX_PROTOCOL_OUTBOUND_QUEUE_BYTES),
            inbound_budget: ByteBudget::new(MAX_PROTOCOL_INBOUND_QUEUE_BYTES),
        }
    }

    fn register(&mut self, protocol_id: ProtocolId) -> ProtocolHandle {
        let (outbound_tx, outbound_rx) = mpsc::channel(PROTOCOL_CHANNEL_CAPACITY);
        let (inbound_tx, inbound_rx) = mpsc::channel(PROTOCOL_CHANNEL_CAPACITY);

        let stream = ReceiverStream::new(outbound_rx).boxed();

        self.handlers.insert(protocol_id, inbound_tx);
        self.outbound.push(stream);

        ProtocolHandle {
            protocol_id,
            outbound: ProtocolSender {
                outbound: outbound_tx,
                budget: self.outbound_budget.clone(),
            },
            inbound: inbound_rx,
        }
    }

    fn has_protocols(&self) -> bool {
        !self.handlers.is_empty()
    }

    async fn next_outbound(&mut self) -> Option<QueuedDirectedProtocolMessage> {
        FuturesStreamExt::next(&mut self.outbound).await
    }

    async fn dispatch_inbound(&mut self, peer_id: PeerId, msg: ProtocolMessage) {
        if let Some(handler) = self.handlers.get(&msg.protocol) {
            let bytes = protocol_message_queue_bytes(&msg);
            let Some(permit) = self.inbound_budget.try_acquire(bytes) else {
                warn!(
                    protocol = msg.protocol,
                    payload_bytes = msg.payload.len(),
                    "dropping protocol message over inbound byte queue budget"
                );
                return;
            };
            let protocol = msg.protocol;
            let payload_bytes = msg.payload.len();
            if let Err(error) = handler.try_send(QueuedInboundProtocolMessage {
                message: (peer_id, msg),
                _permit: permit,
            }) {
                let reason = match &error {
                    mpsc::error::TrySendError::Full(_) => "full",
                    mpsc::error::TrySendError::Closed(_) => "closed",
                };
                // Drop releases this message's byte reservation. Native sync
                // requests/rebroadcasts own retries; this is not an ACK.
                drop(error);
                warn!(
                    ?peer_id,
                    protocol,
                    payload_bytes,
                    reason,
                    "dropped inbound protocol delivery; handler queue unavailable"
                );
            }
        } else {
            warn!(
                protocol = msg.protocol,
                "no handler registered for protocol"
            );
        }
    }
}

enum P2PCommand {
    NewPeer {
        peer_id: PeerId,
        addr: SocketAddr,
        tx: mpsc::Sender<QueuedWireMessage>,
        session_id: PeerSessionId,
        inbound: bool,
        admit: oneshot::Sender<Admission>,
    },
    Message {
        queued: QueuedP2PMessage,
    },
    PeerDisconnected {
        peer_id: PeerId,
        addr: SocketAddr,
        session_id: PeerSessionId,
        inbound: bool,
    },
    DialDisconnected {
        addr: SocketAddr,
    },
    DialFailed {
        addr: SocketAddr,
    },
    InboundHandshakeFailed {
        invalid_signature: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Admission {
    Run,
    Reject,
    CallbackVerified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerRunOutcome {
    CallbackVerified,
    AdmissionRejected,
    Disconnected,
}

#[derive(Clone, Copy, Debug)]
struct DialRetryState {
    failures: u32,
    retry_after: Instant,
}

fn jittered(base: Duration) -> Duration {
    // Positive jitter never shortens the retry floor.
    base + Duration::from_millis(rand::random::<u64>() % (1 + base.as_millis() as u64 / 5))
}

fn next_dial_retry_state(previous: Option<&DialRetryState>, now: Instant) -> DialRetryState {
    let failures = previous.map_or(1, |state| state.failures.saturating_add(1));
    let exponent = failures.saturating_sub(1).min(8);
    let delay = OPPORTUNISTIC_RETRY_BASE
        .saturating_mul(1u32 << exponent)
        .min(OPPORTUNISTIC_RETRY_MAX);
    DialRetryState {
        failures,
        retry_after: now + jittered(delay),
    }
}

fn is_expected_peer_disconnect(error: &NetworkError) -> bool {
    matches!(
        error,
        NetworkError::Io(io_error)
            if matches!(
                io_error.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            )
    )
}

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const DISCOVERY_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RECONNECT_BASE: Duration = Duration::from_secs(2);
const RECONNECT_MAX: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INBOUND_HANDSHAKES: usize = 32;
// Unsolicited and legacy announcements stay compatible with v0.12.0.
const ADDRESS_EXCHANGE_LIMIT: usize = 16;
const REFERRAL_LIMIT: usize = 32;
const ADDRESS_RATE_LIMIT: Duration = Duration::from_secs(5);
const PUNCH_RATE_LIMIT: Duration = Duration::from_secs(5);
const RATE_LIMIT_STATE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_RATE_LIMIT_STATE_PEERS: usize = 4096;
const RATE_LIMIT_STATE_PEER_MULTIPLIER: usize = 4;
const OPPORTUNISTIC_BATCH: usize = 4;
const MAX_INFLIGHT_OPPORTUNISTIC_DIALS: usize = 16;
const OPPORTUNISTIC_RETRY_BASE: Duration = Duration::from_secs(30);
const OPPORTUNISTIC_RETRY_MAX: Duration = Duration::from_secs(15 * 60);
const DISCOVERY_QUERY_BATCH: usize = 8;
const RECENT_RECONNECT_LIMIT: usize = 16;
const SEEN_GOSSIP_LIMIT: usize = 4096;
const MAX_LEARNED_ADDRESSES: usize = 1024;
const MAX_LEARNED_ADDRESSES_PER_IP: usize = 4;
const P2P_COMMAND_CHANNEL_CAPACITY: usize = 4096;
const PROTOCOL_CHANNEL_CAPACITY: usize = 1024;
const PROOF_PROTOCOL_QUEUE_FRAME_SLOTS: usize = 16;
const MAX_PROTOCOL_OUTBOUND_QUEUE_BYTES: usize =
    wire::MAX_WIRE_FRAME_LEN * PROOF_PROTOCOL_QUEUE_FRAME_SLOTS;
const MAX_PROTOCOL_INBOUND_QUEUE_BYTES: usize =
    wire::MAX_WIRE_FRAME_LEN * PROOF_PROTOCOL_QUEUE_FRAME_SLOTS;
const MAX_P2P_COMMAND_QUEUE_BYTES: usize =
    wire::MAX_WIRE_FRAME_LEN * PROOF_PROTOCOL_QUEUE_FRAME_SLOTS;

pub(crate) fn rate_limit_state_retained_before_insert(
    current_entries: usize,
    max_entries: usize,
) -> usize {
    if max_entries == 0 {
        0
    } else {
        current_entries.min(max_entries.saturating_sub(1))
    }
}

pub(crate) fn rate_limit_state_entries_after_insert(
    current_entries: usize,
    max_entries: usize,
) -> usize {
    if max_entries == 0 {
        0
    } else {
        rate_limit_state_retained_before_insert(current_entries, max_entries).saturating_add(1)
    }
}

static NEXT_PEER_SESSION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct SeenGossipCache {
    order: VecDeque<[u8; 32]>,
    set: HashSet<[u8; 32]>,
}

impl SeenGossipCache {
    fn insert(&mut self, key: [u8; 32]) -> bool {
        if self.set.contains(&key) {
            return false;
        }
        if self.order.len() >= SEEN_GOSSIP_LIMIT
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        self.order.push_back(key);
        self.set.insert(key);
        true
    }
}

pub struct P2PService {
    identity: PeerIdentity,
    addr: SocketAddr,
    seeds: Vec<String>,
    bootstrap: bootstrap::Bootstrap,
    resolved_seed_ips: HashSet<IpAddr>,
    outbound_since: HashMap<SocketAddr, Instant>,
    loopback_seeds_only: bool,
    imported_peers: Vec<String>,
    gossip: GossipHandle,
    peer_manager: PeerManager,
    peer_store: PeerStore,
    protocol_mux: ProtocolMultiplexer,
    nat_config: NatTraversalConfig,
    nat_result: Option<NatTraversalResult>,
    relay_config: RelayConfig,
    advertised_addrs: Vec<SocketAddr>,
    // Only successful outbound targets enter this set.
    learned_addresses: HashSet<SocketAddr>,
    candidates: candidates::CandidatePool,
    candidate_starts: VecDeque<Instant>,
    // At most one verified callback per live inbound peer.
    confirmed_listeners: HashMap<PeerId, SocketAddr>,
    last_addr_request: HashMap<PeerId, Instant>,
    awaiting_referral: HashMap<PeerId, Instant>,
    last_addr_announcement: HashMap<PeerId, Instant>,
    last_relay_registration: HashMap<PeerId, Instant>,
    last_punch_request: HashMap<PeerId, Instant>,
    seen_gossip: SeenGossipCache,
    inbound_message_budget: ByteBudget,
    persistent_dial_addresses: HashSet<SocketAddr>,
    inflight_dial_addresses: HashSet<SocketAddr>,
    dial_retry: HashMap<SocketAddr, DialRetryState>,
    dial_retry_by_ip: HashMap<IpAddr, DialRetryState>,
    dial_candidate_cursor: usize,
    discovery_cursor: usize,
    peer_count_observer: Option<Arc<AtomicUsize>>,
    peer_snapshot_observer: Option<Arc<RwLock<Vec<ConnectedPeerSnapshot>>>>,
}

impl P2PService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identity: PeerIdentity,
        addr: SocketAddr,
        seeds: Vec<String>,
        imported_peers: Vec<String>,
        gossip: GossipHandle,
        max_peers: usize,
        peer_store: PeerStore,
        relay_config: RelayConfig,
        nat_config: NatTraversalConfig,
    ) -> Self {
        Self {
            identity,
            addr,
            seeds,
            bootstrap: bootstrap::Bootstrap::default(),
            resolved_seed_ips: HashSet::new(),
            outbound_since: HashMap::new(),
            loopback_seeds_only: false,
            imported_peers,
            gossip,
            peer_manager: PeerManager::new(max_peers),
            peer_store,
            protocol_mux: ProtocolMultiplexer::new(),
            nat_config,
            nat_result: None,
            relay_config,
            advertised_addrs: Vec::new(),
            learned_addresses: HashSet::new(),
            candidates: Default::default(),
            candidate_starts: VecDeque::new(),
            confirmed_listeners: HashMap::new(),
            last_addr_request: HashMap::new(),
            awaiting_referral: HashMap::new(),
            last_addr_announcement: HashMap::new(),
            last_relay_registration: HashMap::new(),
            last_punch_request: HashMap::new(),
            seen_gossip: SeenGossipCache::default(),
            inbound_message_budget: ByteBudget::new(MAX_P2P_COMMAND_QUEUE_BYTES),
            persistent_dial_addresses: HashSet::new(),
            inflight_dial_addresses: HashSet::new(),
            dial_retry: HashMap::new(),
            dial_retry_by_ip: HashMap::new(),
            dial_candidate_cursor: 0,
            discovery_cursor: 0,
            peer_count_observer: None,
            peer_snapshot_observer: None,
        }
    }

    /// Restrict a disposable rehearsal to its explicitly configured tunnels.
    /// Validate literals before any hostname resolution or NAT activity.
    pub fn restrict_to_loopback_seeds(&mut self) -> Result<(), NetworkError> {
        if !self.addr.ip().is_loopback()
            || !self.imported_peers.is_empty()
            || !self.relay_config.relays.is_empty()
            || self.relay_config.allow_relay
            || self.seeds.iter().any(|seed| {
                !seed
                    .parse::<SocketAddr>()
                    .is_ok_and(|addr| addr.ip().is_loopback() && addr.port() != 0)
            })
        {
            return Err(NetworkError::Handshake(
                "rehearsal requires a loopback listener and numeric loopback seeds only",
            ));
        }
        self.nat_config = NatTraversalConfig::disabled(self.addr);
        self.loopback_seeds_only = true;
        Ok(())
    }

    fn permits_persistent_dial(&self, addr: SocketAddr) -> bool {
        !self.loopback_seeds_only
            || (addr.ip().is_loopback()
                && self
                    .seeds
                    .iter()
                    .any(|seed| seed.parse::<SocketAddr>().ok() == Some(addr)))
    }

    pub fn register_protocol(&mut self, protocol_id: ProtocolId) -> ProtocolHandle {
        self.protocol_mux.register(protocol_id)
    }

    pub fn set_peer_count_observer(&mut self, observer: Arc<AtomicUsize>) {
        observer.store(self.peer_manager.peer_count(), Ordering::Relaxed);
        self.peer_count_observer = Some(observer);
    }

    pub fn set_peer_snapshot_observer(
        &mut self,
        observer: Arc<RwLock<Vec<ConnectedPeerSnapshot>>>,
    ) {
        if let Ok(mut snapshot) = observer.write() {
            *snapshot = self.connected_peer_snapshots();
        }
        self.peer_snapshot_observer = Some(observer);
    }

    fn connected_peer_snapshots(&self) -> Vec<ConnectedPeerSnapshot> {
        self.peer_manager
            .connected_peers()
            .into_iter()
            .map(|(peer_id, addr)| ConnectedPeerSnapshot { peer_id, addr })
            .collect()
    }

    fn publish_peer_state(&self) {
        if let Some(observer) = &self.peer_count_observer {
            observer.store(self.peer_manager.peer_count(), Ordering::Relaxed);
        }
        if let Some(observer) = &self.peer_snapshot_observer
            && let Ok(mut snapshot) = observer.write()
        {
            *snapshot = self.connected_peer_snapshots();
        }
    }

    /// Fail synchronously before a caller starts an isolated network task.
    pub fn validate_seed_context(&self) -> Result<(), NetworkError> {
        retired::check(
            &self.identity,
            self.seeds
                .iter()
                .chain(&self.imported_peers)
                .chain(&self.relay_config.relays),
        )
    }

    pub async fn run(mut self) -> Result<(), NetworkError> {
        self.validate_seed_context()?;
        let listener = TcpListener::bind(self.addr)
            .await
            .map_err(|_| NetworkError::Handshake("failed to bind p2p port"))?;

        info!("p2p service listening on {}", self.addr);

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<P2PCommand>(P2P_COMMAND_CHANNEL_CAPACITY);

        let nat_result = NatTraversal::attempt_mapping(&self.nat_config).await;
        self.advertised_addrs = nat_result.external_addresses.clone();
        if let Some(listen_advertised) = dialable_listen_addr(self.addr)
            && !self.advertised_addrs.contains(&listen_advertised)
        {
            self.advertised_addrs.push(listen_advertised);
        }
        self.peer_manager
            .record_static_addresses(self.advertised_addrs.iter().copied());
        let _ = self
            .gossip
            .broadcast_addresses(self.advertised_addrs.clone());
        self.nat_result = Some(nat_result);

        self.peer_store.load()?;
        let loaded_addresses = self.peer_store.addresses();
        let admitted_addresses = self.admit_learned_addresses(loaded_addresses.iter().copied());
        let admitted_set: HashSet<_> = admitted_addresses.iter().copied().collect();
        self.peer_store.remove_addresses(
            loaded_addresses
                .iter()
                .copied()
                .filter(|addr| !admitted_set.contains(addr)),
        )?;
        self.peer_manager
            .record_static_addresses(self.learned_addresses.iter().copied());
        let local_addrs: HashSet<_> = self.advertised_addrs.iter().copied().collect();
        self.peer_store
            .remove_addresses(local_addrs.iter().copied())?;

        let imported_peers =
            Self::resolve_seeds(self.imported_peers.clone(), self.addr.port()).await;
        if !imported_peers.is_empty() {
            self.peer_manager
                .record_static_addresses(imported_peers.iter().copied());
        }

        let relays = Self::resolve_seeds(self.relay_config.relays.clone(), self.addr.port()).await;
        let mut seed_updates = self.configure_bootstrap(imported_peers, relays, cmd_tx.clone());
        self.start_cached_peers(cmd_tx.clone())?;
        let mut bootstrap_tick = interval(bootstrap::TICK);
        bootstrap_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut overflow = overflow::Overflow::default();

        let mut gossip_rx = self.gossip.subscribe();
        let mut heartbeat = interval(HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut discovery_refresh = interval(DISCOVERY_REFRESH_INTERVAL);
        discovery_refresh.set_missed_tick_behavior(MissedTickBehavior::Delay);
        discovery_refresh.tick().await;
        let inbound_handshakes = Arc::new(Semaphore::new(self.inbound_handshake_backlog_limit()));
        let mut pending_inbound_handshakes = 0usize;
        let mut incoming = 0u64;
        let mut invalid_signatures = 0u64;
        let mut pending_deliveries = PendingPeerDeliveries::default();

        loop {
            tokio::select! {
                Some(targets) = seed_updates.recv() => {
                    self.update_seed_targets(targets);
                    self.maintain_bootstrap(cmd_tx.clone());
                }
                _ = bootstrap_tick.tick() => {
                    self.awaiting_referral.retain(|_, sent| sent.elapsed() <= HEARTBEAT_INTERVAL);
                    self.maintain_bootstrap(cmd_tx.clone());
                }
                // Accept incoming connections
                Ok((socket, addr)) = listener.accept() => {
                    incoming += 1;
                    info!("incoming connection from {}", addr);
                    if !self.can_start_inbound_handshake(pending_inbound_handshakes) {
                        if overflow.try_refer(&self, socket, addr) {
                            debug!(%addr, "servicing bounded discovery at capacity");
                            continue;
                        }
                        warn!(
                            addr = %addr,
                            live_peers = self.peer_manager.peer_count(),
                            pending = pending_inbound_handshakes,
                            max_peers = self.peer_manager.max_peers(),
                            "dropping inbound connection over peer admission capacity"
                        );
                        continue;
                    }
                    match inbound_handshakes.clone().try_acquire_owned() {
                        Ok(permit) => {
                            pending_inbound_handshakes =
                                pending_inbound_handshakes.saturating_add(1);
                            self.spawn_accept(
                                socket,
                                addr,
                                self.identity.clone(),
                                cmd_tx.clone(),
                                permit,
                            );
                        }
                        Err(_) => {
                            warn!(
                                addr = %addr,
                                limit = self.inbound_handshake_backlog_limit(),
                                "dropping inbound connection over handshake backlog cap"
                            );
                        }
                    }
                }

                // Handle commands (NewPeer, Message, Disconnect)
                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
                        P2PCommand::NewPeer {
                            peer_id,
                            addr,
                            tx,
                            session_id,
                            inbound,
                            admit,
                        } => {
                            if inbound {
                                pending_inbound_handshakes =
                                    pending_inbound_handshakes.saturating_sub(1);
                            }
                            if peer_id == self.identity.peer_id() {
                                warn!(
                                    %addr,
                                    session_id,
                                    "rejecting self peer connection"
                                );
                                let _ = admit.send(Admission::Reject);
                                continue;
                            }
                            // An authenticated callback confirms a listening port
                            // without replacing an existing inbound session.
                            if !inbound && self.confirm_listener(peer_id, addr)? {
                                let _ = admit.send(Admission::CallbackVerified);
                                self.advertise_new_peer_to_others(peer_id, addr).await;
                                continue;
                            }
                            if !self.can_admit_during_recovery(addr, inbound) {
                                debug!(%addr, "preserving the final slot for seed recovery");
                                let _ = admit.send(Admission::Reject);
                                continue;
                            }
                            info!("peer connected: {} ({:?})", addr, peer_id);
                            let admission = self.peer_manager.try_add_peer(
                                peer_id,
                                addr,
                                tx,
                                session_id,
                                !inbound,
                            );
                            match admission {
                                AddPeerResult::Accepted => {
                                    self.record_peer_admission(addr, inbound);
                                    if !inbound {
                                        self.outbound_since.insert(addr, Instant::now());
                                    }
                                    let _ = admit.send(Admission::Run);
                                }
                                AddPeerResult::Duplicate(active_session) => {
                                    warn!(
                                        ?peer_id,
                                        active_session,
                                        rejected_session = session_id,
                                        "rejecting duplicate peer session"
                                    );
                                    let _ = admit.send(Admission::Reject);
                                    continue;
                                }
                                AddPeerResult::RejectedAtCapacity => {
                                    warn!(
                                        ?peer_id,
                                        %addr,
                                        max_peers = self.peer_manager.max_peers(),
                                        "rejecting peer over live-session cap"
                                    );
                                    let _ = admit.send(Admission::Reject);
                                    self.publish_peer_state();
                                    continue;
                                }
                            }
                            self.publish_peer_state();
                            if !inbound && is_dialable_addr(addr) {
                                self.candidates.remove(&addr);
                                self.peer_store.record_connected(addr)?;
                                self.admit_learned_addresses([addr]);
                            }
                            self.request_addresses(peer_id).await;
                            if !inbound && is_dialable_addr(addr) {
                                self.advertise_new_peer_to_others(peer_id, addr)
                                    .await;
                            }

                            let registration = CoordinationMessage::RelayRegistration {
                                reachable: self
                                    .advertised_addrs
                                    .iter()
                                    .take(ADDRESS_EXCHANGE_LIMIT)
                                    .copied()
                                    .map(CompactAddress::from)
                                    .collect(),
                            };
                            let _ = self
                                .peer_manager
                                .send_to(&peer_id, WireMessage::Coordinate(registration))
                                .await;
                        }
                        P2PCommand::PeerDisconnected {
                            peer_id,
                            addr,
                            session_id,
                            inbound,
                        } => {
                            info!("peer disconnected: {} ({:?})", addr, peer_id);
                            if let Some(active_addr) =
                                self.peer_manager.remove_peer_session(&peer_id, session_id)
                            {
                                self.prune_rate_limit_maps_for_peer(&peer_id);
                                if !inbound {
                                    self.outbound_since.remove(&active_addr);
                                }
                                if !inbound && is_dialable_addr(active_addr) {
                                    self.peer_store.record_disconnected(active_addr)?;
                                }
                            } else {
                                warn!(
                                    ?peer_id,
                                    session_id,
                                    "ignored disconnect from inactive peer session"
                                );
                            }
                            self.publish_peer_state();
                        }
                        P2PCommand::DialDisconnected { addr } => {
                            // An intentional release isn't a failed seed. Fallback
                            // must be able to dial immediately after loss of routes.
                            if !self.bootstrap.intentionally_retired(&addr) {
                                self.record_dial_failure(addr);
                            }
                        }
                        P2PCommand::DialFailed { addr } => {
                            self.record_dial_failure(addr);
                        }
                        P2PCommand::Message {
                            queued,
                        } => {
                            let QueuedP2PMessage {
                                peer_id,
                                session_id,
                                msg,
                                _permit,
                            } = queued;
                            if !self.peer_manager.is_active_session(&peer_id, session_id) {
                                warn!(
                                    ?peer_id,
                                    session_id,
                                    "ignored message from inactive peer session"
                                );
                                continue;
                            }
                            self.peer_manager.mark_heartbeat(&peer_id);
                            match msg {
                                WireMessage::Gossip(gossip_msg) => {
                                    self.handle_inbound_gossip(peer_id, gossip_msg).await?;
                                }
                                WireMessage::Ping => {
                                    self.peer_manager.send_to(&peer_id, WireMessage::Pong).await;
                                }
                                WireMessage::Pong => {}
                                WireMessage::AddrExchange(addrs) => {
                                    if addrs.len() > ADDRESS_EXCHANGE_LIMIT {
                                        warn!(
                                            count = addrs.len(),
                                            limit = ADDRESS_EXCHANGE_LIMIT,
                                            "rejected legacy addr-exchange list before conversion"
                                        );
                                        continue;
                                    }
                                    let addrs: Vec<_> = addrs
                                        .into_iter()
                                        .map(|addr| addr.to_socket_addr())
                                        .collect();
                                    if let Some(addrs) =
                                        self.accept_peer_addresses(peer_id, addrs, "legacy addr-exchange")
                                    {
                                        self.remember_peer_addresses(peer_id, addrs, false);
                                    }
                                }
                                WireMessage::Coordinate(msg) => {
                                    self.handle_coordination(peer_id, msg, cmd_tx.clone())
                                        .await;
                                }
                                WireMessage::Proto(proto_msg) => {
                                    debug!(
                                        protocol = proto_msg.protocol,
                                        peer = ?peer_id,
                                        payload_bytes = proto_msg.payload.len(),
                                        "dispatching inbound protocol message"
                                    );
                                    self.protocol_mux
                                        .dispatch_inbound(peer_id, proto_msg)
                                        .await;
                                }
                            }
                        }
                        P2PCommand::InboundHandshakeFailed { invalid_signature } => {
                            invalid_signatures += u64::from(invalid_signature);
                            pending_inbound_handshakes =
                                pending_inbound_handshakes.saturating_sub(1);
                        }
                    }
                }

                // Handle messages from local node (GossipRouter)
                Ok(msg) = gossip_rx.recv() => {
                    self.handle_local_gossip(msg).await?;
                }

                // Handle protocol messages from registered components
                Some(outbound) = self.protocol_mux.next_outbound(), if self.protocol_mux.has_protocols() && pending_deliveries.has_capacity() => {
                    let QueuedDirectedProtocolMessage { message: outbound, _permit } = outbound;
                    debug!(
                        protocol = outbound.message.protocol,
                        target = ?outbound.target,
                        payload_bytes = outbound.message.payload.len(),
                        "queueing outbound protocol message"
                    );
                    match outbound.target {
                        Some(peer_id) => {
                            match self.peer_manager.prepare_reliable_send(
                                &peer_id, WireMessage::Proto(outbound.message),
                            ) {
                                Ok(send) => {
                                    if let Err(reason) = pending_deliveries.enqueue(send, _permit) {
                                        warn!(?peer_id, ?reason, "rejected directed protocol delivery at local pending capacity");
                                    }
                                }
                                Err(err) => warn!(?peer_id, ?err, "could not retain directed protocol delivery"),
                            }
                        }
                        None => {
                            self.peer_manager.broadcast(WireMessage::Proto(outbound.message)).await;
                        }
                    }
                }

                Some((peer_id, session_id, result)) = pending_deliveries.completions.next(), if !pending_deliveries.completions.is_empty() => {
                    let failed = result.is_err();
                    if let Err(err) = result {
                        warn!(?peer_id, session_id, ?err, "bounded directed protocol delivery failed; closing its peer session");
                        if let Some(addr) = self.peer_manager.remove_peer_session(&peer_id, session_id) {
                            self.prune_rate_limit_maps_for_peer(&peer_id);
                            if self.outbound_since.remove(&addr).is_some() && is_dialable_addr(addr) {
                                self.peer_store.record_disconnected(addr)?;
                            }
                            self.publish_peer_state();
                        }
                    }
                    pending_deliveries.finish(peer_id, failed.then_some(session_id));
                }

                _ = heartbeat.tick() => {
                    if incoming > 0 || invalid_signatures > 0 {
                        info!(incoming, invalid_signatures, pending_inbound_handshakes,
                            unverified = self.candidates.len(),
                            "inbound handshake events since last heartbeat; check network and manifest on repeated invalid signatures");
                        incoming = 0;
                        invalid_signatures = 0;
                    }
                    self.peer_manager.ping_all().await;
                    let stale_peers = self.peer_manager.prune_stale(HEARTBEAT_TIMEOUT);
                    let pruned_any = !stale_peers.is_empty();
                    for (peer_id, addr) in stale_peers {
                        warn!("peer timed out: {} ({:?})", addr, peer_id);
                        self.prune_rate_limit_maps_for_peer(&peer_id);
                        if self.outbound_since.remove(&addr).is_some() && is_dialable_addr(addr) {
                            self.peer_store.record_disconnected(addr)?;
                        }
                    }
                    if pruned_any {
                        self.publish_peer_state();
                    }
                    self.dial_learned_candidates(cmd_tx.clone());
                }

                _ = discovery_refresh.tick() => {
                    self.refresh_peer_discovery(cmd_tx.clone()).await;
                }
            }
        }
    }

    async fn request_addresses(&mut self, peer_id: PeerId) {
        let now = Instant::now();
        let cap = self.rate_limit_state_cap();
        Self::prune_rate_limit_map(&mut self.awaiting_referral, now, cap);
        self.awaiting_referral.insert(peer_id, now);
        let get_addr = CoordinationMessage::GetAddr {
            limit: REFERRAL_LIMIT as u16,
        };
        self.peer_manager
            .send_to(&peer_id, WireMessage::Coordinate(get_addr))
            .await;
    }

    async fn refresh_peer_discovery(&mut self, cmd_tx: mpsc::Sender<P2PCommand>) {
        for peer_id in self.next_discovery_peers(DISCOVERY_QUERY_BATCH) {
            self.request_addresses(peer_id).await;
        }
        self.dial_learned_candidates(cmd_tx);
    }

    fn spawn_connect(
        &self,
        addr: SocketAddr,
        identity: PeerIdentity,
        cmd_tx: mpsc::Sender<P2PCommand>,
    ) {
        // Startup may also have returned addresses from a persisted peer store.
        if !self.permits_persistent_dial(addr) {
            return;
        }
        let inbound_message_budget = self.inbound_message_budget.clone();
        tokio::spawn(async move {
            let mut backoff = RECONNECT_BASE;
            loop {
                match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                    Ok(Ok(socket)) => {
                        let mut connection = Connection::new(socket);
                        match timeout(HANDSHAKE_TIMEOUT, connection.handshake_initiator(&identity))
                            .await
                        {
                            Ok(Ok(peer_id)) => {
                                if peer_id == identity.peer_id() {
                                    warn!(%addr, "rejecting persistent self dial");
                                    break;
                                }
                                let session_id = next_peer_session_id();
                                let outcome = Self::run_peer_loop(
                                    connection,
                                    addr,
                                    peer_id,
                                    session_id,
                                    cmd_tx.clone(),
                                    false,
                                    inbound_message_budget.clone(),
                                )
                                .await;
                                backoff = match outcome {
                                    PeerRunOutcome::Disconnected => RECONNECT_BASE,
                                    PeerRunOutcome::AdmissionRejected => RECONNECT_MAX,
                                    PeerRunOutcome::CallbackVerified => break,
                                };
                            }
                            Ok(Err(e)) => {
                                backoff = backoff.max(OPPORTUNISTIC_RETRY_BASE);
                                warn!(
                                    "handshake failed with {}: {}; check --network and --network-manifest",
                                    addr, e
                                );
                            }
                            Err(_) => {
                                warn!("handshake timed out with {}", addr);
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        warn!("failed to connect to peer {}: {}", addr, e);
                    }
                    Err(_) => warn!("connection attempt timed out with {}", addr),
                }
                sleep(jittered(backoff)).await;
                backoff = (backoff * 2).min(OPPORTUNISTIC_RETRY_MAX);
            }
        });
    }

    fn spawn_accept(
        &self,
        socket: TcpStream,
        addr: SocketAddr,
        identity: PeerIdentity,
        cmd_tx: mpsc::Sender<P2PCommand>,
        permit: OwnedSemaphorePermit,
    ) {
        let inbound_message_budget = self.inbound_message_budget.clone();
        tokio::spawn(async move {
            let mut connection = Connection::new(socket);
            match timeout(HANDSHAKE_TIMEOUT, connection.handshake_responder(&identity)).await {
                Ok(Ok(peer_id)) => {
                    drop(permit);
                    let session_id = next_peer_session_id();
                    let _ = Self::run_peer_loop(
                        connection,
                        addr,
                        peer_id,
                        session_id,
                        cmd_tx,
                        true,
                        inbound_message_budget,
                    )
                    .await;
                }
                Ok(Err(e)) => {
                    drop(permit);
                    warn!("handshake failed with {}: {}", addr, e);
                    let _ = cmd_tx
                        .send(P2PCommand::InboundHandshakeFailed {
                            invalid_signature: matches!(e, NetworkError::InvalidSignature),
                        })
                        .await;
                }
                Err(_) => {
                    drop(permit);
                    warn!("handshake timed out with {}", addr);
                    let _ = cmd_tx
                        .send(P2PCommand::InboundHandshakeFailed {
                            invalid_signature: false,
                        })
                        .await;
                }
            }
        });
    }

    async fn run_peer_loop<S: AsyncRead + AsyncWrite + Unpin + Send>(
        connection: Connection<S>,
        addr: SocketAddr,
        peer_id: PeerId,
        session_id: PeerSessionId,
        cmd_tx: mpsc::Sender<P2PCommand>,
        inbound: bool,
        inbound_message_budget: ByteBudget,
    ) -> PeerRunOutcome {
        let (tx, mut rx) = mpsc::channel::<QueuedWireMessage>(100);
        let (admit, admitted) = oneshot::channel();
        if cmd_tx
            .send(P2PCommand::NewPeer {
                peer_id,
                addr,
                tx,
                session_id,
                inbound,
                admit,
            })
            .await
            .is_err()
        {
            return PeerRunOutcome::AdmissionRejected;
        }

        match admitted.await {
            Ok(Admission::Run) => {}
            Ok(Admission::CallbackVerified) => return PeerRunOutcome::CallbackVerified,
            _ => return PeerRunOutcome::AdmissionRejected,
        }

        let (mut writer, mut reader) = match connection.into_split() {
            Ok(halves) => halves,
            Err(error) => {
                warn!(%addr, %error, "could not split authenticated peer session");
                let _ = cmd_tx
                    .send(P2PCommand::PeerDisconnected {
                        peer_id,
                        addr,
                        session_id,
                        inbound,
                    })
                    .await;
                return PeerRunOutcome::Disconnected;
            }
        };
        // Keep each receive future alive across outbound activity. Cancellation
        // of a partially read/written frame is only allowed when BOTH halves are
        // discarded; the cipher counters/session must never be reused afterward.
        {
            let sending = async move {
                while let Some(msg) = rx.recv().await {
                    match timeout(PEER_WRITE_TIMEOUT, writer.send(msg.msg)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            if is_expected_peer_disconnect(&error) {
                                warn!(%addr, %error, "peer disconnected while sending");
                            } else {
                                error!(%addr, %error, "failed to send peer frame");
                            }
                            break;
                        }
                        Err(_) => {
                            warn!(%addr, "peer frame write deadline elapsed; closing both session halves");
                            break;
                        }
                    }
                }
            };
            let command_tx = cmd_tx.clone();
            let receiving = async move {
                loop {
                    match timeout(PEER_INBOUND_IDLE_TIMEOUT, reader.recv()).await {
                        Ok(Ok(Some(msg))) => {
                            let bytes = wire_message_queue_bytes(&msg);
                            let Some(permit) = inbound_message_budget.try_acquire(bytes) else {
                                warn!(%addr, ?peer_id, bytes, "dropping inbound p2p message over command byte budget");
                                continue;
                            };
                            let queued = QueuedP2PMessage {
                                peer_id,
                                session_id,
                                msg,
                                _permit: permit,
                            };
                            if !matches!(
                                timeout(
                                    PEER_WRITE_TIMEOUT,
                                    command_tx.send(P2PCommand::Message { queued })
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                warn!(%addr, "peer command queue deadline/closure; closing session");
                                break;
                            }
                        }
                        Ok(Ok(None)) => break,
                        Ok(Err(error)) => {
                            if is_expected_peer_disconnect(&error) {
                                warn!(%addr, %error, "peer disconnected while receiving");
                            } else {
                                error!(%addr, %error, "error receiving peer frame");
                            }
                            break;
                        }
                        Err(_) => {
                            warn!(%addr, "peer inbound idle deadline elapsed; closing both session halves");
                            break;
                        }
                    }
                }
            };
            tokio::pin!(sending, receiving);
            tokio::select! {
                _ = &mut sending => {},
                _ = &mut receiving => {},
            }
        }

        let _ = cmd_tx
            .send(P2PCommand::PeerDisconnected {
                peer_id,
                addr,
                session_id,
                inbound,
            })
            .await;
        PeerRunOutcome::Disconnected
    }

    fn inbound_handshake_backlog_limit(&self) -> usize {
        match self.peer_manager.max_peers() {
            0 => MAX_INBOUND_HANDSHAKES,
            max_peers => max_peers.min(MAX_INBOUND_HANDSHAKES),
        }
    }

    fn can_start_inbound_handshake(&self, pending_inbound_handshakes: usize) -> bool {
        if pending_inbound_handshakes >= self.inbound_handshake_backlog_limit() {
            return false;
        }
        match self.peer_manager.max_peers() {
            0 => true,
            max_peers => {
                self.peer_manager
                    .peer_count()
                    .saturating_add(pending_inbound_handshakes)
                    // Give pending outbound contacts a chance to finish even
                    // when a listener receives a burst of new connections.
                    .saturating_add(
                        self.inflight_dial_addresses
                            .len()
                            .min(max_peers / 8)
                            .max(self.bootstrap_reserve()),
                    )
                    < max_peers
            }
        }
    }

    async fn handle_inbound_gossip(
        &mut self,
        origin: PeerId,
        msg: GossipMessage,
    ) -> Result<(), NetworkError> {
        if let GossipMessage::Addresses(addrs) = msg {
            if let Some(addrs) = self.accept_peer_addresses(origin, addrs, "legacy address gossip")
            {
                self.remember_peer_addresses(origin, addrs, false);
            }
            // Never re-inject an unverified suggestion through the local router.
            return Ok(());
        }

        let Some(key) = gossip_message_key(&msg) else {
            return Ok(());
        };
        if !self.seen_gossip.insert(key) {
            return Ok(());
        }

        self.publish_gossip_locally(msg.clone());
        self.peer_manager
            .broadcast_except(Some(&origin), WireMessage::Gossip(msg))
            .await;
        Ok(())
    }

    async fn handle_local_gossip(&mut self, msg: GossipMessage) -> Result<(), NetworkError> {
        let msg = match msg {
            GossipMessage::Addresses(addrs) => {
                let Some(addrs) = self.accept_local_addresses(addrs, "local address gossip") else {
                    return Ok(());
                };
                let own: Vec<_> = addrs
                    .into_iter()
                    .filter(|a| self.advertised_addrs.contains(a))
                    .collect();
                if own.is_empty() {
                    return Ok(());
                }
                GossipMessage::Addresses(own)
            }
            msg => msg,
        };

        if self.peer_manager.peer_count() == 0 {
            return Ok(());
        }

        let Some(key) = gossip_message_key(&msg) else {
            return Ok(());
        };
        if !self.seen_gossip.insert(key) {
            return Ok(());
        }

        self.peer_manager.broadcast(WireMessage::Gossip(msg)).await;
        Ok(())
    }

    fn publish_gossip_locally(&self, msg: GossipMessage) {
        let _ = match msg {
            GossipMessage::Transaction(tx) => self.gossip.broadcast_transaction(tx),
            GossipMessage::Block(block) => self.gossip.broadcast_block(block),
            GossipMessage::Evidence(ev) => self.gossip.broadcast_evidence(ev),
            GossipMessage::Addresses(addrs) => self.gossip.broadcast_addresses(addrs),
        };
    }

    fn accept_peer_addresses(
        &mut self,
        peer_id: PeerId,
        addrs: Vec<SocketAddr>,
        source: &'static str,
    ) -> Option<Vec<SocketAddr>> {
        if addrs.len() > ADDRESS_EXCHANGE_LIMIT {
            warn!(
                source,
                count = addrs.len(),
                limit = ADDRESS_EXCHANGE_LIMIT,
                "rejected peer address list beyond allowed limit"
            );
            return None;
        }
        self.filter_announcement(peer_id, addrs, source)
    }

    fn filter_announcement(
        &mut self,
        peer_id: PeerId,
        addrs: Vec<SocketAddr>,
        source: &'static str,
    ) -> Option<Vec<SocketAddr>> {
        let filtered = self.sanitize_peer_addresses(addrs);
        if filtered.is_empty() {
            warn!(
                source,
                ?peer_id,
                "peer address announcement had no public addresses"
            );
            return None;
        }
        if self.address_announcement_rate_limited(&peer_id) {
            warn!(source, ?peer_id, "rate-limited peer address announcement");
            return None;
        }
        Some(filtered)
    }

    fn dial_learned_candidates(&mut self, cmd_tx: mpsc::Sender<P2PCommand>) {
        let candidates = self.reserve_dial_candidates(OPPORTUNISTIC_BATCH);
        for addr in candidates {
            info!("opportunistic dial to {}", addr);
            self.spawn_oneoff_connect(addr, self.identity.clone(), cmd_tx.clone());
        }
    }

    fn reserve_dial_candidates(&mut self, limit: usize) -> Vec<SocketAddr> {
        let now = Instant::now();
        self.candidates.expire(now);
        self.candidate_starts
            .retain(|&t| now.saturating_duration_since(t) < HEARTBEAT_INTERVAL);
        let available = self.nonseed_dial_slots().min(limit);
        if available == 0 {
            return Vec::new();
        }
        let connected = self.peer_manager.connected_addresses();
        let mut candidates: Vec<_> = self
            .learned_addresses
            .iter()
            .chain(self.candidates.iter())
            .copied()
            .filter(|addr| *addr != self.addr)
            .filter(|addr| !connected.contains(addr))
            .filter(|addr| !self.persistent_dial_addresses.contains(addr))
            .filter(|addr| !self.resolved_seed_ips.contains(&addr.ip().to_canonical()))
            .filter(|addr| !self.inflight_dial_addresses.contains(addr))
            .filter(|addr| {
                self.dial_retry
                    .get(addr)
                    .is_none_or(|state| state.retry_after <= now)
            })
            .filter(|addr| {
                self.dial_retry_by_ip
                    .get(&addr.ip())
                    .is_none_or(|state| state.retry_after <= now)
            })
            .collect();
        candidates.sort_unstable();
        referrals::prefer_distinct_subnets(&mut candidates);
        if candidates.is_empty() {
            return Vec::new();
        }

        let mut selected = Vec::with_capacity(available.min(candidates.len()));
        let mut reserved_ips: HashSet<_> = self
            .inflight_dial_addresses
            .iter()
            .map(|a| a.ip())
            .collect();
        let start = self.dial_candidate_cursor % candidates.len();
        candidates.rotate_left(start);
        // Preserve rotation within each tier. Prioritize one registered
        // listener, then known contacts, then other unverified suggestions.
        let first_listener = candidates
            .iter()
            .find(|a| self.candidates.is_listener(a))
            .copied();
        candidates.sort_by_key(|a| {
            if Some(*a) == first_listener {
                0
            } else if !self.candidates.contains(a) {
                1
            } else if self.candidates.is_listener(a) {
                2
            } else {
                3
            }
        });
        for addr in &candidates {
            if selected.len() == available {
                break;
            }
            let unverified = self.candidates.contains(addr);
            if unverified && self.candidate_starts.len() >= OPPORTUNISTIC_BATCH {
                continue;
            }
            if reserved_ips.insert(addr.ip()) {
                if unverified {
                    self.candidate_starts.push_back(now);
                }
                selected.push(*addr);
            }
        }
        self.dial_candidate_cursor = (start + selected.len()) % candidates.len();
        self.inflight_dial_addresses
            .extend(selected.iter().copied());
        selected
    }

    fn record_dial_failure(&mut self, addr: SocketAddr) {
        self.inflight_dial_addresses.remove(&addr);
        self.dial_retry.retain(|candidate, _| {
            self.learned_addresses.contains(candidate)
                || self.candidates.contains(candidate)
                || self.bootstrap.is_target(candidate)
        });
        let learned_ips: HashSet<_> = self
            .learned_addresses
            .iter()
            .chain(self.candidates.iter())
            .map(|candidate| candidate.ip())
            .collect();
        self.dial_retry_by_ip.retain(|candidate, _| {
            learned_ips.contains(candidate) || self.resolved_seed_ips.contains(candidate)
        });
        let now = Instant::now();
        let endpoint_retry = next_dial_retry_state(self.dial_retry.get(&addr), now);
        let ip_retry = next_dial_retry_state(self.dial_retry_by_ip.get(&addr.ip()), now);
        self.dial_retry.insert(addr, endpoint_retry);
        self.dial_retry_by_ip.insert(addr.ip(), ip_retry);
    }

    fn record_dial_success(&mut self, addr: SocketAddr) {
        self.inflight_dial_addresses.remove(&addr);
        self.dial_retry.remove(&addr);
        self.dial_retry_by_ip.remove(&addr.ip());
    }

    fn record_peer_admission(&mut self, addr: SocketAddr, inbound: bool) {
        if !inbound {
            self.record_dial_success(addr);
        }
    }

    fn available_oneoff_dial_slots(&self) -> usize {
        if self.loopback_seeds_only || !self.peer_manager.has_capacity() {
            return 0;
        }
        let dial_slots =
            MAX_INFLIGHT_OPPORTUNISTIC_DIALS.saturating_sub(self.inflight_dial_addresses.len());
        let peer_slots = self
            .peer_manager
            .remaining_capacity()
            .saturating_sub(self.inflight_dial_addresses.len());
        dial_slots.min(peer_slots)
    }

    fn try_spawn_oneoff_connect(
        &mut self,
        addr: SocketAddr,
        cmd_tx: mpsc::Sender<P2PCommand>,
    ) -> bool {
        let slots = if self.bootstrap.is_target(&addr) {
            self.available_oneoff_dial_slots()
        } else {
            self.nonseed_dial_slots()
        };
        if slots == 0
            || addr == self.addr
            || self.persistent_dial_addresses.contains(&addr)
            || self.inflight_dial_addresses.contains(&addr)
            || self
                .inflight_dial_addresses
                .iter()
                .any(|candidate| candidate.ip() == addr.ip())
            || self.peer_manager.connected_addresses().contains(&addr)
            || self
                .dial_retry
                .get(&addr)
                .is_some_and(|state| state.retry_after > Instant::now())
            || self
                .dial_retry_by_ip
                .get(&addr.ip())
                .is_some_and(|state| state.retry_after > Instant::now())
        {
            return false;
        }
        self.inflight_dial_addresses.insert(addr);
        self.spawn_oneoff_connect(addr, self.identity.clone(), cmd_tx);
        true
    }

    fn next_discovery_peers(&mut self, limit: usize) -> Vec<PeerId> {
        let peers = self.peer_manager.connected_peer_ids();
        if peers.is_empty() || limit == 0 {
            self.discovery_cursor = 0;
            return Vec::new();
        }

        let count = limit.min(peers.len());
        let start = self.discovery_cursor % peers.len();
        let selected = (0..count)
            .map(|offset| peers[(start + offset) % peers.len()])
            .collect();
        self.discovery_cursor = (start + count) % peers.len();
        selected
    }

    fn accept_local_addresses(
        &self,
        addrs: Vec<SocketAddr>,
        source: &'static str,
    ) -> Option<Vec<SocketAddr>> {
        if addrs.len() > ADDRESS_EXCHANGE_LIMIT {
            warn!(
                source,
                count = addrs.len(),
                limit = ADDRESS_EXCHANGE_LIMIT,
                "rejected local address list beyond allowed limit"
            );
            return None;
        }
        let filtered = self.sanitize_local_addresses(addrs);
        if filtered.is_empty() {
            return None;
        }
        Some(filtered)
    }

    fn sanitize_peer_addresses(&self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        self.sanitize_addresses(addrs, true)
    }

    fn sanitize_local_addresses(&self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        self.sanitize_addresses(addrs, false)
    }

    fn sanitize_addresses(&self, addrs: Vec<SocketAddr>, exclude_local: bool) -> Vec<SocketAddr> {
        let mut local = self
            .advertised_addrs
            .iter()
            .copied()
            .collect::<HashSet<_>>();
        local.insert(self.addr);
        let mut seen = HashSet::new();
        addrs
            .into_iter()
            .filter(|addr| is_dialable_addr(*addr))
            .filter(|addr| !exclude_local || !local.contains(addr))
            .filter(|addr| seen.insert(*addr))
            .collect()
    }

    fn remember_peer_addresses(
        &mut self,
        peer_id: PeerId,
        addrs: Vec<SocketAddr>,
        listener: bool,
    ) -> bool {
        if self.loopback_seeds_only {
            return false;
        }
        let now = Instant::now();
        let wall = std::time::SystemTime::now();
        let mut changed = false;
        for addr in addrs {
            if !self.learned_addresses.contains(&addr)
                && !self.outbound_since.contains_key(&addr)
                && !self.peer_store.has_recent_connection(&addr, wall)
            {
                changed |= self.candidates.admit(addr, peer_id, listener, now);
            }
        }
        changed
    }

    fn confirm_listener(&mut self, peer: PeerId, addr: SocketAddr) -> Result<bool, NetworkError> {
        if !self.candidates.is_listener(&addr)
            || !self.inflight_dial_addresses.contains(&addr)
            || self
                .peer_manager
                .peer_address(&peer)
                .is_none_or(|active| active.ip() != addr.ip())
        {
            return Ok(false);
        }
        self.peer_store.record_connected(addr)?;
        self.candidates.remove(&addr);
        self.record_dial_success(addr);
        self.confirmed_listeners.insert(peer, addr);
        Ok(true)
    }

    async fn handle_coordination(
        &mut self,
        sender: PeerId,
        msg: CoordinationMessage,
        cmd_tx: mpsc::Sender<P2PCommand>,
    ) {
        match msg {
            CoordinationMessage::GetAddr { limit } => {
                if self.rate_limited(&sender) {
                    return;
                }
                let limit = (limit as usize).min(REFERRAL_LIMIT);
                if let Some(addr) = self.peer_manager.peer_address(&sender) {
                    self.share_addresses_with_peer(sender, addr, limit).await;
                }
            }
            CoordinationMessage::Addr { addrs } => {
                let requested = self
                    .awaiting_referral
                    .get(&sender)
                    .is_some_and(|sent| sent.elapsed() <= HEARTBEAT_INTERVAL);
                let limit = if requested {
                    REFERRAL_LIMIT
                } else {
                    ADDRESS_EXCHANGE_LIMIT
                };
                if addrs.len() > limit {
                    warn!(
                        count = addrs.len(),
                        limit, "rejected coordinate addr list before conversion"
                    );
                    return;
                }
                let addrs: Vec<_> = addrs
                    .into_iter()
                    .map(|addr| addr.to_socket_addr())
                    .collect();
                // Addr has no request ID. Spend the smaller allowance first
                // so an unsolicited address cannot preempt a larger reply.
                let large = addrs.len() > ADDRESS_EXCHANGE_LIMIT;
                let public = self.sanitize_peer_addresses(addrs);
                if public.is_empty() {
                    return;
                }
                if large || self.address_announcement_rate_limited(&sender) {
                    if !requested {
                        return;
                    }
                    self.awaiting_referral.remove(&sender);
                }
                if self.remember_peer_addresses(sender, public, false) {
                    self.dial_learned_candidates(cmd_tx);
                }
            }
            CoordinationMessage::RelayRegistration { reachable } => {
                if reachable.len() > ADDRESS_EXCHANGE_LIMIT {
                    warn!(
                        count = reachable.len(),
                        limit = ADDRESS_EXCHANGE_LIMIT,
                        "rejected relay registration list before conversion"
                    );
                    return;
                }
                let Some(transport_addr) = self.peer_manager.peer_address(&sender) else {
                    warn!(?sender, "ignored relay registration from unknown peer");
                    return;
                };
                let addrs = normalize_relay_registration_addresses(
                    transport_addr,
                    reachable
                        .into_iter()
                        .map(|addr| addr.to_socket_addr())
                        .collect(),
                );
                if let Some(addrs) = self.accept_relay_registration(sender, addrs) {
                    if self.remember_peer_addresses(sender, addrs, true) {
                        self.dial_learned_candidates(cmd_tx);
                    }
                }
            }
            CoordinationMessage::PunchRequest {
                target,
                requester_addr,
            } => {
                if self.punch_rate_limited(&sender) {
                    return;
                }
                let addr = requester_addr.to_socket_addr();
                if !is_dialable_addr(addr) {
                    warn!(%addr, "rejected non-public punch-request address");
                    return;
                }
                if target == self.identity.peer_id() {
                    let addrs = self.sanitize_peer_addresses(vec![addr]);
                    if !self.remember_peer_addresses(sender, addrs, false) {
                        return;
                    }
                    self.dial_learned_candidates(cmd_tx);
                    let response = CoordinationMessage::PunchResponse {
                        target: sender,
                        responder_addr: CompactAddress::from(self.addr),
                    };
                    self.peer_manager
                        .send_to(&sender, WireMessage::Coordinate(response))
                        .await;
                } else if self.relay_config.allow_relay && self.outbound_since.contains_key(&addr) {
                    self.peer_manager
                        .send_to(
                            &target,
                            WireMessage::Coordinate(CoordinationMessage::PunchRequest {
                                target,
                                requester_addr,
                            }),
                        )
                        .await;
                }
            }
            CoordinationMessage::PunchResponse {
                target,
                responder_addr,
            } => {
                if self.punch_rate_limited(&sender) {
                    return;
                }
                let addr = responder_addr.to_socket_addr();
                if !is_dialable_addr(addr) {
                    warn!(%addr, "rejected non-public punch-response address");
                    return;
                }
                if target == self.identity.peer_id() {
                    let addrs = self.sanitize_peer_addresses(vec![addr]);
                    if !self.remember_peer_addresses(sender, addrs, false) {
                        return;
                    }
                    self.dial_learned_candidates(cmd_tx);
                } else if self.relay_config.allow_relay && self.outbound_since.contains_key(&addr) {
                    self.peer_manager
                        .send_to(
                            &target,
                            WireMessage::Coordinate(CoordinationMessage::PunchResponse {
                                target,
                                responder_addr,
                            }),
                        )
                        .await;
                }
            }
        }
    }

    fn rate_limited(&mut self, peer_id: &PeerId) -> bool {
        let now = Instant::now();
        let cap = self.rate_limit_state_cap();
        Self::prune_rate_limit_map(&mut self.last_addr_request, now, cap);
        if let Some(last) = self.last_addr_request.get(peer_id)
            && now.duration_since(*last) < ADDRESS_RATE_LIMIT
        {
            return true;
        }
        self.last_addr_request.insert(*peer_id, now);
        false
    }

    fn address_announcement_rate_limited(&mut self, peer_id: &PeerId) -> bool {
        let now = Instant::now();
        let cap = self.rate_limit_state_cap();
        Self::prune_rate_limit_map(&mut self.last_addr_announcement, now, cap);
        if let Some(last) = self.last_addr_announcement.get(peer_id)
            && now.duration_since(*last) < ADDRESS_RATE_LIMIT
        {
            return true;
        }
        self.last_addr_announcement.insert(*peer_id, now);
        false
    }

    fn accept_relay_registration(
        &mut self,
        peer_id: PeerId,
        addrs: Vec<SocketAddr>,
    ) -> Option<Vec<SocketAddr>> {
        let filtered = self.sanitize_peer_addresses(addrs);
        if filtered.is_empty() {
            warn!(?peer_id, "relay registration had no public addresses");
            return None;
        }
        if self.relay_registration_rate_limited(&peer_id) {
            warn!(?peer_id, "rate-limited relay registration");
            return None;
        }
        Some(filtered)
    }

    fn relay_registration_rate_limited(&mut self, peer_id: &PeerId) -> bool {
        let now = Instant::now();
        let cap = self.rate_limit_state_cap();
        Self::prune_rate_limit_map(&mut self.last_relay_registration, now, cap);
        if let Some(last) = self.last_relay_registration.get(peer_id)
            && now.duration_since(*last) < ADDRESS_RATE_LIMIT
        {
            return true;
        }
        self.last_relay_registration.insert(*peer_id, now);
        false
    }

    fn punch_rate_limited(&mut self, peer_id: &PeerId) -> bool {
        let now = Instant::now();
        let cap = self.rate_limit_state_cap();
        Self::prune_rate_limit_map(&mut self.last_punch_request, now, cap);
        if let Some(last) = self.last_punch_request.get(peer_id)
            && now.duration_since(*last) < PUNCH_RATE_LIMIT
        {
            return true;
        }
        self.last_punch_request.insert(*peer_id, now);
        false
    }

    fn rate_limit_state_cap(&self) -> usize {
        let peer_cap = self.peer_manager.max_peers();
        if peer_cap == 0 {
            return MAX_RATE_LIMIT_STATE_PEERS;
        }
        peer_cap
            .saturating_mul(RATE_LIMIT_STATE_PEER_MULTIPLIER)
            .clamp(64, MAX_RATE_LIMIT_STATE_PEERS)
    }

    fn prune_rate_limit_maps_for_peer(&mut self, peer_id: &PeerId) {
        if let Some(listener) = self.confirmed_listeners.remove(peer_id) {
            self.admit_learned_addresses([listener]);
        }
        self.awaiting_referral.remove(peer_id);
        self.last_addr_request.remove(peer_id);
        self.last_addr_announcement.remove(peer_id);
        self.last_relay_registration.remove(peer_id);
        self.last_punch_request.remove(peer_id);
    }

    fn prune_rate_limit_map(map: &mut HashMap<PeerId, Instant>, now: Instant, cap: usize) {
        map.retain(|_, last| now.duration_since(*last) <= RATE_LIMIT_STATE_TTL);
        let retained_before_insert = rate_limit_state_retained_before_insert(map.len(), cap);
        if map.len() <= retained_before_insert {
            return;
        }

        let evict_count = map.len().saturating_sub(retained_before_insert);
        let mut oldest: Vec<_> = map
            .iter()
            .map(|(peer_id, last)| (*peer_id, *last))
            .collect();
        oldest.sort_by_key(|(_, last)| *last);
        for (peer_id, _) in oldest.into_iter().take(evict_count) {
            map.remove(&peer_id);
        }
        debug_assert!(rate_limit_state_entries_after_insert(map.len(), cap) <= cap);
    }

    async fn share_addresses_with_peer(
        &mut self,
        peer_id: PeerId,
        peer_addr: SocketAddr,
        limit: usize,
    ) {
        let advertised = self.peer_manager.advertised_to(&peer_id);
        let addrs = self.referral_addresses(peer_addr, limit, &advertised);
        if addrs.is_empty() {
            return;
        }

        let compact: Vec<_> = addrs.iter().copied().map(CompactAddress::from).collect();
        self.peer_manager
            .record_advertised(peer_id, addrs.iter().copied());
        self.peer_manager
            .send_to(
                &peer_id,
                WireMessage::Coordinate(CoordinationMessage::Addr { addrs: compact }),
            )
            .await;
    }

    async fn advertise_new_peer_to_others(&mut self, peer_id: PeerId, addr: SocketAddr) {
        for (other_id, _) in self
            .peer_manager
            .connected_peers()
            .into_iter()
            .filter(|(other, _)| *other != peer_id)
        {
            let already = self.peer_manager.advertised_to(&other_id);
            if already.contains(&addr) {
                continue;
            }
            let compact = CompactAddress::from(addr);
            self.peer_manager.record_advertised(other_id, [addr]);
            self.peer_manager
                .send_to(
                    &other_id,
                    WireMessage::Coordinate(CoordinationMessage::Addr {
                        addrs: vec![compact.clone()],
                    }),
                )
                .await;
        }
    }

    fn startup_targets(
        &mut self,
        imported_peers: Vec<SocketAddr>,
        resolved_seeds: Vec<SocketAddr>,
        connected: &HashSet<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, NetworkError> {
        let mut exclude = connected.clone();
        exclude.extend(self.advertised_addrs.iter().copied());

        let mut targets = Vec::new();

        for addr in imported_peers {
            if exclude.insert(addr) {
                targets.push(addr);
            }
        }

        let mut trusted_ips: HashSet<_> = exclude.iter().map(|addr| addr.ip()).collect();
        let mut seed_endpoints = exclude.clone();
        let mut seed_candidates = Vec::new();
        for addr in resolved_seeds {
            trusted_ips.insert(addr.ip());
            if seed_endpoints.insert(addr) {
                seed_candidates.push(addr);
            }
        }

        let mut recent = self
            .peer_store
            .recent_connected_peers(MAX_LEARNED_ADDRESSES, &exclude)?;
        referrals::prefer_distinct_subnets(&mut recent);
        let mut recent_count = 0usize;
        let mut recent_ips = HashSet::new();
        for addr in recent {
            if recent_count == RECENT_RECONNECT_LIMIT {
                break;
            }
            if trusted_ips.contains(&addr.ip()) || !recent_ips.insert(addr.ip()) {
                continue;
            }
            if exclude.insert(addr) {
                targets.push(addr);
                recent_count += 1;
            }
        }

        for addr in seed_candidates {
            if exclude.insert(addr) {
                targets.push(addr);
            }
        }

        Ok(targets)
    }

    fn admit_learned_addresses(
        &mut self,
        addrs: impl IntoIterator<Item = SocketAddr>,
    ) -> Vec<SocketAddr> {
        if self.loopback_seeds_only {
            return Vec::new();
        }
        let local: HashSet<_> = self.advertised_addrs.iter().copied().collect();
        let mut per_ip_counts = HashMap::<IpAddr, usize>::new();
        for addr in &self.learned_addresses {
            *per_ip_counts.entry(addr.ip()).or_default() += 1;
        }
        let mut admitted = Vec::new();
        for addr in addrs {
            if local.contains(&addr) || !is_dialable_addr(addr) {
                continue;
            }
            if self.learned_addresses.contains(&addr) {
                admitted.push(addr);
                continue;
            }
            if self.learned_addresses.len() >= MAX_LEARNED_ADDRESSES {
                break;
            }
            let per_ip_count = per_ip_counts.entry(addr.ip()).or_default();
            if *per_ip_count >= MAX_LEARNED_ADDRESSES_PER_IP {
                continue;
            }
            self.learned_addresses.insert(addr);
            *per_ip_count += 1;
            admitted.push(addr);
        }
        admitted
    }

    async fn resolve_seeds(seeds: Vec<String>, default_port: u16) -> Vec<SocketAddr> {
        let mut resolved = Vec::new();

        for seed in seeds {
            if let Ok(addr) = seed.parse::<SocketAddr>() {
                resolved.push(addr);
                continue;
            }

            match lookup_host((seed.as_str(), default_port)).await {
                Ok(addrs) => {
                    resolved.extend(prefer_ipv4_seed_addrs(addrs.collect()));
                }
                Err(e) => match lookup_host(seed.as_str()).await {
                    Ok(addrs) => {
                        resolved.extend(prefer_ipv4_seed_addrs(addrs.collect()));
                    }
                    Err(host_port_err) => {
                        warn!(
                            seed,
                            error = %e,
                            host_port_error = %host_port_err,
                            "failed to resolve seed hostname"
                        );
                    }
                },
            }
        }

        resolved
    }

    fn spawn_oneoff_connect(
        &self,
        addr: SocketAddr,
        identity: PeerIdentity,
        cmd_tx: mpsc::Sender<P2PCommand>,
    ) {
        // Never dial a discovered address, including a peer punch request.
        if self.loopback_seeds_only {
            return;
        }
        let inbound_message_budget = self.inbound_message_budget.clone();
        tokio::spawn(async move {
            let mut connected = false;
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(socket)) => {
                    let mut connection = Connection::new(socket);
                    match timeout(HANDSHAKE_TIMEOUT, connection.handshake_initiator(&identity))
                        .await
                    {
                        Ok(Ok(peer_id)) => {
                            if peer_id == identity.peer_id() {
                                warn!(%addr, "rejecting opportunistic self dial");
                            } else {
                                let session_id = next_peer_session_id();
                                connected = match Self::run_peer_loop(
                                    connection,
                                    addr,
                                    peer_id,
                                    session_id,
                                    cmd_tx.clone(),
                                    false,
                                    inbound_message_budget,
                                )
                                .await
                                {
                                    PeerRunOutcome::Disconnected => true,
                                    PeerRunOutcome::AdmissionRejected => false,
                                    PeerRunOutcome::CallbackVerified => return,
                                };
                            }
                        }
                        Ok(Err(e)) => warn!(
                            "handshake failed with {}: {}; check --network and --network-manifest",
                            addr, e
                        ),
                        Err(_) => warn!("handshake timed out with {}", addr),
                    }
                }
                Ok(Err(e)) => warn!("opportunistic dial to {} failed: {}", addr, e),
                Err(_) => warn!("opportunistic dial to {} timed out", addr),
            }
            let completion = if connected {
                P2PCommand::DialDisconnected { addr }
            } else {
                P2PCommand::DialFailed { addr }
            };
            let _ = cmd_tx.send(completion).await;
        });
    }
}

fn next_peer_session_id() -> PeerSessionId {
    NEXT_PEER_SESSION_ID.fetch_add(1, Ordering::Relaxed)
}

fn directed_protocol_message_queue_bytes(msg: &DirectedProtocolMessage) -> usize {
    protocol_message_queue_bytes(&msg.message)
}

fn protocol_message_queue_bytes(msg: &ProtocolMessage) -> usize {
    128usize.saturating_add(msg.payload.len())
}

fn wire_message_queue_bytes(msg: &WireMessage) -> usize {
    const OVERHEAD: usize = 128;
    match msg {
        WireMessage::Ping | WireMessage::Pong => OVERHEAD,
        WireMessage::Gossip(msg) => OVERHEAD + gossip_message_bytes(msg),
        WireMessage::Proto(msg) => OVERHEAD + protocol_message_queue_bytes(msg),
        WireMessage::AddrExchange(addrs) => OVERHEAD + compact_address_list_bytes(addrs.len()),
        WireMessage::Coordinate(msg) => OVERHEAD + coordination_message_bytes(msg),
    }
}

fn gossip_message_bytes(msg: &GossipMessage) -> usize {
    match msg {
        GossipMessage::Transaction(payload)
        | GossipMessage::Block(payload)
        | GossipMessage::Evidence(payload) => payload.len(),
        GossipMessage::Addresses(addrs) => compact_address_list_bytes(addrs.len()),
    }
}

fn coordination_message_bytes(msg: &CoordinationMessage) -> usize {
    match msg {
        CoordinationMessage::GetAddr { .. } => 8,
        CoordinationMessage::Addr { addrs } => compact_address_list_bytes(addrs.len()),
        CoordinationMessage::PunchRequest { .. } | CoordinationMessage::PunchResponse { .. } => 64,
        CoordinationMessage::RelayRegistration { reachable } => {
            compact_address_list_bytes(reachable.len())
        }
    }
}

fn compact_address_list_bytes(count: usize) -> usize {
    count.saturating_mul(24).saturating_add(8)
}

fn gossip_message_key(msg: &GossipMessage) -> Option<[u8; 32]> {
    match wire::encode(msg, wire::MAX_WIRE_FRAME_LEN) {
        Ok(bytes) => Some(sha256(&bytes)),
        Err(err) => {
            warn!(?err, "failed to fingerprint gossip message");
            None
        }
    }
}

fn dialable_listen_addr(addr: SocketAddr) -> Option<SocketAddr> {
    if addr.ip().is_unspecified() {
        None
    } else {
        Some(addr)
    }
}

fn normalize_relay_registration_addresses(
    transport_addr: SocketAddr,
    addrs: Vec<SocketAddr>,
) -> Vec<SocketAddr> {
    addrs
        .into_iter()
        .filter(|addr| addr.port() != 0)
        .filter_map(|addr| {
            if addr.ip().is_unspecified() {
                Some(SocketAddr::new(transport_addr.ip(), addr.port()))
            } else if addr.ip() == transport_addr.ip() {
                Some(addr)
            } else {
                None
            }
        })
        .collect()
}

fn is_dialable_addr(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation()
                || matches!(
                    ip.octets(),
                    [0 | 240..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, _] | [198, 18 | 19, ..]
                ))
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.segments()[0] & 0xe000 != 0x2000
                || ipv6_is_unique_local(ip)
                || ipv6_is_unicast_link_local(ip)
                || ipv6_is_documentation(ip))
        }
    }
}

fn ipv6_is_unique_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn ipv6_is_unicast_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn ipv6_is_documentation(ip: Ipv6Addr) -> bool {
    ip.segments()[0] == 0x2001 && ip.segments()[1] == 0x0db8
}

fn prefer_ipv4_seed_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if addrs.iter().any(|addr| addr.ip().is_ipv4()) {
        addrs
            .into_iter()
            .filter(|addr| addr.ip().is_ipv4())
            .collect()
    } else {
        addrs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GossipRouter;
    use crate::peer_store::PeerStoreConfig;
    use rand::random;
    use std::thread::sleep;
    use std::time::Duration as StdDuration;

    fn temp_store(tag: &str) -> PeerStore {
        let mut path = std::env::temp_dir();
        path.push(format!("p2p_service_store_{}_{}.bin", tag, random::<u64>()));
        PeerStore::new(PeerStoreConfig::with_path(path))
    }

    pub(super) fn test_service(tag: &str, max_peers: usize) -> P2PService {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        P2PService::new(
            PeerIdentity::generate(tag.as_bytes()),
            addr,
            vec![],
            Vec::new(),
            GossipRouter::new(32).handle(),
            max_peers,
            temp_store(tag),
            RelayConfig::default(),
            NatTraversalConfig::disabled(addr),
        )
    }

    #[test]
    fn v012_loopback_rehearsal_accepts_only_explicit_seed_dials() {
        let mut service = test_service("rehearsal", 8);
        let external: SocketAddr = "8.8.8.8:30333".parse().unwrap();
        let tunnel: SocketAddr = "127.0.0.1:31422".parse().unwrap();
        assert!(service.permits_persistent_dial(external));
        service.seeds = vec![tunnel.to_string()];
        service.restrict_to_loopback_seeds().unwrap();
        assert!(service.permits_persistent_dial(tunnel));
        assert!(!service.permits_persistent_dial(external));
        assert!(!service.permits_persistent_dial("127.0.0.1:30333".parse().unwrap()));
        assert!(service.admit_learned_addresses([external]).is_empty());
        service.learned_addresses.insert(external);
        assert!(service.reserve_dial_candidates(1).is_empty());
        assert_eq!(service.available_oneoff_dial_slots(), 0);
    }

    #[test]
    fn v012_loopback_rehearsal_rejects_other_discovery_inputs() {
        let mut service = test_service("rehearsal-inputs", 8);
        for bad in ["8.8.8.8:30333", "localhost:30333", "127.0.0.1:0"] {
            service.seeds = vec![bad.to_owned()];
            assert!(service.restrict_to_loopback_seeds().is_err());
        }
        service.seeds.clear();
        service.imported_peers.push("8.8.8.8:30333".to_owned());
        assert!(service.restrict_to_loopback_seeds().is_err());
        service.imported_peers.clear();
        service.relay_config.relays.push("relay.invalid".to_owned());
        assert!(service.restrict_to_loopback_seeds().is_err());
        service.relay_config.relays.clear();
        service.addr = "0.0.0.0:31421".parse().unwrap();
        assert!(service.restrict_to_loopback_seeds().is_err());
    }

    #[tokio::test]
    async fn bounded_peer_deliveries_preserve_fifo_without_blocking_other_peers() {
        let mut peers = PeerManager::new(2);
        let protocol_bytes = (MAX_PENDING_DELIVERIES_PER_PEER + 1) * 128;
        let outbound_bytes = (MAX_PENDING_DELIVERIES_PER_PEER + 1) * (128 + 16 + 1) + 128;
        let protocol_budget = ByteBudget::new(protocol_bytes);
        let outbound_budget = ByteBudget::new(outbound_bytes);
        peers.set_outbound_budget_for_test(outbound_budget.clone());
        let a = [91; 32];
        let b = [92; 32];
        let (atx, mut arx) = mpsc::channel(1);
        let (btx, mut brx) = mpsc::channel(1);
        assert_eq!(
            peers.try_add_peer(a, "127.0.0.1:9101".parse().unwrap(), atx, 1, true),
            AddPeerResult::Accepted
        );
        assert_eq!(
            peers.try_add_peer(b, "127.0.0.1:9102".parse().unwrap(), btx, 2, true),
            AddPeerResult::Accepted
        );
        peers
            .prepare_reliable_send(&a, WireMessage::Ping)
            .unwrap()
            .send()
            .await
            .unwrap();
        let mut pending = PendingPeerDeliveries::default();
        for tag in 0..MAX_PENDING_DELIVERIES_PER_PEER {
            pending
                .enqueue(
                    peers
                        .prepare_reliable_send(
                            &a,
                            WireMessage::Proto(ProtocolMessage {
                                protocol: 71,
                                payload: vec![tag as u8],
                            }),
                        )
                        .unwrap(),
                    protocol_budget.try_acquire(128).unwrap(),
                )
                .unwrap();
        }
        assert_eq!(pending.retained, MAX_PENDING_DELIVERIES_PER_PEER);
        assert!(pending.has_capacity());
        // A has reached its local pending cap while its wire queue is full.
        // Rejection must release both reservations so B can use the same budgets.
        assert_eq!(
            pending.enqueue(
                peers
                    .prepare_reliable_send(
                        &a,
                        WireMessage::Proto(ProtocolMessage {
                            protocol: 71,
                            payload: vec![255],
                        }),
                    )
                    .unwrap(),
                protocol_budget.try_acquire(128).unwrap(),
            ),
            Err(PeerDeliveryAdmissionError::PeerFull)
        );
        assert!(peers.is_active_session(&a, 1));
        pending
            .enqueue(
                peers.prepare_reliable_send(&b, WireMessage::Pong).unwrap(),
                protocol_budget.try_acquire(128).unwrap(),
            )
            .unwrap();
        let (peer, _, result) = timeout(Duration::from_secs(1), pending.completions.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            peer, b,
            "a blocked peer cannot suspend delivery to another peer"
        );
        result.unwrap();
        pending.finish(peer, None);
        assert!(matches!(brx.recv().await.unwrap().msg, WireMessage::Pong));
        assert!(matches!(arx.recv().await.unwrap().msg, WireMessage::Ping));
        for tag in 0..MAX_PENDING_DELIVERIES_PER_PEER {
            let (peer, _, result) = pending.completions.next().await.unwrap();
            assert_eq!(peer, a);
            result.unwrap();
            pending.finish(peer, None);
            let WireMessage::Proto(message) = arx.recv().await.unwrap().msg else {
                panic!("expected ordered protocol payload")
            };
            assert_eq!(message.payload, vec![tag as u8]);
        }
        assert_eq!(pending.retained, 0);
        assert!(protocol_budget.try_acquire(protocol_bytes).is_some());
        assert!(outbound_budget.try_acquire(outbound_bytes).is_some());
    }

    #[tokio::test]
    async fn bounded_peer_delivery_cap_and_failed_session_release_all_retained_messages() {
        let peer_count = MAX_PENDING_PEER_DELIVERIES / MAX_PENDING_DELIVERIES_PER_PEER;
        let mut peers = PeerManager::new(peer_count);
        let budget_bytes = MAX_PENDING_PEER_DELIVERIES * 128;
        let protocol_budget = ByteBudget::new(budget_bytes);
        let outbound_budget = ByteBudget::new(budget_bytes);
        peers.set_outbound_budget_for_test(outbound_budget.clone());
        let mut receivers = Vec::new();
        let mut pending = PendingPeerDeliveries::default();
        for index in 0..peer_count {
            let peer = [index as u8; 32];
            let (tx, rx) = mpsc::channel(1);
            assert_eq!(
                peers.try_add_peer(
                    peer,
                    "127.0.0.1:9103".parse().unwrap(),
                    tx,
                    index as u64 + 7,
                    true,
                ),
                AddPeerResult::Accepted
            );
            receivers.push(rx);
            for _ in 0..MAX_PENDING_DELIVERIES_PER_PEER {
                pending
                    .enqueue(
                        peers
                            .prepare_reliable_send(&peer, WireMessage::Ping)
                            .unwrap(),
                        protocol_budget.try_acquire(128).unwrap(),
                    )
                    .unwrap();
            }
        }
        assert!(!pending.has_capacity());
        assert_eq!(pending.retained, MAX_PENDING_PEER_DELIVERIES);
        assert_eq!(pending.active.len(), peer_count);
        assert!(protocol_budget.try_acquire(1).is_none());
        assert!(outbound_budget.try_acquire(1).is_none());
        drop(receivers);
        for _ in 0..peer_count {
            let (peer, session, result) = pending.completions.next().await.unwrap();
            assert_eq!(result, Err(PeerQueueError::Closed));
            pending.finish(peer, Some(session));
        }
        assert_eq!(pending.retained, 0);
        assert!(pending.has_capacity());
        assert!(pending.active.is_empty());
        assert!(protocol_budget.try_acquire(budget_bytes).is_some());
        assert!(outbound_budget.try_acquire(budget_bytes).is_some());
    }

    #[tokio::test]
    async fn full_protocol_handler_does_not_suspend_other_protocols() {
        let mut mux = ProtocolMultiplexer::new();
        let _blocked = mux.register(71);
        let mut responsive = mux.register(72);
        for _ in 0..PROTOCOL_CHANNEL_CAPACITY {
            mux.dispatch_inbound(
                [94; 32],
                ProtocolMessage {
                    protocol: 71,
                    payload: vec![],
                },
            )
            .await;
        }
        timeout(
            Duration::from_secs(1),
            mux.dispatch_inbound(
                [94; 32],
                ProtocolMessage {
                    protocol: 71,
                    payload: vec![1],
                },
            ),
        )
        .await
        .unwrap();
        mux.dispatch_inbound(
            [95; 32],
            ProtocolMessage {
                protocol: 72,
                payload: vec![2],
            },
        )
        .await;
        let (peer, message) = responsive.recv().await.unwrap();
        assert_eq!(peer, [95; 32]);
        assert_eq!(message.payload, vec![2]);
    }

    struct ObservedWrite<S> {
        stream: S,
        written: Arc<AtomicUsize>,
        progress: Arc<tokio::sync::Notify>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for ObservedWrite<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedWrite<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let result = std::pin::Pin::new(&mut self.stream).poll_write(cx, bytes);
            if let std::task::Poll::Ready(Ok(count)) = result {
                self.written.fetch_add(count, Ordering::SeqCst);
                self.progress.notify_one();
            }
            result
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn peer_driver_receives_while_its_large_frame_write_is_backpressured() {
        let (a, b) = tokio::io::duplex(4096);
        let written = Arc::new(AtomicUsize::new(0));
        let progress = Arc::new(tokio::sync::Notify::new());
        let mut a = Connection::new(ObservedWrite {
            stream: a,
            written: Arc::clone(&written),
            progress: Arc::clone(&progress),
        });
        let mut b = Connection::new(b);
        let ai = PeerIdentity::generate(b"service-duplex-a");
        let bi = PeerIdentity::generate(b"service-duplex-b");
        let (remote, _) =
            tokio::try_join!(a.handshake_initiator(&ai), b.handshake_responder(&bi)).unwrap();
        written.store(0, Ordering::SeqCst);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
        let driver = tokio::spawn(P2PService::run_peer_loop(
            a,
            "127.0.0.1:9201".parse().unwrap(),
            remote,
            11,
            cmd_tx,
            false,
            ByteBudget::new(MAX_P2P_COMMAND_QUEUE_BYTES),
        ));
        let P2PCommand::NewPeer { tx, admit, .. } = cmd_rx.recv().await.unwrap() else {
            panic!("expected admission")
        };
        let mut peers = PeerManager::new(1);
        peers.try_add_peer(remote, "127.0.0.1:9201".parse().unwrap(), tx, 11, true);
        admit.send(Admission::Run).unwrap();
        peers
            .prepare_reliable_send(
                &remote,
                WireMessage::Proto(ProtocolMessage {
                    protocol: 71,
                    payload: vec![3; 128 * 1024],
                }),
            )
            .unwrap()
            .send()
            .await
            .unwrap();
        // Do not read the remote direction. Observe that the local driver has
        // filled the 4 KiB wire buffer with its much larger encrypted frame.
        // The old single-loop driver is now stuck awaiting that send.
        timeout(Duration::from_secs(2), async {
            while written.load(Ordering::SeqCst) < 4096 {
                progress.notified().await;
            }
        })
        .await
        .unwrap();
        let (mut writer, reader) = b.into_split().unwrap();
        writer.send(WireMessage::Ping).await.unwrap();
        let command = timeout(Duration::from_secs(2), cmd_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(command, P2PCommand::Message { queued } if matches!(queued.msg, WireMessage::Ping))
        );
        // Closing the remote reader/writer terminates both local halves.
        drop(writer);
        drop(reader);
        assert_eq!(
            timeout(Duration::from_secs(2), driver)
                .await
                .unwrap()
                .unwrap(),
            PeerRunOutcome::Disconnected
        );
    }

    #[test]
    fn peer_snapshot_observer_tracks_connected_peers() {
        let mut service = test_service("peer-snapshot-observer", 8);
        let peer: PeerId = [42u8; 32];
        let addr: SocketAddr = "8.8.8.8:30333".parse().unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let observer = Arc::new(RwLock::new(Vec::new()));

        service.set_peer_snapshot_observer(Arc::clone(&observer));
        assert!(observer.read().expect("snapshot read").is_empty());

        assert_eq!(
            service.peer_manager.try_add_peer(peer, addr, tx, 1, true),
            AddPeerResult::Accepted
        );
        service.publish_peer_state();

        let snapshot = observer.read().expect("snapshot read").clone();
        assert_eq!(
            snapshot,
            vec![ConnectedPeerSnapshot {
                peer_id: peer,
                addr,
            }]
        );
    }

    #[test]
    fn unspecified_listen_addr_is_not_advertised_as_loopback() {
        let addr: SocketAddr = "0.0.0.0:30333".parse().unwrap();
        assert_eq!(dialable_listen_addr(addr), None);

        let loopback: SocketAddr = "127.0.0.1:30333".parse().unwrap();
        assert_eq!(dialable_listen_addr(loopback), Some(loopback));
    }

    #[test]
    fn relay_registration_port_hint_uses_observed_transport_ip() {
        let transport: SocketAddr = "8.8.8.8:49152".parse().unwrap();
        let hint: SocketAddr = "0.0.0.0:30333".parse().unwrap();
        let matching: SocketAddr = "8.8.8.8:30334".parse().unwrap();
        let unrelated: SocketAddr = "1.1.1.1:30335".parse().unwrap();
        let zero_port: SocketAddr = "0.0.0.0:0".parse().unwrap();

        assert_eq!(
            normalize_relay_registration_addresses(
                transport,
                vec![hint, matching, unrelated, zero_port]
            ),
            vec!["8.8.8.8:30333".parse().unwrap(), matching],
            "registration may claim listening ports, never a third-party IP"
        );
    }

    #[test]
    fn peer_supplied_addresses_must_be_public_routable() {
        let rejected = [
            "0.0.0.0:30333",
            "127.0.0.1:30333",
            "10.0.0.1:30333",
            "172.16.0.1:30333",
            "192.168.1.1:30333",
            "169.254.1.1:30333",
            "224.0.0.1:30333",
            "192.0.2.1:30333",
            "[::1]:30333",
            "[fc00::1]:30333",
            "[fe80::1]:30333",
            "[2001:db8::1]:30333",
        ];
        for raw in rejected {
            let addr: SocketAddr = raw.parse().unwrap();
            assert!(!is_dialable_addr(addr), "{raw} must be rejected");
        }

        let accepted: SocketAddr = "8.8.8.8:30333".parse().unwrap();
        assert!(is_dialable_addr(accepted));

        let zero_port: SocketAddr = "8.8.8.8:0".parse().unwrap();
        assert!(!is_dialable_addr(zero_port));
    }

    #[test]
    fn peer_address_admission_filters_caps_and_rate_limits_before_recording() {
        let mut service = test_service("address-admission", 8);
        let peer: PeerId = [21u8; 32];
        let public_addr: SocketAddr = "8.8.8.8:30333".parse().unwrap();
        let private_addr: SocketAddr = "10.0.0.1:30333".parse().unwrap();

        let accepted = service
            .accept_peer_addresses(
                peer,
                vec![private_addr, public_addr, public_addr],
                "test addresses",
            )
            .expect("one public address is accepted");
        assert_eq!(accepted, vec![public_addr]);
        assert!(service.remember_peer_addresses(peer, accepted, false));

        assert!(service.candidates.contains(&public_addr));
        assert!(!service.candidates.contains(&private_addr));
        let sampled = service
            .peer_manager
            .sample_addresses(ADDRESS_EXCHANGE_LIMIT, &HashSet::new());
        assert!(!sampled.contains(&public_addr));
        assert!(!sampled.contains(&private_addr));

        let second_public: SocketAddr = "1.1.1.1:30333".parse().unwrap();
        assert!(
            service
                .accept_peer_addresses(peer, vec![second_public], "test rate")
                .is_none(),
            "same peer cannot feed a second address list inside the rate window"
        );

        let over_limit_peer: PeerId = [22u8; 32];
        let over_limit = (0..=ADDRESS_EXCHANGE_LIMIT)
            .map(|i| format!("8.8.4.4:{}", 30_000 + i).parse().unwrap())
            .collect();
        assert!(
            service
                .accept_peer_addresses(over_limit_peer, over_limit, "test cap")
                .is_none(),
            "over-limit address lists are rejected before filtering or recording"
        );
    }

    #[test]
    fn address_response_does_not_suppress_immediate_relay_registration() {
        let mut service = test_service("separate-registration-rate-limit", 8);
        let peer: PeerId = [24u8; 32];
        let announced: SocketAddr = "8.8.4.4:30333".parse().unwrap();
        let registered: SocketAddr = "1.1.1.1:30333".parse().unwrap();

        assert!(
            service
                .accept_peer_addresses(peer, vec![announced], "address response")
                .is_some()
        );
        assert!(
            service
                .accept_relay_registration(peer, vec![registered])
                .is_some(),
            "independent address and registration messages need independent rate windows"
        );
        assert!(
            service
                .accept_relay_registration(peer, vec![registered])
                .is_none(),
            "repeated registrations remain rate-limited"
        );
    }

    #[test]
    fn rotating_discovery_eventually_queries_every_connected_peer() {
        let mut service = test_service("rotating-discovery", 16);
        for index in 1..=10u8 {
            let peer: PeerId = [index; 32];
            let addr: SocketAddr = format!("127.0.0.1:{}", 31_000 + index as u16)
                .parse()
                .unwrap();
            let (tx, _rx) = mpsc::channel(1);
            assert_eq!(
                service
                    .peer_manager
                    .try_add_peer(peer, addr, tx, index as u64, true),
                AddPeerResult::Accepted
            );
        }

        let first = service.next_discovery_peers(4);
        let second = service.next_discovery_peers(4);
        let third = service.next_discovery_peers(4);
        let queried: HashSet<_> = first.iter().chain(&second).chain(&third).copied().collect();

        assert_eq!(queried.len(), 10);
        assert!(first.iter().all(|peer| !second.contains(peer)));
    }

    #[test]
    fn opportunistic_dials_are_bounded_deduplicated_and_work_in_unlimited_mode() {
        let mut service = test_service("bounded-oneoff-dials", 0);
        let candidates: Vec<SocketAddr> = ["8.8.8.8:30333", "1.1.1.1:30333"]
            .into_iter()
            .map(|addr| addr.parse().unwrap())
            .collect();
        service.learned_addresses.extend(candidates.iter().copied());

        let reserved = service.reserve_dial_candidates(OPPORTUNISTIC_BATCH);
        assert_eq!(reserved.len(), candidates.len());
        assert!(
            service
                .reserve_dial_candidates(OPPORTUNISTIC_BATCH)
                .is_empty(),
            "an address with an active dial must not be selected again"
        );

        service.inflight_dial_addresses.remove(&reserved[0]);
        assert_eq!(
            service.reserve_dial_candidates(OPPORTUNISTIC_BATCH),
            vec![reserved[0]],
            "a completed attempt becomes eligible for a later retry"
        );
    }

    #[test]
    fn failed_dial_batch_backs_off_and_does_not_starve_other_candidates() {
        let mut service = test_service("failed-dial-rotation", 0);
        let candidates: Vec<SocketAddr> = (1..=6u16)
            .map(|octet| format!("8.8.8.{octet}:30333").parse().unwrap())
            .collect();
        service.learned_addresses.extend(candidates.iter().copied());

        let first = service.reserve_dial_candidates(OPPORTUNISTIC_BATCH);
        assert_eq!(first.len(), OPPORTUNISTIC_BATCH);
        for addr in &first {
            service.record_dial_failure(*addr);
        }

        let second = service.reserve_dial_candidates(OPPORTUNISTIC_BATCH);
        assert_eq!(second.len(), candidates.len() - first.len());
        assert!(second.iter().all(|addr| !first.contains(addr)));
        assert!(first.iter().all(|addr| {
            service
                .dial_retry
                .get(addr)
                .is_some_and(|state| state.failures == 1 && state.retry_after > Instant::now())
        }));
    }

    #[test]
    fn failed_dial_backoff_cannot_be_bypassed_by_rotating_ports_on_one_ip() {
        let mut service = test_service("failed-dial-per-ip-backoff", 0);
        let noisy_ip: IpAddr = "8.8.8.8".parse().unwrap();
        let failed = SocketAddr::new(noisy_ip, 30_001);
        let alternate = SocketAddr::new(noisy_ip, 30_002);
        let independent: SocketAddr = "1.1.1.1:30333".parse().unwrap();
        service
            .learned_addresses
            .extend([failed, alternate, independent]);

        service.record_dial_failure(failed);
        let reserved = service.reserve_dial_candidates(OPPORTUNISTIC_BATCH);

        assert_eq!(reserved, vec![independent]);
        assert!(
            reserved.iter().all(|addr| addr.ip() != noisy_ip),
            "a new port on a failed IP must share the IP-level retry deadline"
        );
    }

    #[test]
    fn successful_dial_clears_shared_ip_backoff() {
        let mut service = test_service("successful-dial-clears-ip-backoff", 0);
        let noisy_ip: IpAddr = "8.8.8.8".parse().unwrap();
        let failed = SocketAddr::new(noisy_ip, 30_001);
        let recovered = SocketAddr::new(noisy_ip, 30_002);
        service.learned_addresses.extend([failed, recovered]);

        service.record_dial_failure(failed);
        assert!(
            service
                .reserve_dial_candidates(OPPORTUNISTIC_BATCH)
                .is_empty()
        );

        service.record_peer_admission(recovered, false);
        assert_eq!(
            service.reserve_dial_candidates(OPPORTUNISTIC_BATCH),
            vec![recovered],
            "a successful endpoint must restore learned discovery for its IP"
        );
    }

    #[test]
    fn inbound_admission_does_not_clear_outbound_shared_ip_backoff() {
        let mut service = test_service("inbound-does-not-clear-ip-backoff", 0);
        let peer_ip: IpAddr = "8.8.8.8".parse().unwrap();
        let failed = SocketAddr::new(peer_ip, 30_001);
        let alternate = SocketAddr::new(peer_ip, 30_002);
        let inbound_transport = SocketAddr::new(peer_ip, 49_152);
        service.learned_addresses.extend([failed, alternate]);

        service.record_dial_failure(failed);
        service.record_peer_admission(inbound_transport, true);

        assert!(
            service
                .reserve_dial_candidates(OPPORTUNISTIC_BATCH)
                .is_empty(),
            "an inbound source port does not prove a learned listening port is reachable"
        );
    }

    #[test]
    fn disconnected_oneoff_dial_reestablishes_shared_ip_backoff() {
        let mut service = test_service("disconnected-oneoff-restores-ip-backoff", 0);
        let peer_ip: IpAddr = "8.8.8.8".parse().unwrap();
        let connected = SocketAddr::new(peer_ip, 30_001);
        let alternate = SocketAddr::new(peer_ip, 30_002);
        service.learned_addresses.extend([connected, alternate]);

        service.record_dial_success(connected);
        service.record_dial_failure(connected);

        assert!(
            service
                .reserve_dial_candidates(OPPORTUNISTIC_BATCH)
                .is_empty()
        );
        assert!(
            service
                .dial_retry_by_ip
                .get(&peer_ip)
                .is_some_and(|state| state.failures == 1 && state.retry_after > Instant::now())
        );
    }

    #[test]
    fn learned_address_admission_caps_ports_per_ip_without_blocking_other_ips() {
        let mut service = test_service("learned-address-per-ip-cap", 0);
        let noisy_ip: IpAddr = "8.8.8.8".parse().unwrap();
        let noisy: Vec<_> = (1..=12u16)
            .map(|offset| SocketAddr::new(noisy_ip, 30_000 + offset))
            .collect();
        let independent: SocketAddr = "1.1.1.1:30333".parse().unwrap();

        let admitted = service
            .admit_learned_addresses(noisy.iter().copied().chain(std::iter::once(independent)));

        assert_eq!(
            admitted.iter().filter(|addr| addr.ip() == noisy_ip).count(),
            MAX_LEARNED_ADDRESSES_PER_IP,
            "one IP must not fill the learned-address pool by rotating ports"
        );
        assert!(admitted.contains(&independent));
        assert!(service.learned_addresses.contains(&independent));
    }

    #[test]
    fn expected_peer_disconnect_error_kinds_are_not_actionable_transport_failures() {
        for kind in [
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::NotConnected,
        ] {
            let error = NetworkError::Io(std::io::Error::new(kind, "peer closed"));
            assert!(is_expected_peer_disconnect(&error), "{kind:?}");
        }

        let actionable = NetworkError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "local policy failure",
        ));
        assert!(!is_expected_peer_disconnect(&actionable));
        assert!(!is_expected_peer_disconnect(&NetworkError::Encryption));
    }

    #[test]
    fn opportunistic_dials_allow_only_one_inflight_attempt_per_ip() {
        let mut service = test_service("one-dial-per-ip", 0);
        let noisy_ip: IpAddr = "8.8.8.8".parse().unwrap();
        let mut candidates: Vec<SocketAddr> = (1..=8u16)
            .map(|offset| SocketAddr::new(noisy_ip, 30_000 + offset))
            .collect();
        candidates.extend([
            "1.1.1.1:30333".parse::<SocketAddr>().unwrap(),
            "9.9.9.9:30333".parse::<SocketAddr>().unwrap(),
        ]);
        service.learned_addresses.extend(candidates);

        let reserved = service.reserve_dial_candidates(MAX_INFLIGHT_OPPORTUNISTIC_DIALS);
        let reserved_ips: HashSet<_> = reserved.iter().map(|addr| addr.ip()).collect();
        assert_eq!(reserved.len(), 3);
        assert_eq!(reserved_ips.len(), reserved.len());
        assert_eq!(
            reserved.iter().filter(|addr| addr.ip() == noisy_ip).count(),
            1
        );
        assert!(
            service
                .reserve_dial_candidates(MAX_INFLIGHT_OPPORTUNISTIC_DIALS)
                .is_empty(),
            "ports sharing an IP must not consume additional in-flight slots"
        );
    }

    #[tokio::test]
    async fn relay_registration_requires_authenticated_callback_before_propagation() {
        let mut service = test_service("registration-propagation", 3);
        let origin: PeerId = [25u8; 32];
        let other: PeerId = [26u8; 32];
        let observed_origin: SocketAddr = "8.8.8.8:49152".parse().unwrap();
        let other_addr: SocketAddr = "1.1.1.1:30333".parse().unwrap();
        let (origin_tx, _origin_rx) = mpsc::channel(4);
        let (other_tx, mut other_rx) = mpsc::channel(4);
        assert_eq!(
            service
                .peer_manager
                .try_add_peer(origin, observed_origin, origin_tx, 1, false),
            AddPeerResult::Accepted
        );
        assert_eq!(
            service
                .peer_manager
                .try_add_peer(other, other_addr, other_tx, 2, false),
            AddPeerResult::Accepted
        );

        let (third_tx, _third_rx) = mpsc::channel(4);
        let third = [27u8; 32];
        assert_eq!(
            service.peer_manager.try_add_peer(
                third,
                "127.0.0.1:30000".parse().unwrap(),
                third_tx,
                3,
                false
            ),
            AddPeerResult::Accepted
        );
        let (cmd_tx, _cmd_rx) = mpsc::channel(1);
        service
            .handle_coordination(
                origin,
                CoordinationMessage::RelayRegistration {
                    reachable: vec![CompactAddress::from(
                        "0.0.0.0:30333".parse::<SocketAddr>().unwrap(),
                    )],
                },
                cmd_tx,
            )
            .await;

        let expected: SocketAddr = "8.8.8.8:30333".parse().unwrap();
        assert!(service.candidates.is_listener(&expected));
        assert!(other_rx.try_recv().is_err());
        assert!(service.peer_store.addresses().is_empty());
        assert!(!service.confirm_listener(origin, expected).unwrap());
        assert!(service.reserve_dial_candidates(1).is_empty());
        service.peer_manager.remove_peer(&third);
        assert_eq!(service.reserve_dial_candidates(1), vec![expected]);
        assert!(!service.confirm_listener(other, expected).unwrap());
        assert!(service.confirm_listener(origin, expected).unwrap());
        assert!(!service.inflight_dial_addresses.contains(&expected));
        assert_eq!(service.peer_store.addresses(), vec![expected]);
        assert!(!service.learned_addresses.contains(&expected));
        assert!(service.reserve_dial_candidates(1).is_empty());
        service.advertise_new_peer_to_others(origin, expected).await;
        match tokio::time::timeout(StdDuration::from_secs(1), other_rx.recv())
            .await
            .expect("registered address propagated")
            .expect("other peer channel open")
            .msg
        {
            WireMessage::Coordinate(CoordinationMessage::Addr { addrs }) => {
                assert_eq!(addrs, vec![CompactAddress::from(expected)]);
            }
            other => panic!("unexpected registration relay: {other:?}"),
        }
        service.peer_manager.remove_peer(&origin);
        service.prune_rate_limit_maps_for_peer(&origin);
        assert!(service.confirmed_listeners.is_empty());
        assert_eq!(service.reserve_dial_candidates(1), vec![expected]);
    }

    #[tokio::test]
    async fn ordinary_addr_does_not_forward_or_persist_unverified_suggestions() {
        let mut service = test_service("ordinary-addr", 2);
        let mut readers = vec![];
        for n in [1u8, 2] {
            let (tx, rx) = mpsc::channel(4);
            service.peer_manager.try_add_peer(
                [n; 32],
                ([127, 0, 0, n], 30333).into(),
                tx,
                n.into(),
                false,
            );
            readers.push(rx);
        }
        let addr: SocketAddr = ([8, 8, 8, 8], 30333).into();
        let (tx, _rx) = mpsc::channel(1);
        service
            .handle_coordination(
                [1; 32],
                CoordinationMessage::Addr {
                    addrs: vec![addr.into()],
                },
                tx,
            )
            .await;
        assert!(service.candidates.contains(&addr));
        service
            .share_addresses_with_peer([2; 32], ([127, 0, 0, 2], 30333).into(), 32)
            .await;
        assert!(readers.iter_mut().all(|rx| rx.try_recv().is_err()));
        assert!(service.peer_store.addresses().is_empty());
    }

    #[test]
    fn candidate_work_is_bounded_across_announcements_and_preserves_known_dials() {
        let mut service = test_service("candidate-budget", 0);
        let endpoints: Vec<SocketAddr> = (1..=12).map(|n| ([8, 8, n, 8], 30333).into()).collect();
        let listener = endpoints[11];
        assert!(service.remember_peer_addresses([1; 32], endpoints.clone(), false));
        assert!(service.remember_peer_addresses([2; 32], vec![listener], true));
        let first = service.reserve_dial_candidates(16);
        assert_eq!(first[0], listener);
        assert_eq!(first.len(), OPPORTUNISTIC_BATCH);
        for a in &first {
            service.record_dial_failure(*a);
        }
        assert!(!service.remember_peer_addresses([3; 32], endpoints, false));
        assert!(service.reserve_dial_candidates(4).is_empty());
        let known = ([9, 9, 9, 9], 30333).into();
        service.learned_addresses.insert(known);
        assert_eq!(service.reserve_dial_candidates(4), vec![known]);
        service
            .candidate_starts
            .iter_mut()
            .for_each(|t| *t -= HEARTBEAT_INTERVAL);
        let second = service.reserve_dial_candidates(16);
        assert_eq!(second.len(), OPPORTUNISTIC_BATCH);
        assert!(second.iter().all(|a| !first.contains(a)));
    }

    #[test]
    fn repeated_failures_back_off_with_bounded_positive_jitter() {
        let now = Instant::now();
        let mut state = None;
        for secs in [30, 60, 120, 240, 480, 900, 900] {
            let next = next_dial_retry_state(state.as_ref(), now);
            let delay = next.retry_after.duration_since(now);
            let floor = Duration::from_secs(secs);
            assert!(delay >= floor && delay <= floor + floor / 5);
            state = Some(next);
        }
    }

    #[test]
    fn inbound_handshake_capacity_counts_pending_against_live_peer_cap() {
        let mut service = test_service("handshake-capacity", 2);
        assert_eq!(service.inbound_handshake_backlog_limit(), 2);
        assert!(service.can_start_inbound_handshake(0));
        assert!(!service.can_start_inbound_handshake(2));

        let peer: PeerId = [23u8; 32];
        let addr: SocketAddr = "127.0.0.1:30333".parse().unwrap();
        let (tx, _rx) = mpsc::channel(4);
        assert_eq!(
            service.peer_manager.try_add_peer(peer, addr, tx, 1, false),
            AddPeerResult::Accepted
        );

        assert!(service.can_start_inbound_handshake(0));
        assert!(
            !service.can_start_inbound_handshake(1),
            "one live peer plus one pending unauthenticated handshake fills max_peers=2"
        );

        let large_service = test_service("handshake-backlog", 128);
        assert_eq!(
            large_service.inbound_handshake_backlog_limit(),
            MAX_INBOUND_HANDSHAKES
        );
    }

    #[tokio::test]
    async fn inbound_gossip_excludes_origin_and_suppresses_duplicate_relay() {
        let mut service = test_service("gossip-origin", 4);
        let origin: PeerId = [31u8; 32];
        let other: PeerId = [32u8; 32];
        let origin_addr: SocketAddr = "127.0.0.1:31001".parse().unwrap();
        let other_addr: SocketAddr = "127.0.0.1:31002".parse().unwrap();
        let (origin_tx, mut origin_rx) = mpsc::channel(4);
        let (other_tx, mut other_rx) = mpsc::channel(4);

        assert_eq!(
            service
                .peer_manager
                .try_add_peer(origin, origin_addr, origin_tx, 101, false),
            AddPeerResult::Accepted
        );
        assert_eq!(
            service
                .peer_manager
                .try_add_peer(other, other_addr, other_tx, 202, false),
            AddPeerResult::Accepted
        );

        let mut local_rx = service.gossip.subscribe();
        let payload = b"block-with-origin-suppression".to_vec();
        service
            .handle_inbound_gossip(origin, GossipMessage::Block(payload.clone()))
            .await
            .expect("inbound gossip accepted");

        assert!(
            tokio::time::timeout(StdDuration::from_millis(50), origin_rx.recv())
                .await
                .is_err(),
            "origin peer must not receive its own inbound gossip back"
        );
        match tokio::time::timeout(StdDuration::from_secs(1), other_rx.recv())
            .await
            .expect("relay to non-origin peer")
            .expect("other peer channel open")
            .msg
        {
            WireMessage::Gossip(GossipMessage::Block(block)) => assert_eq!(block, payload),
            other => panic!("unexpected relay: {other:?}"),
        }
        match tokio::time::timeout(StdDuration::from_secs(1), local_rx.recv())
            .await
            .expect("local gossip import")
            .expect("local gossip channel open")
        {
            GossipMessage::Block(block) => assert_eq!(block, payload),
            other => panic!("unexpected local gossip: {other:?}"),
        }

        service
            .handle_inbound_gossip(origin, GossipMessage::Block(payload))
            .await
            .expect("duplicate inbound gossip handled");
        assert!(
            tokio::time::timeout(StdDuration::from_millis(50), other_rx.recv())
                .await
                .is_err(),
            "duplicate gossip must not be relayed again"
        );
        assert!(
            tokio::time::timeout(StdDuration::from_millis(50), local_rx.recv())
                .await
                .is_err(),
            "duplicate gossip must not be re-injected locally"
        );
    }

    #[tokio::test]
    async fn legacy_address_gossip_is_sanitized_before_record_persist_or_relay() {
        let mut service = test_service("legacy-address-gossip", 4);
        let origin: PeerId = [51u8; 32];
        let other: PeerId = [52u8; 32];
        let origin_addr: SocketAddr = "127.0.0.1:51001".parse().unwrap();
        let other_addr: SocketAddr = "127.0.0.1:51002".parse().unwrap();
        let (origin_tx, _origin_rx) = mpsc::channel(4);
        let (other_tx, mut other_rx) = mpsc::channel(4);
        let private_addr: SocketAddr = "10.10.10.10:30333".parse().unwrap();
        let public_addr: SocketAddr = "8.8.8.8:30334".parse().unwrap();

        assert_eq!(
            service
                .peer_manager
                .try_add_peer(origin, origin_addr, origin_tx, 501, false),
            AddPeerResult::Accepted
        );
        assert_eq!(
            service
                .peer_manager
                .try_add_peer(other, other_addr, other_tx, 502, false),
            AddPeerResult::Accepted
        );

        service
            .handle_inbound_gossip(
                origin,
                GossipMessage::Addresses(vec![private_addr, public_addr, public_addr]),
            )
            .await
            .expect("legacy address gossip handled");

        assert!(service.candidates.contains(&public_addr));
        assert!(!service.candidates.contains(&private_addr));
        let sampled = service
            .peer_manager
            .sample_addresses(ADDRESS_EXCHANGE_LIMIT, &HashSet::new());
        assert!(!sampled.contains(&public_addr));
        assert!(!sampled.contains(&private_addr));
        assert!(other_rx.try_recv().is_err());
        assert!(service.peer_store.addresses().is_empty());
        assert!(service.verified_referrals(origin_addr, 10).is_empty());
    }

    #[tokio::test]
    async fn local_address_gossip_relays_public_self_address_only_once() {
        let mut service = test_service("local-address-gossip", 2);
        let public_self: SocketAddr = "8.8.8.8:30333".parse().unwrap();
        let private_self: SocketAddr = "127.0.0.1:30333".parse().unwrap();
        service.advertised_addrs = vec![public_self, private_self];

        let peer: PeerId = [41u8; 32];
        let peer_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        assert_eq!(
            service
                .peer_manager
                .try_add_peer(peer, peer_addr, tx, 303, false),
            AddPeerResult::Accepted
        );

        service
            .handle_local_gossip(GossipMessage::Addresses(vec![public_self, private_self]))
            .await
            .expect("local address gossip handled");
        match tokio::time::timeout(StdDuration::from_secs(1), rx.recv())
            .await
            .expect("peer receives public address")
            .expect("peer channel open")
            .msg
        {
            WireMessage::Gossip(GossipMessage::Addresses(addrs)) => {
                assert_eq!(addrs, vec![public_self]);
            }
            other => panic!("unexpected local address relay: {other:?}"),
        }

        service
            .handle_local_gossip(GossipMessage::Addresses(vec![public_self]))
            .await
            .expect("duplicate local address gossip handled");
        assert!(
            tokio::time::timeout(StdDuration::from_millis(50), rx.recv())
                .await
                .is_err(),
            "duplicate local address gossip must not be relayed again"
        );
    }

    #[test]
    fn rate_limit_metadata_is_purged_on_disconnect_and_bounded() {
        let mut service = test_service("rate-limit-state", 2);
        let peer: PeerId = [77u8; 32];
        let now = Instant::now();

        service.last_addr_request.insert(peer, now);
        service.awaiting_referral.insert(peer, now);
        service.last_addr_announcement.insert(peer, now);
        service.last_relay_registration.insert(peer, now);
        service.last_punch_request.insert(peer, now);
        service.prune_rate_limit_maps_for_peer(&peer);

        assert!(!service.last_addr_request.contains_key(&peer));
        assert!(!service.awaiting_referral.contains_key(&peer));
        assert!(!service.last_addr_announcement.contains_key(&peer));
        assert!(!service.last_relay_registration.contains_key(&peer));
        assert!(!service.last_punch_request.contains_key(&peer));

        let cap = service.rate_limit_state_cap();
        for i in 0..(cap + 8) {
            let mut peer_id = [0u8; 32];
            peer_id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let age = StdDuration::from_secs((cap + 8 - i) as u64);
            service.last_addr_request.insert(peer_id, now - age);
        }

        P2PService::prune_rate_limit_map(&mut service.last_addr_request, now, cap);
        assert!(service.last_addr_request.len() < cap);
    }

    #[tokio::test]
    async fn resolve_seeds_accepts_hostname_with_embedded_port() {
        let resolved = P2PService::resolve_seeds(vec!["localhost:34567".into()], 30333).await;
        assert!(
            resolved.iter().any(|addr| addr.port() == 34567),
            "hostname:port seeds must preserve the explicit port: {resolved:?}"
        );
    }

    #[test]
    fn seed_resolution_prefers_ipv4_when_hostname_is_dual_stack() {
        let addrs = prefer_ipv4_seed_addrs(vec![
            "[2607:5300:205:200::8d62]:30333".parse().unwrap(),
            "158.69.222.121:30333".parse().unwrap(),
        ]);

        assert_eq!(addrs, vec!["158.69.222.121:30333".parse().unwrap()]);
    }

    #[test]
    fn seed_resolution_keeps_ipv6_when_no_ipv4_exists() {
        let ipv6: SocketAddr = "[2607:5300:205:200::17c1]:30333".parse().unwrap();
        assert_eq!(prefer_ipv4_seed_addrs(vec![ipv6]), vec![ipv6]);
    }

    #[test]
    fn empty_peer_address_announcement_does_not_consume_rate_limit() {
        let identity = PeerIdentity::generate(b"address-rate-limit");
        let addr: SocketAddr = "127.0.0.1:9501".parse().unwrap();
        let gossip = GossipRouter::new(8);
        let mut service = P2PService::new(
            identity,
            addr,
            vec![],
            Vec::new(),
            gossip.handle(),
            8,
            temp_store("addr-rate-limit"),
            RelayConfig::default(),
            NatTraversalConfig::disabled(addr),
        );
        let peer: PeerId = [8u8; 32];

        assert!(
            service
                .accept_peer_addresses(
                    peer,
                    vec!["10.1.2.3:30333".parse().unwrap()],
                    "invalid test"
                )
                .is_none(),
            "private addresses must still be rejected"
        );

        let accepted = service
            .accept_peer_addresses(peer, vec!["8.8.8.8:30333".parse().unwrap()], "valid test")
            .expect("valid public address must not be rate-limited by the previous rejection");
        assert_eq!(accepted, vec!["8.8.8.8:30333".parse().unwrap()]);
    }

    #[test]
    fn protocol_queue_budgets_hold_multiple_full_proof_frames() {
        let minimum =
            std::hint::black_box(wire::MAX_WIRE_FRAME_LEN * PROOF_PROTOCOL_QUEUE_FRAME_SLOTS);
        let outbound = std::hint::black_box(MAX_PROTOCOL_OUTBOUND_QUEUE_BYTES);
        let inbound = std::hint::black_box(MAX_PROTOCOL_INBOUND_QUEUE_BYTES);
        let command = std::hint::black_box(MAX_P2P_COMMAND_QUEUE_BYTES);
        assert!(outbound >= minimum);
        assert!(inbound >= minimum);
        assert!(command >= minimum);
    }

    #[test]
    fn startup_targets_prioritize_recent_peers_before_seeds() {
        let identity = PeerIdentity::generate(b"startup-targets");
        let addr: SocketAddr = "127.0.0.1:9500".parse().unwrap();
        let gossip = GossipRouter::new(16);
        let mut service = P2PService::new(
            identity,
            addr,
            vec![],
            Vec::new(),
            gossip.handle(),
            8,
            temp_store("recent"),
            RelayConfig::default(),
            NatTraversalConfig::disabled(addr),
        );

        service.advertised_addrs = vec![addr];

        let peers: Vec<SocketAddr> = (1..=6)
            .map(|octet| format!("127.0.1.{octet}:9600").parse().unwrap())
            .collect();
        for peer in &peers {
            service.peer_store.record_connected(*peer).unwrap();
            sleep(StdDuration::from_millis(2));
        }

        let seeds: Vec<SocketAddr> = ["127.0.0.1:9800", "127.0.0.1:9801"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();

        let targets = service
            .startup_targets(Vec::new(), seeds.clone(), &HashSet::new())
            .unwrap();

        let expected_peers: Vec<_> = peers
            .iter()
            .rev()
            .take(RECENT_RECONNECT_LIMIT)
            .copied()
            .collect();

        assert_eq!(targets.len(), expected_peers.len() + seeds.len());
        assert_eq!(&targets[..expected_peers.len()], expected_peers.as_slice());
        assert_eq!(targets[expected_peers.len()], seeds[0]);
        assert_eq!(targets[expected_peers.len() + 1], seeds[1]);
    }

    #[test]
    fn startup_targets_prefers_imports_over_cached_and_seeds() {
        let identity = PeerIdentity::generate(b"imported-targets");
        let addr: SocketAddr = "127.0.0.1:9550".parse().unwrap();
        let gossip = GossipRouter::new(8);
        let mut service = P2PService::new(
            identity,
            addr,
            vec!["127.0.0.1:9805".into()],
            Vec::new(),
            gossip.handle(),
            8,
            temp_store("imported"),
            RelayConfig::default(),
            NatTraversalConfig::disabled(addr),
        );

        service.advertised_addrs = vec![addr];

        let cached: Vec<SocketAddr> = (1..=3)
            .map(|octet| format!("127.0.3.{octet}:9700").parse().unwrap())
            .collect();
        for peer in &cached {
            service.peer_store.record_connected(*peer).unwrap();
            sleep(StdDuration::from_millis(2));
        }

        let imported: Vec<SocketAddr> = ["127.0.0.1:9900", "127.0.0.1:9901"]
            .iter()
            .map(|addr| addr.parse().unwrap())
            .collect();

        let targets = service
            .startup_targets(
                imported.clone(),
                vec!["127.0.0.1:9810".parse().unwrap()],
                &HashSet::new(),
            )
            .unwrap();

        assert_eq!(
            targets
                .iter()
                .take(imported.len())
                .cloned()
                .collect::<Vec<_>>(),
            imported
        );
        assert!(cached.iter().all(|peer| targets.contains(peer)));
        assert!(targets.contains(&"127.0.0.1:9810".parse().unwrap()));
    }

    #[test]
    fn startup_targets_deduplicate_cached_ports_by_ip_and_preserve_seed() {
        let identity = PeerIdentity::generate(b"startup-target-ip-dedup");
        let addr: SocketAddr = "127.0.0.1:9551".parse().unwrap();
        let gossip = GossipRouter::new(8);
        let mut service = P2PService::new(
            identity,
            addr,
            vec![],
            Vec::new(),
            gossip.handle(),
            8,
            temp_store("startup-ip-dedup"),
            RelayConfig::default(),
            NatTraversalConfig::disabled(addr),
        );
        service.advertised_addrs = vec![addr];

        for port in 30_000..30_006 {
            service
                .peer_store
                .record_connected(SocketAddr::new("8.8.8.8".parse().unwrap(), port))
                .unwrap();
        }
        service
            .peer_store
            .record_connected("1.1.1.1:30333".parse().unwrap())
            .unwrap();

        let seed: SocketAddr = "8.8.8.8:30333".parse().unwrap();
        let targets = service
            .startup_targets(Vec::new(), vec![seed], &HashSet::new())
            .unwrap();

        assert_eq!(
            targets
                .iter()
                .filter(|target| target.ip() == seed.ip())
                .copied()
                .collect::<Vec<_>>(),
            vec![seed],
            "the configured seed must replace stale cached ports on its IP"
        );
        assert!(targets.contains(&"1.1.1.1:30333".parse().unwrap()));
        let target_ips: HashSet<_> = targets.iter().map(|target| target.ip()).collect();
        assert_eq!(target_ips.len(), targets.len());
    }
}
