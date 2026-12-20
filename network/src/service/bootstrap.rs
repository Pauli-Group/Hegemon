//! Long-lived imported links and loopback rehearsal tunnels are deliberately
//! separate from releasable bootstrap connections.
use super::*;

const RELEASE_AT: usize = 8;
const RESUME_BELOW: usize = 4;
const MAX_SEED_LINKS: usize = 2;
const STABLE_FOR: Duration = Duration::from_secs(5);
pub(super) const TICK: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(super) struct Bootstrap {
    literals: Vec<SocketAddr>,
    targets: Vec<SocketAddr>,
    // Retain the role of a live or pending seed across DNS changes.
    active: HashSet<SocketAddr>,
    cursor: usize,
    paused: bool,
    cache_grace: Option<Instant>,
    dns_configured: bool,
}

impl Bootstrap {
    pub(super) fn is_target(&self, addr: &SocketAddr) -> bool {
        self.targets.contains(addr)
    }

    pub(super) fn intentionally_retired(&self, addr: &SocketAddr) -> bool {
        self.paused && self.is_target(addr)
    }
}

impl P2PService {
    // Only distinct, stable, authenticated outbound routes can replace a seed.
    fn stable_routes(&self, now: Instant) -> usize {
        self.outbound_since
            .iter()
            .filter(|(a, since)| {
                is_dialable_addr(**a)
                    && !self.resolved_seed_ips.contains(&a.ip().to_canonical())
                    && now.saturating_duration_since(**since) >= STABLE_FOR
            })
            .map(|(a, _)| a.ip().to_canonical())
            .collect::<HashSet<_>>()
            .len()
    }

    // Keep one actual slot available across DNS, concurrent handshakes and
    // the interval between a route disappearing and the next bootstrap tick.
    pub(super) fn needs_seed_slot(&self) -> bool {
        self.peer_manager.max_peers() != 0
            && !self.loopback_seeds_only
            && (self.bootstrap.dns_configured || !self.bootstrap.targets.is_empty())
            && !self
                .bootstrap
                .active
                .iter()
                .any(|a| self.outbound_since.contains_key(a))
            && self.stable_routes(Instant::now()) < RESUME_BELOW
    }

    pub(super) fn nonseed_dial_slots(&self) -> usize {
        let reserved = usize::from(
            self.needs_seed_slot()
                && !self
                    .bootstrap
                    .active
                    .iter()
                    .any(|a| self.inflight_dial_addresses.contains(a)),
        );
        self.available_oneoff_dial_slots().min(
            self.peer_manager
                .remaining_capacity()
                .saturating_sub(self.inflight_dial_addresses.len())
                .saturating_sub(reserved),
        )
    }

    pub(super) fn can_admit_during_recovery(&self, addr: SocketAddr, inbound: bool) -> bool {
        self.peer_manager.remaining_capacity() != 1
            || (!inbound
                && (self.bootstrap.is_target(&addr)
                    || self.bootstrap.active.contains(&addr)
                    || self.persistent_dial_addresses.contains(&addr)))
            || !self.needs_seed_slot()
    }

    // Even during initial DNS resolution, leave room for outbound links.
    // Each established outbound uses one reservation. Limit the reservation
    // on small nodes and never reduce the configured live-session limit.
    pub(super) fn bootstrap_reserve(&self) -> usize {
        if self.loopback_seeds_only
            || (!self.bootstrap.dns_configured && self.bootstrap.targets.is_empty())
        {
            return 0;
        }
        let cap = self.peer_manager.max_peers();
        (RELEASE_AT + MAX_SEED_LINKS)
            .min(cap.div_ceil(2))
            .saturating_sub(self.outbound_since.len())
            .max(usize::from(self.needs_seed_slot()))
    }

    pub(super) fn configure_bootstrap(
        &mut self,
        imported: Vec<SocketAddr>,
        relays: Vec<SocketAddr>,
        cmd: mpsc::Sender<P2PCommand>,
    ) -> mpsc::Receiver<Vec<SocketAddr>> {
        let mut fixed = imported;
        fixed.extend(relays);
        for seed in &self.seeds {
            let addr = seed.parse::<SocketAddr>().ok().or_else(|| {
                seed.parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, self.addr.port()))
            });
            if let Some(addr) = addr {
                if self.loopback_seeds_only || !is_dialable_addr(addr) {
                    fixed.push(addr);
                } else if !self.bootstrap.literals.contains(&addr) {
                    self.bootstrap.literals.push(addr);
                }
            } else {
                self.bootstrap.dns_configured = true;
            }
        }
        for addr in fixed {
            if addr != self.addr && self.persistent_dial_addresses.insert(addr) {
                self.spawn_connect(addr, self.identity.clone(), cmd.clone());
            }
        }
        self.update_seed_targets(vec![]);
        let names = if self.loopback_seeds_only {
            vec![]
        } else {
            self.seeds.clone()
        };
        dns::start(names, self.addr.port())
    }

    pub(super) fn update_seed_targets(&mut self, dns: Vec<SocketAddr>) {
        let state = &mut self.bootstrap;
        state.targets.clone_from(&state.literals);
        for addr in dns {
            if !state.targets.contains(&addr) {
                state.targets.push(addr);
            }
        }
        state.targets.retain(|a| {
            *a != self.addr
                && !self.advertised_addrs.contains(a)
                && !self.persistent_dial_addresses.contains(a)
        });
        state
            .active
            .extend(state.targets.iter().copied().filter(|a| {
                self.outbound_since.contains_key(a) || self.inflight_dial_addresses.contains(a)
            }));
        self.refresh_seed_ips();
    }

    fn refresh_seed_ips(&mut self) {
        self.resolved_seed_ips = self
            .bootstrap
            .targets
            .iter()
            .chain(&self.bootstrap.active)
            .map(|a| a.ip().to_canonical())
            .collect();
    }

    pub(super) fn start_cached_peers(
        &mut self,
        cmd: mpsc::Sender<P2PCommand>,
    ) -> Result<(), NetworkError> {
        if self.loopback_seeds_only {
            return Ok(());
        }
        let mut excluded = self.persistent_dial_addresses.clone();
        excluded.extend(self.bootstrap.targets.iter().copied());
        let recent = self.startup_targets(Vec::new(), Vec::new(), &excluded)?;
        let mut attempted = 0;
        for addr in recent {
            if self.try_spawn_oneoff_connect(addr, cmd.clone()) {
                attempted += 1;
                if attempted == RELEASE_AT {
                    break;
                }
            }
        }
        if attempted > 0 {
            // Give cached successes a head start, never wait on their timeouts.
            self.bootstrap.cache_grace = Some(
                Instant::now()
                    + if attempted >= RELEASE_AT {
                        STABLE_FOR + TICK
                    } else {
                        TICK
                    },
            );
        }
        Ok(())
    }

    pub(super) fn maintain_bootstrap(&mut self, cmd: mpsc::Sender<P2PCommand>) {
        if self.loopback_seeds_only {
            return;
        }
        let now = Instant::now();
        let peers = self.peer_manager.connected_peers();
        let live: HashSet<_> = peers.iter().map(|(_, a)| *a).collect();
        self.outbound_since.retain(|addr, _| live.contains(addr));
        self.bootstrap.active.retain(|a| {
            self.outbound_since.contains_key(a) || self.inflight_dial_addresses.contains(a)
        });
        self.refresh_seed_ips();
        if self.bootstrap.targets.is_empty() && self.bootstrap.active.is_empty() {
            return;
        }
        let routes = self.stable_routes(now);

        if routes >= RELEASE_AT {
            self.bootstrap.paused = true;
        } else if routes < RESUME_BELOW {
            self.bootstrap.paused = false;
        }
        if self.bootstrap.paused {
            for (id, addr) in peers {
                if self.bootstrap.active.contains(&addr)
                    && self.outbound_since.remove(&addr).is_some()
                {
                    info!(%addr, routes, "releasing bootstrap connection");
                    // Drop the only long-lived sender. The session driver closes
                    // both halves together, preserving the session-id guard.
                    self.peer_manager.remove_peer(&id);
                    self.prune_rate_limit_maps_for_peer(&id);
                    self.publish_peer_state();
                }
            }
            return;
        }
        if self.bootstrap.cache_grace.is_some_and(|until| now < until) {
            return;
        }
        for _ in 0..self.bootstrap.targets.len() {
            if self.bootstrap.active.len() >= MAX_SEED_LINKS {
                break;
            }
            let index = self.bootstrap.cursor % self.bootstrap.targets.len();
            let addr = self.bootstrap.targets[index];
            self.bootstrap.cursor = index + 1;
            if !self.bootstrap.active.contains(&addr)
                && self.try_spawn_oneoff_connect(addr, cmd.clone())
            {
                self.bootstrap.active.insert(addr);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::test_service;
    use super::*;

    fn attach(
        service: &mut P2PService,
        i: u8,
        addr: SocketAddr,
        age: Duration,
    ) -> mpsc::Receiver<QueuedWireMessage> {
        let (tx, rx) = mpsc::channel(8);
        assert_eq!(
            service
                .peer_manager
                .try_add_peer([i; 32], addr, tx, i.into(), true),
            AddPeerResult::Accepted
        );
        service.outbound_since.insert(addr, Instant::now() - age);
        rx
    }

    #[tokio::test]
    async fn mixed_sessions_cannot_take_the_last_recovery_slot() {
        let mut s = test_service("mixed-reserve", 4);
        s.bootstrap.dns_configured = true;
        let _a = attach(&mut s, 1, ([9, 9, 9, 9], 30333).into(), Duration::ZERO);
        let _b = attach(&mut s, 2, ([9, 9, 9, 9], 30334).into(), Duration::ZERO);
        assert!(s.can_start_inbound_handshake(0));
        assert!(!s.can_start_inbound_handshake(1));
        let (tx, _rx) = mpsc::channel(4);
        let incoming = ([127, 0, 0, 2], 3010).into();
        assert_eq!(
            s.peer_manager.try_add_peer([3; 32], incoming, tx, 3, false),
            AddPeerResult::Accepted
        );
        let other = ([8, 8, 8, 8], 30333).into();
        s.admit_learned_addresses([other]);
        assert!(s.reserve_dial_candidates(1).is_empty());
        assert!(!s.can_start_inbound_handshake(0));
        assert!(!s.can_admit_during_recovery(other, true));
        assert!(!s.can_admit_during_recovery(other, false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let seed = listener.local_addr().unwrap();
        let (cmd, _rx) = mpsc::channel(8);
        s.update_seed_targets(vec![seed]);
        s.maintain_bootstrap(cmd);
        assert!(s.inflight_dial_addresses.contains(&seed));
        assert!(s.can_admit_during_recovery(seed, false));
        assert!(!s.can_admit_during_recovery(seed, true));
        timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let _seed = attach(&mut s, 4, seed, STABLE_FOR);
        assert!(!s.needs_seed_slot());
        assert_eq!(s.peer_manager.peer_count(), 4);
    }

    #[tokio::test]
    async fn inbound_burst_during_dns_still_allows_seed_recovery() {
        let mut s = test_service("inbound-reserve", 4);
        s.bootstrap.dns_configured = true;
        assert!(s.can_start_inbound_handshake(1));
        assert!(!s.can_start_inbound_handshake(2));
        let mut sessions = vec![];
        for n in 1..=2 {
            let (tx, rx) = mpsc::channel(4);
            sessions.push(rx);
            assert_eq!(
                s.peer_manager.try_add_peer(
                    [n; 32],
                    ([127, 0, 0, n], 3000).into(),
                    tx,
                    n.into(),
                    false
                ),
                AddPeerResult::Accepted
            );
        }
        assert!(!s.can_start_inbound_handshake(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let seed = listener.local_addr().unwrap();
        let (cmd, _rx) = mpsc::channel(8);
        s.update_seed_targets(vec![seed]);
        s.maintain_bootstrap(cmd);
        assert!(s.inflight_dial_addresses.contains(&seed));
        timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let _seed = attach(&mut s, 3, seed, STABLE_FOR);
        assert_eq!(s.bootstrap_reserve(), 1);
        let _peer = attach(&mut s, 4, ([9, 9, 9, 9], 30333).into(), STABLE_FOR);
        assert_eq!(s.bootstrap_reserve(), 0);
        assert_eq!(s.peer_manager.peer_count(), 4);
    }

    #[tokio::test]
    async fn eight_distinct_stable_outbounds_release_seed_and_three_restore_it() {
        let mut s = test_service("seed-release", 20);
        let (cmd, _rx) = mpsc::channel(8);
        // Deliberately inject a loopback endpoint instead of using ambient DNS.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let seed = listener.local_addr().unwrap();
        let mut seed_rx = attach(&mut s, 1, seed, STABLE_FOR);
        s.update_seed_targets(vec![seed]);
        let mut peers = vec![];
        for i in 2..9 {
            peers.push(attach(&mut s, i, ([9, 9, i, 1], 30333).into(), STABLE_FOR));
        }
        peers.push(attach(&mut s, 9, ([9, 9, 2, 1], 30444).into(), STABLE_FOR));
        let last = ([8, 8, 4, 4], 30333).into();
        peers.push(attach(&mut s, 10, last, Duration::ZERO));
        s.maintain_bootstrap(cmd.clone());
        assert!(!s.bootstrap.paused);
        assert!(s.peer_manager.is_active_session(&[1; 32], 1));
        s.outbound_since.insert(last, Instant::now() - STABLE_FOR);
        s.maintain_bootstrap(cmd.clone());
        assert!(s.bootstrap.paused);
        assert!(s.bootstrap.intentionally_retired(&seed));
        assert!(
            seed_rx
                .try_recv()
                .is_err_and(|e| e == mpsc::error::TryRecvError::Disconnected)
        );
        assert_eq!(s.peer_manager.peer_count(), 9);
        for i in 5..9 {
            s.peer_manager.remove_peer(&[i; 32]);
        }
        s.maintain_bootstrap(cmd.clone());
        assert!(s.bootstrap.paused);
        assert!(s.inflight_dial_addresses.is_empty());
        s.peer_manager.remove_peer(&[10; 32]);
        s.maintain_bootstrap(cmd);
        assert!(!s.bootstrap.paused);
        assert!(s.inflight_dial_addresses.contains(&seed));
        timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn dns_replacement_preserves_live_seed_role_and_excludes_known_seed_ips_from_gossip_dials() {
        let mut s = test_service("rotated-seeds", 16);
        let old = ([9, 9, 9, 9], 30333).into();
        let current = ([8, 8, 8, 8], 30333).into();
        let alt_port = ([8, 8, 8, 8], 31234).into();
        let other = ([1, 1, 1, 1], 30333).into();
        let _peer = attach(&mut s, 1, old, STABLE_FOR);
        s.update_seed_targets(vec![old]);
        s.update_seed_targets(vec![current]);
        s.admit_learned_addresses([old, current, alt_port, other]);
        assert_eq!(s.bootstrap.targets, vec![current]);
        assert_eq!(s.reserve_dial_candidates(4), vec![other]);
        assert!(s.bootstrap.active.contains(&old));
    }

    #[tokio::test]
    async fn referral_request_controls_size_and_legacy_announcements_stay_small() {
        let mut s = test_service("bounded-reply", 8);
        let (cmd, _rx) = mpsc::channel(8);
        for n in 1..=48 {
            s.outbound_since
                .insert(([9, 9, n, 1], 30333).into(), Instant::now());
        }
        for (id, limit, expected) in [(1, 16, 16), (2, 32, 32), (3, 255, 32)] {
            let mut rx = attach(
                &mut s,
                id,
                ([127, 0, 0, 1], 3000 + u16::from(id)).into(),
                STABLE_FOR,
            );
            s.handle_coordination(
                [id; 32],
                CoordinationMessage::GetAddr { limit },
                cmd.clone(),
            )
            .await;
            let WireMessage::Coordinate(CoordinationMessage::Addr { addrs }) =
                rx.try_recv().unwrap().msg
            else {
                panic!("expected addresses")
            };
            assert_eq!(addrs.len(), expected);
        }
    }

    #[test]
    fn seed_backoff_survives_failure_of_another_target() {
        let mut s = test_service("seed-backoff", 16);
        let first = ([9, 9, 9, 9], 30333).into();
        let second = ([8, 8, 8, 8], 30333).into();
        s.update_seed_targets(vec![first, second]);
        s.record_dial_failure(first);
        s.record_dial_failure(second);
        assert!(s.dial_retry.contains_key(&first));
        assert!(s.dial_retry_by_ip.contains_key(&first.ip()));
        s.update_seed_targets(vec![second]);
        s.record_dial_failure(second);
        assert!(!s.dial_retry.contains_key(&first));
        assert!(!s.dial_retry_by_ip.contains_key(&first.ip()));
    }

    #[tokio::test]
    async fn small_announcement_before_large_reply_cannot_consume_requested_capacity() {
        let mut s = test_service("announcement-first", 1);
        let _peer = attach(&mut s, 1, ([127, 0, 0, 1], 30333).into(), STABLE_FOR);
        let (cmd, _rx) = mpsc::channel(8);
        let msg = |from: u8, to: u8| CoordinationMessage::Addr {
            addrs: (from..=to)
                .map(|n| CompactAddress::from(SocketAddr::from(([8, 8, n, 8], 30333))))
                .collect(),
        };
        s.request_addresses([1; 32]).await;
        s.handle_coordination([1; 32], msg(1, 1), cmd.clone()).await;
        assert_eq!(s.candidates.len(), 1);
        assert!(s.awaiting_referral.contains_key(&[1; 32]));
        s.handle_coordination([1; 32], msg(2, 33), cmd.clone())
            .await;
        assert!(s.awaiting_referral.is_empty());
        assert_eq!(s.candidates.len(), 33);
        s.handle_coordination([1; 32], msg(34, 34), cmd).await;
        assert_eq!(s.candidates.len(), 33);
    }

    #[tokio::test]
    async fn only_a_requested_reply_can_exceed_the_legacy_limit() {
        let mut s = test_service("requested-size", 1);
        let mut rx = attach(&mut s, 1, ([127, 0, 0, 1], 30333).into(), STABLE_FOR);
        let (cmd, _rx) = mpsc::channel(8);
        let reply = || CoordinationMessage::Addr {
            addrs: (1..=32)
                .map(|n| CompactAddress::from(SocketAddr::from(([8, 8, n, 8], 30333))))
                .collect(),
        };
        s.handle_coordination([1; 32], reply(), cmd.clone()).await;
        assert!(s.candidates.len() == 0);
        s.request_addresses([1; 32]).await;
        assert!(matches!(
            rx.try_recv().unwrap().msg,
            WireMessage::Coordinate(CoordinationMessage::GetAddr { limit: 32 })
        ));
        s.handle_coordination([1; 32], reply(), cmd.clone()).await;
        assert_eq!(s.candidates.len(), 32);
        assert!(s.awaiting_referral.is_empty());
        // A v0.12.0 peer can immediately advertise its listening address.
        // Preserve the ordinary one-announcement budget after a requested reply.
        for ip in [9, 11] {
            let advertised = SocketAddr::from(([ip, 1, 1, 1], 30333));
            s.handle_coordination(
                [1; 32],
                CoordinationMessage::Addr {
                    addrs: vec![advertised.into()],
                },
                cmd.clone(),
            )
            .await;
            assert_eq!(s.candidates.contains(&advertised), ip == 9);
        }
        assert!(s.inflight_dial_addresses.is_empty());
    }
}
