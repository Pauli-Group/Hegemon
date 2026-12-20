use super::{P2PService, REFERRAL_LIMIT, is_dialable_addr};
use std::cmp::Reverse;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Instant, SystemTime};

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum Verification {
    // Earlier session start means longer uninterrupted uptime.
    Live(Instant),
    Cached(Reverse<SystemTime>),
}

impl P2PService {
    pub(super) fn referral_addresses(
        &self,
        requester: SocketAddr,
        limit: usize,
        advertised: &HashSet<SocketAddr>,
    ) -> Vec<SocketAddr> {
        self.select_referrals(requester, limit, Some(advertised))
    }

    pub(super) fn verified_referrals(
        &self,
        requester: SocketAddr,
        limit: usize,
    ) -> Vec<SocketAddr> {
        self.select_referrals(requester, limit, None)
    }

    fn select_referrals(
        &self,
        requester: SocketAddr,
        limit: usize,
        advertised: Option<&HashSet<SocketAddr>>,
    ) -> Vec<SocketAddr> {
        if self.loopback_seeds_only || limit == 0 {
            return Vec::new();
        }
        let limit = limit.min(REFERRAL_LIMIT);
        let now = Instant::now();
        let mut used_ips =
            HashSet::from([requester.ip().to_canonical(), self.addr.ip().to_canonical()]);
        used_ips.extend(self.advertised_addrs.iter().map(|a| a.ip().to_canonical()));
        let mut eligible = |addr: &SocketAddr| {
            is_dialable_addr(*addr)
                && advertised.is_none_or(|prior| !prior.contains(addr))
                && self
                    .dial_retry
                    .get(addr)
                    .is_none_or(|retry| retry.retry_after <= now)
                && self
                    .dial_retry_by_ip
                    .get(&addr.ip())
                    .is_none_or(|retry| retry.retry_after <= now)
                && used_ips.insert(addr.ip())
        };

        // Only the outbound admission path supplies either form of evidence.
        // A connected inbound socket's source port is never a candidate.
        let mut verified: Vec<_> = self
            .outbound_since
            .iter()
            .map(|(&addr, &since)| (Verification::Live(since), addr))
            .chain(
                self.peer_store
                    .recent_connections(SystemTime::now())
                    .map(|(addr, when)| (Verification::Cached(Reverse(when)), addr)),
            )
            .collect();
        verified.sort_unstable();
        let mut addresses: Vec<_> = verified
            .into_iter()
            .map(|(_, addr)| addr)
            .filter(&mut eligible)
            .collect();
        let verified_count = addresses.len();
        if advertised.is_some() && verified_count < limit {
            addresses.extend(self.learned_addresses.iter().copied().filter(eligible));
        }

        // Keep the verified prefix intact even when a learned address would
        // introduce a new subnet. Seeds fill spare slots within each tier.
        let (verified, learned) = addresses.split_at_mut(verified_count);
        for tier in [verified, learned] {
            prefer_distinct_subnets(tier);
            tier.sort_by_key(|addr| self.resolved_seed_ips.contains(&addr.ip()));
        }
        addresses.truncate(limit);
        addresses
    }
}

/// Stable first pass over IPv4 /24s and IPv6 /48s, then fill in the original
/// order. Small networks on a single subnet keep every eligible endpoint.
pub(super) fn prefer_distinct_subnets(addresses: &mut [SocketAddr]) {
    let mut seen = HashSet::new();
    let mut deferred = Vec::new();
    let mut next = 0;
    for index in 0..addresses.len() {
        let addr = addresses[index];
        let subnet = match addr.ip().to_canonical() {
            IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) & (u32::MAX << 8)).into()),
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 80)).into()),
        };
        if seen.insert(subnet) {
            addresses[next] = addr;
            next += 1;
        } else {
            deferred.push(addr);
        }
    }
    addresses[next..].copy_from_slice(&deferred);
}

#[cfg(test)]
mod tests {
    use super::super::tests::test_service;
    use super::*;
    use std::time::Duration;

    fn addr(ip: &str) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), 30333)
    }

    #[test]
    fn verified_order_prefers_live_uptime_then_recent_success_and_defers_seeds() {
        let mut service = test_service("verified-referrals", 8);
        let requester = addr("8.8.4.4");
        let older = addr("9.9.9.9");
        let newer = addr("1.1.1.1");
        let cached = addr("8.8.8.8");
        let seed = addr("4.2.2.2");
        let learned = addr("1.0.0.1");
        let now = Instant::now();
        service
            .outbound_since
            .insert(older, now - Duration::from_secs(1));
        service.outbound_since.insert(newer, now);
        service
            .outbound_since
            .insert(seed, now - Duration::from_secs(2));
        service.resolved_seed_ips.insert(seed.ip());
        service.peer_store.record_connected(cached).unwrap();
        service.peer_store.record_connected(newer).unwrap();
        service.peer_store.record_learned([learned]).unwrap();
        service.admit_learned_addresses([cached, newer, learned]);
        assert_eq!(
            service.verified_referrals(requester, 32),
            [older, newer, cached, seed]
        );
        assert_eq!(
            service.referral_addresses(requester, 32, &HashSet::new()),
            [older, newer, cached, seed, learned]
        );
        assert_eq!(
            service.referral_addresses(requester, 1, &HashSet::new()),
            [older]
        );
        assert!(service.verified_referrals(requester, 0).is_empty());
    }

    #[test]
    fn referrals_exclude_local_requester_nonpublic_and_cooling_addresses() {
        let mut service = test_service("filtered-referrals", 8);
        let requester = addr("9.9.9.9");
        let local = addr("1.1.1.1");
        service.advertised_addrs.push(local);
        let failed = addr("8.8.8.8");
        let alternate = SocketAddr::new(failed.ip(), 30334);
        let good = addr("2606:4700:4700::1111");
        let blocked = [
            local,
            requester,
            SocketAddr::new(requester.ip(), 49000),
            addr("127.0.0.1"),
            addr("::1"),
            addr("10.1.2.3"),
            addr("::ffff:127.0.0.1"),
            addr("::ffff:8.8.8.8"),
            addr("100.64.1.1"),
            addr("fc00::1"),
            addr("2001:db8::1"),
            SocketAddr::new(addr("1.0.0.1").ip(), 0),
        ];
        service.learned_addresses.extend(blocked);
        service.learned_addresses.extend([failed, alternate, good]);
        service.peer_store.record_connected(failed).unwrap();
        service.record_dial_failure(failed);
        assert!(service.verified_referrals(requester, 32).is_empty());
        assert_eq!(
            service.referral_addresses(requester, 32, &HashSet::new()),
            [good]
        );
        service.dial_retry_by_ip.clear();
        let allowed = service.referral_addresses(requester, 32, &HashSet::new());
        assert_eq!(allowed.len(), 2);
        assert!(allowed.contains(&alternate));
        assert!(!allowed.contains(&failed));
        service.loopback_seeds_only = true;
        assert!(
            service
                .referral_addresses(requester, 32, &HashSet::new())
                .is_empty()
        );
    }

    #[test]
    fn ordinary_responses_fill_to_cap_from_admitted_distinct_ips_only() {
        let mut service = test_service("bounded-referrals", 8);
        let requester = addr("9.9.9.9");
        let verified = addr("8.8.8.8");
        service.outbound_since.insert(verified, Instant::now());
        service.admit_learned_addresses(
            (1..=40).flat_map(|i| {
                [30333, 30334].map(move |port| SocketAddr::from(([8, 8, 8, i], port)))
            }),
        );
        // A learned-only record on disk has not passed this session's admission.
        let unadmitted = addr("1.0.0.1");
        service.peer_store.record_learned([unadmitted]).unwrap();
        let ordinary = service.referral_addresses(requester, usize::MAX, &HashSet::new());
        assert_eq!(ordinary.len(), 32);
        assert_eq!(ordinary[0], verified);
        assert!(!ordinary.contains(&unadmitted));
        assert_eq!(
            ordinary
                .iter()
                .map(|a| a.ip())
                .collect::<HashSet<_>>()
                .len(),
            32
        );
        assert_eq!(
            service.verified_referrals(requester, usize::MAX),
            [verified]
        );
    }

    #[test]
    fn subnet_preference_preserves_rank_and_fills_from_repeated_prefixes() {
        let [a, b, c, d, e, f] = [
            "8.8.8.8",
            "8.8.8.9",
            "8.8.4.4",
            "2606:4700:1:1::1",
            "2606:4700:1:2::1",
            "2606:4700:2::1",
        ]
        .map(addr);
        let mut sample = [a, b, c, d, e, f];
        prefer_distinct_subnets(&mut sample);
        assert_eq!(sample, [a, c, d, f, b, e]);
    }
}
