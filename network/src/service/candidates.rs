//! Short-lived, local dial candidates. Only an admitted outbound connection
//! can establish reachability. The service tracks those contacts separately.
use super::{MAX_LEARNED_ADDRESSES_PER_IP, PeerId, is_dialable_addr};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const MAX_CANDIDATES: usize = 256;
const MAX_PER_INTRODUCER: usize = 48;
const MAX_PER_SUBNET: usize = 8;
const LIFETIME: Duration = Duration::from_secs(15 * 60);

struct Candidate {
    first_seen: Instant,
    introducer: PeerId,
    listener: bool,
}

#[derive(Default)]
pub(super) struct CandidatePool {
    entries: HashMap<SocketAddr, Candidate>,
}

fn subnet(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) & (u32::MAX << 8)).into()),
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 80)).into()),
    }
}

impl CandidatePool {
    /// The caller sets `listener` only for a self-registration matched to
    /// the transport IP. Return true on insertion or a priority upgrade.
    pub(super) fn admit(
        &mut self,
        addr: SocketAddr,
        introducer: PeerId,
        listener: bool,
        now: Instant,
    ) -> bool {
        if !is_dialable_addr(addr) {
            return false;
        }
        self.expire(now);
        if let Some(existing) = self.entries.get_mut(&addr) {
            // Keep both the first deadline and the original quota charge.
            let upgraded = listener && !existing.listener;
            existing.listener |= listener;
            return upgraded;
        }

        // Count from the bounded map so expiry and removal cannot leave
        // stale quota counters for previous sources or addresses.
        let prefix = subnet(addr.ip());
        let mut from_source = 0;
        let mut in_subnet = 0;
        let mut on_ip = 0;
        for (other, entry) in &self.entries {
            from_source += usize::from(entry.introducer == introducer);
            in_subnet += usize::from(subnet(other.ip()) == prefix);
            on_ip += usize::from(other.ip() == addr.ip());
        }
        let source_full = from_source >= MAX_PER_INTRODUCER;
        let subnet_full = in_subnet >= MAX_PER_SUBNET;
        let ip_full = on_ip >= MAX_LEARNED_ADDRESSES_PER_IP;
        if source_full || subnet_full || ip_full || self.len() >= MAX_CANDIDATES {
            if !listener {
                return false;
            }
            // One replacement must free every required slot. Preserve other
            // listeners and leave the pool unchanged when none qualifies.
            let oldest = self
                .entries
                .iter()
                .filter(|(other, entry)| {
                    !entry.listener
                        && (!source_full || entry.introducer == introducer)
                        && (!subnet_full || subnet(other.ip()) == prefix)
                        && (!ip_full || other.ip() == addr.ip())
                })
                .map(|(&other, entry)| (entry.first_seen, other))
                .min();
            let Some((_, victim)) = oldest else {
                return false;
            };
            self.remove(&victim);
        }
        self.entries.insert(
            addr,
            Candidate {
                first_seen: now,
                introducer,
                listener,
            },
        );
        true
    }

    pub(super) fn expire(&mut self, now: Instant) {
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.first_seen) < LIFETIME);
    }

    pub(super) fn remove(&mut self, addr: &SocketAddr) {
        self.entries.remove(addr);
    }

    pub(super) fn contains(&self, addr: &SocketAddr) -> bool {
        self.entries.contains_key(addr)
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn is_listener(&self, addr: &SocketAddr) -> bool {
        self.entries.get(addr).is_some_and(|entry| entry.listener)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &SocketAddr> {
        self.entries.keys()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Only exercise the in-memory map. No dialing or address exchange.
    fn endpoint(prefix: u8, host: u8) -> SocketAddr {
        ([8, 8, prefix, host], 30333).into()
    }

    #[test]
    fn duplicate_and_listener_upgrade_keep_first_deadline_and_introducer() {
        let mut pool = CandidatePool::default();
        let now = Instant::now();
        let later = now + LIFETIME - Duration::from_secs(1);
        let addr = endpoint(1, 1);
        assert!(pool.admit(addr, [1; 32], false, now));
        assert!(!pool.admit(addr, [2; 32], false, later));
        assert!(pool.admit(addr, [3; 32], true, later));
        assert!(!pool.admit(addr, [3; 32], true, later));
        assert!(!pool.admit(addr, [4; 32], false, later));
        assert!(pool.is_listener(&addr));
        assert_eq!(pool.entries[&addr].introducer, [1; 32]);
        let younger = endpoint(1, 2);
        assert!(pool.admit(younger, [1; 32], false, later));
        pool.expire(now + LIFETIME);
        assert_eq!(pool.iter().copied().collect::<Vec<_>>(), [younger]);
        assert!(!pool.is_listener(&addr));
    }

    #[test]
    fn both_ip_families_limit_subnets_across_sources() {
        let mut pool = CandidatePool::default();
        let now = Instant::now();
        let ipv6 = |prefix: u16, host: u16| {
            SocketAddr::from(([0x2606, 0x4700, prefix, host, 0, 0, 0, 1], 30333))
        };
        for i in 1..=MAX_PER_SUBNET as u8 {
            assert!(pool.admit(endpoint(1, i), [i; 32], false, now));
            assert!(pool.admit(ipv6(1, i.into()), [i; 32], false, now));
        }
        assert!(!pool.admit(endpoint(1, 99), [99; 32], false, now));
        assert!(!pool.admit(ipv6(1, 99), [99; 32], false, now));
        assert!(pool.admit(endpoint(2, 99), [99; 32], false, now));
        assert!(pool.admit(ipv6(2, 99), [99; 32], false, now));
        assert_eq!(pool.len(), 2 * (MAX_PER_SUBNET + 1));
    }

    #[test]
    fn listener_replaces_oldest_eligible_port_only() {
        let mut pool = CandidatePool::default();
        let now = Instant::now();
        let port = |p| SocketAddr::new(endpoint(1, 1).ip(), p);
        let unrelated = endpoint(1, 2);
        assert!(pool.admit(unrelated, [1; 32], false, now));
        assert!(pool.admit(port(1), [1; 32], true, now));
        for p in 2..=MAX_LEARNED_ADDRESSES_PER_IP as u16 {
            assert!(pool.admit(port(p), [2; 32], false, now + Duration::from_secs(p.into())));
        }
        let later = now + Duration::from_secs(10);
        assert!(!pool.admit(port(99), [3; 32], false, later));
        assert!(pool.admit(port(99), [3; 32], true, later));
        assert!(!pool.contains(&port(2)));
        assert!(pool.contains(&unrelated));
        assert!(pool.is_listener(&port(1)));
        assert!(pool.is_listener(&port(99)));
        assert_eq!(pool.len(), MAX_LEARNED_ADDRESSES_PER_IP + 1);
    }

    #[test]
    fn listener_cannot_bypass_simultaneous_limits_or_replace_another_listener() {
        let mut pool = CandidatePool::default();
        let now = Instant::now();
        for prefix in 1..=MAX_PER_INTRODUCER as u8 {
            assert!(pool.admit(endpoint(prefix, 1), [1; 32], false, now));
        }
        for host in 1..=MAX_PER_SUBNET as u8 {
            assert!(pool.admit(endpoint(99, host), [2; 32], false, now));
        }
        let addr = endpoint(99, 99);
        assert!(!pool.admit(endpoint(100, 1), [1; 32], false, now));
        assert!(!pool.admit(addr, [1; 32], true, now));
        assert_eq!(pool.len(), MAX_PER_INTRODUCER + MAX_PER_SUBNET);
        pool.remove(&endpoint(1, 1));
        assert!(pool.admit(addr, [1; 32], true, now));
        // Only the just-admitted listener could free both required slots.
        assert!(!pool.admit(endpoint(99, 100), [1; 32], true, now));
        assert!(pool.is_listener(&addr));
        assert_eq!(pool.len(), MAX_PER_INTRODUCER + MAX_PER_SUBNET - 1);
    }

    #[test]
    fn global_capacity_and_expiry_apply_during_admission() {
        let mut pool = CandidatePool::default();
        let now = Instant::now();
        for i in 0..MAX_CANDIDATES {
            let source = [(i / MAX_PER_INTRODUCER) as u8; 32];
            assert!(pool.admit(endpoint(i as u8, 1), source, false, now));
        }
        let addr = endpoint(1, 2);
        assert!(!pool.admit(addr, [99; 32], false, now));
        assert!(pool.admit(addr, [99; 32], true, now));
        assert_eq!(pool.len(), MAX_CANDIDATES);
        assert!(pool.admit(endpoint(1, 3), [99; 32], false, now + LIFETIME));
        assert_eq!(pool.len(), 1);
        for invalid in ["127.0.0.1:1", "8.8.8.8:0", "[::ffff:8.8.8.8]:30333"] {
            assert!(!pool.admit(invalid.parse().unwrap(), [1; 32], true, now + LIFETIME));
        }
        assert_eq!(pool.len(), 1);
    }
}
