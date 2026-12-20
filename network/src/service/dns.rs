//! Refresh only operator-supplied DNS seeds. Each batch is a replacement
//! snapshot. No address or reconnect history is retained between lookups.

use super::is_dialable_addr;
use futures::future::join_all;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::{sleep, timeout};
use tracing::warn;

const MAX_NAMES: usize = 8;
const MAX_RECORDS: usize = 64;
const MAX_PER_NAME: usize = 4;
const MAX_TARGETS: usize = 16;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const REFRESH: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(30);

fn names(seeds: Vec<String>, default_port: u16) -> Vec<(String, u16)> {
    let mut names = Vec::new();
    for seed in seeds {
        let (host, port) = match seed.trim().split_once(':') {
            Some((host, port)) => {
                let Ok(port) = port.parse::<u16>() else {
                    continue;
                };
                (host, port)
            }
            None => (seed.trim(), default_port),
        };
        // Keep an absolute name's trailing dot when passing it to the resolver.
        let name = host.strip_suffix('.').unwrap_or(host);
        if port == 0
            || name.len() > 253
            || !name.bytes().any(|b| b.is_ascii_alphabetic())
            || !name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            continue;
        }
        let pair = (host.to_ascii_lowercase(), port);
        if !names.contains(&pair) {
            names.push(pair);
            if names.len() == MAX_NAMES {
                break;
            }
        }
    }
    names
}

// Take one result from every group before taking a second from any group.
fn spread(groups: &[Vec<SocketAddr>], limit: usize) -> Vec<SocketAddr> {
    let mut selected = Vec::new();
    for i in 0..groups.iter().map(Vec::len).max().unwrap_or(0) {
        for group in groups {
            if let Some(&addr) = group.get(i)
                && !selected.contains(&addr)
            {
                selected.push(addr);
                if selected.len() == limit {
                    return selected;
                }
            }
        }
    }
    selected
}

fn sample(records: impl Iterator<Item = SocketAddr>, round: usize) -> Vec<SocketAddr> {
    let mut families = [Vec::new(), Vec::new()];
    for addr in records.take(MAX_RECORDS) {
        // Apply IPv4 admission rules to IPv4-mapped IPv6 answers too.
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        let family = &mut families[usize::from(addr.is_ipv6())];
        if is_dialable_addr(addr) && !family.contains(&addr) {
            family.push(addr);
        }
    }
    for family in &mut families {
        if !family.is_empty() {
            let offset = round % family.len();
            family.rotate_left(offset);
        }
    }
    spread(&families, MAX_PER_NAME)
}

struct Seed {
    host: String,
    port: u16,
    pending: Option<JoinHandle<std::io::Result<Vec<SocketAddr>>>>,
}

impl Seed {
    async fn resolve(&mut self, round: usize) -> Vec<SocketAddr> {
        // A timeout cannot cancel a running system resolver. Retain the handle
        // so even a wedged resolver never stacks up more jobs for this name.
        if self.pending.as_ref().is_some_and(|job| !job.is_finished()) {
            return Vec::new();
        }
        let endpoint = (self.host.clone(), self.port);
        let job = self.pending.insert(spawn_blocking(move || {
            endpoint
                .to_socket_addrs()
                .map(|records| sample(records, round))
        }));
        let result = match timeout(LOOKUP_TIMEOUT, job).await {
            Ok(result) => result,
            Err(_) => {
                warn!(host = %self.host, "DNS seed lookup timed out");
                return Vec::new();
            }
        };
        self.pending = None;
        match result {
            Ok(Ok(addrs)) => return addrs,
            Ok(Err(error)) => warn!(host = %self.host, %error, "DNS seed lookup failed"),
            Err(error) => warn!(host = %self.host, %error, "DNS seed worker failed"),
        }
        Vec::new()
    }
}

pub(super) fn start(seeds: Vec<String>, default_port: u16) -> mpsc::Receiver<Vec<SocketAddr>> {
    let (tx, rx) = mpsc::channel(1);
    let mut seeds: Vec<_> = names(seeds, default_port)
        .into_iter()
        .map(|(host, port)| Seed {
            host,
            port,
            pending: None,
        })
        .collect();
    if seeds.is_empty() {
        return rx;
    }
    tokio::spawn(async move {
        let mut round = 0usize;
        loop {
            let groups = tokio::select! {
                _ = tx.closed() => break,
                groups = join_all(seeds.iter_mut().map(|seed| seed.resolve(round))) => groups,
            };
            let batch = spread(&groups, MAX_TARGETS);
            let delay = if batch.is_empty() {
                RETRY
            } else {
                if tx.send(batch).await.is_err() {
                    break;
                }
                round = round.wrapping_add(1);
                REFRESH
            };
            tokio::select! {
                _ = tx.closed() => break,
                _ = sleep(delay) => {}
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_names_preserve_ports_and_skip_literal_or_invalid_seeds() {
        let seeds = [
            " Seed.example ",
            "seed.EXAMPLE:30333",
            "seed.example:1234",
            "other.example.",
            "8.8.8.8",
            "8.8.8.8:30333",
            "2001:4860::1",
            "[2001:4860::1]:30333",
            "bad host",
            "host:0",
            "host:65536",
            "host:",
            ":42",
            "a..b",
            "-bad.test",
            "",
        ];
        assert_eq!(
            names(seeds.map(String::from).into(), 30333),
            vec![
                ("seed.example".into(), 30333),
                ("seed.example".into(), 1234),
                ("other.example.".into(), 30333),
            ]
        );
        let many = (0..MAX_NAMES + 10)
            .map(|n| format!("s{n}.example"))
            .collect();
        assert_eq!(names(many, 1234).len(), MAX_NAMES);
        assert!(names(vec!["seed.example".into()], 0).is_empty());
        assert!(start(vec!["8.8.8.8:30333".into()], 30333).is_closed());
    }

    #[test]
    fn sample_filters_private_answers_and_rotates_both_families() {
        let records = [
            "127.0.0.1:1",
            "10.1.0.1:1",
            "[::ffff:127.0.0.1]:1",
            "[fc00::1]:1",
            "1.2.3.4:0",
            "8.8.8.8:1",
            "8.8.8.8:1",
            "8.8.4.4:1",
            "1.1.1.1:1",
            "9.9.9.9:1",
            "[2606:4700:4700::1111]:1",
            "[2001:4860:4860::8888]:1",
        ]
        .map(|s| s.parse::<SocketAddr>().unwrap());
        assert_eq!(
            sample(records.into_iter(), 0),
            [records[5], records[10], records[7], records[11]]
        );
        assert_eq!(
            sample(records.into_iter(), 1),
            [records[7], records[11], records[8], records[10]]
        );
        assert!(sample(records[..5].iter().copied(), 0).is_empty());
    }

    #[test]
    fn spread_bounds_fanout_and_keeps_every_seed_in_the_first_pass() {
        let groups: Vec<Vec<_>> = (1..=MAX_NAMES as u8)
            .map(|n| sample((1..=12).map(|i| SocketAddr::from(([8, 8, n, i], 30333))), 0))
            .collect();
        assert!(groups.iter().all(|group| group.len() == MAX_PER_NAME));
        let batch = spread(&groups, MAX_TARGETS);
        assert_eq!(batch.len(), MAX_TARGETS);
        for (n, group) in groups.iter().enumerate() {
            assert_eq!(batch[n], group[0]);
        }
        assert_eq!(
            spread(&[groups[0].clone(), groups[0].clone()], MAX_TARGETS),
            groups[0]
        );
    }
}
