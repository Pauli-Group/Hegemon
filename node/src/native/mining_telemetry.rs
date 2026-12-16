//! Aggregate native CPU work in fixed space, independent of RPC polling.
use std::time::{Duration, Instant};

const SECONDS: usize = 60;

#[derive(Debug)]
struct Session {
    start: Instant,
    workers: u32,
    // (second since start, completed attempts). The tag expires old slots
    // without looping over empty seconds after a long scheduling delay.
    buckets: [(u64, u64); SECONDS],
}

impl Session {
    // Right-closed intervals (0, 1], (1, 2], ... include batches that finish
    // exactly on the boundary in the second that just elapsed.
    fn second(&self, now: Instant) -> u64 {
        now.duration_since(self.start)
            .saturating_sub(Duration::from_nanos(1))
            .as_secs()
    }

    fn recent(&self, now: Instant) -> (u64, Duration) {
        let first = self.second(now).saturating_sub(SECONDS as u64 - 1);
        let hashes = self
            .buckets
            .iter()
            .filter_map(|&(second, hashes)| (second >= first).then_some(hashes))
            .fold(0u64, u64::saturating_add);
        let window = now
            .duration_since(self.start)
            .saturating_sub(Duration::from_secs(first));
        (hashes, window)
    }
}

#[derive(Debug, Default)]
pub(super) struct MiningTelemetry {
    generation: u64,
    hashes_total: u64,
    prior_active: Duration,
    session: Option<Session>,
}

pub(super) struct MiningSnapshot {
    pub(super) hashes_total: u64,
    pub(super) mining_active_ms: u64,
    pub(super) hash_rate: f64,
    pub(super) hash_rate_window_ms: u64,
    pub(super) hash_rate_lifetime: f64,
}

impl MiningTelemetry {
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    // Each worker enters once after the gate opens and leaves on a gate wait
    // or task drop. Concurrent workers share one active wall clock.
    pub(super) fn worker_transition(&mut self, generation: u64, active: bool, now: Instant) {
        if generation != self.generation {
            return;
        }
        if active {
            let session = self.session.get_or_insert_with(|| Session {
                start: now,
                workers: 0,
                buckets: [(0, 0); SECONDS],
            });
            session.workers += 1;
        } else if let Some(session) = &mut self.session {
            session.workers -= 1;
            if session.workers == 0 {
                self.finish_session(now);
            }
        }
    }

    fn finish_session(&mut self, now: Instant) {
        if let Some(session) = self.session.take() {
            self.prior_active += now.duration_since(session.start);
        }
    }

    pub(super) fn stop(&mut self) {
        self.finish_session(Instant::now());
        // A cancelled task can release its guard after replacement workers start.
        self.generation = self.generation.wrapping_add(1);
    }

    pub(super) fn record(&mut self, generation: u64, hashes: u64, now: Instant) {
        self.hashes_total = self.hashes_total.saturating_add(hashes);
        if generation != self.generation {
            return;
        }
        if let Some(session) = &mut self.session {
            let second = session.second(now);
            let slot = &mut session.buckets[(second % SECONDS as u64) as usize];
            if slot.0 != second {
                *slot = (second, 0);
            }
            slot.1 = slot.1.saturating_add(hashes);
        }
    }

    pub(super) fn snapshot(&self, node_start: Instant) -> MiningSnapshot {
        self.snapshot_at(node_start, Instant::now())
    }

    fn snapshot_at(&self, node_start: Instant, now: Instant) -> MiningSnapshot {
        fn rate(count: u64, elapsed: Duration) -> f64 {
            if elapsed.is_zero() {
                0.0
            } else {
                count as f64 / elapsed.as_secs_f64()
            }
        }

        let mut active = self.prior_active;
        let (hashes, window) = self
            .session
            .as_ref()
            .map_or((0, Duration::ZERO), |session| {
                active += now.duration_since(session.start);
                session.recent(now)
            });
        MiningSnapshot {
            hashes_total: self.hashes_total,
            mining_active_ms: active.as_millis().try_into().unwrap_or(u64::MAX),
            hash_rate: rate(hashes, window),
            hash_rate_window_ms: window.as_millis() as u64,
            hash_rate_lifetime: rate(self.hashes_total, now.duration_since(node_start)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mining_telemetry_excludes_long_sync_and_counts_both_workers_once() {
        let start = Instant::now();
        let ready = start + Duration::from_secs(3 * 3600 + 34 * 60);
        let mut meter = MiningTelemetry::default();
        let id = meter.generation();
        let waiting = meter.snapshot_at(start, ready);
        assert_eq!(waiting.hash_rate, 0.0);
        assert_eq!(waiting.mining_active_ms, 0);
        assert_eq!(waiting.hash_rate_window_ms, 0);
        meter.worker_transition(id, true, ready);
        meter.worker_transition(id, true, ready);
        for second in 1..=300 {
            let now = ready + Duration::from_secs(second);
            meter.record(id, 2_000_000, now);
            meter.record(id, 3_000_000, now);
            if matches!(second, 1 | 5 | 60 | 300) {
                let s = meter.snapshot_at(start, now);
                assert_eq!(s.hashes_total, second * 5_000_000);
                assert_eq!(s.mining_active_ms, second * 1000);
                assert_eq!(s.hash_rate_window_ms, second.min(60) * 1000);
                assert_eq!(s.hash_rate, 5_000_000.0);
                assert_eq!(
                    s.hash_rate_lifetime,
                    s.hashes_total as f64 / (12_840 + second) as f64
                );
                println!(
                    "t={second}s attempts={} lifetime={} recent={}",
                    s.hashes_total, s.hash_rate_lifetime, s.hash_rate
                );
            }
        }
    }

    #[test]
    fn mining_telemetry_partial_window_expires_without_reads_or_new_batches() {
        let t = Instant::now();
        let mut meter = MiningTelemetry::default();
        meter.worker_transition(0, true, t);
        meter.record(0, 123, t + Duration::from_secs(1));
        let last = t + Duration::from_millis(60_500);
        meter.record(0, 595, last);
        let s = meter.snapshot_at(t, last);
        assert_eq!(s.hash_rate_window_ms, 59_500);
        assert_eq!(s.hash_rate, 10.0);
        let idle = meter.snapshot_at(t, last + Duration::from_secs(3600));
        assert_eq!(idle.hash_rate, 0.0);
        assert_eq!(idle.hashes_total, 718);
    }

    #[test]
    fn mining_telemetry_pauses_only_when_last_worker_leaves() {
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        let mut meter = MiningTelemetry::default();
        meter.worker_transition(0, true, at(0));
        meter.worker_transition(0, true, at(1));
        meter.worker_transition(0, false, at(2));
        meter.record(0, 900, at(3));
        assert_eq!(meter.snapshot_at(t, at(3)).hash_rate, 300.0);
        meter.worker_transition(0, false, at(4));
        let paused = meter.snapshot_at(t, at(1000));
        assert_eq!(paused.hash_rate, 0.0);
        assert_eq!(paused.hash_rate_window_ms, 0);
        assert_eq!(paused.mining_active_ms, 4000);
        meter.worker_transition(0, true, at(1000));
        meter.record(0, 40, at(1002));
        let resumed = meter.snapshot_at(t, at(1002));
        assert_eq!(resumed.hash_rate, 20.0);
        assert_eq!(resumed.hashes_total, 940);
        assert_eq!(resumed.mining_active_ms, 6000);
    }

    #[test]
    fn mining_telemetry_late_guard_cannot_stop_replacement_workers() {
        let mut meter = MiningTelemetry::default();
        let start = Instant::now();
        meter.worker_transition(0, true, start);
        meter.stop();
        assert_eq!(meter.snapshot(start).hash_rate, 0.0);
        let fresh = meter.generation();
        let now = Instant::now();
        meter.worker_transition(fresh, true, now);
        let end = now + Duration::from_secs(1);
        meter.record(0, 9000, end);
        meter.worker_transition(0, false, end);
        meter.record(fresh, 777, end);
        let s = meter.snapshot_at(start, end);
        assert_eq!(s.hash_rate, 777.0);
        assert_eq!(s.hashes_total, 9777);
        assert_eq!(
            MiningTelemetry::default()
                .snapshot_at(start, start)
                .hash_rate_lifetime,
            0.0
        );
    }
}
