//! Native PoW mining loop and round search.

use super::*;

// One guard per task. Cancellation must release exactly this worker's
// participation in the aggregate active clock, including during an await.
struct MiningWorker<'a> {
    meter: &'a Mutex<mining_telemetry::MiningTelemetry>,
    generation: u64,
    active: bool,
}

impl MiningWorker<'_> {
    fn set_active(&mut self, active: bool) {
        if self.active != active {
            self.meter
                .lock()
                .worker_transition(self.generation, active, Instant::now());
            self.active = active;
        }
    }
}

impl Drop for MiningWorker<'_> {
    fn drop(&mut self) {
        self.set_active(false);
    }
}

pub(crate) fn mining_loop(node: Arc<NativeNode>) -> impl std::future::Future<Output = ()> {
    // Capture before spawning so even a late first poll belongs to the
    // generation that created the task.
    let generation = node.mining_telemetry.lock().generation();
    run_mining_worker(node, generation)
}

async fn run_mining_worker(node: Arc<NativeNode>, generation: u64) {
    let mut worker = MiningWorker {
        meter: &node.mining_telemetry,
        generation,
        active: false,
    };
    while node.mining.load(Ordering::SeqCst) {
        node.refresh_mining_sync_gate();
        let ready = node.mining_sync_gate_allows_work();
        worker.set_active(ready);
        if !ready {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        }
        let work_node = Arc::clone(&node);
        let work = match tokio::task::spawn_blocking(move || work_node.prepare_work()).await {
            Ok(Ok(work)) => work,
            Ok(Err(err)) => {
                warn!(error = %err, "failed to prepare native mining work");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            Err(err) => {
                warn!(error = %err, "native work preparation task failed");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        let start_round = node
            .mining_round
            .fetch_add(MINING_ROUNDS_PER_WORK, Ordering::Relaxed);
        let work_for_task = work.clone();

        // An already running blocking search can outlive its cancelled
        // async task. Credit it exactly once without retaining the node.
        let meter = Arc::clone(&node.mining_telemetry);
        let mined = tokio::task::spawn_blocking(move || {
            let result = mine_native_rounds(work_for_task, start_round, MINING_ROUNDS_PER_WORK);
            meter
                .lock()
                .record(generation, result.hashes, Instant::now());
            result.seal
        })
        .await;

        match mined {
            Ok(None) => continue,
            Ok(Some(seal)) => {
                #[cfg(test)]
                node.mining_import_waits.fetch_add(1, Ordering::Relaxed);
                let import_permit = match Arc::clone(&node.block_import_semaphore)
                    .acquire_owned()
                    .await
                {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!("native block import semaphore closed");
                        continue;
                    }
                };
                let import_node = Arc::clone(&node);
                let imported = tokio::task::spawn_blocking(move || {
                    let _permit = import_permit;
                    // Sync may become unresolved while solved work waits for
                    // the import slot or this blocking worker to run.
                    import_node.refresh_mining_sync_gate();
                    if !import_node.mining_sync_gate_allows_work() {
                        return Ok(None);
                    }
                    import_node.import_mined_block(&work, seal)
                })
                .await;
                match imported {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        warn!(error = %err, "failed to import native mined block");
                    }
                    Err(err) => {
                        warn!(error = %err, "native mined block import worker failed");
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "native mining task failed");
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn mine_native_round(work: NativeWork, round: u64) -> Option<NativeSeal> {
    mine_native_rounds(work, round, 1).seal
}

pub(crate) fn mine_native_rounds(
    work: NativeWork,
    start_round: u64,
    rounds: u64,
) -> NativeMiningRoundResult {
    let rounds = rounds.max(1);
    let mut hashes = 0u64;
    for offset in 0..rounds {
        let round = start_round.saturating_add(offset);
        if let Some(seal) = mine_native_round_inner(&work, round, &mut hashes) {
            return NativeMiningRoundResult {
                seal: Some(seal),
                hashes,
            };
        }
    }
    NativeMiningRoundResult { seal: None, hashes }
}

pub(crate) fn mine_native_round_inner(
    work: &NativeWork,
    round: u64,
    hashes: &mut u64,
) -> Option<NativeSeal> {
    let start = round.saturating_mul(HASHES_PER_ROUND);
    let end = start.saturating_add(HASHES_PER_ROUND);
    for counter in start..end {
        let nonce = nonce_from_counter(counter);
        let work_hash = native_pow_work_hash(work, nonce);
        *hashes = (*hashes).saturating_add(1);
        if native_seal_meets_target(&work_hash, work.pow_bits) {
            debug!(height = work.height, counter, "native PoW seal found");
            return Some(NativeSeal { nonce, work_hash });
        }
    }
    None
}
