//! The one-block fork in the H2691 incident, with deterministic local
//! development blocks. No sockets, release artifacts or network data required.
use super::*;
use crate::native::tests::{mined_empty_child_for_chain_at, test_config};

const BITS: u32 = 0x207f_ffff;

/// Return a node on the worse of two genuinely mined siblings, and the winner.
fn sibling_fixture(height: u64) -> (tempfile::TempDir, Arc<NativeNode>, NativeBlockMeta) {
    sibling_fixture_with_gate(height, false)
}

fn sibling_fixture_with_gate(
    height: u64,
    seeded: bool,
) -> (tempfile::TempDir, Arc<NativeNode>, NativeBlockMeta) {
    assert!(height > 1);
    let tmp = tempfile::tempdir().unwrap();
    let mut config = test_config(tmp.path(), BITS, "safe", false);
    if seeded {
        // Enable the mining sync gate. No network service is started.
        config.seeds.push("127.0.0.1:1".into());
    }
    let node = NativeNode::open(config).unwrap();
    let mut chain = vec![node.best_meta()];
    for h in 1..height {
        // The legacy retarget measures nine intervals per ten-block window.
        // Make their sum exactly the expected span even in the deep fixture.
        let step = if h % consensus::reward::RETARGET_WINDOW == 1 {
            2
        } else {
            1
        };
        let timestamp =
            chain.last().unwrap().timestamp_ms + step * consensus::reward::TARGET_BLOCK_INTERVAL_MS;
        chain.push(mined_empty_child_for_chain_at(&chain, BITS, h, timestamp));
    }
    for page in chain[1..].chunks(MAX_NATIVE_SYNC_IMPORT_BATCH_BLOCKS) {
        assert_eq!(
            node.commit_sync_tip_extension_batch(page).unwrap(),
            page.len()
        );
    }
    let stamp = chain.last().unwrap().timestamp_ms + consensus::reward::TARGET_BLOCK_INTERVAL_MS;
    let mut winner = mined_empty_child_for_chain_at(&chain, BITS, 100, stamp);
    let mut loser = mined_empty_child_for_chain_at(&chain, BITS, 200, stamp);
    if native_meta_better_than(&loser, &winner) {
        std::mem::swap(&mut winner, &mut loser);
    }
    assert_eq!(winner.cumulative_work, loser.cumulative_work);
    assert!(winner.hash < loser.hash);
    assert!(node.import_announced_block(&loser).unwrap());
    assert!(has_verified_sync_sibling_parent(&node, &winner));
    (tmp, node, winner)
}

fn import_sibling(
    node: &NativeNode,
    winner: &NativeBlockMeta,
    recovery: bool,
) -> (NativeSyncImportReport, usize) {
    SYNC_REPLAY_CALLS.with(|calls| calls.set(0));
    let started = Instant::now();
    let report = import_native_sync_response_blocks(
        node,
        vec![winner.clone()],
        winner.height,
        NativeSyncResponseImportProgress::new(1),
        recovery,
    );
    let calls = SYNC_REPLAY_CALLS.with(|calls| calls.get());
    eprintln!(
        "single sync replacement height={} elapsed={:?} replay_calls={calls}",
        winner.height,
        started.elapsed()
    );
    assert_eq!(report.progress.attempted_blocks, 1);
    (report, calls)
}

fn assert_adoption(node: &NativeNode, winner: &NativeBlockMeta, report: &NativeSyncImportReport) {
    assert!(
        report.failure.is_none(),
        "unexpected failure: {:?}",
        report.failure.as_ref().map(|error| &error.error)
    );
    assert_eq!(report.progress.imported_blocks, 1);
    assert_eq!(report.progress.stored_noncanonical_blocks, 0);
    assert!(!report.progress.stopped_on_missing_parent);
    assert!(!report.progress.stopped_on_error);
    assert_eq!(node.best_meta(), *winner);
    assert_eq!(
        node.hash_by_height(winner.height).unwrap(),
        Some(winner.hash)
    );
}

#[test]
fn shallow_sync_replays_only_the_winner_and_survives_reopen() {
    for (height, recovery) in [(3, false), (17, true)] {
        let (tmp, node, winner) = sibling_fixture(height);
        let loser = node.best_meta();
        let (report, calls) = import_sibling(&node, &winner, recovery);
        assert_adoption(&node, &winner, &report);
        assert_eq!(calls, 1);
        drop(node);
        let reopened = NativeNode::open(test_config(tmp.path(), BITS, "safe", false)).unwrap();
        assert_eq!(reopened.best_meta(), winner);
        assert_eq!(reopened.header_by_hash(&loser.hash).unwrap(), Some(loser));
    }
}

#[test]
fn shallow_sync_worker_preserves_unrelated_anchored_target_until_completion() {
    let (_tmp, node, winner) = sibling_fixture(4);
    let other = (winner.height, Some([0x24; 32]), Some([0x42; 32]));
    assert!(node.observe_pending_sync_peer_tip(other.1, other.0, other.2));
    assert_eq!(node.sync_target_tip_snapshot(), other);
    let (report, _) = import_sibling(&node, &winner, false);
    assert_adoption(&node, &winner, &report);
    assert_eq!(node.sync_target_tip_snapshot(), other);
}

#[test]
fn shallow_sync_absent_parent_checkpoint_uses_full_verification() {
    let (_tmp, node, winner) = sibling_fixture(5);
    // A durable record alone does not authorize checkpoint-based import.
    let parent = node.header_by_hash(&winner.parent_hash).unwrap().unwrap();
    assert!(node
        .load_canonical_state_checkpoint(&parent)
        .unwrap()
        .is_some());
    node.in_process_canonical_checkpoints
        .lock()
        .entries
        .remove(&winner.parent_hash)
        .unwrap();
    assert!(!has_verified_sync_sibling_parent(&node, &winner));
    let (report, calls) = import_sibling(&node, &winner, false);
    assert_adoption(&node, &winner, &report);
    assert!(calls >= winner.height as usize);
}

#[test]
fn shallow_sync_rejects_invalid_work_body_and_checkpoint_before_publication() {
    let (_tmp, node, winner) = sibling_fixture(5);
    let original = node.best_meta();
    let reject = |candidate: &NativeBlockMeta| {
        let (report, _) = import_sibling(&node, candidate, false);
        assert!(report.progress.stopped_on_error);
        assert_eq!(report.progress.imported_blocks, 0);
        assert_eq!(report.failure.unwrap().hash, candidate.hash);
        assert_eq!(node.best_meta(), original);
        assert!(node.header_by_hash(&candidate.hash).unwrap().is_none());
    };
    let mut invalid = winner.clone();
    invalid.cumulative_work = [0xff; 48];
    reject(&invalid);
    let mut invalid = winner.clone();
    invalid.action_bytes.push(vec![0xff]);
    reject(&invalid);
    let mut invalid = winner.clone();
    invalid.pow_bits ^= 1;
    reject(&invalid);
    // A corrupt cache entry must fail closed, without a retry that masks it.
    node.in_process_canonical_checkpoints
        .lock()
        .entries
        .get_mut(&winner.parent_hash)
        .unwrap()
        .checkpoint_digest[0] ^= 1;
    reject(&winner);
}

#[test]
fn shallow_sync_postcommit_readback_error_never_counts_as_progress() {
    for prestore in [false, true] {
        let (tmp, node, winner) = sibling_fixture(4);
        if prestore {
            node.validate_and_persist_noncanonical_sync_batch(
                winner.parent_hash,
                std::slice::from_ref(&winner),
            )
            .unwrap();
        }
        node.fail_next_canonical_readback
            .store(true, Ordering::Release);
        if prestore {
            // The same failure must survive bounded promotion retries if
            // another writer stored the winner just before our import.
            let err = node
                .import_announced_block_with_outcome_ref(&winner)
                .unwrap_err();
            assert!(err.to_string().contains("readback"), "{err:#}");
        } else {
            let (report, _) = import_sibling(&node, &winner, true);
            assert!(report.progress.stopped_on_error);
            assert_eq!(report.progress.imported_blocks, 0);
            assert!(report.failure.unwrap().error.contains("readback"));
        }
        assert!(node.ensure_native_storage_healthy().is_err());
        assert_eq!(node.best_meta(), winner);
        node.verify_persisted_canonical_head(&winner, "sibling readback test")
            .unwrap();
        drop(node);
        let reopened = NativeNode::open(test_config(tmp.path(), BITS, "safe", false)).unwrap();
        reopened.ensure_native_storage_healthy().unwrap();
        assert_eq!(reopened.best_meta(), winner);
    }
}

#[test]
fn shallow_sync_queue_coalesces_exact_announcements_only_until_owner_release() {
    let mut queue = NativeSyncImportQueue::default();
    let block = genesis_meta(BITS).unwrap();
    let announce = |peer, meta| NativeSyncImportWork::Announce {
        peer_id: [peer; 32],
        meta,
    };
    queue.enqueue(announce(1, block.clone())).unwrap();
    let bytes = queue.reserved_bytes();
    // A waiting duplicate must not consume an item or a byte reservation.
    queue.enqueue(announce(2, block.clone())).unwrap();
    assert!(!queue.has_peer_work([2; 32]));
    assert_eq!(queue.waiting_len(), 1);
    let active = queue.pop_front().unwrap();
    for peer in 2..=8 {
        queue.enqueue(announce(peer, block.clone())).unwrap();
    }
    assert_eq!(queue.reserved_bytes(), bytes);
    assert_eq!(queue.waiting_len(), 0);
    let mut alias = block.clone();
    alias.action_bytes.push(vec![0xaa]);
    queue.enqueue(announce(2, alias)).unwrap();
    assert_eq!(queue.waiting_len(), 1, "same header, different body");
    queue.requeue_deferred(active).unwrap();
    queue.enqueue(announce(3, block.clone())).unwrap();
    assert_eq!(queue.waiting_len(), 2, "deferred work retains its owner");
    assert!(queue.remove_waiting_peer([1; 32]));
    queue.enqueue(announce(3, block.clone())).unwrap();
    assert_eq!(queue.pop_front().unwrap().peer_id(), [2; 32]);
    queue.finish([2; 32]);
    assert_eq!(queue.pop_front().unwrap().peer_id(), [3; 32]);
    queue.finish([3; 32]);
    assert_eq!(queue.reserved_bytes(), 0);
    queue.enqueue(announce(4, block.clone())).unwrap();
    assert_eq!(queue.waiting_len(), 1);
    let (_, locator) = native_block_body_bytes_and_locator(&block).unwrap();
    let known = |peer, locator| NativeSyncImportWork::KnownLocator {
        peer_id: [peer; 32],
        locator,
    };
    queue.enqueue(known(5, locator.clone())).unwrap();
    queue.enqueue(known(6, locator.clone())).unwrap();
    assert_eq!(queue.waiting_len(), 2);
    let mut other = locator;
    other.body_hash[0] ^= 1;
    queue.enqueue(known(6, other)).unwrap();
    assert_eq!(queue.waiting_len(), 3);
}

// The isolated protocol handle has no inbound sender. Use the receive loop's
// wire codec and admission checks, then hand the actual request to its queue.
fn enqueue_recovery_page(
    node: &NativeNode,
    queue: &mut NativeSyncImportQueue,
    peer_id: PeerId,
    winner: &NativeBlockMeta,
    blocks: Vec<NativeBlockMeta>,
) {
    let wire = encode_sync_message(&NativeSyncMessage::Response {
        best_height: winner.height,
        blocks,
    })
    .unwrap();
    let NativeSyncMessage::Response {
        best_height,
        mut blocks,
    } = decode_sync_message(&wire).unwrap()
    else {
        panic!("expected inline sync response");
    };
    admit_and_sort_native_sync_response_blocks(&mut blocks, MAX_NATIVE_SYNC_RESPONSE_BLOCKS_USIZE)
        .unwrap();
    let tip = blocks.last().unwrap();
    let range = NativeSyncRange {
        from_height: blocks.first().unwrap().height,
        to_height: tip.height,
    };
    assert!(node
        .complete_outbound_sync_response([0xee; 32], Some(range))
        .is_none());
    let completed_request = node
        .complete_outbound_sync_response(peer_id, Some(range))
        .expect("scheduled request must match the peer and range");
    assert!(node
        .complete_outbound_sync_response(peer_id, Some(range))
        .is_none());
    let context = completed_request.context;
    assert!(context.recovery_page);
    assert_eq!(context.target_tip, Some((winner.height, winner.hash)));
    assert!(native_sync_response_is_contiguous_request_prefix(
        completed_request.range,
        &blocks
    ));
    assert!(native_sync_response_matches_recovery_context(
        context.expected_parent_hash,
        context.target_tip,
        &blocks,
    ));
    assert_eq!(
        native_sync_response_pre_import_disposition(
            node,
            best_height,
            &blocks,
            context.recovery_page
        ),
        NativeSyncResponsePreImportDisposition::Continue
    );
    queue
        .enqueue(NativeSyncImportWork::Response {
            peer_id,
            best_height,
            response_tip_height: tip.height,
            response_range: Some(range),
            response_tip_hash: Some(tip.hash),
            response_contains_completed_target: native_sync_response_contains_target(
                &blocks,
                context.target_tip,
            ),
            completed_request,
            blocks,
        })
        .unwrap();
}

fn queued_sibling_recovery(height: u64, newer_hint: bool) {
    let (_tmp, node, winner) = sibling_fixture_with_gate(height, true);
    // The replay counter is thread-local. Keep one blocking worker for both
    // pages and the counter read, isolated from concurrently running tests.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .thread_keep_alive(Duration::from_secs(120))
        .build()
        .unwrap();
    runtime.block_on(drive_recovery_pages(node, winner, newer_hint));
}

async fn drive_recovery_pages(node: Arc<NativeNode>, winner: NativeBlockMeta, newer_hint: bool) {
    let height = winner.height;
    let loser = node.best_meta();
    node.observe_verified_sync_peer_height(height);
    assert!(node.mining_sync_gate_allows_work());
    let (_queues, handle) = ProtocolHandle::isolated_for_test(NATIVE_SYNC_PROTOCOL_ID);
    let sync_tx = handle.sender();
    let mut bodies = NativeBlockBodyTransport::for_chain(node.config.chain_id());
    let mut queue = NativeSyncImportQueue::default();
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let peer = [0x31; 32];
    process_native_sync_tip_announcement_with_pending_work(
        &node,
        &handle,
        peer,
        NativeSyncTipAnnouncement {
            best_height: height,
            best_hash: winner.hash,
        },
        &bodies,
        &queue,
    )
    .await
    .unwrap();
    let pending = NativeSyncTargetSnapshot {
        height,
        peer_id: Some(peer),
        hash: Some(winner.hash),
        unverified_peer_hint: true,
    };
    // Serve a truncated, known prefix through the common parent. Its
    // completion must issue the single-row request bound to that parent.
    let initial = node.outbound_sync_requests.lock()[&Some(peer)];
    assert_eq!(initial.range.to_height, height);
    let prefix = (initial.range.from_height..height)
        .map(|h| node.load_canonical_sync_block_at_height(h).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(prefix.last().unwrap().hash, winner.parent_hash);
    for (last, page) in [(false, prefix), (true, vec![winner.clone()])] {
        assert_eq!(node.sync_target_evidence_snapshot(), pending);
        assert!(!node.mining_sync_gate_allows_work());
        if last {
            let request = node.outbound_sync_requests.lock()[&Some(peer)];
            assert_eq!(
                request.range,
                NativeSyncRange {
                    from_height: height,
                    to_height: height
                }
            );
            assert_eq!(
                request.context.expected_parent_hash,
                Some(winner.parent_hash)
            );
        }
        let started = Instant::now();
        enqueue_recovery_page(&node, &mut queue, peer, &winner, page);
        pump_native_sync_import_queue(&mut queue, &node, &sync_tx, &tx);
        let completion = tokio::time::timeout(Duration::from_secs(60), rx.recv())
            .await
            .expect("sync worker timed out")
            .unwrap();
        let NativeSyncImportCompletion::Response {
            result,
            response_contains_completed_target,
            ..
        } = &completion
        else {
            panic!("expected sync response completion");
        };
        let report = result.as_ref().unwrap();
        assert_eq!(*response_contains_completed_target, last);
        if last {
            assert_eq!(report.progress.response_block_count, 1);
            assert_eq!(report.progress.attempted_blocks, 1);
            assert_adoption(&node, &winner, report);
        } else {
            assert!(report.failure.is_none());
            assert!(report.progress.completed_with_only_known_blocks());
            assert_eq!(node.best_meta(), loser);
        }
        assert!(!node.sync_import_in_flight());
        assert_eq!(queue.active_peer(), Some(peer));
        assert!(queue.reserved_bytes() > 0);
        assert_eq!(node.sync_target_evidence_snapshot(), pending);
        assert!(!node.mining_sync_gate_allows_work());
        finish_native_sync_import_owner(&mut queue, &completion);
        assert!(!queue.has_peer_work(peer));
        assert_eq!(queue.reserved_bytes(), 0);
        // Another peer can own a newer unknown target by the time the
        // loop handles this already-published result.
        let other = [0x32; 32];
        if last && newer_hint {
            process_native_sync_tip_announcement_with_pending_work(
                &node,
                &handle,
                other,
                NativeSyncTipAnnouncement {
                    best_height: height + 1,
                    best_hash: [0x42; 32],
                },
                &bodies,
                &queue,
            )
            .await
            .unwrap();
        }
        let next = node
            .outbound_sync_requests
            .lock()
            .get(&Some(other))
            .copied();
        handle_native_sync_import_completion(
            &node,
            &handle,
            &sync_tx,
            &mut bodies,
            &queue,
            completion,
        )
        .await;
        if !last {
            continue;
        }
        let elapsed = started.elapsed();
        let calls = tokio::task::spawn_blocking(|| SYNC_REPLAY_CALLS.with(|count| count.get()))
            .await
            .unwrap();
        eprintln!(
            "queued sync replacement height={height} elapsed={elapsed:?} replay_calls={calls}"
        );
        assert_eq!(
            calls, 1,
            "both pages together replay only the winning sibling"
        );
        if newer_hint {
            assert_eq!(
                node.sync_target_evidence_snapshot(),
                NativeSyncTargetSnapshot {
                    height: height + 1,
                    peer_id: Some(other),
                    hash: Some([0x42; 32]),
                    unverified_peer_hint: true,
                }
            );
            assert_eq!(
                node.outbound_sync_requests.lock()[&Some(other)],
                next.unwrap()
            );
            assert!(!node.mining_sync_gate_allows_work());
        } else {
            assert_eq!(node.sync_target_tip_snapshot(), (height, None, None));
            assert!(!node.sync_target_evidence_snapshot().unverified_peer_hint);
            assert!(node.outbound_sync_requests.lock().is_empty());
            assert!(node.sync_recovery_cursor.lock().is_none());
            assert!(node.mining_sync_gate_allows_work());
        }
    }
}

#[test]
fn shallow_sync_matched_response_publishes_and_completes_only_its_target() {
    for newer_hint in [false, true] {
        queued_sibling_recovery(4, newer_hint);
    }
}

#[test]
#[ignore = "builds a 2691-block synthetic history to measure the single replacement"]
fn shallow_sync_h2691_single_replacement() {
    queued_sibling_recovery(2691, false);
}
