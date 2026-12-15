//! The safe status RPCs distinguish peer claims from the exact sync target.
use super::*;

fn peer(peer_id: PeerId) -> ConnectedPeerSnapshot {
    ConnectedPeerSnapshot {
        peer_id,
        addr: "127.0.0.1:30333".parse().unwrap(),
    }
}

#[test]
fn historical_sync_rpc_reports_recent_claims_without_moving_import_target() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = tests::test_config(tmp.path(), 0x207f_ffff, "safe", false);
    config.seeds.push("127.0.0.1:30333".to_owned());
    let node = NativeNode::open(config).unwrap();
    let (a, b) = ([1; 32], [2; 32]);
    *node.network_peer_snapshot.write().unwrap() = vec![peer(a)];
    node.network_peer_count.store(2, Ordering::Relaxed);
    assert!(node.observe_pending_sync_peer_tip(Some(a), 18_659, Some([3; 32])));
    let target = node.sync_target_evidence_snapshot();
    assert!(node.begin_sync_import());
    let check = |expected: Value| {
        for method in ["hegemon_consensusStatus", "hegemon_miningStatus"] {
            let status = dispatch_rpc_method(&node, method, json!([])).unwrap();
            assert_eq!(status.get("sync_highest_announced_height"), Some(&expected));
            assert_eq!(status["sync_target_height"], json!(18_659));
            assert_eq!(status["syncing"], json!(true));
        }
        assert_eq!(node.sync_target_evidence_snapshot(), target);
        assert!(!node.mining_sync_gate_allows_work());
    };
    check(Value::Null);
    node.record_sync_announcement(a, 18_659, [3; 32]);
    node.record_sync_announcement(b, 64_408, [4; 32]);
    assert!(!node.observe_pending_sync_peer_tip(Some(b), 64_408, Some([4; 32])));
    check(json!(18_659)); // The connection snapshot has not yet registered B.
    node.network_peer_snapshot.write().unwrap().push(peer(b));
    check(json!(64_408));
    node.record_sync_announcement(b, 64_406, [5; 32]);
    node.record_sync_announcement(b, 90_000, [0; 32]);
    check(json!(64_406));
    node.network_peer_snapshot.write().unwrap().pop();
    check(json!(18_659));
    node.sync_announcements.lock().get_mut(&a).unwrap().1 =
        Instant::now() - NATIVE_SYNC_ANNOUNCEMENT_TTL;
    check(Value::Null);
    node.end_sync_import();
}

#[test]
fn historical_sync_rpc_bounds_claims_and_checks_inline_network() {
    let tmp = tempfile::tempdir().unwrap();
    let node =
        NativeNode::open(tests::test_config(tmp.path(), 0x207f_ffff, "safe", false)).unwrap();
    let remote = [7; 32];
    node.network_peer_snapshot
        .write()
        .unwrap()
        .push(peer(remote));
    let mut meta = node.best_meta();
    meta.height = 10_939;
    meta.hash = [8; 32];
    meta.rules_hash = consensus_light_client::native_rules_hash(&meta.chain_id, meta.height);
    let before = node.sync_status_fields();
    node.record_sync_block_announcement(remote, &meta);
    meta.height += 1;
    meta.rules_hash[0] ^= 1;
    node.record_sync_block_announcement(remote, &meta);
    meta.chain_id[0] ^= 1;
    meta.rules_hash = consensus_light_client::native_rules_hash(&meta.chain_id, meta.height);
    node.record_sync_block_announcement(remote, &meta);
    assert_eq!(
        node.consensus_status()["sync_highest_announced_height"],
        json!(10_939)
    );
    assert_eq!(node.sync_status_fields(), before);
    for n in 0..=MAX_NATIVE_SYNC_ANNOUNCEMENT_PEERS {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(n as u64).to_le_bytes());
        node.record_sync_announcement(id, n as u64, [9; 32]);
    }
    assert_eq!(
        node.sync_announcements.lock().len(),
        MAX_NATIVE_SYNC_ANNOUNCEMENT_PEERS
    );
    node.record_sync_announcement(remote, 64_408, [4; 32]);
    assert_eq!(
        node.consensus_status()["sync_highest_announced_height"],
        json!(64_408)
    );
    assert_eq!(
        node.sync_announcements.lock().len(),
        MAX_NATIVE_SYNC_ANNOUNCEMENT_PEERS
    );
}
