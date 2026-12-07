use super::*;
use consensus_light_client::flyclient::{
    history::{Network, SUMMARY_BYTES},
    proof::{Membership, MAX_PROOF_BYTES},
};

fn config(path: &Path) -> NativeConfig {
    let mut cfg = tests::test_config(
        path,
        consensus_light_client::BITCOIN80_POW_LIMIT_BITS,
        "safe",
        false,
    );
    let manifest = include_str!("../../../config/devnet/flyclient-asert.json");
    cfg.network =
        NativeNetworkIdentity::from_manifest(serde_json::from_str(manifest).unwrap()).unwrap();
    cfg
}

fn mine(node: &NativeNode, round: u64) -> NativeBlockMeta {
    let work = node.prepare_work().unwrap();
    let seal = mine_native_round(work.clone(), round).unwrap();
    node.import_mined_block(&work, seal).unwrap().unwrap()
}

fn export(node: &Arc<NativeNode>, height: u64, tip: Option<Hash32>) -> Value {
    dispatch_rpc_method(
        node,
        "hegemon_exportNiPoPoW",
        json!([{"subjectHeight":height,"tipHash":tip.map(|hash| hex32(&hash))}]),
    )
    .unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value["proof"].as_str().unwrap().strip_prefix("0x").unwrap()).unwrap()
}

#[test]
fn flyclient_asert_mine_import_reorg_safe_rpc_and_restart() {
    let now = u64::from(Network::DEVELOPMENT.genesis_second + 3600) * 1000;
    with_native_admission_time(now, check_reorg_and_restart);
}

fn check_reorg_and_restart() {
    let network = Network::DEVELOPMENT;
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let a = NativeNode::open(cfg.clone()).unwrap();
    let b = NativeNode::open(config(other.path())).unwrap();
    assert_eq!(a.config.chain_id(), network.chain_id);
    let genesis = a.best_meta();
    assert_eq!(genesis.hash, network.genesis_hash);
    let first = mine(&a, 0);
    assert!(first.flyclient_peaks.is_empty());
    b.import_announced_block(&first).unwrap();
    let side = mine(&a, 1);
    assert_eq!(side.flyclient_peaks.len(), SUMMARY_BYTES);
    let encoded = bincode::serialize(&side).unwrap();
    let count_offset = encoded.len() - 8 - side.flyclient_peaks.len();
    let mut oversized = encoded.clone();
    oversized[count_offset..count_offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(bincode_deserialize_native_block_meta_exact(&oversized, "oversized frontier").is_err());
    assert!(bincode_deserialize_native_block_meta_exact(
        &encoded[..encoded.len() - 1],
        "truncated frontier"
    )
    .is_err());
    let mixed = vec![genesis, side.clone(), first.clone()];
    assert_eq!(
        bincode::deserialize::<Vec<NativeBlockMeta>>(&bincode::serialize(&mixed).unwrap()).unwrap(),
        mixed
    );

    let mut wrong = side.clone();
    wrong.flyclient_peaks[SUMMARY_BYTES - 1] ^= 1;
    assert!(verify_native_pow_meta(&first, &wrong, side.pow_bits)
        .unwrap_err()
        .to_string()
        .contains("frontier disagrees"));
    assert!(b.import_announced_block(&wrong).is_err());
    assert_eq!(b.best_tip(), (1, first.hash));

    let mut branch = Vec::new();
    for n in 2..11 {
        let block = mine(&b, n);
        let wire = bincode::serialize(&block).unwrap();
        assert_eq!(
            bincode_deserialize_native_block_meta_exact(&wire, "FlyClient block").unwrap(),
            block
        );
        a.import_announced_block(&block).unwrap();
        branch.push(block);
    }
    assert_ne!(branch[0].hash, side.hash);
    let (tip_height, tip) = b.best_tip();
    assert_eq!(a.best_tip(), (tip_height, tip));
    {
        let _slot = a.nipopow_export_lock.lock();
        assert!(
            dispatch_rpc_method(&a, "hegemon_exportNiPoPoW", json!([{"subjectHeight":2}]))
                .unwrap_err()
                .to_string()
                .contains("busy")
        );
    }
    let result = export(&a, 2, None);
    let raw = bytes(&result);
    let proof = Membership::decode(&network, &raw).unwrap();
    let now = native_admission_time_ms();
    assert_eq!(
        proof
            .verify(&network, tip, 2, branch[0].hash, tip_height - 2, now)
            .unwrap(),
        &pow_header_from_meta(&branch[0])
    );
    assert!(proof.verify(&network, tip, 2, side.hash, 1, now).is_err());
    assert!(proof
        .verify(&network, side.hash, 2, branch[0].hash, 1, now)
        .is_err());
    assert!(proof
        .verify(&network, tip, 2, branch[0].hash, tip_height - 1, now)
        .is_err());
    assert!(proof
        .verify(&network, tip, 2, branch[0].hash, 1, 0)
        .is_err());
    assert!(Membership::decode(&network, &raw[..raw.len() - 1]).is_err());
    let mut trailer = raw.clone();
    trailer.push(0);
    assert!(Membership::decode(&network, &trailer).is_err());
    assert!(Membership::decode(&network, &vec![0; MAX_PROOF_BYTES + 1]).is_err());
    let mut corrupted = proof.clone();
    corrupted.siblings[0].work[47] ^= 1;
    assert!(corrupted
        .verify(&network, tip, 2, branch[0].hash, 1, now)
        .is_err());
    // Export against the losing tip by hash after the canonical height index changed.
    let losing = export(&a, 1, Some(side.hash));
    let opening = Membership::decode(&network, &bytes(&losing)).unwrap();
    opening
        .verify(&network, side.hash, 1, first.hash, 1, now)
        .unwrap();
    for height in [0, tip_height, u64::MAX] {
        assert!(dispatch_rpc_method(
            &a,
            "hegemon_exportNiPoPoW",
            json!([{"subjectHeight":height}])
        )
        .is_err());
    }
    let key = nipopow::index_key(&tip);
    let stored = a
        .meta_tree
        .remove(&key)
        .unwrap()
        .expect("canonical header index");
    assert_eq!(export(&a, 2, None), result);
    a.meta_tree.insert(&key, &[0u8; 1]).unwrap();
    assert!(
        dispatch_rpc_method(&a, "hegemon_exportNiPoPoW", json!([{"subjectHeight":2}])).is_err()
    );
    a.meta_tree.insert(&key, stored).unwrap();
    assert!(a
        .meta_tree
        .contains_key(nipopow::index_key(&side.hash))
        .unwrap());
    drop(a);
    let reopened = NativeNode::open(cfg).unwrap();
    assert_eq!(export(&reopened, 2, None), result);
    assert_eq!(export(&reopened, 1, Some(side.hash)), losing);
}

#[test]
fn flyclient_rpc_is_scoped_to_the_development_genesis() {
    let dir = tempfile::tempdir().unwrap();
    let node = NativeNode::open(tests::test_config(dir.path(), 0x207fffff, "safe", false)).unwrap();
    assert!(!rpc_method_available(&node, "hegemon_exportNiPoPoW"));
    assert!(!consensus_light_client::flyclient_active(
        &consensus_light_client::PREMAINNET_CHAIN_ID,
        u64::MAX
    ));
    assert_eq!(
        consensus::reward::MAX_FUTURE_SKEW_MS,
        consensus_light_client::BITCOIN80_MAX_FUTURE_SKEW_MS
    );
}

#[test]
fn flyclient_native_prefers_shorter_higher_work_branch() {
    let genesis_time = u64::from(Network::DEVELOPMENT.genesis_second) * 1000;
    let fast_dir = tempfile::tempdir().unwrap();
    let slow_dir = tempfile::tempdir().unwrap();
    let fast = NativeNode::open(config(fast_dir.path())).unwrap();
    let slow = NativeNode::open(config(slow_dir.path())).unwrap();
    let mut fast_branch = Vec::new();
    for height in 1..=60 {
        let block =
            with_native_admission_time(genesis_time + height * 1000, || mine(&fast, height));
        fast_branch.push(block);
    }
    for height in 1..=62 {
        with_native_admission_time(genesis_time + height * 60000, || mine(&slow, height));
    }
    let longer = slow.best_meta();
    let shorter = fast.best_meta();
    assert!(shorter.height < longer.height && shorter.cumulative_work > longer.cumulative_work);
    let now = longer.timestamp_ms;
    with_native_admission_time(now, || {
        for block in &fast_branch {
            slow.import_announced_block(block).unwrap();
        }
        assert_eq!(slow.best_tip(), (shorter.height, shorter.hash));
        let result = export(&slow, 2, None);
        let proof = Membership::decode(&Network::DEVELOPMENT, &bytes(&result)).unwrap();
        proof
            .verify(
                &Network::DEVELOPMENT,
                shorter.hash,
                2,
                fast_branch[1].hash,
                shorter.height - 2,
                now,
            )
            .unwrap();
    });
}
