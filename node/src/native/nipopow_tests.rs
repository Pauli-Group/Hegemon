use super::*;
use consensus_light_client::{
    nipopow::{self, Genesis, Parameters, Proof},
    NIPOPOW_ASERT_CHAIN_ID, NIPOPOW_FIXED_CHAIN_ID,
};

fn config(path: &Path, manifest: &str) -> NativeConfig {
    let mut cfg = tests::test_config(
        path,
        consensus_light_client::BITCOIN80_POW_LIMIT_BITS,
        "unsafe",
        false,
    );
    cfg.network =
        NativeNetworkIdentity::from_manifest(serde_json::from_str(manifest).unwrap()).unwrap();
    cfg
}
fn mine(node: &NativeNode, round: u64) -> NativeBlockMeta {
    let work = node.prepare_work().unwrap();
    let seal = mine_native_round(work.clone(), round).unwrap();
    node.import_mined_block(&work, seal).unwrap().unwrap()
}
fn lifecycle(manifest: &str, id: Hash32) {
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path(), manifest);
    cfg.rpc_methods = "safe".into();
    assert_eq!(cfg.chain_id(), id);
    let a = NativeNode::open(cfg.clone()).unwrap();
    let b = NativeNode::open(config(other.path(), manifest)).unwrap();
    let genesis = a.best_meta();
    let g = Genesis::new(id, genesis.hash).unwrap();
    let h1 = mine(&a, 0);
    assert_eq!(h1.interlinks, vec![(0, genesis.hash)]);
    b.import_announced_block(&h1).unwrap();
    let a2 = mine(&a, 1);
    let encoded = bincode::serialize(&a2).unwrap();
    let count_offset = encoded.len() - 8 - 40 * a2.interlinks.len();
    let mut invalid = encoded.clone();
    invalid[count_offset..count_offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(
        bincode_deserialize_native_block_meta_exact(&invalid, "excessive interlink count").is_err()
    );
    assert!(bincode_deserialize_native_block_meta_exact(
        &encoded[..encoded.len() - 1],
        "truncated interlinks"
    )
    .is_err());
    let mixed = vec![genesis.clone(), a2.clone(), h1.clone()];
    assert_eq!(
        bincode::deserialize::<Vec<NativeBlockMeta>>(&bincode::serialize(&mixed).unwrap()).unwrap(),
        mixed
    );
    let mut forged = a2.clone();
    // Reseal the wrong opening. It has genuine work and still fails import.
    forged.interlinks = vec![(0, genesis.hash)];
    let mut header = pow_header_from_meta(&forged);
    for n in 0u32.. {
        header.nonce[..4].copy_from_slice(&n.to_le_bytes());
        if native_seal_meets_target(&header.pow_hash(), header.pow_bits) {
            break;
        }
    }
    forged.nonce = header.nonce;
    forged.hash = header.pow_hash();
    forged.work_hash = forged.hash;
    assert!(b.import_announced_block(&forged).is_err());
    assert_eq!(b.best_tip(), (1, h1.hash));
    let mut fork = Vec::new();
    for n in 2..11 {
        fork.push(mine(&b, n));
    }
    assert_ne!(fork[0].hash, a2.hash);
    for block in &fork {
        let bytes = bincode::serialize(block).unwrap();
        assert_eq!(
            bincode_deserialize_native_block_meta_exact(&bytes, "NiPoPoW block").unwrap(),
            *block
        );
        a.import_announced_block(block).unwrap();
    }
    assert_eq!(a.best_tip(), b.best_tip());
    let request = json!([{"subjectHeight":2,"m":2,"k":2}]);
    let export = |node: &Arc<NativeNode>| {
        dispatch_rpc_method(node, "hegemon_exportNiPoPoW", request.clone()).unwrap()
    };
    {
        let _slot = a.nipopow_export_lock.lock();
        assert!(
            dispatch_rpc_method(&a, "hegemon_exportNiPoPoW", request.clone())
                .unwrap_err()
                .to_string()
                .contains("busy")
        );
    }
    let result = export(&a);
    let proof_bytes = hex::decode(
        result["proof"]
            .as_str()
            .unwrap()
            .strip_prefix("0x")
            .unwrap(),
    )
    .unwrap();
    let c = nipopow::verify(
        &g,
        Parameters { m: 2, k: 2 },
        current_time_ms(),
        &Proof::from_bytes(&proof_bytes).unwrap(),
    )
    .unwrap();
    c.verify_membership(b.best_tip().1, (2, fork[0].hash))
        .unwrap();
    assert!(c.verify_membership(b.best_tip().1, (2, a2.hash)).is_err());
    // The side branch is still hash addressable and can be exported explicitly.
    let side = dispatch_rpc_method(
        &a,
        "hegemon_exportNiPoPoW",
        json!([{"tipHash":hex32(&a2.hash),"subjectHeight":1,"m":1,"k":1,"exact":true}]),
    )
    .unwrap();
    assert_eq!(side["subjectHash"], hex32(&h1.hash));
    assert!(dispatch_rpc_method(
        &a,
        "hegemon_exportNiPoPoW",
        json!([{"subjectHeight":9,"m":2,"k":2}])
    )
    .is_err());
    drop(a);
    let reopened = NativeNode::open(cfg).unwrap();
    assert_eq!(export(&reopened), result);
}

#[test]
fn nipopow_fixed_mine_import_reorg_rpc_and_restart() {
    lifecycle(
        include_str!("../../../config/devnet/nipopow-fixed.json"),
        NIPOPOW_FIXED_CHAIN_ID,
    );
}
#[test]
fn nipopow_asert_mine_import_reorg_rpc_and_restart() {
    lifecycle(
        include_str!("../../../config/devnet/nipopow-asert.json"),
        NIPOPOW_ASERT_CHAIN_ID,
    );
}
#[test]
fn nipopow_rpc_is_scoped_to_the_enabled_network() {
    let dir = tempfile::tempdir().unwrap();
    let config = tests::test_config(dir.path(), 0x207fffff, "unsafe", false);
    let node = NativeNode::open(config).unwrap();
    assert!(!rpc_method_available(&node, "hegemon_exportNiPoPoW"));
    assert!(!consensus_light_client::nipopow_active(
        &consensus_light_client::PREMAINNET_CHAIN_ID,
        u64::MAX
    ));
}
