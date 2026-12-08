#![cfg(feature = "mainnet-launch-rehearsal")]

use super::*;
use clap::Parser;

fn manifest() -> &'static str {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/mainnet-launch-rehearsal/manifest.json"
    )
}

fn config(path: &Path) -> NativeConfig {
    let cli = NativeCli::try_parse_from([
        "hegemon-node",
        "--network",
        "mainnet",
        "--network-manifest",
        manifest(),
        "--base-path",
        path.to_str().unwrap(),
        "--listen-addr",
        "127.0.0.1:0",
        "--rpc-port",
        "0",
    ])
    .unwrap();
    let config = NativeConfig::from_cli(cli).unwrap();
    assert!(
        config.seeds.is_empty() && !config.mine,
        "run local qualification without inherited miner or seed configuration"
    );
    config
}

#[test]
fn v012_mainnet_mining_batch_import_light_client_and_restart_agree_from_block_one() {
    let author_dir = tempfile::tempdir().unwrap();
    let relay_dir = tempfile::tempdir().unwrap();
    let author_config = config(author_dir.path());
    let relay_config = config(relay_dir.path());
    let author = NativeNode::open(author_config).unwrap();
    let relay = NativeNode::open(relay_config.clone()).unwrap();
    let genesis = author.best_meta();
    assert_eq!(relay.best_meta(), genesis);
    assert_eq!(genesis.rules_hash, HEGEMON_LIGHT_CLIENT_RULES_HASH_ACTIVE);
    let treasury = author.treasury_reward_policy();
    assert_eq!(treasury.activation_height(), Some(1));
    assert_eq!(
        treasury.entitlement(1).unwrap().accrued_this_block,
        100_000_000
    );
    assert_eq!(treasury.entitlement(60).unwrap().payout, 6_000_000_000);

    let mut chain = vec![genesis.clone()];
    for h in 1..=4 {
        let parent = chain.last().unwrap();
        let expected = native_expected_child_pow_bits_from_chain(&chain, genesis.pow_bits).unwrap();
        if h == 1 {
            assert_eq!(expected, genesis.pow_bits);
        }
        assert_eq!(author.expected_child_pow_bits(parent).unwrap(), expected);
        assert_eq!(
            author.expected_canonical_child_pow_bits(parent).unwrap(),
            expected
        );
        let work = author.prepare_work().unwrap();
        assert_eq!(work.height, h);
        assert_eq!(work.pow_bits, expected);
        let seal = mine_native_round(work.clone(), h).expect("bounded easy PoW fixture");
        let child = author.import_mined_block(&work, seal).unwrap().unwrap();
        assert_eq!(
            child.rules_hash,
            consensus_light_client::MAINNET_LAUNCH_RULES_HASH
        );
        assert_eq!(child.timestamp_ms % 1000, 0);
        assert!(child.mining_version.is_some());
        verify_native_pow_meta(parent, &child, expected).unwrap();
        chain.push(child);
    }
    let response = import_native_sync_response_blocks(
        &relay,
        chain[1..].to_vec(),
        4,
        NativeSyncResponseImportProgress::new(4),
        false,
    );
    assert!(
        response.failure.is_none(),
        "fresh-launch batch import failed"
    );
    assert_eq!(author.best_meta(), relay.best_meta());
    drop(relay);
    let reopened = NativeNode::open(relay_config).unwrap();
    assert_eq!(reopened.best_meta(), author.best_meta());
}

#[test]
fn v012_mainnet_cli_rejects_legacy_fallback_and_non_loopback_fixture() {
    let d = tempfile::tempdir().unwrap();
    let other_path = d.path().join("unknown.json");
    let mut m: NativeNetworkManifest =
        serde_json::from_slice(&std::fs::read(manifest()).unwrap()).unwrap();
    m.genesis_timestamp_ms += 1000;
    std::fs::write(&other_path, serde_json::to_vec(&m).unwrap()).unwrap();
    let parse = |path: &str, addr: &str| {
        NativeCli::try_parse_from([
            "hegemon-node",
            "--network",
            "mainnet",
            "--network-manifest",
            path,
            "--base-path",
            d.path().to_str().unwrap(),
            "--listen-addr",
            addr,
        ])
        .unwrap()
    };
    assert!(
        NativeConfig::from_cli(parse(other_path.to_str().unwrap(), "127.0.0.1:0"))
            .unwrap_err()
            .to_string()
            .contains("refusing legacy fallback")
    );
    assert!(NativeConfig::from_cli(parse(manifest(), "0.0.0.0:0"))
        .unwrap_err()
        .to_string()
        .contains("loopback-only"));
}
