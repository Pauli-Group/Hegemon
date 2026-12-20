use super::*;
use clap::Parser;

fn manifest() -> &'static str {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../config/mainnet/0.12/smzl-PROVISIONAL.json"
    )
}

fn release_manifest() -> &'static str {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../config/mainnet/0.12/smzl.json"
    )
}

fn config(path: &Path) -> NativeConfig {
    at_manifest(path, manifest())
}

fn at_manifest(path: &Path, file: &str) -> NativeConfig {
    let cli = NativeCli::try_parse_from([
        "hegemon-node",
        "--network",
        "mainnet",
        "--network-manifest",
        file,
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
    let mut author_config = config(author_dir.path());
    author_config.miner_address =
        Some(include_str!("../../testdata/mainnet-launch-rehearsal/miner.public").to_owned());
    let relay_config = config(relay_dir.path());
    let author = NativeNode::open(author_config).unwrap();
    let relay = NativeNode::open(relay_config.clone()).unwrap();
    let parameters = dispatch_rpc_method(
        &author,
        "hegemon_privateSpendParameters",
        serde_json::json!([]),
    )
    .unwrap();
    assert_eq!(
        parameters["relation_digest"],
        hex::encode(launch_v8_verifier::wire_relation(author.config.chain_id()).unwrap())
    );
    let compiled = hex::encode(transaction_circuit::private_spend::relation_digest());
    assert_eq!(parameters["verifier_relation_digest"], compiled);
    assert_eq!(
        service::private_spend_parameters().unwrap()["relation_digest"],
        compiled
    );
    assert_eq!(parameters["production_authorized"], false);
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
        let seal = mine_native_rounds(work.clone(), 0, 2048)
            .seal
            .expect("bounded CPU PoW fixture");
        let child = author.import_mined_block(&work, seal).unwrap().unwrap();
        assert_eq!(
            child.rules_hash,
            consensus_light_client::MAINNET_LAUNCH_RULES_HASH
        );
        assert_eq!(child.supply_digest, 400_000_000 * u128::from(h));
        let actions = decode_block_actions(&child).unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].action_id, 12);
        assert_eq!(child.timestamp_ms % 1000, 0);
        assert!(child.mining_version.is_some());
        verify_native_pow_meta(parent, &child, expected).unwrap();
        chain.push(
            author
                .load_canonical_sync_block_at_height(child.height)
                .unwrap(),
        );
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
    let reopened = NativeNode::reopen_after_sled_release_for_test(relay_config).unwrap();
    assert_eq!(reopened.best_meta(), author.best_meta());
    assert_eq!(reopened.best_meta().supply_digest, 1_600_000_000);
}

#[test]
fn v012_historical_smzl_binds_exactly_one_program_per_network() {
    use launch_v8_verifier::{wire_relation, LaunchStartup};
    use protocol_versioning::launch_candidate::{launch_source_capability, LaunchProofKind};
    let cpu =
        NativeNetworkIdentity::load(Path::new(manifest()), NativeNetworkProfile::Mainnet).unwrap();
    let main = paid_network();
    let current = transaction_circuit::private_spend::relation_digest();
    let old = wire_relation(cpu.chain_id()).unwrap();
    assert_ne!(old, current);
    for (net, expected, forbidden) in [
        (&main, current, old),
        (&cpu, old, current),
        (&main, current, old),
    ] {
        let chain = net.chain_id();
        let genesis = genesis_meta_for_network(net.manifest().unwrap().pow_bits, net)
            .unwrap()
            .hash;
        let digest = net.manifest_digest().unwrap();
        LaunchStartup::require_smzl_source(net, genesis).unwrap();
        assert_eq!(wire_relation(chain).unwrap(), expected);
        let registered = |r| {
            launch_source_capability(LaunchProofKind::PrivateSpend, chain, genesis, digest, r)
                .is_some()
        };
        assert!(registered(expected));
        assert!(!registered(forbidden));
        let mut suffix = expected;
        suffix[63] ^= 1;
        assert!(!registered(suffix));
        let mut wrong_h0 = genesis;
        wrong_h0[0] ^= 1;
        assert!(LaunchStartup::require_smzl_source(net, wrong_h0).is_err());
        let mut wrong_manifest = digest;
        wrong_manifest[63] ^= 1;
        assert!(
            LaunchStartup::from_source_identity(chain, genesis, wrong_manifest)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn v012_historical_smzl_unavailable_before_store_open() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("pre");
    let cli = NativeCli::try_parse_from([
        "hegemon-node",
        "--network",
        "pre-mainnet",
        "--network-manifest",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../config/testnet/0.11/network-manifest.json"
        ),
        "--base-path",
        dir.to_str().unwrap(),
        "--listen-addr",
        "127.0.0.1:0",
        "--rpc-port",
        "0",
    ])
    .unwrap();
    let pre = NativeConfig::from_cli(cli).unwrap();
    assert_eq!(pre.chain_id(), consensus_light_client::PREMAINNET_CHAIN_ID);
    assert!(!dir.exists());
    let err = NativeNode::open(pre)
        .err()
        .expect("unsupported historical verifier");
    assert!(
        err.to_string().contains("no compatible SMZL source"),
        "{err}"
    );
    assert!(!dir.exists());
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

#[test]
fn v012_paid_identity() {
    use sha2::{Digest, Sha256};
    let m: NativeNetworkManifest =
        serde_json::from_slice(include_bytes!("../../../config/mainnet/0.12/smzl.json")).unwrap();
    assert_eq!(
        m.genesis_message_sha256,
        Some(hex::encode(Sha256::digest(
            "Au nom de la liberté".as_bytes()
        )))
    );
    let n = NativeNetworkIdentity::from_manifest(m.clone()).unwrap();
    let g = genesis_meta_for_network(m.pow_bits, &n).unwrap();
    assert_eq!(g.supply_digest, 0);
    assert_eq!(
        hex::encode(n.chain_id()),
        "6ff3d5d269d67175f7572bda1ee0e12bd3c3e2859f6a57a8f6688e52f9a8f11c"
    );
    assert_eq!(
        hex::encode(g.hash),
        "25650fe1ceeb2ce946fbab2d3a3b5d7f0c624f4d9832879fdae2e60d8f6202b3"
    );
    assert_eq!(hex::encode(n.manifest_digest().unwrap()), "0e8fa5bcb81df5a4479e9b7004d2ee4eec5bc96c33a65436c30a28a52f48476c84315a64770e934af82f9cd9be006b99679a5e016ead8ac3227b946f0d221823");
    assert_eq!(hex::encode(transaction_circuit::private_spend::relation_digest()), "8773b7382914c59d3480369b63b9a180f9676735a23560b6b21f546c640b04d6a0386514290e5c08132fbcc28ca2dc3dfcf3ec187f2877bef83434bad95f8411");
    // The predecessor relation must never authorize this new mainnet candidate.
    let predecessor: [u8; 64] = hex::decode("b9d22c2f0cb49df519b34620c138d7f2d74fa135a76c7b526cd73a60bb5cd6cec2f910dde83b1a848684e123d02ab0bbc8bdb384b1bcaff1b489fd8794c14685")
        .unwrap()
        .try_into()
        .unwrap();
    assert!(
        protocol_versioning::launch_candidate::launch_source_capability(
            protocol_versioning::launch_candidate::LaunchProofKind::PrivateSpend,
            n.chain_id(),
            g.hash,
            n.manifest_digest().unwrap(),
            predecessor,
        )
        .is_none()
    );
    assert!(!consensus_light_client::is_provisional_smzl(&n.chain_id()));
    let startup = launch_v8_verifier::LaunchStartup::from_source(&n, g.hash)
        .unwrap()
        .unwrap();
    assert!(!startup.active_at(0));
    assert!(startup.active_at(1) && startup.active_at(300));
    assert!(launch_v8_verifier::LaunchStartup::from_source(&n, [1; 32])
        .unwrap()
        .is_none());
    let mut changed = m;
    changed.genesis_timestamp_ms += 1000;
    let other = NativeNetworkIdentity::from_manifest(changed).unwrap();
    assert!(!consensus_light_client::is_fresh_mainnet_launch(
        &other.chain_id()
    ));
    assert!(
        launch_v8_verifier::LaunchStartup::from_source(&other, g.hash)
            .unwrap()
            .is_none()
    );
}

#[test]
fn v012_paid_block_one_reopens_and_extends() {
    let d = tempfile::tempdir().unwrap();
    let cli = NativeCli::try_parse_from([
        "hegemon-node",
        "--network",
        "mainnet",
        "--network-manifest",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../config/mainnet/0.12/smzl-PROVISIONAL.json"
        ),
        "--base-path",
        d.path().to_str().unwrap(),
        "--listen-addr",
        "127.0.0.1:0",
        "--rpc-port",
        "0",
    ])
    .unwrap();
    let mut c = NativeConfig::from_cli(cli).unwrap();
    assert!(!c.mine && c.seeds.is_empty());
    // Public test recipient only. This unit test never opens a wallet or a socket.
    c.miner_address =
        Some(include_str!("../../testdata/mainnet-launch-rehearsal/miner.public").to_owned());
    for h in 1..=2 {
        let node = if h == 1 {
            NativeNode::open(c.clone())
        } else {
            NativeNode::reopen_after_sled_release_for_test(c.clone())
        }
        .unwrap();
        let w = node.prepare_work().unwrap();
        assert_eq!(w.height, h);
        if h == 1 {
            assert_eq!(w.pow_bits, 0x1e400000);
        }
        let seal = (0..2048)
            .find_map(|round| mine_native_round(w.clone(), round))
            .unwrap();
        let block = node.import_mined_block(&w, seal).unwrap().unwrap();
        assert_eq!(
            block.rules_hash,
            consensus_light_client::MAINNET_LAUNCH_RULES_HASH
        );
        assert_eq!(block.supply_digest, 400_000_000 * h as u128);
        let actions = decode_block_actions(&block).unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].action_id, 12);
    }
    let reopened = NativeNode::reopen_after_sled_release_for_test(c).unwrap();
    assert_eq!(reopened.best_meta().height, 2);
}

#[path = "public_smzl_replay.rs"]
mod public_smzl_replay;

fn paid_network() -> NativeNetworkIdentity {
    NativeNetworkIdentity::load(Path::new(release_manifest()), NativeNetworkProfile::Mainnet)
        .unwrap()
}

#[test]
fn v012_paid_schedule_does_not_refork_at_historical_boundaries() {
    use super::treasury::treasury_reward_policy_for_network as policy;
    use consensus_light_client as l;
    use protocol_versioning::{coinbase_mature_in_block, coinbase_release_height};
    let paid = paid_network();
    let old = NativeNetworkIdentity::from_manifest(
        serde_json::from_slice(include_bytes!(
            "../../../config/testnet/0.11/network-manifest.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(old.chain_id(), l::PREMAINNET_CHAIN_ID);
    assert_eq!(paid.funding_address(), old.funding_address());
    assert_eq!(l::BITCOIN80_VERSION_ROLLING_MASK, 0x1fff_ffe0);

    for (net, combined, rolling) in [(&old, 18_660, 28_860), (&paid, 1, 1)] {
        let chain = net.chain_id();
        assert_eq!(
            l::native_combined_upgrade_activation_height(&chain),
            Some(combined)
        );
        assert_eq!(
            l::native_time_rolling_activation_height(&chain),
            Some(rolling)
        );
        assert_eq!(policy(net).activation_height(), Some(combined));
        for h in [
            0, 1, 59, 60, 61, 119, 120, 121, 18_659, 18_660, 18_661, 28_859, 28_860, 28_861,
        ] {
            let rules = l::native_rules_hash(&chain, h);
            let expected = if h < combined {
                l::HEGEMON_LIGHT_CLIENT_RULES_HASH_BITCOIN_ASIC
            } else if combined == 1 {
                l::MAINNET_LAUNCH_RULES_HASH
            } else if h < rolling {
                l::HEGEMON_LIGHT_CLIENT_RULES_HASH_BITCOIN_COMBINED
            } else {
                l::HEGEMON_LIGHT_CLIENT_RULES_HASH_BITCOIN_TIME_ROLLING
            };
            assert_eq!(rules, expected, "H{h}");
            assert_eq!(
                native_asert_activation_height(&chain, h),
                (h >= combined).then_some(combined)
            );
            assert_eq!(
                native_mining_version_rolling_active(&chain, h),
                h >= combined
            );
            assert_eq!(l::native_time_rolling_active(&chain, h), h >= rolling);
            assert_eq!(
                l::bitcoin80_validate_timestamp_for_rules(&rules, 60_001).is_err(),
                h >= rolling
            );
            let entitlement = policy(net).entitlement(h);
            assert_eq!(entitlement.is_some(), h >= combined);
            if let Some(row) = entitlement {
                let position = (h - combined) % 60 + 1;
                assert_eq!(row.accrued_this_block, 100_000_000);
                assert_eq!(row.pending_after, (position % 60) * 100_000_000);
                assert_eq!(row.payout, if position == 60 { 6_000_000_000 } else { 0 });
            }
        }
        let payout = combined + 59;
        assert_eq!(
            policy(net).entitlement(payout - 1).unwrap().pending_after,
            5_900_000_000
        );
        assert_eq!(
            policy(net).entitlement(payout).unwrap().payout,
            6_000_000_000
        );
        for origin in [1, payout] {
            assert_eq!(coinbase_release_height(origin), Some(origin + 119));
            assert!(!coinbase_mature_in_block(origin, origin + 119));
            assert!(coinbase_mature_in_block(origin, origin + 120));
        }
    }
}

#[test]
fn v012_release_target_and_genesis_anchor() {
    use consensus_light_client as l;
    let net = paid_network();
    let g = genesis_meta_for_network(net.manifest().unwrap().pow_bits, &net).unwrap();
    assert_eq!(
        (g.height, g.timestamp_ms, g.pow_bits),
        (0, 1_797_606_000_000, 0x1903_130f)
    );
    assert_eq!(g.parent_hash, [0; 32]);
    assert_eq!(g.hash, g.work_hash);
    assert!(g.action_bytes.is_empty() && g.mining_version.is_none());
    let mut target = [0; 32];
    target[7..10].copy_from_slice(&[0x03, 0x13, 0x0f]);
    assert_eq!(l::bitcoin80_validate_compact(g.pow_bits).unwrap(), target);
    assert!(native_seal_meets_target(&target, g.pow_bits));
    target[31] = 1;
    assert!(!native_seal_meets_target(&target, g.pow_bits));
    assert!(l::bitcoin80_validate_compact(g.pow_bits | 0x0080_0000).is_err());
    assert_eq!(
        (l::ASERT_TARGET_SPACING_MS, l::ASERT_HALF_LIFE_MS),
        (60_000, 3_600_000)
    );
    assert_eq!(
        native_expected_child_pow_bits_from_chain(std::slice::from_ref(&g), g.pow_bits).unwrap(),
        g.pow_bits
    );
    // Synthetic H1 timing inputs. H2 responds to elapsed time from the exact H0.
    for (seconds, bits) in [
        (1, 0x1903_0a30),
        (59, 0x1903_12e8),
        (60, 0x1903_130f),
        (61, 0x1903_1336),
        (3660, 0x1906_261e),
        (223260, 0x207f_ffff),
    ] {
        let mut parent = g.clone();
        parent.height = 1;
        parent.timestamp_ms += seconds * 1000;
        parent.parent_hash = g.hash;
        parent.rules_hash = l::MAINNET_LAUNCH_RULES_HASH;
        assert!(validate_native_mining_payload(&parent).is_err());
        parent.mining_version = Some(l::BITCOIN80_VERSION | l::BITCOIN80_VERSION_ROLLING_MASK);
        validate_native_mining_payload(&parent).unwrap();
        assert_eq!(
            native_expected_child_pow_bits_from_chain(&[g.clone(), parent], g.pow_bits).unwrap(),
            bits
        );
    }
    let mut wrong = g;
    wrong.parent_hash = [1; 32];
    assert!(native_expected_child_pow_bits_from_chain(
        std::slice::from_ref(&wrong),
        wrong.pow_bits
    )
    .is_err());
}

#[test]
fn v012_smzl_requires_exact_manifest_and_route() {
    use protocol_shielded_pool::private_spend_transport as wire;
    use protocol_versioning::{
        launch_candidate as registry,
        ProofAuthorityClass::{MintSource, Transaction},
    };
    use sha2::{Digest, Sha256};
    let net = paid_network();
    let m = net.manifest().unwrap();
    let genesis = genesis_meta_for_network(m.pow_bits, &net).unwrap().hash;
    let chain = net.chain_id();
    let digest = net.manifest_digest().unwrap();
    let relation = transaction_circuit::private_spend::relation_digest();
    let miner = include_str!("../../testdata/mainnet-launch-rehearsal/miner.public");
    assert_eq!(
        hex::encode(Sha256::digest(miner)),
        "346cd2c9cc147f2729e218d042fb0af584ae3bc23b670c7cdf543ad1d0a1ff41"
    );
    assert_ne!(net.funding_address(), Some(miner));
    assert_eq!(
        ShieldedAddress::decode(miner).unwrap().encode().unwrap(),
        miner
    );

    let startup = launch_v8_verifier::LaunchStartup::from_source(&net, genesis)
        .unwrap()
        .unwrap();
    assert!(startup.is_private_spend_only() && !startup.is_development_candidate());
    assert_eq!(startup.activation_height(), 1);
    assert_eq!(startup.activation_genesis_hash(), genesis);
    assert_eq!(startup.manifest_digest(), digest);
    assert_eq!(startup.chain_id(), chain);
    assert_eq!(startup.max_proof_actions_per_block(), 8);
    assert_eq!(startup.max_proof_bytes(), wire::MAX_CARRIER_BYTES);
    assert_eq!(wire::INNER_PROOF_MAGIC, *b"SMZL");
    assert_eq!(wire::ACTION_ID, registry::PRIVATE_SPEND_ACTION_ID);
    for (h, id, class, bytes, ok) in [
        (0, 12, MintSource, 0, false),
        (0, 15, Transaction, 1, false),
        (1, 12, MintSource, 0, true),
        (1, 12, MintSource, 1, false),
        (1, 13, Transaction, 1, false),
        (1, 14, Transaction, 1, false),
        (1, 15, Transaction, 0, false),
        (1, 15, Transaction, 177_065, true),
        (1, 15, Transaction, wire::MAX_CARRIER_BYTES, true),
        (1, 15, Transaction, wire::MAX_CARRIER_BYTES + 1, false),
        (28_861, 15, Transaction, 177_065, true),
    ] {
        assert_eq!(
            startup.require_route_authority(h, id, class, bytes).is_ok(),
            ok,
            "H{h} action {id} size {bytes}"
        );
    }
    assert!(startup.authorizes_route(1, registry::PRIVATE_SPEND_VERSION_BINDING.into(), 1, 15));
    assert!(!startup.authorizes_route(1, registry::RP06_VERSION_BINDING.into(), 1, 15));

    for i in 0..4 {
        let (mut c, mut g, mut d, mut r) = (chain, genesis, digest, relation);
        match i {
            0 => c[0] ^= 1,
            1 => g[0] ^= 1,
            2 => d[0] ^= 1,
            _ => r[0] ^= 1,
        }
        assert!(registry::launch_source_capability(
            registry::LaunchProofKind::PrivateSpend,
            c,
            g,
            d,
            r
        )
        .is_none());
        let mut alt = m.clone();
        match i {
            0 => alt.genesis_timestamp_ms += 1000,
            1 => alt.pow_bits += 1,
            2 => alt.funding_address = Some(miner.into()),
            _ => alt.genesis_message_sha256 = Some("0".repeat(64)),
        }
        let other = NativeNetworkIdentity::from_manifest(alt.clone()).unwrap();
        let hash = genesis_meta_for_network(alt.pow_bits, &other).unwrap().hash;
        assert_ne!(other.manifest_digest(), Some(digest));
        assert_ne!(other.chain_id(), chain);
        assert_ne!(hash, genesis);
        assert!(!consensus_light_client::is_fresh_mainnet_launch(
            &other.chain_id()
        ));
        assert!(launch_v8_verifier::LaunchStartup::from_source(&other, hash)
            .unwrap()
            .is_none());
    }
}

#[test]
fn v012_rejects_changed_unmined_anchor_even_with_warm_cache() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.miner_address =
        Some(include_str!("../../testdata/mainnet-launch-rehearsal/miner.public").to_owned());
    let node = NativeNode::open(cfg).unwrap();
    let genesis = node.best_meta();
    let work = node.prepare_work().unwrap();
    let seal = mine_native_rounds(work.clone(), 0, 2048).seal.unwrap();
    let first = node.import_mined_block(&work, seal).unwrap().unwrap();
    node.expected_child_pow_bits(&first).unwrap();
    let mut altered = genesis.clone();
    altered.nonce[0] = 1;
    node.block_tree
        .insert(altered.hash, bincode::serialize(&altered).unwrap())
        .unwrap();
    assert!(node.expected_child_pow_bits(&altered).is_err());
    let error = node.expected_child_pow_bits(&first).unwrap_err();
    assert!(
        format!("{error:#}").contains("stored genesis differs from manifest"),
        "{error:#}"
    );
}

#[test]
fn v012_ordinary_cli_and_legacy_are_disjoint() {
    let parse = |args: &[&str]| {
        NativeConfig::from_cli(
            NativeCli::try_parse_from(std::iter::once("hegemon-node").chain(args.iter().copied()))
                .unwrap(),
        )
    };
    assert_eq!(protocol_versioning::RELEASE_VERSION, "0.12.2");
    let implicit = parse(&[]).unwrap();
    let legacy = parse(&["--network", "legacy"]).unwrap();
    let dev = parse(&["--network", "development"]).unwrap();
    let pre = parse(&[
        "--network",
        "pre-mainnet",
        "--network-manifest",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../config/testnet/0.11/network-manifest.json"
        ),
    ])
    .unwrap();
    let main = parse(&[
        "--network",
        "mainnet",
        "--network-manifest",
        release_manifest(),
        "--listen-addr",
        "127.0.0.1:0",
    ])
    .unwrap();
    assert_eq!(implicit.network.profile(), NativeNetworkProfile::Legacy);
    assert_eq!(implicit.chain_id(), HEGEMON_CHAIN_ID_V1);
    assert_eq!(implicit.chain_id(), legacy.chain_id());
    assert_eq!(implicit.db_path, legacy.db_path);
    assert_eq!(implicit.pow_bits, legacy.pow_bits);
    assert!(implicit.network.manifest().is_none());
    assert!(!consensus_light_client::is_fresh_mainnet_launch(
        &legacy.chain_id()
    ));
    assert_eq!(pre.chain_id(), consensus_light_client::PREMAINNET_CHAIN_ID);
    let mut ids = std::collections::BTreeSet::new();
    for (cfg, dir) in [
        (&legacy, "native"),
        (&dev, "development"),
        (&pre, "pre-mainnet"),
        (&main, "mainnet"),
    ] {
        assert_eq!(
            cfg.db_path,
            Path::new(".hegemon").join(dir).join("native-chain.sled")
        );
        assert!(ids.insert(cfg.chain_id()));
        assert_eq!(
            cfg.chain_id() == consensus_light_client::SMZL_CHAIN_ID,
            dir == "mainnet"
        );
        assert_eq!(
            consensus_light_client::is_fresh_mainnet_launch(&cfg.chain_id()),
            dir == "mainnet"
        );
        let genesis = genesis_meta_for_network(cfg.pow_bits, &cfg.network).unwrap();
        eprintln!(
            "profile={} base={} chain={} genesis={} bits={:#x}",
            dir,
            cfg.base_path.display(),
            hex32(&cfg.chain_id()),
            hex32(&genesis.hash),
            cfg.pow_bits
        );
        if dir == "native" {
            assert!(
                launch_v8_verifier::LaunchStartup::from_source(&cfg.network, genesis.hash)
                    .unwrap()
                    .is_none()
            );
        }
    }
    for invalid in [
        vec!["--network-manifest", release_manifest()],
        vec![
            "--network",
            "legacy",
            "--network-manifest",
            release_manifest(),
        ],
        vec!["--network", "mainnet"],
        vec![
            "--network",
            "pre-mainnet",
            "--network-manifest",
            release_manifest(),
        ],
        vec![
            "--network",
            "mainnet",
            "--network-manifest",
            release_manifest(),
            "--listen-addr",
            "127.0.0.1:0",
            "--dev",
        ],
        vec![
            "--network",
            "mainnet",
            "--network-manifest",
            release_manifest(),
            "--listen-addr",
            "127.0.0.1:0",
            "--rpc-external",
        ],
    ] {
        assert!(parse(&invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn v012_ordinary_rejects_cross_profile_stores_and_blocks() {
    let old = tempfile::tempdir().unwrap();
    let new = tempfile::tempdir().unwrap();
    let mut legacy = NativeConfig::from_cli(
        NativeCli::try_parse_from([
            "hegemon-node",
            "--network",
            "legacy",
            "--base-path",
            old.path().to_str().unwrap(),
            "--listen-addr",
            "127.0.0.1:0",
            "--rpc-port",
            "0",
        ])
        .unwrap(),
    )
    .unwrap();
    let mut main = at_manifest(new.path(), release_manifest());
    let a = NativeNode::open(legacy.clone()).unwrap();
    let b = NativeNode::open(main.clone()).unwrap();
    let g0 = a.best_meta();
    let g1 = b.best_meta();
    assert_ne!(g0.chain_id, g1.chain_id);
    assert_ne!(g0.hash, g1.hash);
    assert!(a
        .import_announced_block(g1.clone())
        .unwrap_err()
        .to_string()
        .contains("chain id"));
    assert!(b
        .import_announced_block(g0.clone())
        .unwrap_err()
        .to_string()
        .contains("chain id"));
    assert_eq!(a.best_meta(), g0);
    assert_eq!(b.best_meta(), g1);
    drop((a, b));
    let reopen = NativeNode::reopen_after_sled_release_for_test;
    std::mem::swap(&mut main.base_path, &mut legacy.base_path);
    std::mem::swap(&mut main.db_path, &mut legacy.db_path);
    for wrong in [&main, &legacy] {
        let err = reopen(wrong.clone())
            .err()
            .expect("cross-profile store must fail");
        assert!(err.to_string().contains("another network"), "{err:#}");
        eprintln!("rejected: {err}");
    }
    std::mem::swap(&mut main.base_path, &mut legacy.base_path);
    std::mem::swap(&mut main.db_path, &mut legacy.db_path);
    assert_eq!(reopen(legacy).unwrap().best_meta(), g0);
    assert_eq!(reopen(main).unwrap().best_meta(), g1);
    assert!(!old.path().join(PQ_IDENTITY_SEED_FILE).exists());
    assert!(!new.path().join(PQ_IDENTITY_SEED_FILE).exists());
}

#[test]
fn v012_release_ordinary_operator_selection_is_explicit() {
    let d = tempfile::tempdir().unwrap();
    let cli = NativeCli::try_parse_from([
        "hegemon-node",
        "--network",
        "mainnet",
        "--network-manifest",
        release_manifest(),
        "--base-path",
        d.path().to_str().unwrap(),
        "--listen-addr",
        "0.0.0.0:0",
    ])
    .unwrap();
    // Parse only. No service, key, public socket, peer or block.
    let c = NativeConfig::from_cli(cli).unwrap();
    assert_eq!(c.chain_id(), consensus_light_client::SMZL_CHAIN_ID);
    assert!(c.rpc_addr.ip().is_loopback());
    assert_eq!(c.pow_bits, 0x1903_130f);
    assert!(d.path().read_dir().unwrap().next().is_none());
}
