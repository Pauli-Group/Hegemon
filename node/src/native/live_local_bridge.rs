//! Milestone 4B.1. Three persistent, local-only roles in the opt-in test
//! binary. The miner and peer never share a database. The wallet only scans
//! bodies that the peer has imported. Only validated projections reach the public feed.
use super::*;
use rand::Rng;
use std::{fs, io::Write, path::Path, thread::sleep, time::Duration};

fn write(path: &Path, data: &[u8]) {
    let mut f = tempfile::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
    f.write_all(data).unwrap();
    f.as_file().sync_all().unwrap();
    f.persist(path).unwrap();
}

fn pause() {
    sleep(Duration::from_millis(500));
}

fn read_block(path: &Path, height: u64) -> NativeBlockMeta {
    let raw = fs::read(path.join(height.to_string())).unwrap();
    let block = bincode_deserialize_native_block_meta_exact(&raw, "live local block").unwrap();
    assert_eq!(block.height, height);
    block
}

fn node(
    dir: &Path,
    network: &NativeNetworkIdentity,
    address: Option<String>,
) -> std::sync::Arc<NativeNode> {
    let cfg = config(dir, network, address);
    assert!(
        cfg.seeds.is_empty() && cfg.max_peers == 0 && !cfg.rpc_external && cfg.mine_threads == 1
    );
    let node = NativeNode::open(cfg).unwrap();
    assert_eq!(block_at(&node, 0).hash, TESTNET_ROUTE.genesis);
    node
}

fn observed(dir: &Path, role: &str, block: &NativeBlockMeta, deposits: u64) {
    let data = json!({"height":block.height, "hash":hex::encode(block.hash),
        "timestampMs":block.timestamp_ms, "observedMs":current_time_ms(),
        "deposits":deposits});
    write(
        &dir.join(format!("{role}.json")),
        &serde_json::to_vec(&data).unwrap(),
    );
    if block.height >= MATURE || block.height % 40 == 0 {
        eprintln!("{role} {data}");
    }
}

// This mailbox is private to the run. Once a slot is exposed, retry that
// exact action until the independently validating peer sees it in a block.
fn post(path: &Path, bytes: &[u8]) {
    if path.exists() {
        assert_eq!(fs::read(path).unwrap(), bytes, "conflicting live history");
    } else {
        write(path, bytes);
    }
}

fn miner(dir: &Path, network: &NativeNetworkIdentity) {
    let recipient = dir.join("mining-address");
    while !recipient.exists() {
        pause();
    }
    let miner = node(
        &dir.join("miner"),
        network,
        Some(fs::read_to_string(recipient).unwrap()),
    );
    let blocks = dir.join("blocks");
    let mut deposits = 0;
    let mut publish = |block: &NativeBlockMeta| {
        post(
            &blocks.join(block.height.to_string()),
            &bincode::serialize(block).unwrap(),
        );
        if block.message_count != 0 {
            assert_eq!(block.message_count, 1);
            let actions = decode_block_actions(block).unwrap();
            let action = &actions[0];
            let _ = lock_from_action(action, block.height, 0).unwrap();
            post(&dir.join(format!("action-{deposits}")), &action.encode());
            post(
                &dir.join(format!("ack-{deposits}")),
                action.tx_hash.as_bytes(),
            );
            deposits += 1;
        }
        observed(dir, "miner", block, deposits);
        deposits
    };
    let mut next = 0;
    for h in 1..=miner.best_height() {
        next = publish(&block_at(&miner, h));
    }
    loop {
        let parent = miner.best_meta();
        let now = current_time_ms();
        let target = if parent.height == 0 {
            // Only the reward-maturity prefix is historical. No future blocks.
            now - (MATURE - 1) * HISTORICAL_BLOCK_INTERVAL_MS
        } else {
            parent.timestamp_ms + HISTORICAL_BLOCK_INTERVAL_MS
        };
        if now < target {
            pause();
            continue;
        }
        let request = dir.join(format!("action-{next}"));
        if parent.height >= MATURE && request.exists() {
            let bytes = fs::read(request).unwrap();
            let action = decode_pending_action_v3_exact(&bytes, "live local action").unwrap();
            let dropped = dir.join("dropped-0");
            if next == 0 && dir.join("drop-once").exists() && !dropped.exists() {
                // Simulate a successful transport acknowledgement followed by
                // loss before mining. Require a new delivery of the same bytes.
                post(&dropped, &bytes);
                post(&dir.join("ack-0"), action.tx_hash.as_bytes());
            } else if next == 0 && dropped.exists() && !dir.join("resent-0").exists() {
                post(&dir.join("ack-0"), action.tx_hash.as_bytes());
            } else if !miner
                .state
                .read()
                .pending_actions
                .contains_key(&action.tx_hash)
            {
                deliver(&miner, &bytes).unwrap();
            }
        }
        let time = if parent.height < MATURE {
            target
        } else {
            current_time_ms()
        };
        let block = mine_after_interval(&miner, time - parent.timestamp_ms);
        miner.db.flush().unwrap();
        next = publish(&block);
    }
}

fn peer(dir: &Path, network: &NativeNetworkIdentity) {
    let peer = node(&dir.join("peer"), network, None);
    let params = json!([
        dispatch_rpc_method(&peer, "hegemon_nodeConfig", json!([])).unwrap(),
        dispatch_rpc_method(&peer, "hegemon_privateSpendParameters", json!([])).unwrap()
    ]);
    write(
        &dir.join("parameters.json"),
        &serde_json::to_vec(&params).unwrap(),
    );
    let blocks = dir.join("blocks");
    let feed = dir.join("public");
    fs::create_dir_all(&feed).unwrap();
    let mut deposits = 0u64;
    for h in 1u64.. {
        while !blocks.join(h.to_string()).exists() {
            pause();
        }
        let incoming = read_block(&blocks, h);
        if peer.best_height() < h {
            peer.import_announced_block(incoming.clone()).unwrap();
            peer.db.flush().unwrap();
        }
        let block = block_at(&peer, h);
        assert_eq!(block, incoming);
        // A page contains only the checked public projection. Publish its
        // generation marker last, never mix the private transport into the feed.
        post(
            &feed.join(h.to_string()),
            &serde_json::to_vec(&public_block(&block)).unwrap(),
        );
        deposits += u64::from(block.message_count);
        post(&dir.join("checked").join(h.to_string()), &block.hash);
        if h >= peer.best_height() {
            write(
                &feed.join("head.json"),
                &serde_json::to_vec(&json!({
                    "genesis":hex::encode(TESTNET_ROUTE.genesis), "height":h,
                    "hash":hex::encode(block.hash)
                }))
                .unwrap(),
            );
            observed(dir, "peer", &block, deposits);
        }
    }
}

fn account(dir: &Path, network: &NativeNetworkIdentity) {
    let path = dir.join("test.wallet");
    let wallet = if path.exists() {
        WalletStore::open(&path, "disposable live test").unwrap()
    } else {
        assert!(!dir.join("mining-address").exists(), "missing test wallet");
        WalletStore::create_full_if_missing(&path, "disposable live test").unwrap()
    };
    let keys = wallet.derived_keys().unwrap().unwrap();
    let address = keys
        .poseidon2_v8_address(0)
        .unwrap()
        .shielded_address()
        .encode()
        .unwrap();
    post(&dir.join("mining-address"), address.as_bytes());
    let parameters = dir.join("parameters.json");
    while !parameters.exists() {
        pause();
    }
    let params: serde_json::Value = serde_json::from_slice(&fs::read(parameters).unwrap()).unwrap();
    let authority = DevelopmentPrivateSpendAuthority::from_verified_node(
        &serde_json::to_vec(network.manifest().unwrap()).unwrap(),
        TESTNET_ROUTE.genesis,
        TESTNET_ROUTE.genesis,
        &params[0],
        &params[1],
        1,
    )
    .unwrap();
    wallet
        .initialize_private_spend_development_context(&authority)
        .unwrap();
    let mut height = wallet.poseidon2_v8_tip().unwrap().height;
    let mut last_sent = None;
    loop {
        while dir.join("checked").join((height + 1).to_string()).exists() {
            let block = read_block(&dir.join("blocks"), height + 1);
            assert_eq!(
                fs::read(dir.join("checked").join((height + 1).to_string())).unwrap(),
                block.hash
            );
            scan(&wallet, &authority, &block);
            height += 1;
            let deposits = wallet
                .private_spend_attempts()
                .unwrap()
                .iter()
                .filter(|a| a.mined_in.is_some())
                .count();
            observed(dir, "wallet", &block, deposits as u64);
        }
        if height < MATURE {
            pause();
            continue;
        }
        let attempts = wallet.private_spend_attempts().unwrap();
        let slot = attempts.iter().filter(|a| a.mined_in.is_some()).count();
        if slot >= 3 {
            pause();
            continue;
        }
        let reservation = if let Some(a) = attempts.iter().find(|a| a.mined_in.is_none()) {
            if a.status == Status::Prepared {
                // No action was ever exposed. Discard the unfinished proof only.
                wallet.cancel_private_spend_preparation(a.id).unwrap();
                continue;
            }
            // An acknowledgement is not inclusion. Retry once per new
            // validated height, including after a process restart.
            if a.status == Status::Abandoned || last_sent == Some((a.id, height)) {
                pause();
                continue;
            }
            a.id
        } else {
            let schedule = dir.join(format!("due-{slot}"));
            if !schedule.exists() {
                let jitter = if slot == 0 { 15..=75 } else { 1500..=2100 };
                let due = current_time_ms() + rand::thread_rng().gen_range(jitter) * 1000u64;
                write(&schedule, due.to_string().as_bytes());
            }
            if current_time_ms()
                < fs::read_to_string(&schedule)
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            {
                pause();
                continue;
            }
            let source = wallet
                .poseidon2_v8_owned_notes()
                .unwrap()
                .into_iter()
                .find(|n| n.created_height == slot as u64 + 1 && !n.spent)
                .unwrap();
            let tip = wallet.poseidon2_v8_tip().unwrap();
            let change = source
                .opening
                .value
                .checked_sub(PAYMENT.atoms + FEE)
                .unwrap();
            let prepared = prepare_deposit(
                TESTNET_ROUTE,
                SpendReference {
                    chain_id: network.chain_id(),
                    parent_hash: tip.block_hash,
                    parent_height: tip.height,
                    merkle_root: tip.anchor,
                },
                [
                    SpendInput::from_owned_note(&source, &keys, network.chain_id()).unwrap(),
                    SpendInput::dummy().unwrap(),
                ],
                [change, 0].map(|value| OutputRequest {
                    recipient: wallet.next_private_spend_address().unwrap(),
                    value,
                }),
                FEE,
                PAYMENT,
            )
            .unwrap();
            let id = prepared.reserve(&wallet, authority.context()).unwrap();
            eprintln!(
                "wallet proving slot={slot} at={} reference={height}",
                current_time_ms()
            );
            prepared.retain(&wallet, &authority, id).unwrap();
            eprintln!(
                "wallet delivering slot={slot} at={} deposit={}",
                current_time_ms(),
                hex::encode(prepared.deposit().id())
            );
            id
        };
        if let Err(e) = wallet.submit_local_deposit(&authority, reservation, |bytes| {
            post(&dir.join(format!("action-{slot}")), bytes);
            if slot == 0 && dir.join("dropped-0").exists() {
                assert_eq!(fs::read(dir.join("dropped-0")).unwrap(), bytes);
                post(&dir.join("resent-0"), b"identical");
            }
            let ack = dir.join(format!("ack-{slot}"));
            while !ack.exists() {
                pause();
            }
            Ok(Some(fs::read(ack).unwrap().try_into().unwrap()))
        }) {
            // Expiry and detached references need operator review. Keep
            // syncing the peer instead of reconstructing an exposed spend.
            eprintln!("deposit retry stopped at {height}: {e}");
        }
        last_sent = Some((reservation, height));
    }
}

#[test]
#[ignore = "long running local-only bridge process, needs an explicit private run directory"]
fn live_bridge_worker() {
    let dir = std::path::PathBuf::from(std::env::var_os("HEGEMON_LIVE_DIR").unwrap());
    assert!(dir.is_absolute() && dir.join("live-v1").is_file());
    let network = NativeNetworkIdentity::from_manifest(
        serde_json::from_str(include_str!(
            "../../testdata/bridge-deposit/development-manifest.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(network.chain_id(), TESTNET_ROUTE.source);
    match std::env::var("HEGEMON_LIVE_ROLE").unwrap().as_str() {
        "miner" => miner(&dir, &network),
        "peer" => peer(&dir, &network),
        "wallet" => account(&dir, &network),
        _ => panic!("unknown local bridge role"),
    }
}
