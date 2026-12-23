//! The miner and the independently syncing peer use the real native node.
//! No network tasks are started. All databases and wallet keys are disposable.
use super::*;
use crate::native::launch_v8_verifier::bridge_deposit::{lock_from_action, pending};
use protocol_kernel::bridge::bridge_deposit::{Payment, TESTNET_ROUTE};
use wallet::{
    poseidon2_v8_sync::Poseidon2V8CanonicalBlock,
    private_spend_build::{
        bridge_deposit::prepare_deposit, OutputRequest, SpendInput, SpendReference,
    },
    private_spend_rpc::DevelopmentPrivateSpendAuthority,
    WalletStore,
};

const FEE: u64 = 2_000;
const PAYMENT: Payment = Payment {
    recipient: [0x50; 20],
    atoms: 100_000_000,
};
const MATURE: u64 = protocol_versioning::COINBASE_MATURITY;

fn scan(
    wallet: &WalletStore,
    authority: &DevelopmentPrivateSpendAuthority,
    block: &NativeBlockMeta,
) {
    wallet
        .apply_private_spend_development_block(
            &Poseidon2V8CanonicalBlock {
                height: block.height,
                hash: block.hash,
                parent_hash: block.parent_hash,
                action_bytes: block.action_bytes.clone(),
            },
            authority,
        )
        .unwrap();
}

fn block_at(node: &NativeNode, h: u64) -> NativeBlockMeta {
    node.load_canonical_block_at_height_unverified(h).unwrap()
}

// A bad commitment must fail the action replay even if the header has real work.
fn reject_false_message(peer: &NativeNode, mut block: NativeBlockMeta) {
    assert_eq!(block.parent_hash, peer.best_meta().hash);
    for nonce in 0u32..256 {
        block.nonce[..4].copy_from_slice(&nonce.to_le_bytes());
        let hash = pow_header_from_meta(&block).pow_hash();
        if native_seal_meets_target(&hash, block.pow_bits) {
            block.hash = hash;
            block.work_hash = hash;
            let err = peer.import_announced_block(block).unwrap_err();
            assert!(
                format!("{err:#}").contains("message"),
                "unexpected rejection: {err:#}"
            );
            assert_eq!(peer.best_height(), MATURE);
            return;
        }
    }
    panic!("could not mine negative fixture at development difficulty");
}

fn chain(node: &NativeNode) -> Vec<String> {
    (1..=node.best_height())
        .map(|h| {
            let block = block_at(node, h);
            let header = pow_header_from_meta(&block);
            assert_eq!(header.pow_hash(), block.hash);
            let encoded = header.encode();
            assert_eq!(encoded.len(), 724);
            hex::encode(encoded)
        })
        .collect()
}

#[test]
#[ignore = "mine a real development chain, prove a deposit and test native fork replacement"]
fn mined_bridge_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let wallet_path = dir.path().join("disposable.wallet");
    let wallet =
        WalletStore::create_full_if_missing(&wallet_path, "isolated fixture only").unwrap();
    let keys = wallet.derived_keys().unwrap().unwrap();
    let address = keys
        .poseidon2_v8_address(0)
        .unwrap()
        .shielded_address()
        .encode()
        .unwrap();
    let network = NativeNetworkIdentity::from_manifest(
        serde_json::from_str(include_str!(
            "../../testdata/bridge-deposit/development-manifest.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(network.chain_id(), TESTNET_ROUTE.source);
    let cfg = config(&dir.path().join("miner"), &network, Some(address));
    assert!(cfg.seeds.is_empty() && cfg.max_peers == 0 && cfg.rpc_addr.ip().is_loopback());
    let node = NativeNode::open(cfg.clone()).unwrap();
    let genesis = block_at(&node, 0).hash;
    assert_eq!(genesis, TESTNET_ROUTE.genesis);
    let authority = DevelopmentPrivateSpendAuthority::from_verified_node(
        &serde_json::to_vec(network.manifest().unwrap()).unwrap(),
        genesis,
        genesis,
        &dispatch_rpc_method(&node, "hegemon_nodeConfig", json!([])).unwrap(),
        &dispatch_rpc_method(&node, "hegemon_privateSpendParameters", json!([])).unwrap(),
        1,
    )
    .unwrap();
    wallet
        .initialize_private_spend_development_context(&authority)
        .unwrap();
    for height in 1..=MATURE {
        let block = mine_historical_block(&node);
        scan(&wallet, &authority, &block);
        if height % 40 == 0 {
            eprintln!("bridge mined and scanned through {height}");
        }
    }
    let source = wallet
        .poseidon2_v8_owned_notes()
        .unwrap()
        .into_iter()
        .find(|n| n.created_height == 1)
        .unwrap();
    let change = source
        .opening
        .value
        .checked_sub(PAYMENT.atoms + FEE)
        .unwrap();
    assert!(change > 0);
    let tip = wallet.poseidon2_v8_tip().unwrap();
    assert_eq!(tip.height, MATURE);
    assert_eq!(tip.anchor, store(&node).note_tip().unwrap().root().limbs());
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
    let _reservation = prepared.reserve(&wallet, authority.context()).unwrap();
    assert!(prepared.reserve(&wallet, authority.context()).is_err());
    eprintln!("bridge proving real reward spend");
    let carrier = prepared.prove().unwrap();
    let action = pending(network.chain_id(), PAYMENT, &carrier).unwrap();
    let redirect = pending(
        network.chain_id(),
        Payment {
            recipient: [0x51; 20],
            ..PAYMENT
        },
        &carrier,
    )
    .unwrap();
    assert!(node.stage_relayed_pending_action(redirect).is_err());
    assert!(node
        .stage_relayed_pending_action(action.clone())
        .unwrap()
        .is_some());
    let deposit = mine_historical_block(&node);
    assert_eq!(deposit.message_count, 1);
    let actions = decode_block_actions(&deposit).unwrap();
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0].encode(), action.encode());
    let lock = lock_from_action(&actions[0], deposit.height, 0).unwrap();
    assert_eq!(lock.id, prepared.deposit().id());
    assert_eq!(
        deposit.message_root,
        bridge_message_root(&[lock.message.clone()])
    );
    let rewards: MintPoseidon2V8RewardsArgs =
        decode_scale_exact(&actions[1].public_args, "miner reward").unwrap();
    assert_eq!(
        rewards.miner_note.opening.value,
        notes(&block_at(&node, deposit.height - 1))[0].opening.value + FEE
    );
    assert!(node.stage_relayed_pending_action(action.clone()).is_err());
    scan(&wallet, &authority, &deposit);
    drop(wallet);
    let wallet = WalletStore::open(&wallet_path, "isolated fixture only").unwrap();
    let received = wallet.private_spend_notes().unwrap();
    assert_eq!(
        received
            .iter()
            .map(|n| n.opening().unwrap().note.value)
            .sum::<u64>(),
        change
    );
    assert!(wallet
        .poseidon2_v8_owned_notes()
        .unwrap()
        .iter()
        .any(|n| n.nullifier == source.nullifier && n.spent));
    assert_eq!(
        wallet.poseidon2_v8_tip().unwrap().anchor,
        store(&node).note_tip().unwrap().root().limbs()
    );
    eprintln!(
        "bridge locked {} fee {} recovered {}",
        lock.atoms, FEE, change
    );
    for _ in 0..6 {
        mine_historical_block(&node);
    }
    let saved = node.best_meta();
    drop(node);
    let node = NativeNode::reopen_after_sled_release_for_test(cfg).unwrap();
    assert_eq!(node.best_meta(), saved);
    assert_eq!(store(&node).proof_lifetime_count().unwrap().get(), 1);

    let second = NativeNode::open(config(&dir.path().join("fresh"), &network, None)).unwrap();
    for h in 1..=MATURE {
        second.import_announced_block(block_at(&node, h)).unwrap();
    }
    let fork = NativeNode::open(config(&dir.path().join("fork"), &network, None)).unwrap();
    for h in 1..=MATURE {
        fork.import_announced_block(block_at(&node, h)).unwrap();
    }
    for _ in 0..8 {
        mine_after_interval(&fork, 30_000);
    }
    let mut phantom = block_at(&fork, deposit.height);
    assert_eq!(phantom.message_count, 0);
    phantom.message_root = deposit.message_root;
    phantom.message_count = 1;
    reject_false_message(&second, phantom);
    let mut altered = deposit.clone();
    altered.message_root[47] ^= 1;
    reject_false_message(&second, altered);
    sync(&node, &second, deposit.height);
    assert_eq!(second.best_meta(), saved);
    assert!(store(&second).exact_rows_equal(&store(&node)).unwrap());
    sync(&fork, &second, deposit.height);
    assert_eq!(second.best_meta(), fork.best_meta());
    assert_eq!(block_at(&second, deposit.height).message_count, 0);
    assert!(store(&second).exact_rows_equal(&store(&fork)).unwrap());
    wallet
        .rollback_poseidon2_v8_to(tip.height, tip.block_hash)
        .unwrap();
    assert!(
        !wallet
            .poseidon2_v8_owned_notes()
            .unwrap()
            .iter()
            .find(|n| n.nullifier == source.nullifier)
            .unwrap()
            .spent
    );
    assert!(wallet.private_spend_notes().unwrap().is_empty());
    for h in deposit.height..=second.best_height() {
        scan(&wallet, &authority, &block_at(&second, h));
    }
    // Reuse the exact paid-for proof within the original reference window.
    if !second
        .state
        .read()
        .pending_actions
        .contains_key(&action.tx_hash)
    {
        assert!(second
            .stage_relayed_pending_action(action.clone())
            .unwrap()
            .is_some());
    }
    let moved = mine_after_interval(&second, 30_000);
    let moved_lock =
        lock_from_action(&decode_block_actions(&moved).unwrap()[0], moved.height, 0).unwrap();
    assert_eq!(moved_lock.id, lock.id);
    assert_ne!(
        moved_lock.message.message_hash(),
        lock.message.message_hash()
    );
    scan(&wallet, &authority, &moved);
    assert_eq!(
        wallet.poseidon2_v8_tip().unwrap().anchor,
        store(&second).note_tip().unwrap().root().limbs()
    );
    for _ in 0..6 {
        mine_historical_block(&second);
    }
    // A second observer is still on the original fork at 132. The competing
    // window at 120..129 took 270s, so height 130 gets a harder target.
    // Work through 130 is 262, then 266 at 131, overtaking 132's 264.
    while node.best_height() < 132 {
        mine_historical_block(&node);
    }
    let original = chain(&node);
    let alternate = chain(&second);
    let longer = node.best_meta();
    assert_eq!(longer.height, 132);
    assert_eq!(block_at(&second, 130).pow_bits, 0x2039_9999);
    assert!(block_at(&second, 130).cumulative_work < longer.cumulative_work);
    assert!(block_at(&second, 131).cumulative_work > longer.cumulative_work);
    // A restarted observer has no process-local checkpoint for height 120.
    // Normal sync performs full replay on a cache miss. An announcement
    // alone must never confer trust in the disk checkpoint.
    let import_page = |first: u64, last: u64| {
        let page: Vec<_> = (first..=last).map(|h| block_at(&second, h)).collect();
        let progress = NativeSyncResponseImportProgress::new(page.len());
        let report =
            import_native_sync_response_blocks(&node, page, second.best_height(), progress, false);
        if let Some(failure) = report.failure {
            panic!("sync failed at {}: {}", failure.height, failure.error);
        }
        assert!(!report.progress.stopped_on_missing_parent);
    };
    import_page(deposit.height, 130);
    assert_eq!(node.best_meta(), longer);
    assert!(node
        .header_by_hash(&block_at(&second, 130).hash)
        .unwrap()
        .is_some());
    import_page(131, 131);
    assert_eq!(node.best_meta(), block_at(&second, 131));
    sync(&second, &node, 132);
    assert!(store(&node).exact_rows_equal(&store(&second)).unwrap());
    eprintln!("bridge shorter fork won at 131 against 132");
    eprintln!(
        "bridge replayed and reorganized {} -> {}",
        deposit.height, moved.height
    );
    if let Some(output) = std::env::var_os("HEGEMON_LOCAL_BRIDGE_DIR") {
        // Export only public proof material. No database, spending path or wallet leaves this process.
        let record = json!({"genesis":hex::encode(genesis),"headers":original,"fork":alternate,
             "depositHeight":deposit.height,"replayedHeight":moved.height,
             "message":hex::encode(lock.message.encode()),"replayedMessage":hex::encode(moved_lock.message.encode()),"id":hex::encode(lock.id)});
        let path = PathBuf::from(output);
        let mut out = tempfile::NamedTempFile::new_in(&path).unwrap();
        serde_json::to_writer(&mut out, &record).unwrap();
        out.persist(path.join("mined.json")).unwrap();
    }
}
