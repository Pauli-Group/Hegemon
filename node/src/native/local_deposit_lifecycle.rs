//! The miner and the independently syncing peer use the real native node.
//! No network tasks are started. All databases and wallet keys are disposable.
use super::*;
#[path = "live_local_bridge.rs"]
mod live;
use crate::native::launch_v8_verifier::bridge_deposit::{lock_from_action, pending};
use protocol_kernel::bridge::bridge_deposit::{schedule, LocalRoute, Payment, TESTNET_ROUTE};
use wallet::{
    poseidon2_v8_sync::Poseidon2V8CanonicalBlock,
    private_spend_build::{
        bridge_deposit::prepare_deposit, OutputRequest, SpendInput, SpendReference,
    },
    private_spend_rpc::DevelopmentPrivateSpendAuthority,
    store::PrivateSpendAttemptStatus as Status,
    WalletError, WalletStore,
};

const FEE: u64 = 2_000;
const PAYMENT: Payment = Payment {
    recipient: [0x50; 20],
    atoms: 100_000_000,
};
const MATURE: u64 = protocol_versioning::COINBASE_MATURITY;

fn exercise_route() -> LocalRoute {
    schedule::dedicated(
        schedule::SOURCE,
        schedule::GENESIS,
        schedule::MANIFEST,
        MATURE + 1,
        transaction_circuit::proof::bridge_deposit::relation_id(),
    )
    .unwrap_or(TESTNET_ROUTE)
}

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

// Deliver the serialized action, including its original transaction ID. Only
// acknowledge a duplicate if the node actually has the exact action pending.
fn deliver_rpc(
    node: &Arc<NativeNode>,
    authority: &DevelopmentPrivateSpendAuthority,
    bytes: &[u8],
) -> Result<Option<[u8; 48]>, WalletError> {
    let request = wallet::private_spend_rpc::deposit_submit_request(
        authority,
        node.best_height() + 1,
        bytes,
    )?;
    let answer = dispatch_rpc_method(node, "hegemon_submitAction", json!([request])).unwrap();
    assert_eq!(answer["success"], true, "{answer}");
    let key = decode_pending_action_v3_exact(bytes, "deposit")
        .unwrap()
        .tx_hash;
    assert_eq!(answer["tx_hash"], hex48(key.as_bytes()));
    assert_eq!(
        node.state
            .read()
            .pending_actions
            .get(&key)
            .unwrap()
            .encode(),
        bytes
    );
    Ok(Some(*key.as_bytes()))
}

fn deliver(node: &NativeNode, bytes: &[u8]) -> Result<Option<[u8; 48]>, WalletError> {
    let action = decode_pending_action_v3_exact(bytes, "local bridge delivery")
        .map_err(|_| WalletError::InvalidState("deposit decoding failed"))?;
    let key = action.tx_hash;
    node.stage_relayed_pending_action(action)
        .map_err(|_| WalletError::InvalidState("deposit admission failed"))?;
    let state = node.state.read();
    if !state
        .pending_actions
        .get(&key)
        .is_some_and(|a| a.encode() == bytes)
    {
        return Err(WalletError::InvalidState("deposit absent after delivery"));
    }
    Ok(Some(*key.as_bytes()))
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

// A claimant gets one canonical view. Never export test expectations,
// wallet state, full actions, tags computed by the harness or an MMR path.
#[derive(serde::Serialize, Debug, PartialEq)]
struct PublicBlock {
    header: String,
    messages: Vec<String>,
}

fn public_block(block: &NativeBlockMeta) -> PublicBlock {
    let header = pow_header_from_meta(block);
    assert_eq!(header.pow_hash(), block.hash);
    let encoded = header.encode();
    assert_eq!(encoded.len(), 724);
    let actions = decode_block_actions(block).unwrap();
    let messages = bridge_messages_from_actions(&actions, block.height).unwrap();
    assert_eq!(messages.len(), block.message_count as usize);
    assert_eq!(bridge_message_root(&messages), block.message_root);
    PublicBlock {
        header: hex::encode(encoded),
        messages: messages.iter().map(|m| hex::encode(m.encode())).collect(),
    }
}

fn public_blocks(node: &NativeNode) -> Vec<PublicBlock> {
    let tip = node.best_meta();
    let mut parent = block_at(node, 0).hash;
    assert_eq!(parent, exercise_route().genesis);
    let mut blocks = Vec::new();
    for height in 1..=tip.height {
        let block = block_at(node, height);
        let header = pow_header_from_meta(&block);
        assert_eq!(header.height, height);
        assert_eq!(header.parent_hash, parent);
        blocks.push(public_block(&block));
        parent = block.hash;
    }
    assert_eq!(parent, tip.hash);
    assert_eq!(tip.hash, node.best_meta().hash);
    blocks
}

fn publish_claim_source(dir: &std::path::Path, name: &str, blocks: &[PublicBlock]) {
    let mut out = tempfile::NamedTempFile::new_in(dir).unwrap();
    serde_json::to_writer(
        &mut out,
        &json!({
            "schema":"hegemon.local-claim.v1",
            "genesis":hex::encode(exercise_route().genesis),
            "blocks": blocks
        }),
    )
    .unwrap();
    out.persist(dir.join(name)).unwrap();
}

#[test]
fn dedicated_release_checks_height_and_authority() {
    let dir = tempfile::tempdir().unwrap();
    let network = NativeNetworkIdentity::from_manifest(
        serde_json::from_str(include_str!(
            "../../testdata/bridge-deposit/bridge-4c-manifest.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let node = NativeNode::open(config(dir.path(), &network, None)).unwrap();
    assert_eq!(network.chain_id(), schedule::SOURCE);
    assert_eq!(block_at(&node, 0).hash, schedule::GENESIS);
    for height in [
        1,
        MATURE,
        MATURE + 1,
        471,
        472,
        473,
        471,
        300_000,
        schedule::END - 1,
        schedule::END,
    ] {
        let expected =
            schedule::RELEASE.is_some_and(|s| (s.height..schedule::END).contains(&height));
        assert_eq!(node.deposit_route_at(height).is_ok(), expected);
    }
    assert!(!public_submit_action_route_allowed(
        FAMILY_SHIELDED_POOL,
        launch_v8_verifier::bridge_deposit::ACTION
    ));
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
        serde_json::from_str(if exercise_route().evm_chain_id == schedule::SEPOLIA {
            assert_eq!(exercise_route().evm_chain_id, schedule::SEPOLIA);
            include_str!("../../testdata/bridge-deposit/bridge-4c-manifest.json")
        } else {
            include_str!("../../testdata/bridge-deposit/development-manifest.json")
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(network.chain_id(), exercise_route().source);
    let cfg = config(&dir.path().join("miner"), &network, Some(address));
    assert!(cfg.seeds.is_empty() && cfg.max_peers == 0 && cfg.rpc_addr.ip().is_loopback());
    let node = NativeNode::open(cfg.clone()).unwrap();
    let genesis = block_at(&node, 0).hash;
    assert_eq!(genesis, exercise_route().genesis);
    eprintln!(
        "isolated route {:?} activation {} EVM {}",
        genesis,
        MATURE + 1,
        exercise_route().evm_chain_id
    );
    assert!(node.deposit_route_at(MATURE).is_err());
    if exercise_route().evm_chain_id == schedule::SEPOLIA {
        let id = transaction_circuit::proof::bridge_deposit::relation_id();
        for (src, genesis, manifest, relation) in [
            ([0; 32], schedule::GENESIS, schedule::MANIFEST, id),
            (schedule::SOURCE, [0; 32], schedule::MANIFEST, id),
            (
                schedule::SOURCE,
                schedule::GENESIS,
                schedule::ANVIL_MANIFEST,
                id,
            ),
            (
                schedule::SOURCE,
                schedule::GENESIS,
                schedule::MANIFEST,
                [0; 48],
            ),
        ] {
            assert!(schedule::dedicated(src, genesis, manifest, MATURE + 1, relation).is_none());
        }
    }
    assert_eq!(node.deposit_route_at(MATURE + 1).unwrap(), exercise_route());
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
        exercise_route(),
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
    let reservation = prepared.reserve(&wallet, authority.context()).unwrap();
    let expected_id = prepared.deposit().id();
    assert!(prepared.reserve(&wallet, authority.context()).is_err());
    assert!(wallet
        .submit_local_deposit(&authority, reservation, |_| panic!("unproved action"))
        .is_err());
    eprintln!("bridge proving real reward spend");
    prepared.retain(&wallet, &authority, reservation).unwrap();
    drop(prepared);
    drop(wallet);
    let wallet = WalletStore::open(&wallet_path, "isolated fixture only").unwrap();
    assert_eq!(
        wallet.local_deposit_ids(&authority).unwrap(),
        vec![reservation]
    );
    assert_eq!(
        wallet.private_spend_attempts().unwrap()[0].status,
        Status::Candidate
    );
    assert!(wallet
        .private_spend_submission_bytes_local_candidate(
            authority.context(),
            reservation,
            &authority
        )
        .is_err());
    let mut sent = Vec::new();
    // Lose the response after the real mempool has accepted the action.
    let interrupted = wallet.submit_local_deposit(&authority, reservation, |bytes| {
        // The live store has a process lock. Check an encrypted snapshot
        // taken before admission to model the last write surviving a crash.
        let snapshot = dir.path().join("at-delivery.wallet");
        std::fs::copy(&wallet_path, &snapshot).unwrap();
        let reader = WalletStore::open(&snapshot, "isolated fixture only").unwrap();
        let attempt = reader.private_spend_attempts().unwrap().remove(0);
        assert_eq!(attempt.status, Status::SubmissionUncertain);
        assert!(attempt.reservation_active && attempt.tx_id.is_none());
        drop(reader);
        sent = bytes.to_vec();
        let action = decode_pending_action_v3_exact(bytes, "deposit").unwrap();
        for (height, admitted) in [(120, false), (121, true), (schedule::END, false)] {
            assert_eq!(
                node.validate_network_action_version_at_height(
                    height,
                    action.binding,
                    action.family_id,
                    action.action_id
                )
                .is_ok(),
                admitted
            );
            assert_eq!(
                wallet::private_spend_rpc::deposit_submit_request(&authority, height, bytes)
                    .is_ok(),
                admitted
            );
            assert_eq!(
                project_messages(Some(&node), std::slice::from_ref(&action), height).is_ok(),
                admitted
            );
        }
        let request = wallet::private_spend_rpc::deposit_submit_request(&authority, 121, bytes)?;
        let mut wrong = request.clone();
        wrong["binding_circuit"] = json!(0);
        let rejected = dispatch_rpc_method(&node, "hegemon_submitAction", json!([wrong])).unwrap();
        assert_eq!(rejected["success"], false);
        assert!(node.state.read().pending_actions.is_empty());
        // Exercise the shared block projection without enabling legacy admission.
        // A valid deposit *first* must not exempt later messages from the cap.
        let mut mixed = vec![action.clone()];
        for i in 1..=18u8 {
            let other = crate::native::tests::test_outbound_bridge_action(&[i]);
            assert!(node.validate_network_action_scope(&other).is_err());
            mixed.push(other);
        }
        let messages = project_messages(Some(&node), &mixed[..18], 121).unwrap();
        assert_eq!(messages.len(), 18);
        assert_eq!(&messages[0].payload[136..138], &[0, 0]);
        assert_eq!(messages[17].message_nonce, (121u128 << 64) | 17);
        assert_eq!(
            project_messages(Some(&node), &mixed, 121)
                .unwrap_err()
                .to_string(),
            "too many bridge messages in testnet block"
        );
        let redirect = pending(
            network.chain_id(),
            Payment {
                recipient: [0x51; 20],
                ..PAYMENT
            },
            &action.public_args[36..],
        )
        .unwrap();
        assert!(node.stage_relayed_pending_action(redirect).is_err());
        deliver_rpc(&node, &authority, bytes)?;
        Err(WalletError::InvalidState("test disconnect"))
    });
    assert!(matches!(
        interrupted,
        Err(WalletError::InvalidState("test disconnect"))
    ));
    drop(wallet);
    let wallet = WalletStore::open(&wallet_path, "isolated fixture only").unwrap();
    let reservation = wallet.local_deposit_ids(&authority).unwrap()[0];
    let attempt = wallet.private_spend_attempts().unwrap().remove(0);
    assert_eq!(attempt.status, Status::SubmissionUncertain);
    assert!(attempt.reservation_active && attempt.tx_id.is_none());
    assert!(wallet
        .cancel_private_spend_preparation(reservation)
        .is_err());
    let mut lost = 0;
    assert!(wallet
        .submit_local_deposit(&authority, reservation, |bytes| {
            assert_eq!(bytes, sent);
            lost += 1;
            Ok(None)
        })
        .is_err());
    assert_eq!(lost, 3);
    assert!(wallet
        .submit_local_deposit(&authority, reservation, |_| Ok(Some([0; 48])))
        .is_err());
    let uncertain = wallet.private_spend_attempts().unwrap().remove(0);
    assert_eq!(uncertain.status, Status::SubmissionUncertain);
    assert!(uncertain.reservation_active && uncertain.tx_id.is_none());
    let mut retries = 0;
    let ack = wallet
        .submit_local_deposit(&authority, reservation, |bytes| {
            assert_eq!(bytes, sent);
            retries += 1;
            if retries == 1 {
                return Ok(None);
            }
            deliver_rpc(&node, &authority, bytes)
        })
        .unwrap();
    assert_eq!(retries, 2);
    let action = decode_pending_action_v3_exact(&sent, "deposit").unwrap();
    assert_eq!(&ack, action.tx_hash.as_bytes());
    assert_eq!(node.state.read().pending_actions.len(), 1);
    assert_eq!(
        wallet.private_spend_attempts().unwrap()[0].status,
        Status::Submitted
    );
    eprintln!("bridge recovered an uncertain delivery with byte-identical retries");
    assert!(wallet
        .retire_expired_local_deposit(&authority, reservation, tip.clone(), true)
        .is_err());
    let deposit = mine_historical_block(&node);
    assert_eq!(deposit.message_count, 1);
    let actions = decode_block_actions(&deposit).unwrap();
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0].encode(), action.encode());
    let lock = lock_from_action(&actions[0], deposit.height, 0).unwrap();
    assert_eq!(lock.id, expected_id);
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
    let observed = wallet.private_spend_attempts().unwrap().remove(0);
    assert_eq!(observed.mined_in, Some((deposit.height, deposit.hash)));
    assert_eq!(observed.tx_id, Some(ack));
    assert!(wallet
        .submit_local_deposit(&authority, reservation, |_| panic!("already mined"))
        .is_err());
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
    assert!(second.deposit_route_at(MATURE).is_err());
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
    drop(wallet);
    let wallet = WalletStore::open(&wallet_path, "isolated fixture only").unwrap();
    assert!(wallet.private_spend_attempts().unwrap()[0]
        .mined_in
        .is_none());
    assert_eq!(
        wallet
            .submit_local_deposit(&authority, reservation, |bytes| {
                assert_eq!(bytes, sent);
                deliver_rpc(&second, &authority, bytes)
            })
            .unwrap(),
        ack
    );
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
        wallet.private_spend_attempts().unwrap()[0].mined_in,
        Some((moved.height, moved.hash))
    );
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
    let original = public_blocks(&node);
    let alternate = public_blocks(&second);
    // A separate wallet-view exercise on the empty fork takes the exposed
    // attempt beyond its 12-block window. Expiry alone cannot release an exposed input.
    wallet
        .rollback_poseidon2_v8_to(tip.height, tip.block_hash)
        .unwrap();
    while fork.best_height()
        <= MATURE + protocol_versioning::launch_reference_policy::LAUNCH_REFERENCE_WINDOW
    {
        mine_after_interval(&fork, 30_000);
    }
    for h in deposit.height..=fork.best_height() {
        scan(&wallet, &authority, &block_at(&fork, h));
    }
    assert!(wallet
        .submit_local_deposit(&authority, reservation, |_| panic!("expired reference"))
        .is_err());
    assert!(wallet.private_spend_attempts().unwrap()[0].reservation_active);
    let expired = wallet.poseidon2_v8_tip().unwrap();
    assert!(wallet
        .retire_expired_local_deposit(&authority, reservation, tip.clone(), true)
        .is_err());
    assert!(wallet
        .retire_expired_local_deposit(&authority, reservation, expired.clone(), false)
        .is_err());
    assert!(wallet
        .abandon_expired_private_spend_candidates(
            authority.context(),
            &[reservation],
            expired.clone()
        )
        .is_err());
    wallet
        .retire_expired_local_deposit(&authority, reservation, expired, true)
        .unwrap();
    drop(wallet);
    let wallet = WalletStore::open(&wallet_path, "isolated fixture only").unwrap();
    assert!(!wallet.private_spend_attempts().unwrap()[0].reservation_active);
    wallet
        .rollback_poseidon2_v8_to(tip.height, tip.block_hash)
        .unwrap();
    assert!(wallet.private_spend_attempts().unwrap()[0].reservation_active);
    assert!(wallet
        .submit_local_deposit(&authority, reservation, |_| panic!("retired deposit"))
        .is_err());
    scan(&wallet, &authority, &deposit);
    wallet
        .rollback_poseidon2_v8_to(tip.height, tip.block_hash)
        .unwrap();
    for h in deposit.height..=fork.best_height() {
        scan(&wallet, &authority, &block_at(&fork, h));
    }
    assert!(wallet.private_spend_attempts().unwrap()[0].reservation_active);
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
    assert_eq!(public_blocks(&node), alternate);
    eprintln!("bridge shorter fork won at 131 against 132");
    eprintln!(
        "bridge replayed and reorganized {} -> {}",
        deposit.height, moved.height
    );
    if let Some(output) = std::env::var_os("HEGEMON_LOCAL_BRIDGE_DIR") {
        // Export only public proof material. No database, spending path or wallet leaves this process.
        let path = PathBuf::from(output);
        publish_claim_source(&path, "original.json", &original);
        publish_claim_source(&path, "replacement.json", &alternate);
        let record = json!({"genesis":hex::encode(genesis),
             "headers":original.iter().map(|b| &b.header).collect::<Vec<_>>(),
             "fork":alternate.iter().map(|b| &b.header).collect::<Vec<_>>(),
             "depositHeight":deposit.height,"replayedHeight":moved.height,
             "message":hex::encode(lock.message.encode()),"replayedMessage":hex::encode(moved_lock.message.encode()),"id":hex::encode(lock.id)});
        let mut out = tempfile::NamedTempFile::new_in(&path).unwrap();
        serde_json::to_writer(&mut out, &record).unwrap();
        out.persist(path.join("mined.json")).unwrap();
    }
}
