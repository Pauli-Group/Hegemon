//! Explicitly opt-in regression for the provisional December 17 SMZL fixture.
//! Exercises native dispatch and block import in process. No transport, wallet,
//! remote service, signer or background miner is created. Both spends came from
//! disposable miner payouts. Neither spends a pinned treasury reward.

use super::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use sha2::{Digest, Sha256};

const GENESIS: &str = "0x2e409dc98fa26e44f4be3bd868f707ca478556d408f9bf2a46a75d7429c80ee0";
const PARENT: &str = "0x00004fcf19db4e62b12a554dfefcca5e9068255fa9c94cf186826ed463e33751";
const OLD_TIP: &str = "0x00001abdd32bcdc9a6c7f07d8ef1e4d28a970b531f2d79c2f48917e166ddea49";

fn fixture_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("set {name}")));
    assert!(dir.is_absolute() && dir.is_dir() && !dir.is_symlink());
    dir
}

fn read_fixture(path: &Path) -> Vec<u8> {
    let metadata = path.symlink_metadata().unwrap();
    assert!(metadata.is_file() && metadata.len() <= 8 * 1024 * 1024);
    fs::read(path).unwrap()
}

fn pinned(path: &Path, sha: &str) -> Vec<u8> {
    let bytes = read_fixture(path);
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        sha,
        "{}",
        path.display()
    );
    bytes
}

// Only open a disposable copy of the public H126 chain. Every file is
// explicitly named. The digest covers name || LE64(length) || bytes in order.
fn copy_public_chain(dst: &Path) {
    let src = fixture_dir("V012_PUBLIC_SLED");
    assert!(!src.join("blobs").is_symlink());
    fs::create_dir(dst).unwrap();
    fs::create_dir(dst.join("blobs")).unwrap();
    let mut sha = Sha256::new();
    for name in [
        "conf",
        "db",
        "blobs/3796325",
        "blobs/4236928",
        "blobs/5504829",
        "blobs/5746805",
        "blobs/6066326",
        "blobs/6167682",
        "blobs/6172783",
        "blobs/6200049",
    ] {
        let bytes = read_fixture(&src.join(name));
        sha.update(name.as_bytes());
        sha.update((bytes.len() as u64).to_le_bytes());
        sha.update(&bytes);
        fs::write(dst.join(name), bytes).unwrap();
    }
    assert_eq!(
        hex::encode(sha.finalize()),
        "633005b6c1d199160552f37d42a27e0ab95da77327fcfb199050d5720a5be6e2"
    );
}

fn paid_config(base: &Path) -> NativeConfig {
    let manifest = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../config/mainnet/0.12/smzl-PROVISIONAL.json"
    );
    pinned(
        Path::new(manifest),
        "f64fdb4bc9a00989bbb49683508cabcf87e91a08ada3b82577acf63ea8587ab5",
    );
    let cli = NativeCli::try_parse_from([
        "hegemon-node",
        "--network",
        "mainnet",
        "--network-manifest",
        manifest,
        "--base-path",
        base.to_str().unwrap(),
        "--listen-addr",
        "127.0.0.1:0",
        "--rpc-port",
        "0",
        "--rpc-methods",
        "unsafe",
    ])
    .unwrap();
    let cfg = NativeConfig::from_cli(cli).unwrap();
    assert!(
        !cfg.mine
            && cfg.seeds.is_empty()
            && cfg.miner_address.is_none()
            && cfg.solo_payout_schedule.is_none()
    );
    assert_eq!(cfg.pow_bits, 0x1e400000);
    cfg
}

fn import_prefix(source: &NativeNode, receiver: &NativeNode, end: u64) {
    assert_eq!(receiver.best_meta().height, 0);
    assert_eq!(hex32(&receiver.best_meta().hash), GENESIS);
    let blocks: Vec<_> = (1..=end)
        .map(|h| source.load_canonical_sync_block_at_height(h).unwrap())
        .collect();
    let progress = NativeSyncResponseImportProgress::new(blocks.len());
    let report = import_native_sync_response_blocks(receiver, blocks, end, progress, false);
    if let Some(failure) = report.failure {
        panic!(
            "native sync failed at {}: {}",
            failure.height, failure.error
        );
    }
    assert_eq!(report.progress.imported_blocks, end);
    assert_eq!(
        receiver.best_meta(),
        source.load_canonical_sync_block_at_height(end).unwrap()
    );
    for h in 1..=end {
        assert_eq!(
            receiver.load_canonical_sync_block_at_height(h).unwrap(),
            source.load_canonical_sync_block_at_height(h).unwrap()
        );
    }
}

fn v8_store(node: &NativeNode) -> poseidon2_v8_state::Poseidon2V8StateStore {
    let genesis = node.load_canonical_sync_block_at_height(0).unwrap();
    let source = node.native_proof_binding_for_replay().unwrap().unwrap();
    poseidon2_v8_state::Poseidon2V8StateStore::open_with_assets(
        &node.db,
        poseidon2_v8_state::Poseidon2V8Checkpoint::new(
            0,
            genesis.hash,
            source.stablecoin_genesis_root(),
        ),
        source.note_genesis_root(),
        node.poseidon2_v8_asset_genesis_bytes().unwrap().as_deref(),
    )
    .unwrap()
}

fn submit(node: &Arc<NativeNode>, carrier: &[u8]) -> Value {
    let params = json!([{
        "binding_circuit": 12, "binding_crypto": 7, "family_id": 1, "action_id": 15,
        "object_refs": [], "new_nullifiers": [], "public_args": STANDARD.encode(carrier),
        "authorization_proof": null, "authorization_signatures": [], "aux_data": null
    }]);
    dispatch_rpc_method(node, "hegemon_submitAction", params).unwrap()
}

fn check_tip(node: &Arc<NativeNode>, tip: &NativeBlockMeta, spends: &[Vec<u8>; 2]) {
    assert_eq!(node.best_meta(), *tip);
    node.verify_persisted_canonical_head(tip, "SMZL replay")
        .unwrap();
    assert_eq!(tip.height, 126);
    assert_eq!(hex32(&tip.parent_hash), PARENT);
    assert_eq!(tip.supply_digest, 62_400_003_000);
    assert_eq!(tip.tx_count, 3);
    assert!(spends.iter().all(|a| tip.action_bytes.contains(a)));
    assert_eq!(node.pending_extrinsics(), json!([]));
    assert_eq!(v8_store(node).proof_lifetime_count().unwrap().get(), 2);
    let chunk = dispatch_rpc_method(
        node,
        "chain_getBlockActionsChunk",
        json!([hex32(&tip.hash), 0]),
    )
    .unwrap();
    assert_eq!(chunk["chunk_count"], 1);
    assert_eq!(chunk["action_body_len"], 357_112);
    assert_eq!(
        chunk["chunk"],
        format!("0x{}", hex::encode(tip.action_bytes.encode()))
    );
    let reward =
        dispatch_rpc_method(node, "hegemon_blockReward", json!([hex32(&tip.hash)])).unwrap();
    assert_eq!(reward["canonical"], true);
    assert_eq!(reward["fees_atoms"], "3000");
    assert_eq!(reward["issued_subsidy_atoms"], "400000000");
    assert_eq!(reward["miner_amount_atoms"], "400003000");
    assert_eq!(reward["treasury_pending_after_atoms"], "600000000");
    for h in [60, 120] {
        let hash = node.load_canonical_sync_block_at_height(h).unwrap().hash;
        let payout =
            dispatch_rpc_method(node, "hegemon_blockReward", json!([hex32(&hash)])).unwrap();
        assert_eq!(payout["treasury_amount_atoms"], "6000000000");
    }
}

#[test]
#[ignore = "requires the pinned, public SMZL rehearsal chain and two already-proven test actions"]
fn v012_public_smzl_replay_mine_restart_and_fresh_sync() {
    let public = fixture_dir("V012_PUBLIC_ACTIONS");
    let spends = [
        pinned(
            &public.join("sender.action"),
            "23fc9faacfb6b62df079ceb18bb57783ca3c75a82f901145d33dd8fc94214ad9",
        ),
        pinned(
            &public.join("treasury.action"),
            "50b9f97d0dc7a3f4d8fc08d4cfaf726accff8d5e9e3e726f85214466208a0867",
        ),
    ];
    let payout = pinned(
        &public.join("sender.public"),
        "713e3328ee56ac455c5dc25705462ea02948ad0f7e924b48168ec11fecd926db",
    );
    let address = std::str::from_utf8(&payout).unwrap().trim();
    let input_dir = tempfile::tempdir().unwrap();
    let input_cfg = paid_config(input_dir.path());
    copy_public_chain(&input_cfg.db_path);
    let input = NativeNode::open(input_cfg).unwrap();
    let historical = input.best_meta();
    assert_eq!(hex32(&historical.hash), OLD_TIP);
    check_tip(&input, &historical, &spends);
    println!("Verified previous public SMZL history through H126 {OLD_TIP}");

    let author_dir = tempfile::tempdir().unwrap();
    let mut cfg = paid_config(author_dir.path());
    assert_ne!(address, cfg.network.funding_address().unwrap());
    cfg.miner_address = Some(address.to_owned());
    let author = NativeNode::open(cfg.clone()).unwrap();
    import_prefix(&input, &author, 125);
    drop(input);
    let parent = author.best_meta();
    assert_eq!(hex32(&parent.hash), PARENT);
    assert_eq!(parent.supply_digest, 62_000_000_000);
    assert_eq!(v8_store(&author).proof_lifetime_count().unwrap().get(), 0);

    let actions = spends.each_ref().map(|bytes| {
        assert_eq!(bytes.len(), 177_290);
        let action = decode_pending_action_v3_exact(bytes, "SMZL public replay").unwrap();
        assert_eq!(action.public_args.len(), 177_065);
        assert_eq!(&action.public_args[5784..5788], b"SMZL");
        action
    });
    let mut wrong = actions[0].public_args.clone();
    wrong[5784..5788].copy_from_slice(b"SWK5");
    let rejected = submit(&author, &wrong);
    assert_eq!(rejected["success"], false, "{rejected}");
    assert!(rejected["tx_hash"].is_null() && rejected["error"].is_string());
    assert_eq!(author.pending_extrinsics(), json!([]));
    println!("Wrong inner tag rejected at H125: {}", rejected["error"]);

    for (action, raw) in actions.iter().zip(&spends) {
        let id = hex48(action.tx_hash.as_bytes());
        let accepted = submit(&author, &action.public_args);
        assert_eq!(accepted["success"], true, "{accepted}");
        assert_eq!(accepted["tx_hash"], id);
        let pending = dispatch_rpc_method(
            &author,
            "hegemon_pendingActionChunk",
            json!([id, 0, 500_000]),
        )
        .unwrap();
        assert_eq!(pending["chunk"], format!("0x{}", hex::encode(raw)));
        println!(
            "H125 admitted {id} fee {} and matched all {} bytes",
            action.fee,
            raw.len()
        );
    }
    assert_eq!(author.best_meta(), parent);
    let work = author.prepare_work().unwrap();
    assert_eq!((work.height, work.tx_count), (126, 3));
    let mined = mine_native_rounds(work.clone(), 0, 2048);
    let tip = author
        .import_mined_block(&work, mined.seal.expect("bounded CPU mining exhausted"))
        .unwrap()
        .unwrap();
    assert_ne!(hex32(&tip.hash), OLD_TIP);
    check_tip(&author, &tip, &spends);
    println!(
        "New H126 {} bits {:#010x} CPU hashes {} body bytes {} body SHA256 {}",
        hex32(&tip.hash),
        tip.pow_bits,
        mined.hashes,
        tip.action_bytes.encode().len(),
        hex::encode(Sha256::digest(tip.action_bytes.encode()))
    );

    drop(author);
    let reopened = NativeNode::reopen_after_sled_release_for_test(cfg).unwrap();
    check_tip(&reopened, &tip, &spends);
    let relay_dir = tempfile::tempdir().unwrap();
    let relay = NativeNode::open(paid_config(relay_dir.path())).unwrap();
    import_prefix(&reopened, &relay, 126);
    check_tip(&relay, &tip, &spends);
    assert!(v8_store(&reopened)
        .exact_rows_equal(&v8_store(&relay))
        .unwrap());
    for (node, action) in [&reopened, &relay].into_iter().zip(&actions) {
        let duplicate = submit(node, &action.public_args);
        assert_eq!(duplicate["success"], false, "{duplicate}");
        assert!(
            duplicate["error"]
                .as_str()
                .unwrap()
                .contains("nullifier is already spent"),
            "{duplicate}"
        );
        assert_eq!(node.pending_extrinsics(), json!([]));
        assert_eq!(node.best_meta(), tip);
    }
    println!("Restart and fresh import matched all 126 blocks and V8 rows. Both duplicates rejected as spent.");
}

// Run "prepare" and "import" as separate invocations of the same libtest
// binary. Keep the prepared stores closed and copy them for each comparison.
fn fork_node(base: &Path, name: &str) -> Arc<NativeNode> {
    let mut cfg = paid_config(&base.join(name));
    let destination = pinned(
        &fixture_dir("V012_PUBLIC_ACTIONS").join("sender.public"),
        "713e3328ee56ac455c5dc25705462ea02948ad0f7e924b48168ec11fecd926db",
    );
    cfg.miner_address = Some(std::str::from_utf8(&destination).unwrap().trim().to_owned());
    NativeNode::open(cfg).unwrap()
}

fn extend_cpu(node: &NativeNode, end: u64, nonce_start: u64) {
    while node.best_meta().height < end {
        let work = node.prepare_work().unwrap();
        let mined = mine_native_rounds(work.clone(), nonce_start, 4096);
        let child = node
            .import_mined_block(&work, mined.seal.unwrap())
            .unwrap()
            .unwrap();
        eprintln!(
            "CPU H{} {} bits={:#010x} hashes={} work={} actions={}",
            child.height,
            hex32(&child.hash),
            child.pow_bits,
            mined.hashes,
            hex::encode(child.cumulative_work),
            child.tx_count
        );
    }
}

#[test]
#[ignore = "requires pinned public history and a new V012_FORK_DIR"]
fn v012_prepare_paid_forks() {
    let base = fixture_dir("V012_FORK_DIR");
    assert!(fs::read_dir(&base).unwrap().next().is_none());
    let tmp = tempfile::tempdir().unwrap();
    let history_cfg = paid_config(tmp.path());
    copy_public_chain(&history_cfg.db_path);
    let history = NativeNode::open(history_cfg).unwrap();
    assert_eq!(hex32(&history.best_meta().hash), OLD_TIP);
    let node = fork_node(&base, "paid");
    // Replay the exact proof-bearing block. This fork harness never submits
    // a transaction or relies on a mempool to reconstruct H126.
    import_prefix(&history, &node, 126);
    assert_eq!(node.best_meta(), history.best_meta());
    extend_cpu(&node, 131, 0);
    assert_eq!(
        node.load_canonical_sync_block_at_height(126)
            .unwrap()
            .tx_count,
        3
    );
    assert_eq!(v8_store(&node).proof_lifetime_count().unwrap().get(), 2);
    for depth in [129, 125] {
        let fork = fork_node(&base, &format!("fork-{depth}"));
        import_prefix(&node, &fork, depth);
        if depth == 125 {
            // Keep H126 at the recorded second on both branches so ASERT
            // compares like-for-like despite wall time since the paid run.
            let mut work = fork.prepare_work().unwrap();
            work.timestamp_ms = history.best_meta().timestamp_ms;
            let seal = mine_native_rounds(work.clone(), 8192, 4096).seal.unwrap();
            let child = fork.import_mined_block(&work, seal).unwrap().unwrap();
            assert_eq!((child.height, child.tx_count), (126, 1));
        }
        extend_cpu(&fork, 133, 8192);
        assert_ne!(
            fork.hash_by_height(depth + 1).unwrap(),
            node.hash_by_height(depth + 1).unwrap()
        );
        assert!(fork.best_meta().cumulative_work > node.best_meta().cumulative_work);
        fork.db.flush().unwrap();
    }
    node.db.flush().unwrap();
    fs::write(base.join("writer.pid"), std::process::id().to_string()).unwrap();
    eprintln!(
        "writer pid={} H131={} proofs=2",
        std::process::id(),
        hex32(&node.best_meta().hash)
    );
}

#[test]
#[ignore = "run in a second process on a fresh copy of the prepared fork stores"]
fn v012_second_process_heavier_fork() {
    let base = fixture_dir("V012_FORK_DIR");
    let depth: u64 = std::env::var("V012_ANCESTOR").unwrap().parse().unwrap();
    assert!(matches!(depth, 125 | 129));
    let writer = fs::read_to_string(base.join("writer.pid")).unwrap();
    assert_ne!(writer, std::process::id().to_string());
    let node = fork_node(&base, "paid");
    let old = node.best_meta();
    assert_eq!(old.height, 131);
    let steps = node
        .startup_v8_scratch_block_replay_invocations
        .load(Ordering::Relaxed);
    assert_eq!(steps, 131);
    assert_eq!(
        node.full_v8_block_replay_invocations
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(v8_store(&node).proof_lifetime_count().unwrap().get(), 2);
    let ancestor = node.load_canonical_sync_block_at_height(depth).unwrap();
    let durable = node
        .load_canonical_state_checkpoint(&ancestor)
        .unwrap()
        .is_some();
    let cached = node
        .in_process_canonical_checkpoints
        .lock()
        .entries
        .contains_key(&ancestor.hash);
    eprintln!("writer={writer} reader={} reopened H131={} work={} V8_steps={steps} proofs=2 H{depth}={} durable={durable} cached={cached}",
        std::process::id(),hex32(&old.hash),hex::encode(old.cumulative_work),hex32(&ancestor.hash));
    assert!(durable);
    let fork = fork_node(&base, &format!("fork-{depth}"));
    assert_eq!(fork.hash_by_height(depth).unwrap(), Some(ancestor.hash));
    let winner = fork.best_meta();
    assert!(winner.cumulative_work > old.cumulative_work);
    eprintln!(
        "competing H{}={} work={}",
        winner.height,
        hex32(&winner.hash),
        hex::encode(winner.cumulative_work)
    );
    // Read-only negative controls. Neither populates the checkpoint cache.
    if cached {
        let snapshot = node.state.read();
        let mut wrong = ancestor.clone();
        wrong.action_bytes[0][0] ^= 1;
        let mismatch = node
            .canonical_state_at_ancestor(&snapshot, &wrong)
            .err()
            .unwrap();
        assert!(mismatch.to_string().contains("identity/digest mismatch"));
        let mut absent = ancestor.clone();
        absent.hash[0] ^= 1;
        let missing = node
            .canonical_state_at_ancestor(&snapshot, &absent)
            .err()
            .unwrap();
        assert!(missing.to_string().contains("not verified in this process"));
        eprintln!("body mismatch and absent checkpoint rejected");
    }
    for h in depth + 1..=winner.height {
        let child = fork.load_canonical_sync_block_at_height(h).unwrap();
        let result = node.import_announced_block(&child);
        eprintln!(
            "announce H{h} {} result={result:?} best=H{}",
            hex32(&child.hash),
            node.best_meta().height
        );
        let won = result.unwrap();
        if h == depth + 1 {
            assert!(!won);
        }
        assert!(node.header_by_hash(&child.hash).unwrap().is_some());
    }
    assert_eq!(node.best_meta(), winner);
    assert_ne!(node.hash_by_height(131).unwrap(), Some(old.hash));
    for h in 1..=winner.height {
        assert_eq!(
            node.load_canonical_sync_block_at_height(h).unwrap(),
            fork.load_canonical_sync_block_at_height(h).unwrap()
        );
    }
    assert!(v8_store(&node).exact_rows_equal(&v8_store(&fork)).unwrap());
    let remaining = if depth == 129 { 2 } else { 0 };
    assert_eq!(
        v8_store(&node).proof_lifetime_count().unwrap().get(),
        remaining
    );
    eprintln!("heavier fork adopted, exact canonical bodies and V8 rows match, remaining proofs={remaining}, pending={}", node.state.read().pending_actions.len());
    node.db.flush().unwrap();
    drop(node);
    let verified = fork_node(&base, "paid");
    assert_eq!(verified.best_meta(), winner);
    assert!(v8_store(&verified)
        .exact_rows_equal(&v8_store(&fork))
        .unwrap());
    assert_eq!(
        v8_store(&verified).proof_lifetime_count().unwrap().get(),
        remaining
    );
    eprintln!("verified post-reorg restart at H{}", winner.height);
}

#[test]
#[ignore = "requires the public H126 store"]
fn v012_failed_startup_rejects_unverified_v8_row_despite_durable_checkpoints() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = paid_config(tmp.path());
    copy_public_chain(&cfg.db_path);
    // Leave the canonical chain, its durable checkpoints, and both valid
    // proofs untouched. Failure must come from the forward replay comparison.
    {
        let database = sled::open(&cfg.db_path).unwrap();
        let v8 = database
            .open_tree(poseidon2_v8_state::POSEIDON2_V8_STATE_TREE_NAME)
            .unwrap();
        assert!(v8
            .insert(b"unexpected-only-in-disposable-copy", &[1u8][..])
            .unwrap()
            .is_none());
        database.flush().unwrap();
    }
    let error = NativeNode::open(cfg)
        .err()
        .expect("startup must fail closed");
    eprintln!("failed startup after verified replay: {error:#}");
    assert!(format!("{error:#}")
        .contains("durable native V8 rows differ from exact source-verified canonical replay"));
}

#[tokio::test]
#[ignore = "requires the public H126 store"]
async fn v012_paid_replay_seeded_readiness_and_checkpoint_controls() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = paid_config(tmp.path());
    copy_public_chain(&cfg.db_path);
    cfg.seeds.push("127.0.0.1:1".into());
    // No network service is started. The protocol handler uses in-memory queues.
    let node = NativeNode::open(cfg).unwrap();
    let head = node.best_meta();
    assert_eq!(hex32(&head.hash), OLD_TIP);
    assert!(head.action_bytes.encode().len() > 262144);
    assert!(!node.mining_sync_gate_allows_work());
    let (_queues, handle) = ProtocolHandle::isolated_for_test(NATIVE_SYNC_PROTOCOL_ID);
    process_native_sync_tip_announcement_with_pending_work(
        &node,
        &handle,
        [41; 32],
        NativeSyncTipAnnouncement {
            best_height: 126,
            best_hash: head.hash,
        },
        &NativeBlockBodyTransport::default(),
        &NativeSyncImportQueue::default(),
    )
    .await
    .unwrap();
    assert_eq!(node.sync_status_fields(), (false, 126));
    assert!(node.mining_sync_gate_allows_work());
    let parent = node.load_canonical_sync_block_at_height(125).unwrap();
    assert!(node
        .load_canonical_state_checkpoint(&parent)
        .unwrap()
        .is_some());
    let snapshot = node.state.read();
    // A real disk record and matching canonical hash do not replace a
    // missing or corrupted process-local record.
    {
        let mut cache = node.in_process_canonical_checkpoints.lock();
        cache
            .entries
            .get_mut(&parent.hash)
            .unwrap()
            .checkpoint_digest[0] ^= 1;
    }
    let err = node
        .canonical_state_at_ancestor(&snapshot, &parent)
        .err()
        .unwrap();
    assert!(err.to_string().contains("identity/digest mismatch"));
    node.in_process_canonical_checkpoints
        .lock()
        .entries
        .remove(&parent.hash)
        .unwrap();
    let err = node
        .canonical_state_at_ancestor(&snapshot, &parent)
        .err()
        .unwrap();
    assert!(err.to_string().contains("not verified in this process"));
    eprintln!("verified equal compact H126, rejected corrupt and missing H125 with genuine disk checkpoint");
}

// Read-only replay of the existing actions. Never reconstruct or submit them.
#[test]
#[ignore = "requires the public H126 store and pinned action bytes"]
fn v012_read_paid_history_without_submission() {
    let public = fixture_dir("V012_PUBLIC_ACTIONS");
    let spends = [
        pinned(
            &public.join("sender.action"),
            "23fc9faacfb6b62df079ceb18bb57783ca3c75a82f901145d33dd8fc94214ad9",
        ),
        pinned(
            &public.join("treasury.action"),
            "50b9f97d0dc7a3f4d8fc08d4cfaf726accff8d5e9e3e726f85214466208a0867",
        ),
    ];
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = paid_config(tmp.path());
    cfg.rpc_methods = "unsafe".into();
    assert!(cfg.rpc_addr.ip().is_loopback());
    copy_public_chain(&cfg.db_path);
    let source = NativeNode::open(cfg).unwrap();
    let tip = source.best_meta();
    assert_eq!(hex32(&tip.hash), OLD_TIP);
    check_tip(&source, &tip, &spends);
    let fresh = tempfile::tempdir().unwrap();
    let receiver = NativeNode::open(paid_config(fresh.path())).unwrap();
    import_prefix(&source, &receiver, 126);
    check_tip(&receiver, &receiver.best_meta(), &spends);
    assert!(v8_store(&receiver)
        .exact_rows_equal(&v8_store(&source))
        .unwrap());
    for raw in &spends {
        let action = decode_pending_action_v3_exact(raw, "public history").unwrap();
        assert_eq!(action.action_id, 15);
        let hash = hex48(action.tx_hash.as_bytes());
        let read = dispatch_rpc_method(&source, "hegemon_pendingActionChunk", json!([hash, 0, 64]))
            .unwrap();
        assert!(read.is_null());
        let args = action.public_args;
        native_proof_binding::preflight_private_spend_args(&args).unwrap();
        let mut mixed = args.clone();
        mixed[24..72].copy_from_slice(&transaction_circuit::private_spend::relation_digest()[..48]);
        assert!(native_proof_binding::preflight_private_spend_args(&mixed).is_err());
        let mut foreign = args.clone();
        foreign[72..104].copy_from_slice(&consensus_light_client::SMZL_CHAIN_ID);
        assert!(native_proof_binding::preflight_private_spend_args(&foreign).is_err());
        eprintln!(
            "confirmed action {hash} sha256={} bytes={}",
            hex::encode(Sha256::digest(raw)),
            raw.len()
        );
    }
    eprintln!("verified H126 {OLD_TIP}, 2 proofs, exact V8 rows, H60/H120 payouts and mixed-profile rejection");
}
