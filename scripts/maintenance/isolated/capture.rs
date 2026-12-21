// Append to node/src/native/solo_payout_rotation_lifecycle.rs only in a test copy.
// Public records describe an isolated Development chain. All spending uses
// disposable miner funds. Only the public funding address is shared with SMZL.
fn fixture_network() -> NativeNetworkIdentity {
    let published: Value =
        serde_json::from_str(include_str!("../../../config/mainnet/0.12/smzl.json")).unwrap();
    let funding = published["funding_address"].as_str().unwrap();
    let mut manifest =
        network_profile::private_spend_only_development_candidate_manifest(funding).unwrap();
    manifest.pow_bits = TEST_POW_BITS;
    let net = NativeNetworkIdentity::from_manifest(manifest).unwrap();
    assert_eq!(net.profile(), NativeNetworkProfile::Development);
    assert_eq!(
        net.manifest().unwrap().funding_address.as_deref(),
        Some(funding)
    );
    net
}

fn import_range(from: &NativeNode, to: &NativeNode, first: u64, last: u64) {
    let blocks: Vec<_> = (first..=last)
        .map(|h| from.load_canonical_sync_block_at_height(h).unwrap())
        .collect();
    let progress = NativeSyncResponseImportProgress::new(blocks.len());
    let result = import_native_sync_response_blocks(to, blocks, last, progress, false);
    if let Some(error) = result.failure {
        panic!("sync failed at {}: {}", error.height, error.error);
    }
    assert_eq!(result.progress.imported_blocks, last - first + 1);
    assert_eq!(
        to.best_meta(),
        from.load_canonical_sync_block_at_height(last).unwrap()
    );
}

fn assert_paid_parity(left: &NativeNode, right: &NativeNode, proofs: u64) {
    let tip = left.best_meta();
    assert_eq!(tip, right.best_meta());
    for node in [left, right] {
        node.verify_persisted_canonical_head(&tip, "supplemental paid Development replay")
            .unwrap();
        assert_eq!(store(node).proof_lifetime_count().unwrap().get(), proofs);
    }
    assert!(store(left).exact_rows_equal(&store(right)).unwrap());
    for h in 0..=tip.height {
        assert_eq!(
            left.load_canonical_sync_block_at_height(h).unwrap(),
            right.load_canonical_sync_block_at_height(h).unwrap()
        );
    }
}

// Exercise the wallet journal, local RPC, durable pending bytes and actual PoW.
fn admit_and_mine(
    node: &Arc<NativeNode>,
    wallet: &WalletStore,
    authority: &DevelopmentPrivateSpendAuthority,
    id: [u8; 32],
    action: &[u8],
) -> NativeBlockMeta {
    let submitted = wallet
        .private_spend_submission_bytes_local_candidate(authority.context(), id, authority)
        .unwrap();
    assert!(submitted == action, "wallet changed the retained action");
    let (txid, carrier) = project_private_spend_candidate_action(&submitted).unwrap();
    let height = node.best_height() + 1;
    let request = prepare_submit_request_local_candidate(authority, height, &carrier).unwrap();
    let response = dispatch_rpc_method(node, "hegemon_submitAction", json!([request])).unwrap();
    assert_eq!(response["success"], true, "native admission: {response}");
    assert_eq!(response["tx_hash"], hex48(&txid));
    wallet.mark_private_spend_submitted(id, txid).unwrap();
    let pending = dispatch_rpc_method(
        node,
        "hegemon_developmentPendingActionChunk",
        json!([hex48(&txid), 0, submitted.len()]),
    )
    .unwrap();
    assert_eq!(pending["total_len"], submitted.len());
    assert_eq!(pending["tx_hash"], hex48(&txid));
    assert_eq!(pending["offset"], 0);
    assert_eq!(pending["chunk_len"], submitted.len());
    assert!(
        pending["chunk"] == format!("0x{}", hex::encode(&submitted)),
        "pending action drift"
    );
    let included = mine_historical_block(node);
    assert_eq!(included.height, height);
    assert_eq!(
        checked_transfer_fee_total(&decode_block_actions(&included).unwrap()),
        Some(1_000)
    );
    assert_eq!(
        node.load_canonical_sync_block_at_height(height).unwrap(),
        included
    );
    assert_eq!(
        included
            .action_bytes
            .iter()
            .filter(|a| **a == submitted)
            .count(),
        1
    );
    assert_eq!(node.pending_extrinsics(), json!([]));
    included
}

// Independent, disposable, in-process Development test. No external RPC, peers or service.
struct Paid {
    node: Arc<NativeNode>,
    branch: Arc<NativeNode>,
    wallets: Vec<WalletStore>,
    auth: DevelopmentPrivateSpendAuthority,
    last_id: [u8; 32],
    count: u64,
}
fn paid_event(value: Value) {
    eprintln!("PAID_EVENT {value}");
}
fn paid_hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}
impl Paid {
    fn reference(&self) -> SpendReference {
        let tip = self.wallets[0].poseidon2_v8_tip().unwrap();
        assert_eq!(tip.block_hash, self.node.best_meta().hash);
        for wallet in &self.wallets {
            let other = wallet.poseidon2_v8_tip().unwrap();
            assert_eq!(
                (other.block_hash, other.anchor),
                (tip.block_hash, tip.anchor)
            );
        }
        SpendReference {
            chain_id: self.auth.context().chain_id(),
            parent_hash: tip.block_hash,
            parent_height: tip.height,
            merkle_root: tip.anchor,
        }
    }
    fn scan(&self, block: &NativeBlockMeta) {
        for wallet in &self.wallets {
            scan_block(wallet, &self.auth, block.clone());
        }
    }
    fn mine_to(&self, height: u64) {
        let first = self.node.best_height() + 1;
        for _ in first..=height {
            self.scan(&mine_historical_block(&self.node));
        }
        if first <= height {
            import_range(&self.node, &self.branch, first, height);
        }
        assert_eq!(self.node.best_meta(), self.branch.best_meta());
    }
    fn pay(
        &mut self,
        name: &str,
        index: usize,
        prepared: private_spend_build::PreparedPrivateSpend,
        refund: bool,
    ) -> NativeBlockMeta {
        use protocol_shielded_pool::private_spend_transport as wire;
        let r = self.reference();
        let h = r.parent_height;
        assert_eq!(self.node.best_meta(), self.branch.best_meta());
        let wallet = &self.wallets[index];
        let context = self.auth.context();
        let id = wallet.reserve_private_spend(context, &prepared).unwrap();
        self.last_id = id;
        if refund {
            wallet
                .retain_private_htlc_refund_handoff(context, id, &prepared)
                .unwrap();
        }
        let raw = prepared.prove_local_candidate().unwrap();
        let expected = wire::ExpectedContext::new(
            r.chain_id,
            transaction_circuit::private_spend::relation_digest()[..48]
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let decoded = wire::decode_exact(expected, &raw).unwrap();
        assert_eq!(decoded.public.reference_parent_height, h);
        let action = encode_private_spend_candidate_action(context, &raw).unwrap();
        wallet
            .retain_private_spend_action_local_candidate(context, id, &action, &self.auth)
            .unwrap();
        let (txid, carrier) = project_private_spend_candidate_action(&action).unwrap();
        assert!(raw == carrier);
        let receipt = || {
            wallet
                .private_spend_attempts()
                .unwrap()
                .into_iter()
                .find(|a| a.id == id)
                .unwrap()
        };
        assert!(receipt().reservation_active && !receipt().inputs_consumed);
        // Standard negative admission control. The same statement and ciphertexts
        // carry an incorrect proof. Require rejection at verification and no changes.
        assert_eq!(decoded.proof.len(), 171_281);
        let mut negative = raw.clone();
        let midpoint = negative.len() - decoded.proof.len() / 2;
        negative[midpoint] ^= 1;
        let control = wire::decode_exact(expected, &negative).unwrap();
        assert_eq!(control.preamble, decoded.preamble);
        assert!(control.ciphertexts == decoded.ciphertexts);
        let bad = prepare_submit_request_local_candidate(&self.auth, h + 1, &negative).unwrap();
        let before = self.node.best_meta();
        let rejected =
            dispatch_rpc_method(&self.node, "hegemon_submitAction", json!([bad])).unwrap();
        assert_eq!(rejected["success"], false);
        assert!(rejected["tx_hash"].is_null());
        let message = rejected["error"].as_str().unwrap();
        assert!(message.starts_with("native V8 pending proof/state preflight rejected: V8 stablecoin proof rejected: constraint system violated: smallwood "),"{message}");
        assert_eq!(self.node.best_meta(), before);
        assert_eq!(self.node.pending_extrinsics(), json!([]));
        assert!(store(&self.node)
            .exact_rows_equal(&store(&self.branch))
            .unwrap());
        assert_eq!(
            store(&self.node).proof_lifetime_count().unwrap().get(),
            self.count
        );
        let old = admit_and_mine(&self.node, wallet, &self.auth, id, &action);

        capture(
            &format!("detached-{}", h + 1),
            &bincode::serialize(&old).unwrap(),
        );
        capture(&format!("action-{}", h + 3), &action);
        capture(&format!("carrier-{}", h + 3), &raw);
        capture(&format!("control-{}", h + 3), &negative);
        capture(&format!("proof-{}", h + 3), decoded.proof);
        self.scan(&old);
        assert_eq!(receipt().mined_in, Some((h + 1, old.hash)));
        assert_eq!(receipt().tx_id, Some(txid));
        assert!(receipt().inputs_consumed);
        assert_eq!(
            store(&self.node).proof_lifetime_count().unwrap().get(),
            self.count + 1
        );
        let alt = mine_historical_block(&self.branch);
        let longer = mine_historical_block(&self.branch);
        assert_eq!(alt.parent_hash, old.parent_hash);
        assert_ne!(alt.hash, old.hash);
        assert!(longer.cumulative_work > old.cumulative_work);
        assert!(!alt.action_bytes.contains(&action) && !longer.action_bytes.contains(&action));
        import_range(&self.branch, &self.node, h + 1, h + 2);
        assert_eq!(
            store(&self.node).proof_lifetime_count().unwrap().get(),
            self.count
        );
        for w in &self.wallets {
            w.rollback_poseidon2_v8_to(h, r.parent_hash).unwrap();
        }
        self.scan(&alt);
        self.scan(&longer);
        assert!(
            receipt().mined_in.is_none()
                && !receipt().inputs_consumed
                && receipt().reservation_active
        );
        let winner = admit_and_mine(&self.branch, wallet, &self.auth, id, &action);
        import_range(&self.branch, &self.node, h + 3, h + 3);
        self.scan(&winner);
        assert_eq!(receipt().mined_in, Some((h + 3, winner.hash)));
        assert!(
            receipt().inputs_consumed
                && receipt().reservation_active
                && receipt().tx_id == Some(txid)
        );
        self.count += 1;
        assert_eq!(
            store(&self.node).proof_lifetime_count().unwrap().get(),
            self.count
        );
        assert_eq!(self.node.best_meta(), self.branch.best_meta());
        assert_eq!(self.node.pending_extrinsics(), json!([]));
        assert_eq!(decoded.public.fee, 1000);
        paid_event(
            json!({"event":"paid","name":name,"fee":1000,"reference":h,"detached":hex::encode(old.hash),
            "inclusion":winner.height,"block":hex::encode(winner.hash),"action":paid_hash(&action),
            "carrier":paid_hash(&raw),"proof":paid_hash(decoded.proof),"proof_bytes":decoded.proof.len(),
            "inputs_consumed":true,"unchanged":true,"rollback":true}),
        );
        winner
    }
    fn fund(&mut self, name: &str, index: usize) {
        let r = self.reference();
        let w = &self.wallets[0];
        let note = w
            .poseidon2_v8_owned_notes()
            .unwrap()
            .into_iter()
            .find(|n| !n.spent && n.created_height > 1)
            .unwrap();
        let first =
            SpendInput::from_owned_note(&note, &w.derived_keys().unwrap().unwrap(), r.chain_id)
                .unwrap();
        let outputs = [
            OutputRequest {
                recipient: self.wallets[index].next_private_spend_address().unwrap(),
                value: 10_000_000,
            },
            OutputRequest {
                recipient: w.next_private_spend_address().unwrap(),
                value: note.opening.value - 10_001_000,
            },
        ];
        let prepared = private_spend_build::prepare(
            r,
            1000,
            [first, SpendInput::dummy().unwrap()],
            outputs,
            SpendOperation::Ordinary,
        )
        .unwrap();
        let block = self.pay(name, 0, prepared, false);
        assert_eq!(
            self.wallets[index]
                .private_spend_notes()
                .unwrap()
                .iter()
                .filter(|n| !n.spent
                    && n.created_block_hash == block.hash
                    && n.opening().unwrap().note.value == 10_000_000)
                .count(),
            1
        );
    }
}

#[test]
#[ignore = "in-process disposable development chain, nine paid actions, fork and replay"]
fn paid_maintenance() {
    const PW: &str = "unit-test-only-fabricated-actors";
    let dir = std::fs::symlink_metadata("records").unwrap();
    assert!(dir.is_dir());
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        assert_eq!(
            dir.file_attributes() & 0x400,
            0,
            "records must not be a reparse point"
        );
    }
    assert!(std::fs::read_dir("records").unwrap().next().is_none());
    let base = tempfile::tempdir().unwrap();
    let path = |i: usize| base.path().join(format!("wallet-{i}"));
    let backup = base.path().join("backup");
    let original = WalletStore::create_full_if_missing(&backup, PW).unwrap();
    let public = original
        .derived_keys()
        .unwrap()
        .unwrap()
        .poseidon2_v8_address(0)
        .unwrap()
        .shielded_address()
        .encode()
        .unwrap();
    drop(original);
    let restored = WalletStore::recover_keys_to_fresh_wallet(&backup, PW, &path(0), PW).unwrap();
    assert!(
        restored
            .derived_keys()
            .unwrap()
            .unwrap()
            .poseidon2_v8_address(0)
            .unwrap()
            .shielded_address()
            .encode()
            .unwrap()
            == public
    );
    let wallets = vec![
        restored,
        WalletStore::create_full_if_missing(&path(1), PW).unwrap(),
        WalletStore::create_full_if_missing(&path(2), PW).unwrap(),
    ];
    let (policy_miner, desc) = policy_setup(&wallets);
    let net = fixture_network();
    let chain = net.chain_id();
    assert_eq!(
        hex::encode(chain),
        "fc26178fcc5017912d2d13fa7763fe79d3adfef410f2d116bd835f9dac48e561"
    );
    assert_eq!(net.profile(), NativeNetworkProfile::Development);
    treasury::with_treasury_reward_policy_for_test(
        chain,
        TreasuryRewardPolicy::from_genesis(),
        || {
            let a = tempfile::tempdir().unwrap();
            let b = tempfile::tempdir().unwrap();
            let c = tempfile::tempdir().unwrap();
            let main_cfg = super::config(a.path(), &net, None);
            let first =
                NativeNode::open(super::config(a.path(), &net, Some(policy_miner))).unwrap();
            let genesis = first.best_meta().hash;
            assert_eq!(
                hex::encode(genesis),
                "e0c21d37eb1bb1a080c7a81bbf23003142339b4cf90d6b9f40647e97c80045d4"
            );
            let auth = DevelopmentPrivateSpendAuthority::from_verified_node(
                &serde_json::to_vec(net.manifest().unwrap()).unwrap(),
                genesis,
                genesis,
                &dispatch_rpc_method(&first, "hegemon_nodeConfig", json!([])).unwrap(),
                &dispatch_rpc_method(&first, "hegemon_privateSpendParameters", json!([])).unwrap(),
                0,
            )
            .unwrap();
            for w in &wallets {
                w.initialize_private_spend_development_context(&auth)
                    .unwrap();
            }
            policy_bind(&wallets, chain, desc);
            let _ = wallets[0].next_private_spend_address().unwrap();
            let ordinary = wallets[0]
                .next_private_spend_address()
                .unwrap()
                .encode()
                .unwrap();
            let one = mine_historical_block(&first);
            assert_eq!(notes(&one)[0].opening.value, 400_000_000);
            paid_event(
                json!({"event":"begin","chain":hex::encode(chain),"genesis":hex::encode(genesis),"network":"Development",
            "first":hex::encode(one.hash),"bits":TEST_POW_BITS,"restored":true}),
            );
            drop(first);
            let mining = NativeNode::reopen_after_sled_release_for_test(super::config(
                a.path(),
                &net,
                Some(ordinary.clone()),
            ))
            .unwrap();
            for _ in 2..=8 {
                mine_historical_block(&mining);
            }
            drop(mining);
            let main = NativeNode::reopen_after_sled_release_for_test(main_cfg.clone()).unwrap();
            for _ in 9..=59 {
                mine_historical_block(&main);
            }
            let branch = NativeNode::open(super::config(b.path(), &net, None)).unwrap();
            import_range(&main, &branch, 1, 59);
            drop(main);
            let losing = NativeNode::reopen_after_sled_release_for_test(super::config(
                a.path(),
                &net,
                Some(ordinary),
            ))
            .unwrap();
            let orphan = mine_historical_block(&losing);

            capture("detached-60", &bincode::serialize(&orphan).unwrap());
            assert_eq!(notes(&orphan).len(), 2);
            drop(losing);
            let node = NativeNode::reopen_after_sled_release_for_test(main_cfg.clone()).unwrap();
            let winning = mine_historical_block(&branch);
            let more = mine_historical_block(&branch);
            assert!(more.cumulative_work > orphan.cumulative_work);
            assert_eq!(notes(&winning).len(), 1);
            assert_eq!(notes(&winning)[0].opening.value, 6_000_000_000);
            assert_ne!(notes(&orphan)[1].commitment, notes(&winning)[0].commitment);
            import_range(&branch, &node, 60, 61);
            let mut run = Paid {
                node,
                branch,
                wallets,
                auth,
                last_id: [0; 32],
                count: 0,
            };
            let mut matured = Vec::new();
            for h in 1..=61 {
                let meta = run
                    .node
                    .load_canonical_block_at_height_unverified(h)
                    .unwrap();
                if h <= 8 {
                    matured.push(notes(&meta)[0].commitment);
                }
                run.scan(&meta);
            }
            run.mine_to(178);
            assert_eq!(
                store(&run.node).note_tip().unwrap().root().limbs(),
                root_from_notes(&matured)
            );
            assert_eq!(
                reward_rpc(&run.node, &winning)["height_eligible_for_next_block"],
                false
            );
            run.mine_to(179);
            matured.push(notes(&winning)[0].commitment);
            assert_eq!(
                store(&run.node).note_tip().unwrap().root().limbs(),
                root_from_notes(&matured)
            );
            assert_eq!(
                reward_rpc(&run.node, &winning)["height_eligible_for_next_block"],
                true
            );
            run.mine_to(180);
            for h in [60, 120, 180] {
                let block = run
                    .node
                    .load_canonical_block_at_height_unverified(h)
                    .unwrap();
                assert_eq!(notes(&block)[0].opening.value, 6_000_000_000);
            }
            run.fund("fee_fund_1", 1);
            run.fund("fee_fund_2", 2);
            policy_actions(&mut run);
            htlc_actions(&mut run);
            assert_eq!(run.count, 9);
            assert_paid_parity(&run.node, &run.branch, 9);
            let tip = run.node.best_meta();
            let balances: Vec<_> = run
                .wallets
                .iter()
                .map(|w| w.private_spend_balance().unwrap())
                .collect();
            drop(run);
            let reopened = NativeNode::reopen_after_sled_release_for_test(main_cfg).unwrap();
            assert_eq!(reopened.best_meta(), tip);
            for (i, balance) in balances.into_iter().enumerate() {
                let restored = WalletStore::open(&path(i), PW).unwrap();
                assert_eq!(restored.poseidon2_v8_tip().unwrap().block_hash, tip.hash);
                assert_eq!(restored.private_spend_balance().unwrap(), balance);
            }
            let fresh = NativeNode::open(super::config(c.path(), &net, None)).unwrap();
            import_range(&reopened, &fresh, 1, tip.height);
            assert_paid_parity(&reopened, &fresh, 9);

            assert_eq!(tip.height, 220);
            for height in 0..=tip.height {
                let block = reopened
                    .load_canonical_sync_block_at_height(height)
                    .unwrap();
                capture(
                    &format!("canonical-{height}"),
                    &bincode::serialize(&block).unwrap(),
                );
            }
            assert_eq!(std::fs::read_dir("records").unwrap().take(268).count(), 267);
            paid_event(
                json!({"event":"complete","height":tip.height,"tip":hex::encode(tip.hash),"actions":9,
            "fees":9000,"maturity":true,"batch_fork":true,"restart":true,"fresh_sync":true}),
            );
        },
    );
    base.close().unwrap();
}

// Disposable threshold policy for the H1 miner reward.
type FixtureDescriptor = wallet::poseidon2_v8_multisig::V8TreasuryDescriptor;
type FixtureNote = wallet::private_spend::StoredPrivateSpendNote;

fn policy_setup(wallets: &[WalletStore]) -> (String, FixtureDescriptor) {
    use wallet::poseidon2_v8_multisig::v8_treasury_signer_tag;
    assert!(wallets.len() >= 3);
    let tags = std::array::from_fn(|i| {
        v8_treasury_signer_tag(&wallets[i].derived_keys().unwrap().unwrap()).unwrap()
    });
    let desc = FixtureDescriptor::create(
        &wallets[0].derived_keys().unwrap().unwrap(),
        [0xa1; 32],
        tags,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    (desc.receive_address.encode().unwrap(), desc)
}

fn policy_bind(wallets: &[WalletStore], chain_id: [u8; 32], desc: FixtureDescriptor) {
    assert_eq!(desc.chain_id, [0xa1; 32]);
    assert_ne!(chain_id, desc.chain_id);
    let mut expected = desc.clone();
    expected.chain_id = chain_id;
    let mut seen = [false; 3];
    for wallet in &wallets[..3] {
        assert_eq!(wallet.poseidon2_v8_tip().unwrap().height, 0);
        assert!(wallet.v8_treasury_descriptors().unwrap().is_empty());
        wallet.import_v8_treasury_descriptor(desc.clone()).unwrap();
        let bound = wallet
            .bind_v8_treasury_network_before_activity(desc.account_id, chain_id)
            .unwrap();
        assert!(bound == expected);
        let slot = bound
            .signer_slot(&wallet.derived_keys().unwrap().unwrap())
            .unwrap();
        assert!(!seen[slot]);
        seen[slot] = true;
    }
    assert!(seen.into_iter().all(|b| b));
}

fn policy_input(wallet: &WalletStore, note: &FixtureNote) -> SpendInput {
    let witness = wallet
        .poseidon2_v8_canonical_note_witness_at(note.commitment, note.position)
        .unwrap()
        .expect("threshold input must have current canonical membership");
    assert_eq!(witness.anchor, wallet.poseidon2_v8_tip().unwrap().anchor);
    SpendInput::stored(note, &wallet.derived_keys().unwrap().unwrap(), witness.path).unwrap()
}

fn policy_received(
    wallet: &WalletStore,
    block: &NativeBlockMeta,
    commitment: [u64; 7],
    amount: u64,
) -> FixtureNote {
    let notes = wallet.private_spend_notes().unwrap();
    let mut hits = notes.into_iter().filter(|n| {
        !n.spent
            && n.commitment == commitment
            && n.created_height == block.height
            && n.created_block_hash == block.hash
    });
    let found = hits
        .next()
        .expect("expected threshold output missing after winning inclusion");
    assert!(hits.next().is_none());
    let payload = found.opening().unwrap();
    assert_eq!(payload.note.value, amount);
    assert_eq!(payload.note.asset_id, 0);
    if amount > 0 {
        assert!(matches!(
            &payload.state,
            crypto::private_note_payload::NoteState::Ordinary { .. }
        ));
    }
    assert!(wallet
        .poseidon2_v8_canonical_note_witness_at(commitment, found.position)
        .unwrap()
        .is_some());
    found
}

fn policy_consumed(wallet: &WalletStore, note: &FixtureNote) {
    assert!(wallet.private_spend_notes().unwrap().iter().any(|n| n.spent
        && n.position == note.position
        && n.commitment == note.commitment
        && n.nullifier == note.nullifier
        && n.created_block_hash == note.created_block_hash));
}

fn policy_actions(r: &mut Paid) {
    use crypto::private_note_payload::NoteState;
    use wallet::private_spend_build::{treasury_value_input, TreasuryFinalTemplate};
    const FEE: u64 = 1_000;
    const FUNDED: u64 = 10_000_000;
    const PAYOUT: u64 = 200_000_000;
    const HANDOFF: &str = "disposable-development-approval-test";

    assert_eq!(
        r.node.config.network.profile(),
        NativeNetworkProfile::Development
    );
    let context = r.auth.context();
    let reference = r.reference();
    let mut descriptors = r.wallets[0].v8_treasury_descriptors().unwrap();
    assert_eq!(descriptors.len(), 1);
    let desc = descriptors.pop().unwrap();
    assert_eq!(desc.chain_id, context.chain_id());
    assert_eq!(desc.chain_id, reference.chain_id);
    let h1 = r.node.load_canonical_block_at_height_unverified(1).unwrap();
    let issued = super::notes(&h1);
    assert_eq!(issued.len(), 1);
    let source = issued[0].commitment;
    let amount = issued[0].opening.value;
    assert_eq!(amount, 400_000_000);
    let view = |wallet: &WalletStore| {
        wallet
            .v8_treasury_note_view(desc.account_id, source, 0)
            .unwrap()
    };
    for wallet in &r.wallets[..3] {
        assert_eq!(
            wallet
                .poseidon2_v8_canonical_commitment_positions(source)
                .unwrap(),
            vec![0]
        );
        let note = view(wallet);
        assert!(!note.spent && !note.reserved);
    }
    let (value, opening) = treasury_value_input(reference, &desc, &view(&r.wallets[0])).unwrap();
    let output = |wallet: &WalletStore, value| OutputRequest {
        recipient: wallet.next_private_spend_address().unwrap(),
        value,
    };
    let template = TreasuryFinalTemplate::prepare(
        reference,
        FEE,
        &value,
        opening,
        [
            output(&r.wallets[2], PAYOUT),
            output(&r.wallets[0], amount - PAYOUT - FEE),
        ],
    )
    .unwrap();
    drop(value);
    let id = r.wallets[0]
        .save_private_treasury_template(context, &template)
        .unwrap();
    let sealed = r.wallets[0]
        .export_private_treasury_template_encrypted(context, id, HANDOFF)
        .unwrap();
    let intent = template.approval_policy([0; 3], 0).unwrap().intent;
    let mut previous: Option<FixtureNote> = None;
    let mut approved = [0u64; 3];

    // The descriptor sorts public signer tags. Wallet numbers are not signer slots.
    for (name, signer, next) in [("approval1", 1usize, 2usize), ("approval2", 2, 0)] {
        let reference = r.reference();
        let wallet = &r.wallets[signer];
        let slot = desc
            .signer_slot(&wallet.derived_keys().unwrap().unwrap())
            .unwrap();
        let imported = wallet
            .import_private_treasury_template_encrypted(context, &sealed, HANDOFF)
            .unwrap();
        let reviewed = wallet
            .load_private_treasury_template(context, imported)
            .unwrap();
        let policy = reviewed.approval_policy(approved, slot).unwrap();
        assert!(policy.intent == intent);
        let mut fees = wallet
            .private_spend_notes()
            .unwrap()
            .into_iter()
            .filter(|n| {
                let payload = n.opening().unwrap();
                !n.spent
                    && payload.note.value == FUNDED
                    && payload.note.asset_id == 0
                    && matches!(&payload.state, NoteState::Ordinary { .. })
            });
        let fee_note = fees.next().expect("missing disposable approval fee note");
        assert!(fees.next().is_none());
        let input = if let Some(prev) = &previous {
            policy_input(wallet, prev)
        } else {
            SpendInput::dummy().unwrap()
        };
        let prepared = private_spend_build::prepare(
            reference,
            FEE,
            [input, policy_input(wallet, &fee_note)],
            [output(&r.wallets[next], 0), output(wallet, FUNDED - FEE)],
            SpendOperation::Approval(policy),
        )
        .unwrap();
        let commitments = prepared.public_statement().commitments;
        let block = r.pay(name, signer, prepared, false);
        policy_consumed(&r.wallets[signer], &fee_note);
        if let Some(prev) = &previous {
            policy_consumed(&r.wallets[signer], prev);
        }
        policy_received(&r.wallets[signer], &block, commitments[1], FUNDED - FEE);
        let accumulator = policy_received(&r.wallets[next], &block, commitments[0], 0);
        approved[slot] = 1;
        let payload = accumulator.opening().unwrap();
        let NoteState::TreasuryAccumulator(t) = &payload.state else {
            panic!("expected a recovered accumulator")
        };
        assert!(t.approved == approved && t.intent.as_slice() == intent.as_slice());
        assert!(reviewed.approval_policy(approved, slot).is_err());
        if signer == 1 {
            let reference = r.reference();
            let (value, _) = treasury_value_input(reference, &desc, &view(&r.wallets[0])).unwrap();
            let early = r.wallets[0]
                .load_private_treasury_template(context, id)
                .unwrap();
            assert!(early
                .finalize(
                    reference,
                    [value, policy_input(&r.wallets[next], &accumulator)],
                    approved
                )
                .is_err());
        }
        previous = Some(accumulator);
    }

    let reference = r.reference();
    let accumulator = previous.unwrap();
    let value_view = view(&r.wallets[0]);
    let (value, _) = treasury_value_input(reference, &desc, &value_view).unwrap();
    let prepared = r.wallets[0]
        .load_private_treasury_template(context, id)
        .unwrap()
        .finalize(
            reference,
            [value, policy_input(&r.wallets[0], &accumulator)],
            approved,
        )
        .unwrap();
    let statement = prepared.public_statement();
    assert!(statement.intent_words().as_slice() == intent.as_slice());
    assert!(statement.nullifiers == [value_view.nullifier, accumulator.nullifier]);
    let commitments = statement.commitments;
    let block = r.pay("final", 0, prepared, false);
    for wallet in &r.wallets[..3] {
        assert!(view(wallet).spent);
    }
    policy_consumed(&r.wallets[0], &accumulator);
    policy_received(&r.wallets[2], &block, commitments[0], PAYOUT);
    policy_received(&r.wallets[0], &block, commitments[1], amount - PAYOUT - FEE);
    eprintln!("DISPOSABLE_THRESHOLD source_h=1 position=0 miner_atoms={amount} distinct_approvals=2 repeated_rejected=true premature_rejected=true final_h={} payout_atoms={PAYOUT} all_inputs_consumed=true", block.height);
}
// Development-only fixture. Both locks spend distinct mined rewards. The claim
// uses its lock's change for fees and the refund uses a signer's approval change.
fn htlc_actions(r: &mut Paid) {
    use crypto::private_note_payload::NoteState;
    use sha2::{Digest as _, Sha256};
    use wallet::private_spend::StoredPrivateSpendNote;

    const VALUE: u64 = 1_000_000;
    const FEE: u64 = 1_000;
    const TEST_PREIMAGE: [u8; 32] = [42; 32];

    fn receipt(r: &Paid, actor: usize, parent: u64, block: &NativeBlockMeta) {
        let attempts = r.wallets[actor].private_spend_attempts().unwrap();
        let row = attempts.iter().find(|a| a.id == r.last_id).unwrap();
        assert_eq!(row.reference_parent_height, parent);
        assert_eq!(row.mined_in, Some((block.height, block.hash)));
        assert!(row.inputs_consumed && row.reservation_active);
        let tx = row.tx_id.unwrap();
        assert_eq!(
            block
                .action_bytes
                .iter()
                .filter(|a| a.starts_with(&tx))
                .count(),
            1
        );
    }

    fn by_commitment(store: &WalletStore, cm: [u64; 7]) -> StoredPrivateSpendNote {
        let mut matches = store
            .private_spend_notes()
            .unwrap()
            .into_iter()
            .filter(|n| n.commitment == cm);
        let note = matches.next().expect("expected HTLC fixture output");
        assert!(matches.next().is_none());
        note
    }

    fn settle(
        store: &WalletStore,
        reference: SpendReference,
        locked: [u64; 7],
        fee_cm: [u64; 7],
        timeout: u64,
        refund: bool,
    ) -> Result<private_spend_build::PreparedPrivateSpend, wallet::WalletError> {
        let keys = store.derived_keys().unwrap().unwrap();
        let input = |n: &StoredPrivateSpendNote| {
            let current = store
                .poseidon2_v8_canonical_note_witness_at(n.commitment, n.position)
                .unwrap()
                .expect("current note occurrence");
            assert!(current.anchor == reference.merkle_root);
            SpendInput::stored(n, &keys, current.path).unwrap()
        };
        let lock = by_commitment(store, locked);
        let fee = by_commitment(store, fee_cm);
        let opening = lock.opening().unwrap();
        let fee_opening = fee.opening().unwrap();
        assert!(matches!(&fee_opening.state, NoteState::Ordinary { .. }));
        assert_eq!(opening.note.value, VALUE);
        let NoteState::Htlc(h) = &opening.state else {
            panic!("expected HTLC")
        };
        assert_eq!((h.timeout, h.release_secret), (timeout, 0));
        let policy = transaction_circuit::private_spend::PrivateHtlcOpening {
            nullifier_key: h.nullifier_key,
            hashlock: h.hashlock,
            claim_authority: h.claim_authority,
            refund_authority: h.refund_authority,
            claim_recipient: h.claim_recipient,
            refund_recipient: h.refund_recipient,
            timeout: h.timeout,
            secret: if refund { [0; 32] } else { TEST_PREIMAGE },
            release_secret: h.release_secret,
        };
        let recipient = store.private_spend_address(0).unwrap();
        private_spend_build::prepare(
            reference,
            FEE,
            [input(&lock), input(&fee)],
            [
                OutputRequest {
                    recipient: recipient.clone(),
                    value: VALUE,
                },
                OutputRequest {
                    recipient,
                    value: fee_opening.note.value.checked_sub(FEE).unwrap(),
                },
            ],
            if refund {
                SpendOperation::HtlcRefund(policy)
            } else {
                SpendOperation::HtlcClaim(policy)
            },
        )
    }

    let claim_to = r.wallets[0].private_spend_address(0).unwrap();
    let refund_to = r.wallets[1].private_spend_address(0).unwrap();
    let refund_fee = r.wallets[1]
        .private_spend_notes()
        .unwrap()
        .into_iter()
        .find(|n| {
            let p = n.opening().unwrap();
            !n.spent && p.note.value == 9_999_000 && matches!(&p.state, NoteState::Ordinary { .. })
        })
        .expect("unspent approval change")
        .commitment;

    for (lock_name, name, refund) in [
        ("claim_lock", "claim", false),
        ("refund_lock", "refund", true),
    ] {
        let reference = r.reference();
        let timeout = reference.parent_height + if refund { 16 } else { 100 };
        let hashlock = if refund {
            [0; 32]
        } else {
            Sha256::digest(TEST_PREIMAGE).into()
        };
        let policy = private_spend_build::new_htlc_policy(
            reference, &claim_to, &refund_to, hashlock, timeout,
        )
        .unwrap();
        let sender = &r.wallets[0];
        let source = sender
            .poseidon2_v8_owned_notes()
            .unwrap()
            .into_iter()
            .find(|n| {
                !n.spent && (2..=8).contains(&n.created_height) && n.opening.value > VALUE + FEE
            })
            .expect("unspent mature miner reward");
        let keys = sender.derived_keys().unwrap().unwrap();
        let lock = private_spend_build::prepare(
            reference,
            FEE,
            [
                SpendInput::from_owned_note(&source, &keys, reference.chain_id).unwrap(),
                SpendInput::dummy().unwrap(),
            ],
            [
                OutputRequest {
                    recipient: claim_to.clone(),
                    value: VALUE,
                },
                OutputRequest {
                    recipient: sender.next_private_spend_address().unwrap(),
                    value: source.opening.value - VALUE - FEE,
                },
            ],
            SpendOperation::HtlcLock(policy),
        )
        .unwrap();
        let [locked, change] = lock.public_statement().commitments;
        let block = r.pay(lock_name, 0, lock, refund);
        receipt(r, 0, reference.parent_height, &block);
        let note = by_commitment(&r.wallets[0], locked);
        assert!(
            !note.spent
                && note.created_height == block.height
                && note.created_block_hash == block.hash
        );
        assert!(matches!(&note.opening().unwrap().state, NoteState::Htlc(_)));

        let (actor, fee) = if refund {
            // Import only the retained handoff for the actual canonical lock.
            let context = r.auth.context();
            let test_phrase = "disposable Development handoff";
            let sealed = r.wallets[0]
                .export_stored_private_htlc_refund_handoff_encrypted(
                    context,
                    r.last_id,
                    test_phrase,
                )
                .unwrap();
            let canonical = Poseidon2V8CanonicalBlock {
                height: block.height,
                hash: block.hash,
                parent_hash: block.parent_hash,
                action_bytes: block.action_bytes,
            };
            let imported = r.wallets[1]
                .import_private_htlc_refund_handoff_encrypted_local_candidate(
                    context,
                    &sealed,
                    test_phrase,
                    0,
                    &canonical,
                    &r.auth,
                )
                .unwrap();
            assert!(imported == locked);
            let early = r.reference();
            assert!(early.parent_height < timeout);
            assert!(settle(&r.wallets[1], early, locked, refund_fee, timeout, true).is_err());
            r.mine_to(timeout);
            (1, refund_fee)
        } else {
            (0, change)
        };
        let current = r.reference();
        if refund {
            assert_eq!(current.parent_height, timeout);
        } else {
            assert!(current.parent_height + 13 < timeout);
        }
        let prepared = settle(&r.wallets[actor], current, locked, fee, timeout, refund).unwrap();
        assert_eq!(prepared.public_statement().secret_release, 0);
        let payout = prepared.public_statement().commitments[0];
        let included = r.pay(name, actor, prepared, false);
        receipt(r, actor, current.parent_height, &included);
        let owner = &r.wallets[actor];
        assert!(by_commitment(owner, locked).spent && by_commitment(owner, fee).spent);
        assert!(by_commitment(&r.wallets[0], locked).spent);
        let paid = by_commitment(owner, payout);
        assert!(
            !paid.spent
                && paid.created_height == included.height
                && paid.created_block_hash == included.hash
        );
        let opening = paid.opening().unwrap();
        assert!(matches!(&opening.state, NoteState::Ordinary { .. }));
        assert_eq!(opening.note.value, VALUE);
        println!(
            "HTLC {name} canonical payout height={} atoms={VALUE} actor={actor}",
            included.height
        );
    }
}

fn capture(key: &str, bytes: &[u8]) {
    use std::io::Write;
    assert!((1..=177_970).contains(&bytes.len()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(format!("records/{key}.bin"))
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}
