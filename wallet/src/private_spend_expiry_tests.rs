//! Disposable encrypted stores and real reward openings. Retained actions here
//! exercise framing and accounting only. They are never proved or submitted.
use super::*;
use crate::{
    poseidon2_v8_coinbase::build_poseidon2_v8_coinbase_args,
    poseidon2_v8_sync::{launch_sync, tests::one_note_reward_action},
    private_spend_build::{prepare, OutputRequest, SpendInput, SpendOperation, SpendReference},
};
use rand::{rngs::StdRng, SeedableRng};
use std::{fs, path::Path};

fn context() -> LaunchWalletContext {
    LaunchWalletContext::new([1; 32], [9; 32], [7; 64], 1, 10_000).unwrap()
}

fn extend(s: &WalletStore, blocks: u64, rewards: u64) {
    let address = s.primary_address().unwrap();
    let mut rng = StdRng::seed_from_u64(43);
    for index in 0..blocks {
        let tip = s.poseidon2_v8_tip().unwrap();
        let height = tip.height + 1;
        let mut hash = [0xaf; 32];
        hash[..8].copy_from_slice(&height.to_le_bytes());
        let mut action_bytes = Vec::new();
        if index < rewards {
            let atoms = 400_000_000 + if index == 0 { 125_000 } else { 0 };
            let reward = build_poseidon2_v8_coinbase_args(&address, atoms, &mut rng).unwrap();
            action_bytes.push(one_note_reward_action(reward.miner_note));
        }
        s.apply_poseidon2_v8_launch_canonical_block_for_retained_test(
            &Poseidon2V8CanonicalBlock {
                height,
                hash,
                parent_hash: tip.block_hash,
                action_bytes,
            },
            context(),
        )
        .unwrap();
    }
}

fn wallet(path: &Path, rewards: u64) -> WalletStore {
    let s = WalletStore::create_from_root(path, "test", RootSecret::from_bytes([41; 32])).unwrap();
    s.ensure_poseidon2_v8_launch_genesis_for_retained_test(context(), [0; 7])
        .unwrap();
    extend(
        &s,
        protocol_versioning::COINBASE_MATURITY + rewards - 1,
        rewards,
    );
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_available.notes,
        rewards
    );
    s
}

fn candidate(
    s: &WalletStore,
    marker: u8,
    notes: &[Poseidon2V8OwnedNoteView],
) -> StoredPrivateAttempt {
    let tip = s.poseidon2_v8_tip().unwrap();
    let mut nullifiers = [[6; 7]; 2];
    let mut inputs = vec![];
    for (i, n) in notes.iter().enumerate() {
        nullifiers[i] = n.nullifier;
        inputs.push(PrivateReservedInput {
            commitment: n.commitment,
            nullifier: n.nullifier,
            position: n.position,
        });
    }
    let ct = [0u8; transport::CIPHERTEXT_BYTES];
    let public = transport::PublicStatement {
        relation_digest: relation::relation_digest()[..48].try_into().unwrap(),
        chain_id: context().chain_id(),
        reference_parent_hash: tip.block_hash,
        reference_parent_height: tip.height,
        merkle_root: tip.anchor,
        fee: 100_000,
        nullifiers,
        commitments: [[7; 7], [8; 7]],
        ciphertext_commitments: [transaction_circuit::hashing_pq::ciphertext_hash_bytes(&ct); 2],
        secret_release: 0,
        released_secret: [0; 32],
    };
    let action = launch_sync::private_spend_journal_framing_fixture(&public);
    let (id, _) = launch_sync::private_spend_journal_projection(&action).unwrap();
    StoredPrivateAttempt {
        id: [marker; 32],
        created_at_ms: None,
        chain: context().chain_id(),
        genesis: context().genesis_hash(),
        source: relation::relation_digest().to_vec(),
        parent_height: tip.height,
        parent_hash: tip.block_hash,
        root: tip.anchor,
        inputs,
        public_binding: public_from(&public).binding_bytes(),
        status: StoredStatus::Candidate,
        action,
        action_id: id.to_vec(),
        mined_in: None,
    }
}

fn version(path: &Path) -> u32 {
    deserialize_exact::<WalletFile>(&fs::read(path).unwrap())
        .unwrap()
        .version
}

#[test]
fn private_spend_replay_preserves_durable_pending_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet");
    let store = wallet(&path, 1);
    let notes = store.poseidon2_v8_owned_notes().unwrap();
    let row = candidate(&store, 42, &notes);
    store
        .with_private_journal_mut(|state| {
            state.private_spend_attempts = vec![row.clone()];
            Ok(())
        })
        .unwrap();
    let before = fs::read(&path).unwrap();
    let initial_tip = store.poseidon2_v8_tip().unwrap();
    let mut replay = store.start_private_spend_replay().unwrap();
    let next = Poseidon2V8CanonicalBlock {
        height: initial_tip.height + 1,
        hash: [77; 32],
        parent_hash: initial_tip.block_hash,
        action_bytes: vec![],
    };
    replay.apply_retained_test(&next, context()).unwrap();
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(replay);
    let store = WalletStore::open(&path, "test").unwrap();
    assert_eq!(store.private_spend_attempts().unwrap()[0].id, row.id);
    assert!(store.private_spend_attempts().unwrap()[0].reservation_active);
    assert_eq!(
        store
            .private_spend_balance()
            .unwrap()
            .ordinary_reserved
            .notes,
        1
    );
    assert_eq!(store.poseidon2_v8_tip().unwrap(), initial_tip);
    let mut replay = store.start_private_spend_replay().unwrap();
    replay.apply_retained_test(&next, context()).unwrap();
    let store = replay.finish().unwrap();
    drop(store);
    let store = WalletStore::open(&path, "test").unwrap();
    assert_eq!(store.poseidon2_v8_tip().unwrap().block_hash, next.hash);
    assert_eq!(store.private_spend_attempts().unwrap()[0].id, row.id);
    assert!(store.private_spend_attempts().unwrap()[0].reservation_active);
    assert_eq!(
        store
            .private_spend_balance()
            .unwrap()
            .ordinary_reserved
            .notes,
        1
    );
}

#[test]
fn expired_batch_releases_twenty_notes_and_revives_holds_on_reorg() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet");
    let s = wallet(&path, 20);
    let notes = s.poseidon2_v8_owned_notes().unwrap();
    let rows: Vec<_> = notes
        .chunks(2)
        .enumerate()
        .map(|(i, pair)| candidate(&s, (i + 1) as u8, pair))
        .collect();
    let ids: Vec<_> = rows.iter().map(|r| r.id).collect();
    s.with_private_journal_mut(|state| {
        state.private_spend_attempts = rows.clone();
        Ok(())
    })
    .unwrap();
    extend(&s, LAUNCH_REFERENCE_WINDOW, 0);
    let last = s.poseidon2_v8_tip().unwrap();
    assert!(s
        .abandon_expired_private_spend_candidates(context(), &ids, last)
        .is_err());
    assert!(s.cancel_private_spend_preparation(ids[0]).is_err());
    extend(&s, 1, 0);
    let tip = s.poseidon2_v8_tip().unwrap();
    assert_eq!(version(&path), 20);
    drop(s);
    let mut s = WalletStore::open(&path, "test").unwrap();
    let balance = s.private_spend_balance().unwrap();
    assert_eq!(balance.ordinary_reserved.atoms, 8_000_125_000);
    assert_eq!(balance.ordinary_available.notes, 0);
    let error = s
        .private_spend_submission_bytes_with_authority(context(), ids[0], |_, _, _| Ok(()))
        .unwrap_err();
    assert!(error.to_string().contains("abandon-expired"));
    assert_eq!(
        s.private_spend_attempts().unwrap()[0].status,
        PrivateSpendAttemptStatus::Candidate
    );
    assert!(s
        .abandon_expired_private_spend_candidates(context(), &ids, last)
        .is_err());
    let before = fs::read(&path).unwrap();
    for bad in [vec![], vec![ids[0], ids[0]], vec![ids[0], [98; 32]]] {
        assert!(s
            .abandon_expired_private_spend_candidates(context(), &bad, tip)
            .is_err());
    }
    // Valid owned inputs attached in the wrong order must fail the final
    // comparison with the retained public statement, rolling back every ID.
    s.state.lock().unwrap().private_spend_attempts[1]
        .inputs
        .swap(0, 1);
    assert!(s
        .abandon_expired_private_spend_candidates(context(), &ids, tip)
        .is_err());
    s.state.lock().unwrap().private_spend_attempts[1]
        .inputs
        .swap(0, 1);
    assert!(s
        .private_spend_attempts()
        .unwrap()
        .iter()
        .all(|a| a.status == PrivateSpendAttemptStatus::Candidate));
    assert_eq!(fs::read(&path).unwrap(), before);
    // Simulate a failed atomic replacement by targeting a directory. The
    // in-memory store must still agree with the original V20 file.
    let directory = dir.path().join("blocked");
    fs::create_dir(&directory).unwrap();
    s.path = directory;
    assert!(s
        .abandon_expired_private_spend_candidates(context(), &ids, tip)
        .is_err());
    s.path = path.clone();
    assert_eq!(s.private_spend_balance().unwrap(), balance);
    assert_eq!(fs::read(&path).unwrap(), before);
    s.abandon_expired_private_spend_candidates(context(), &ids, tip)
        .unwrap();
    assert_eq!(version(&path), 21);
    drop(s);
    // Version metadata outside the ciphertext cannot relabel an abandoned
    // journal as V20 or an untouched wallet as V21.
    for (bytes, version) in [(before, 21), (fs::read(&path).unwrap(), 20)] {
        let mut file: WalletFile = deserialize_exact(&bytes).unwrap();
        file.version = version;
        let mismatch = dir.path().join(format!("mislabeled-{version}"));
        fs::write(&mismatch, bincode::serialize(&file).unwrap()).unwrap();
        assert!(matches!(
            WalletStore::open_read_only(&mismatch, "test"),
            Err(WalletError::InvalidState(
                "wallet version differs from private abandonment journal"
            ))
        ));
    }
    let s = WalletStore::open(&path, "test").unwrap();
    let balance = s.private_spend_balance().unwrap();
    assert_eq!(balance.ordinary_available.atoms, 8_000_125_000);
    assert_eq!(balance.ordinary_available.notes, 20);
    assert_eq!(balance.ordinary_reserved.notes, 0);
    assert!(s
        .abandon_expired_private_spend_candidates(context(), &ids, tip)
        .is_err());
    assert!(s
        .private_spend_attempts()
        .unwrap()
        .iter()
        .all(|a| a.status == PrivateSpendAttemptStatus::Abandoned && !a.reservation_active));
    // The send selector shares both the release and the reorg reservation union.
    assert!(s.private_spend_payment_inputs(800_125_000, &[]).is_ok());
    // Exercise the real builder and input selection after releasing the batch.
    let available = s.poseidon2_v8_owned_notes().unwrap();
    let keys = s.derived_keys().unwrap().unwrap();
    let chain_id = context().chain_id();
    let prepared = prepare(
        SpendReference {
            chain_id,
            parent_hash: tip.block_hash,
            parent_height: tip.height,
            merkle_root: tip.anchor,
        },
        100_000,
        [0, 1].map(|i| SpendInput::from_owned_note(&available[i], &keys, chain_id).unwrap()),
        [
            OutputRequest {
                recipient: s.primary_address().unwrap(),
                value: 800_025_000,
            },
            OutputRequest {
                recipient: s.private_spend_address(1).unwrap(),
                value: 0,
            },
        ],
        SpendOperation::Ordinary,
    )
    .unwrap();
    let replacement = s.reserve_private_spend(context(), &prepared).unwrap();
    let attempts = s.private_spend_attempts().unwrap();
    assert_eq!(version(&path), 22);
    let created_at = attempts.last().unwrap().created_at_ms.unwrap();
    assert!(created_at > 0);
    assert_eq!(attempts.last().unwrap().id, replacement);
    assert!(attempts.iter().all(|a| a.tx_id.is_none()));
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_reserved.notes,
        2
    );
    s.rollback_poseidon2_v8_to(last.height, last.block_hash)
        .unwrap();
    drop(s);
    let s = WalletStore::open(&path, "test").unwrap();
    let attempts = s.private_spend_attempts().unwrap();
    assert_eq!(attempts.last().unwrap().created_at_ms, Some(created_at));
    assert!(s.private_spend_payment_inputs(1, &[]).is_err());
    assert!(attempts[..rows.len()]
        .iter()
        .all(|a| a.created_at_ms.is_none()));
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_reserved.notes,
        20
    );
    s.with_state(|state| {
        assert!(state
            .require_private_spend_inputs_exclusive(replacement)
            .is_err());
        for (a, b) in state.private_spend_attempts.iter().zip(rows) {
            assert_eq!(a.action, b.action);
            assert_eq!(a.action_id, b.action_id);
        }
        Ok(())
    })
    .unwrap();
    // In-window again, with no competing hold on these two inputs. Even a
    // successful authority check must never expose the abandoned action.
    assert!(s
        .private_spend_submission_bytes_with_authority(context(), ids[1], |_, _, _| Ok(()))
        .is_err());
    extend(&s, 1, 0);
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_reserved.notes,
        2
    );
}

#[test]
fn failures_preserve_other_candidates_and_unresolved_reservations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet");
    let s = wallet(&path, 2);
    let notes = s.poseidon2_v8_owned_notes().unwrap();
    let first = candidate(&s, 1, &notes[..1]);
    let second = candidate(&s, 2, &notes[1..]);
    let different_payment = candidate(&s, 3, &notes);
    let parent = s.poseidon2_v8_tip().unwrap();
    let ids = [first.id, second.id];
    extend(&s, LAUNCH_REFERENCE_WINDOW + 1, 0);
    let tip = s.poseidon2_v8_tip().unwrap();

    let mut mined = second.clone();
    mined.mined_in = Some((tip.height, tip.block_hash));
    let mut detached = second.clone();
    detached.parent_hash = [99; 32];
    let mut incorrect_position = second.clone();
    incorrect_position.inputs[0].position = notes[0].position;
    let mut altered = second.clone();
    altered.public_binding[0] ^= 1;
    let mut submitted = second.clone();
    submitted.status = StoredStatus::Submitted;
    let mut uncertain = second.clone();
    uncertain.status = StoredStatus::SubmissionUncertain;
    let mut prepared = second.clone();
    prepared.status = StoredStatus::Prepared;
    prepared.action.clear();
    prepared.action_id.clear();
    s.with_private_journal_mut(|state| {
        state.private_spend_attempts = vec![first.clone(), second.clone()];
        Ok(())
    })
    .unwrap();
    let saved = fs::read(&path).unwrap();
    let snapshot = WalletStore::open_read_only(&path, "test").unwrap();
    assert!(snapshot
        .abandon_expired_private_spend_candidates(context(), &ids, tip)
        .is_err());
    let other = LaunchWalletContext::new([3; 32], [9; 32], [7; 64], 1, 10_000).unwrap();
    assert!(s
        .abandon_expired_private_spend_candidates(other, &ids, tip)
        .is_err());

    for bad in [
        mined,
        detached,
        incorrect_position,
        altered,
        submitted,
        uncertain,
        prepared,
    ] {
        let original = bad.status.view();
        s.state.lock().unwrap().private_spend_attempts[1] = bad;
        assert!(s
            .abandon_expired_private_spend_candidates(context(), &ids, tip)
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), saved);
        let attempts = s.private_spend_attempts().unwrap();
        assert_eq!(attempts[0].status, PrivateSpendAttemptStatus::Candidate);
        assert_eq!(attempts[1].status, original);
        assert_eq!(
            attempts[1].tx_id.is_some(),
            original == PrivateSpendAttemptStatus::Submitted
        );
        assert!(attempts.iter().all(|a| a.reservation_active));
    }

    // A different action spent the notes, leaving no receipt on either ID.
    // Exercise the wallet mirror with the test-only framing route.
    s.state.lock().unwrap().private_spend_attempts[1] = second.clone();
    let observe = |row: &StoredPrivateAttempt| {
        s.rollback_poseidon2_v8_to(parent.height, parent.block_hash)
            .unwrap();
        s.apply_poseidon2_v8_launch_canonical_block_for_retained_test(
            &Poseidon2V8CanonicalBlock {
                height: parent.height + 1,
                hash: row.id,
                parent_hash: parent.block_hash,
                action_bytes: vec![row.action.clone()],
            },
            context(),
        )
        .unwrap();
    };
    observe(&different_payment);
    extend(&s, LAUNCH_REFERENCE_WINDOW, 0);
    let spent_tip = s.poseidon2_v8_tip().unwrap();
    assert!(s
        .private_spend_attempts()
        .unwrap()
        .iter()
        .all(|a| a.mined_in.is_none() && a.inputs_consumed && a.tx_id.is_none()));
    assert!(s
        .abandon_expired_private_spend_candidates(context(), &ids, spent_tip)
        .is_err());

    // A receipt for the original candidate survives observation, then a
    // rollback detaches it. The old payment cannot be treated as purely local.
    observe(&second);
    assert_eq!(
        s.private_spend_attempts().unwrap()[1].mined_in,
        Some((parent.height + 1, second.id))
    );
    assert_eq!(
        s.private_spend_attempts().unwrap()[1]
            .tx_id
            .unwrap()
            .as_slice(),
        second.action_id
    );
    s.rollback_poseidon2_v8_to(parent.height, parent.block_hash)
        .unwrap();
    extend(&s, LAUNCH_REFERENCE_WINDOW + 1, 0);
    assert_eq!(s.poseidon2_v8_tip().unwrap(), tip);
    assert!(s.private_spend_attempts().unwrap()[1].mined_in.is_none());
    assert!(s.private_spend_attempts().unwrap()[1].tx_id.is_none());
    assert_eq!(
        s.private_spend_attempts().unwrap()[1].status,
        PrivateSpendAttemptStatus::SubmissionUncertain
    );
    assert!(s
        .abandon_expired_private_spend_candidates(context(), &ids, tip)
        .is_err());
    s.abandon_expired_private_spend_candidates(context(), &ids[..1], tip)
        .unwrap();
    let balance = s.private_spend_balance().unwrap();
    assert_eq!(balance.ordinary_available.notes, 1);
    assert_eq!(balance.ordinary_reserved.notes, 1);
    drop(s);
    let s = WalletStore::open(&path, "test").unwrap();
    assert_eq!(s.private_spend_balance().unwrap(), balance);
    assert_eq!(
        s.private_spend_attempts().unwrap()[1].status,
        PrivateSpendAttemptStatus::SubmissionUncertain
    );
}

fn safe_record(id: [u8; 32], parent: u64) -> serde_json::Value {
    serde_json::json!({
        "attempt_id":hex::encode(id),
        "genesis_hash":hex::encode(context().genesis_hash()),
        "reference_parent_height":parent,
        "method":"hegemon_submitAction",
        "error":{
            "code":-32602,
            "message":"unsafe RPC method hegemon_submitAction is disabled; use --rpc-methods=unsafe only on a trusted local control plane"
        },
        "verified_single_direct_safe_refusal_from_candidate":true,
        "verified_ordinary_payment":true,
        "verified_sole_active_wallet_and_no_other_exposure":true
    })
}

fn disabled_evidence(id: [u8; 32], parent: u64) -> DisabledSubmitEvidence {
    DisabledSubmitEvidence::from_operator_record(id, safe_record(id, parent).to_string().as_bytes())
        .unwrap()
}

#[test]
fn disabled_recovery_preserves_historical_journal_discriminants() {
    use StoredStatus::*;
    for (index, status) in [
        Prepared,
        Candidate,
        SubmissionUncertain,
        Submitted,
        Abandoned,
    ]
    .into_iter()
    .enumerate()
    {
        let bytes = bincode::serialize(&status.view()).unwrap();
        assert_eq!(bytes, (index as u32).to_le_bytes());
        assert_eq!(deserialize_exact::<StoredStatus>(&bytes).unwrap(), status);
    }
    for status in [ExposureRecorded, RetiredDisabled, RetiredExposed] {
        let bytes = bincode::serialize(&status).unwrap();
        assert!(deserialize_exact::<PrivateSpendAttemptStatus>(&bytes).is_err());
    }
}

#[test]
fn disabled_recovery_never_infers_exclusivity_from_rpc_errors() {
    let id = [37; 32];
    let valid = safe_record(id, 120);
    let parse = |s: &str| DisabledSubmitEvidence::from_operator_record(id, s.as_bytes());
    assert!(parse(&valid["error"].to_string()).is_err());
    let positional = serde_json::json!([
        valid["attempt_id"],
        valid["genesis_hash"],
        120,
        valid["method"],
        valid["error"],
        true,
        true,
        true
    ]);
    assert!(parse(&positional.to_string()).is_err());
    let mut positional_error = valid.clone();
    positional_error["error"] = serde_json::json!([-32602, valid["error"]["message"]]);
    assert!(parse(&positional_error.to_string()).is_err());
    for key in valid.as_object().unwrap().keys() {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(parse(&missing.to_string()).is_err(), "{key}");
        if key.starts_with("verified_") {
            let mut denied = valid.clone();
            denied[key] = false.into();
            assert!(parse(&denied.to_string()).is_err(), "{key}");
        }
    }
    for (path, value) in [
        ("/method", serde_json::json!("hegemon_submitTransaction")),
        ("/attempt_id", serde_json::json!(hex::encode([2; 32]))),
        ("/error/code", serde_json::json!(-32601)),
        ("/error/code", serde_json::json!(-32058)),
        ("/error/message", serde_json::json!("timeout")),
        ("/error/message", serde_json::json!("invalid params")),
        (
            "/error/message",
            serde_json::json!(format!("{}.", valid["error"]["message"].as_str().unwrap())),
        ),
        (
            "/error/message",
            serde_json::json!("RPC method hegemon_submitAction is disabled by the pool policy"),
        ),
        ("/error", serde_json::Value::Null),
    ] {
        let mut bad = valid.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(parse(&bad.to_string()).is_err(), "{path}");
    }
    let mut bad = valid.clone();
    bad["error"]["data"] = serde_json::Value::Null;
    assert!(parse(&bad.to_string()).is_err());
    let mut mixed = valid.clone();
    mixed["result"] = serde_json::json!({"success":true});
    assert!(parse(&mixed.to_string()).is_err());
    assert!(parse(
        &valid
            .to_string()
            .replace("\"code\":", "\"code\":0,\"code\":")
    )
    .is_err());
    assert!(parse(&format!("{valid}{valid}")).is_err());
    assert!(parse(&format!("{valid}{}", " ".repeat(4096))).is_err());
}

#[test]
fn legacy_disabled_recovery_checks_expiry_restart_atomicity_and_reorg() {
    use StoredStatus::*;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet");
    let s = wallet(&path, 2);
    let notes = s.poseidon2_v8_owned_notes().unwrap();
    let row = candidate(&s, 1, &notes[..1]);
    let other = candidate(&s, 2, &notes[1..]);
    let evidence = disabled_evidence(row.id, row.parent_height);
    s.with_private_journal_mut(|st| {
        st.private_spend_attempts = vec![row.clone(), other.clone()];
        Ok(())
    })
    .unwrap();
    // Reproduce the v0.12.2 write immediately before its sole, refused RPC.
    // Safe dispatch returned before admission. There is no local success write.
    s.with_private_journal_mut(|st| {
        assert_eq!(st.private_spend_attempts[0].status, Candidate);
        st.private_spend_attempts[0].status = SubmissionUncertain;
        Ok(())
    })
    .unwrap();
    extend(&s, LAUNCH_REFERENCE_WINDOW, 0);
    let last = s.poseidon2_v8_tip().unwrap();
    assert_disabled_recovery_refused(&s, &evidence, context(), last);
    assert!(s
        .recover_disabled_private_spend(context(), &evidence, last, false)
        .is_err());
    extend(&s, 1, 0);
    let tip = s.poseidon2_v8_tip().unwrap();
    assert_eq!(tip.height, row.parent_height + 13);
    assert_eq!(version(&path), 20);
    drop(s);
    let mut s = WalletStore::open(&path, "test").unwrap();
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        WalletStore::open(&path, "test"),
        Err(WalletError::StoreBusy)
    ));
    let snapshot = WalletStore::open_read_only(&path, "test").unwrap();
    assert_disabled_recovery_refused(&snapshot, &evidence, context(), tip);
    drop(snapshot);
    assert!(s
        .abandon_expired_private_spend_candidates(context(), &[row.id], tip)
        .is_err());
    assert_disabled_recovery_refused(
        &s,
        &disabled_evidence(row.id, row.parent_height + 1),
        context(),
        tip,
    );
    s.recover_disabled_private_spend(context(), &evidence, tip, false)
        .unwrap();
    assert_eq!(
        s.private_spend_attempts().unwrap()[0].status,
        PrivateSpendAttemptStatus::SubmissionUncertain
    );
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_reserved.notes,
        2
    );
    assert!(fs::read(&path).unwrap() == before);
    let blocked = dir.path().join("blocked");
    fs::create_dir(&blocked).unwrap();
    s.path = blocked;
    assert!(s
        .recover_disabled_private_spend(context(), &evidence, tip, true)
        .is_err());
    s.path = path.clone();
    assert!(fs::read(&path).unwrap() == before);
    assert_eq!(
        s.private_spend_attempts().unwrap()[0].status,
        PrivateSpendAttemptStatus::SubmissionUncertain
    );
    s.recover_disabled_private_spend(context(), &evidence, tip, true)
        .unwrap();
    assert_eq!(version(&path), 22);
    drop(s);
    let s = WalletStore::open(&path, "test").unwrap();
    let attempts = s.private_spend_attempts().unwrap();
    assert_eq!(attempts[0].status, PrivateSpendAttemptStatus::Abandoned);
    assert!(!attempts[0].reservation_active && attempts[0].tx_id.is_none());
    assert_eq!(attempts[1].status, PrivateSpendAttemptStatus::Candidate);
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_available.notes,
        1
    );
    assert_disabled_recovery_refused(&s, &evidence, context(), tip);
    let mut replacement = candidate(&s, 3, &notes[..1]);
    replacement.status = Candidate;
    s.with_private_journal_mut(|st| {
        assert_eq!(st.private_spend_attempts[0].status, RetiredDisabled);
        assert!(st.private_spend_attempts[0].action == row.action);
        assert_eq!(st.private_spend_attempts[0].action_id, row.action_id);
        assert!(st.private_spend_attempts[0].reservation_active(None));
        st.private_spend_attempts.push(replacement.clone());
        Ok(())
    })
    .unwrap();
    s.rollback_poseidon2_v8_to(last.height, last.block_hash)
        .unwrap();
    drop(s);
    let s = WalletStore::open(&path, "test").unwrap();
    assert!(s.private_spend_attempts().unwrap()[0].reservation_active);
    assert!(s
        .with_state(|st| st.require_private_spend_inputs_exclusive(replacement.id))
        .is_err());
    assert!(s
        .private_spend_submission_bytes_with_authority(
            context(),
            replacement.id,
            |_, _, _| panic!()
        )
        .is_err());
    extend(&s, 1, 0);
    assert!(!s.private_spend_attempts().unwrap()[0].reservation_active);
    s.with_state(|st| st.require_private_spend_inputs_exclusive(replacement.id))
        .unwrap();
    assert!(s
        .private_spend_submission_bytes_with_authority(context(), row.id, |_, _, _| panic!())
        .is_err());

    // A receipt after retirement disproves the original assumption. Even
    // after it detaches, never re-release these inputs to the replacement.
    s.rollback_poseidon2_v8_to(last.height, last.block_hash)
        .unwrap();
    s.apply_poseidon2_v8_launch_canonical_block_for_retained_test(
        &Poseidon2V8CanonicalBlock {
            height: tip.height,
            hash: row.id,
            parent_hash: last.block_hash,
            action_bytes: vec![row.action.clone()],
        },
        context(),
    )
    .unwrap();
    let mined = s.private_spend_attempts().unwrap().remove(0);
    assert_eq!(mined.mined_in, Some((tip.height, row.id)));
    assert!(mined.inputs_consumed && mined.tx_id.is_some());
    s.rollback_poseidon2_v8_to(last.height, last.block_hash)
        .unwrap();
    extend(&s, 2, 0);
    drop(s);
    let s = WalletStore::open(&path, "test").unwrap();
    let retired = s.private_spend_attempts().unwrap().remove(0);
    assert!(retired.reservation_active && retired.mined_in.is_none() && retired.tx_id.is_none());
    assert!(s
        .with_state(|st| st.require_private_spend_inputs_exclusive(replacement.id))
        .is_err());
    assert_disabled_recovery_refused(&s, &evidence, context(), s.poseidon2_v8_tip().unwrap());
    assert!(s
        .private_spend_submission_bytes_with_authority(context(), row.id, |_, _, _| panic!())
        .is_err());
}

#[test]
fn new_disclosures_and_detached_legacy_receipts_are_ineligible_on_reopen() {
    use StoredStatus::*;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet");
    let s = wallet(&path, 4);
    let notes = s.poseidon2_v8_owned_notes().unwrap();
    let mut rows: Vec<_> = notes
        .iter()
        .enumerate()
        .map(|(i, n)| candidate(&s, i as u8 + 1, std::slice::from_ref(n)))
        .collect();
    rows[1].status = SubmissionUncertain;
    rows[2].status = Submitted;
    rows[3].status = SubmissionUncertain;
    let start = s.poseidon2_v8_tip().unwrap();
    s.with_private_journal_mut(|st| {
        st.private_spend_attempts = rows.clone();
        Ok(())
    })
    .unwrap();
    // Exercise only the local export / submission boundary. Drop all bytes.
    // Includes a first handoff, retry of old uncertainty and retry after ACK.
    for row in &rows[..3] {
        drop(
            s.private_spend_submission_bytes_with_authority(context(), row.id, |_, _, _| Ok(()))
                .unwrap(),
        );
    }
    let mined = &rows[3];
    s.apply_poseidon2_v8_launch_canonical_block_for_retained_test(
        &Poseidon2V8CanonicalBlock {
            height: start.height + 1,
            hash: mined.id,
            parent_hash: start.block_hash,
            action_bytes: vec![mined.action.clone()],
        },
        context(),
    )
    .unwrap();
    assert!(s.private_spend_attempts().unwrap()[3].mined_in.is_some());
    s.rollback_poseidon2_v8_to(start.height, start.block_hash)
        .unwrap();
    extend(&s, LAUNCH_REFERENCE_WINDOW + 1, 0);
    drop(s);
    let s = WalletStore::open(&path, "test").unwrap();
    let tip = s.poseidon2_v8_tip().unwrap();
    assert!(s.private_spend_attempts().unwrap().iter().all(|a| a.status
        == PrivateSpendAttemptStatus::SubmissionUncertain
        && a.mined_in.is_none()
        && a.tx_id.is_none()));
    for row in &rows {
        assert_disabled_recovery_refused(
            &s,
            &disabled_evidence(row.id, row.parent_height),
            context(),
            tip,
        );
    }
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_reserved.notes,
        4
    );
    let id = rows[0].id;
    assert!(s.mark_private_spend_submitted(id, [0; 48]).is_err());
    assert_disabled_recovery_refused(&s, &disabled_evidence(id, start.height), context(), tip);
    let ack = rows[0].action_id.as_slice().try_into().unwrap();
    s.mark_private_spend_submitted(id, ack).unwrap();
    drop(s);
    let s = WalletStore::open(&path, "test").unwrap();
    assert_eq!(s.private_spend_attempts().unwrap()[0].tx_id, Some(ack));
    assert_disabled_recovery_refused(&s, &disabled_evidence(id, start.height), context(), tip);
}

#[track_caller]
fn assert_disabled_recovery_refused(
    s: &WalletStore,
    evidence: &DisabledSubmitEvidence,
    ctx: LaunchWalletContext,
    tip: Poseidon2V8CanonicalTip,
) {
    let journal = || bincode::serialize(&s.state.lock().unwrap().private_spend_attempts).unwrap();
    let before = journal();
    let file = fs::read(&s.path).unwrap();
    assert!(s
        .recover_disabled_private_spend(ctx, evidence, tip, true)
        .is_err());
    assert!(journal() == before);
    assert!(fs::read(&s.path).unwrap() == file);
}

#[test]
fn disabled_recovery_requires_exact_status_context_and_bound_action() {
    use StoredStatus::*;
    let dir = tempfile::tempdir().unwrap();
    let s = wallet(&dir.path().join("wallet"), 2);
    let mut row = candidate(&s, 1, &s.poseidon2_v8_owned_notes().unwrap());
    row.status = SubmissionUncertain;
    let evidence = disabled_evidence(row.id, row.parent_height);
    s.with_private_journal_mut(|state| {
        state.private_spend_attempts.push(row.clone());
        Ok(())
    })
    .unwrap();
    extend(&s, LAUNCH_REFERENCE_WINDOW + 1, 0);
    let tip = s.poseidon2_v8_tip().unwrap();
    assert_eq!(version(&s.path), 20);
    assert_eq!(s.private_spend_attempts().unwrap()[0].created_at_ms, None);
    let wrong = LaunchWalletContext::new([1; 32], [8; 32], [7; 64], 1, 10_000).unwrap();
    assert_disabled_recovery_refused(&s, &evidence, wrong, tip);
    let mut mismatched = disabled_evidence(row.id, row.parent_height);
    mismatched.genesis = wrong.genesis_hash();
    assert_disabled_recovery_refused(&s, &mismatched, context(), tip);
    let mut stale = tip;
    stale.block_hash[0] ^= 1;
    assert_disabled_recovery_refused(&s, &evidence, context(), stale);

    let reject = |bad: StoredPrivateAttempt| {
        s.state.lock().unwrap().private_spend_attempts[0] = bad;
        assert_disabled_recovery_refused(&s, &evidence, context(), tip);
    };
    for status in [
        Prepared,
        Candidate,
        Submitted,
        Abandoned,
        ExposureRecorded,
        RetiredDisabled,
        RetiredExposed,
    ] {
        let mut bad = row.clone();
        bad.status = status;
        if status == Prepared {
            bad.action.clear();
            bad.action_id.clear();
        }
        reject(bad);
    }
    let mut mined = row.clone();
    mined.mined_in = Some((tip.height, tip.block_hash));
    reject(mined);
    let mut swapped = row.clone();
    swapped.inputs.swap(0, 1);
    reject(swapped);
    let mut altered = row.clone();
    altered.public_binding[0] ^= 1;
    reject(altered);

    // Keep the complete action, public binding and action ID consistent.
    let (_, args) = launch_sync::private_spend_journal_projection(&row.action).unwrap();
    for detached in [true, false] {
        let mut bad = row.clone();
        let mut p = transport::decode_exact(expected(row.chain).unwrap(), &args)
            .unwrap()
            .public;
        if detached {
            p.reference_parent_hash[0] ^= 1;
            bad.parent_hash = p.reference_parent_hash;
        } else {
            p.secret_release = 1;
            p.released_secret = [4; 32];
        }
        bad.public_binding = public_from(&p).binding_bytes();
        bad.action = launch_sync::private_spend_journal_framing_fixture(&p);
        bad.action_id = launch_sync::private_spend_journal_projection(&bad.action)
            .unwrap()
            .0
            .to_vec();
        reject(bad);
    }
}

#[test]
fn disabled_recovery_refuses_partial_spend_and_revived_competing_hold() {
    let dir = tempfile::tempdir().unwrap();
    let s = wallet(&dir.path().join("wallet"), 2);
    let notes = s.poseidon2_v8_owned_notes().unwrap();
    let mut row = candidate(&s, 1, &notes);
    row.status = StoredStatus::SubmissionUncertain;
    let evidence = disabled_evidence(row.id, row.parent_height);
    let other = candidate(&s, 2, &notes[1..]);
    s.with_private_journal_mut(|state| {
        state.private_spend_attempts.push(row.clone());
        Ok(())
    })
    .unwrap();
    s.apply_poseidon2_v8_launch_canonical_block_for_retained_test(
        &Poseidon2V8CanonicalBlock {
            height: row.parent_height + 1,
            hash: other.id,
            parent_hash: row.parent_hash,
            action_bytes: vec![other.action.clone()],
        },
        context(),
    )
    .unwrap();
    extend(&s, LAUNCH_REFERENCE_WINDOW, 0);
    let view = s.private_spend_attempts().unwrap().remove(0);
    assert!(!view.inputs_consumed && view.mined_in.is_none());
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_reserved.notes,
        1
    );
    assert_disabled_recovery_refused(&s, &evidence, context(), s.poseidon2_v8_tip().unwrap());

    s.rollback_poseidon2_v8_to(row.parent_height, row.parent_hash)
        .unwrap();
    extend(&s, LAUNCH_REFERENCE_WINDOW + 1, 0);
    let tip = s.poseidon2_v8_tip().unwrap();
    let mut competing = candidate(&s, 3, &notes[1..]);
    competing.status = StoredStatus::Abandoned;
    extend(&s, LAUNCH_REFERENCE_WINDOW + 1, 0);
    s.with_private_journal_mut(|state| {
        state.private_spend_attempts.push(competing);
        Ok(())
    })
    .unwrap();
    assert!(!s.private_spend_attempts().unwrap()[1].reservation_active);
    s.rollback_poseidon2_v8_to(tip.height, tip.block_hash)
        .unwrap();
    assert!(s.private_spend_attempts().unwrap()[1].reservation_active);
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_reserved.notes,
        2
    );
    assert_disabled_recovery_refused(&s, &evidence, context(), tip);
}
