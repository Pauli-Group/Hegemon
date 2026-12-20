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
        chain: context().chain_id(),
        genesis: context().genesis_hash(),
        source: relation::relation_digest().to_vec(),
        parent_height: tip.height,
        parent_hash: tip.block_hash,
        root: tip.anchor,
        inputs,
        public_binding: public_from(&public).binding_bytes(),
        status: PrivateSpendAttemptStatus::Candidate,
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
    assert_eq!(
        s.private_spend_balance().unwrap().ordinary_reserved.notes,
        2
    );
    s.rollback_poseidon2_v8_to(last.height, last.block_hash)
        .unwrap();
    drop(s);
    let s = WalletStore::open(&path, "test").unwrap();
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
    submitted.status = PrivateSpendAttemptStatus::Submitted;
    let mut uncertain = second.clone();
    uncertain.status = PrivateSpendAttemptStatus::SubmissionUncertain;
    let mut prepared = second.clone();
    prepared.status = PrivateSpendAttemptStatus::Prepared;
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
        let original = bad.status;
        s.state.lock().unwrap().private_spend_attempts[1] = bad;
        assert!(s
            .abandon_expired_private_spend_candidates(context(), &ids, tip)
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), saved);
        let attempts = s.private_spend_attempts().unwrap();
        assert_eq!(attempts[0].status, PrivateSpendAttemptStatus::Candidate);
        assert_eq!(attempts[1].status, original);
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
        .all(|a| a.mined_in.is_none() && a.inputs_consumed));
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
    s.rollback_poseidon2_v8_to(parent.height, parent.block_hash)
        .unwrap();
    extend(&s, LAUNCH_REFERENCE_WINDOW + 1, 0);
    assert_eq!(s.poseidon2_v8_tip().unwrap(), tip);
    assert!(s.private_spend_attempts().unwrap()[1].mined_in.is_none());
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
