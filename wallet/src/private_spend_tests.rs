//! Real encryption and trusted-node wallet mirror tests. The four-byte SMZL
//! marker below is a syntax fixture, never a valid proof or native acceptance.
use super::*;
use crate::private_spend::{
    recover_private_spend_note, IssuedPrivateSpendAddresses, RecoveredPrivateSpendNote,
    StoredPrivateSpendNote,
};
use crate::{RootSecret, WalletStore};
use protocol_shielded_pool::private_spend_transport as transport;
use synthetic_crypto::private_note_encryption::{PrivateNoteCiphertext, PrivateNoteContext};
use synthetic_crypto::private_note_payload::{
    HtlcOpening, NoteOpening, NoteState, PrivateNotePayload, TreasuryOpening,
};
use transaction_circuit::private_spend::{note_commitment, Note};
use transaction_circuit::smallwood_poseidon2_v8_coinbase::{
    poseidon2_v8_single_key_authorization_digest, poseidon2_v8_words_from_canonical_bytes,
};

const CHAIN: [u8; 32] = [141; 32];
const GENESIS: [u8; 32] = [142; 32];
const INDEX: u32 = 37;
// Deterministic and deliberately unsuitable for production randomness.
struct FixtureRng(u64);
impl rand_core09::RngCore for FixtureRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}
impl rand_core09::CryptoRng for FixtureRng {}
fn keys() -> DerivedKeys {
    RootSecret::from_bytes([143; 32]).derive()
}
fn relation() -> [u8; 48] {
    transaction_circuit::private_spend::relation_digest()[..48]
        .try_into()
        .unwrap()
}
fn authority(keys: &DerivedKeys) -> [u64; 7] {
    poseidon2_v8_single_key_authorization_digest(keys.spend.poseidon2_v8_words().unwrap()).unwrap()
}
fn ordinary(keys: &DerivedKeys) -> NoteState {
    NoteState::Ordinary {
        authority: authority(keys),
    }
}
fn payload(keys: &DerivedKeys, state: NoteState, value: u64, tag: u64) -> PrivateNotePayload {
    payload_at(keys, INDEX, state, value, tag)
}
fn payload_at(
    keys: &DerivedKeys,
    index: u32,
    state: NoteState,
    value: u64,
    tag: u64,
) -> PrivateNotePayload {
    let material = keys.poseidon2_v8_address(index).unwrap();
    let mut p = PrivateNotePayload {
        recipient_index: index,
        note: NoteOpening {
            value,
            asset_id: 0,
            recipient_key: poseidon2_v8_words_from_canonical_bytes(material.pk_recipient).unwrap(),
            authorization_key: [0; 4],
            rho: [tag; 4],
            randomness: [0, 0, 0, tag + 1],
        },
        state,
    };
    let owner = p.expected_owner(CHAIN).unwrap();
    p.note.authorization_key.copy_from_slice(&owner[..4]);
    p.note.randomness[..3].copy_from_slice(&owner[4..]);
    p
}
fn commitment(p: &PrivateNotePayload) -> [u64; 7] {
    note_commitment(Note {
        value: p.note.value,
        asset_id: p.note.asset_id,
        recipient_key: p.note.recipient_key,
        authorization_key: p.note.authorization_key,
        rho: p.note.rho,
        randomness: p.note.randomness,
    })
    .unwrap()
}
fn encrypt(
    keys: &DerivedKeys,
    p: &PrivateNotePayload,
    slot: u8,
    seed: u64,
) -> PrivateNoteCiphertext {
    encrypt_at(keys, INDEX, p, slot, seed)
}
fn encrypt_at(
    keys: &DerivedKeys,
    index: u32,
    p: &PrivateNotePayload,
    slot: u8,
    seed: u64,
) -> PrivateNoteCiphertext {
    let mut bytes = [0; 56];
    for (out, word) in bytes.chunks_exact_mut(8).zip(commitment(p)) {
        out.copy_from_slice(&word.to_le_bytes());
    }
    let context = PrivateNoteContext::new(relation(), CHAIN, slot, bytes).unwrap();
    PrivateNoteCiphertext::encrypt(
        &keys.poseidon2_v8_address(index).unwrap().public_key(),
        &context,
        &p.encode(CHAIN).unwrap(),
        &mut FixtureRng(seed),
    )
    .unwrap()
}
fn issued() -> IssuedPrivateSpendAddresses {
    let mut r = IssuedPrivateSpendAddresses::default();
    r.record_issued(INDEX);
    r
}
fn htlc(keys: &DerivedKeys) -> NoteState {
    let claim_recipient = poseidon2_v8_words_from_canonical_bytes(
        keys.poseidon2_v8_address(INDEX).unwrap().pk_recipient,
    )
    .unwrap();
    NoteState::Htlc(HtlcOpening {
        nullifier_key: [3, 4, 5, 6, 7],
        hashlock: <sha2::Sha256 as sha2::Digest>::digest([15; 32]).into(),
        claim_authority: authority(keys),
        refund_authority: [12; 7],
        claim_recipient,
        refund_recipient: [14; 4],
        timeout: 90,
        secret: [15; 32],
        release_secret: 0,
    })
}
fn accumulator() -> NoteState {
    NoteState::TreasuryAccumulator(TreasuryOpening {
        policy_key: [21, 22, 23, 24, 25],
        signer_tags: [[26; 7], [27; 7], [28; 7]],
        approved: [1, 1, 0],
        selected_signer: [0; 3],
        intent: core::array::from_fn(|i| i as u64 + 1),
    })
}

#[test]
fn private_spend_scanner_real_encryption_zero_note_and_context_rejection() {
    let keys = keys();
    let p = payload(&keys, ordinary(&keys), 0, 31);
    let ct = encrypt(&keys, &p, 0, 151);
    assert_eq!(ct.as_bytes().len(), 2608);
    let recover =
        |k: &DerivedKeys, r: &IssuedPrivateSpendAddresses, rel, chain, slot, cm, raw: &[u8]| {
            recover_private_spend_note(k, r, rel, chain, slot, cm, raw).unwrap()
        };
    let got = recover(
        &keys,
        &issued(),
        relation(),
        CHAIN,
        0,
        commitment(&p),
        ct.as_bytes(),
    )
    .unwrap();
    assert_eq!(got.address_index, INDEX);
    assert_eq!(got.payload.note.value, 0);
    assert!(matches!(&got.payload.state, NoteState::Ordinary { .. }));
    assert!(recover(
        &keys,
        &IssuedPrivateSpendAddresses::default(),
        relation(),
        CHAIN,
        0,
        commitment(&p),
        ct.as_bytes()
    )
    .is_none());
    let wrong = RootSecret::from_bytes([144; 32]).derive();
    assert!(recover(
        &wrong,
        &issued(),
        relation(),
        CHAIN,
        0,
        commitment(&p),
        ct.as_bytes()
    )
    .is_none());
    assert!(recover(
        &keys,
        &issued(),
        [9; 48],
        CHAIN,
        0,
        commitment(&p),
        ct.as_bytes()
    )
    .is_none());
    assert!(recover(
        &keys,
        &issued(),
        relation(),
        [8; 32],
        0,
        commitment(&p),
        ct.as_bytes()
    )
    .is_none());
    assert!(recover(
        &keys,
        &issued(),
        relation(),
        CHAIN,
        1,
        commitment(&p),
        ct.as_bytes()
    )
    .is_none());
    let mut cm = commitment(&p);
    cm[0] ^= 1;
    assert!(recover(&keys, &issued(), relation(), CHAIN, 0, cm, ct.as_bytes()).is_none());
    let mut mismatched = payload(&keys, ordinary(&keys), 0, 32);
    mismatched.recipient_index = 38;
    let ct = encrypt(&keys, &mismatched, 0, 152);
    assert!(recover(
        &keys,
        &issued(),
        relation(),
        CHAIN,
        0,
        commitment(&mismatched),
        ct.as_bytes()
    )
    .is_none());
}

#[test]
fn private_spend_scanner_policy_payloads_roundtrip_without_ordinary_classification() {
    let keys = keys();
    let mut foreign_claim = htlc(&keys);
    if let NoteState::Htlc(opening) = &mut foreign_claim {
        opening.claim_authority[0] ^= 1;
    }
    let foreign_claim = payload(&keys, foreign_claim, 0, 40);
    assert!(crate::private_spend::validate_stored_payload_owner(&foreign_claim, &keys).is_err());
    let foreign_claim_ct = encrypt(&keys, &foreign_claim, 0, 40);
    assert!(recover_private_spend_note(
        &keys,
        &issued(),
        relation(),
        CHAIN,
        0,
        commitment(&foreign_claim),
        foreign_claim_ct.as_bytes(),
    )
    .unwrap()
    .is_none());

    for (tag, state) in [(41, htlc(&keys)), (42, accumulator())] {
        let p = payload(&keys, state, 0, tag);
        let original = p.encode(CHAIN).unwrap();
        let ct = encrypt(&keys, &p, 1, tag);
        let recovered = recover_private_spend_note(
            &keys,
            &issued(),
            relation(),
            CHAIN,
            1,
            commitment(&p),
            ct.as_bytes(),
        )
        .unwrap()
        .unwrap();
        assert!(!matches!(
            &recovered.payload.state,
            NoteState::Ordinary { .. }
        ));
        let stored =
            StoredPrivateSpendNote::new(recovered, &keys, CHAIN, commitment(&p), 0, 1, [145; 32])
                .unwrap();
        let encoded = bincode::serialize(&stored).unwrap();
        let restored: StoredPrivateSpendNote = bincode::deserialize(&encoded).unwrap();
        restored.validate(&keys).unwrap();
        assert_eq!(
            restored
                .opening()
                .unwrap()
                .encode(CHAIN)
                .unwrap()
                .as_bytes(),
            original.as_bytes()
        );
    }
    // A syntactically valid ordinary payload owned by another authority cannot
    // become a spendable stored record just because its ciphertext is readable.
    let bad = payload(&keys, NoteState::Ordinary { authority: [2; 7] }, 0, 43);
    let ct = encrypt(&keys, &bad, 0, 43);
    assert!(recover_private_spend_note(
        &keys,
        &issued(),
        relation(),
        CHAIN,
        0,
        commitment(&bad),
        ct.as_bytes()
    )
    .unwrap()
    .is_none());
    let cm = commitment(&bad);
    assert!(StoredPrivateSpendNote::new(
        RecoveredPrivateSpendNote {
            address_index: INDEX,
            payload: bad,
        },
        &keys,
        CHAIN,
        cm,
        0,
        1,
        [145; 32],
    )
    .is_err());
}

fn context() -> LaunchWalletContext {
    LaunchWalletContext::new(CHAIN, GENESIS, [146; 64], 1, 100).unwrap()
}
fn action(
    parent: Poseidon2V8CanonicalTip,
    keys: &DerivedKeys,
    notes: [PrivateNotePayload; 2],
    nullifiers: [[u64; 7]; 2],
    seed: u64,
) -> Vec<u8> {
    action_to(parent, [keys, keys], notes, nullifiers, 0, seed)
}
fn action_to(
    parent: Poseidon2V8CanonicalTip,
    recipients: [&DerivedKeys; 2],
    notes: [PrivateNotePayload; 2],
    nullifiers: [[u64; 7]; 2],
    fee: u64,
    seed: u64,
) -> Vec<u8> {
    let ciphertexts = [
        encrypt_at(recipients[0], notes[0].recipient_index, &notes[0], 0, seed),
        encrypt_at(
            recipients[1],
            notes[1].recipient_index,
            &notes[1],
            1,
            seed + 1,
        ),
    ];
    let public = transport::PublicStatement {
        relation_digest: relation(),
        chain_id: CHAIN,
        reference_parent_hash: parent.block_hash,
        reference_parent_height: parent.height,
        merkle_root: parent.anchor,
        fee,
        nullifiers,
        commitments: notes.each_ref().map(commitment),
        ciphertext_commitments: ciphertexts
            .each_ref()
            .map(|ct| ciphertext_hash_bytes(ct.as_bytes())),
        secret_release: 0,
        released_secret: [0; 32],
    };
    // This marker tests framing/projection ONLY. No native proof verifier runs.
    let args = transport::encode(
        &public,
        ciphertexts.each_ref().map(|ct| ct.as_bytes()),
        b"SMZL",
    )
    .unwrap();
    let mut wire = PendingActionWire {
        tx_hash: [0; 48],
        binding: PendingVersionBinding {
            circuit: transport::CIRCUIT_VERSION,
            crypto: transport::CRYPTO_SUITE,
        },
        family_id: FAMILY_SHIELDED_POOL,
        action_id: transport::ACTION_ID,
        anchor: [0; 48],
        nullifiers: vec![],
        commitments: vec![],
        ciphertext_hashes: public.ciphertext_commitments.to_vec(),
        ciphertext_sizes: vec![2608; 2],
        public_args: args,
        fee,
        candidate_artifact: None,
    };
    wire.tx_hash = pending_action_hash(&wire);
    wire.encode()
}
fn block(
    parent: Poseidon2V8CanonicalTip,
    marker: u8,
    actions: Vec<Vec<u8>>,
) -> Poseidon2V8CanonicalBlock {
    Poseidon2V8CanonicalBlock {
        height: parent.height + 1,
        hash: [marker; 32],
        parent_hash: parent.block_hash,
        action_bytes: actions,
    }
}

struct StaleChange {
    backup: std::path::PathBuf,
    live: WalletStore,
    received: Poseidon2V8CanonicalBlock,
    spent: Poseidon2V8CanonicalBlock,
    change: u32,
}

impl StaleChange {
    fn restore(&self, path: &std::path::Path, lookahead: u32) -> WalletStore {
        let store = WalletStore::recover_private_spend_with_lookahead(
            &self.backup,
            "test",
            path,
            "fresh",
            lookahead,
        )
        .unwrap();
        self.replay(&store);
        store
    }

    fn replay(&self, store: &WalletStore) {
        store
            .ensure_poseidon2_v8_launch_genesis_for_retained_test(context(), [1; 7])
            .unwrap();
        for block in [&self.received, &self.spent] {
            apply_recovery_block(store, block);
        }
    }
}

fn apply_recovery_block(store: &WalletStore, block: &Poseidon2V8CanonicalBlock) {
    store
        .apply_poseidon2_v8_launch_canonical_block_for_retained_test(block, context())
        .unwrap();
}

fn available(store: &WalletStore) -> crate::store::BalanceAmount {
    store.private_spend_balance().unwrap().ordinary_available
}

fn stale_change(directory: &std::path::Path) -> StaleChange {
    // Real encrypted notes, synthetic block framing. No proof or node is used.
    let path = directory.join("live.wallet");
    let backup = directory.join("before-send.wallet");
    let live =
        WalletStore::create_from_root(&path, "test", RootSecret::from_bytes([143; 32])).unwrap();
    let owner = keys();
    let other = RootSecret::from_bytes([144; 32]).derive();
    live.private_spend_address(0).unwrap();
    live.ensure_poseidon2_v8_launch_genesis_for_retained_test(context(), [1; 7])
        .unwrap();
    let genesis = live.poseidon2_v8_tip().unwrap();
    let received = block(
        genesis,
        151,
        vec![action_to(
            genesis,
            [&owner, &other],
            [
                payload_at(&owner, 0, ordinary(&owner), 100_000_000, 101),
                payload_at(&other, 0, ordinary(&other), 0, 102),
            ],
            [[71; 7], [72; 7]],
            0,
            161,
        )],
    );
    apply_recovery_block(&live, &received);
    assert_eq!(available(&live).atoms, 100_000_000);
    std::fs::copy(&path, &backup).unwrap();

    // Two unused destinations (e.g. cancelled builds) precede the change.
    for expected in 1..=2 {
        assert_eq!(
            live.next_private_spend_address().unwrap().diversifier_index,
            expected
        );
    }
    let change = live.next_private_spend_address().unwrap().diversifier_index;
    assert_eq!(change, 3);
    let parent = live.poseidon2_v8_tip().unwrap();
    let spent = block(
        parent,
        152,
        vec![action_to(
            parent,
            [&other, &owner],
            [
                payload_at(&other, 1, ordinary(&other), 50_000_000, 103),
                payload_at(&owner, change, ordinary(&owner), 49_999_000, 104),
            ],
            [live.private_spend_notes().unwrap()[0].nullifier, [73; 7]],
            1000,
            163,
        )],
    );
    apply_recovery_block(&live, &spent);
    StaleChange {
        backup,
        live,
        received,
        spent,
        change,
    }
}

#[test]
fn private_spend_recovery_restores_change_from_an_older_encrypted_backup() {
    use std::fs;
    let directory = tempfile::tempdir().unwrap();
    let fixture = stale_change(directory.path());
    let StaleChange {
        backup,
        live,
        received,
        spent,
        ..
    } = &fixture;
    let change = fixture.change;
    let original = fs::read(backup).unwrap();
    let expected = available(live);
    assert_eq!((expected.atoms, expected.notes), (49_999_000, 1));
    let stale = WalletStore::recover_keys_to_fresh_wallet(
        backup,
        "test",
        directory.path().join("stale.wallet"),
        "fresh",
    )
    .unwrap();
    fixture.replay(&stale);
    assert_eq!(available(&stale).atoms, 0);
    assert!(stale.extend_private_spend_recovery(1, change).is_err());
    assert_eq!(
        stale.poseidon2_v8_tip().unwrap(),
        live.poseidon2_v8_tip().unwrap()
    );

    // The default restore window survives a process restart. Only an
    // authenticated hit advances the cursor, never all 20 trial indices.
    let automatic = directory.path().join("automatic.wallet");
    let auto =
        WalletStore::recover_private_spend_with_lookahead(backup, "test", &automatic, "fresh", 20)
            .unwrap();
    assert_eq!(auto.private_spend_restore_search().unwrap(), Some((1, 20)));
    drop(auto);
    let auto = WalletStore::open(&automatic, "fresh").unwrap();
    fixture.replay(&auto);
    assert_eq!(available(&auto), expected);
    drop(auto);
    let auto = WalletStore::open(&automatic, "fresh").unwrap();
    assert_eq!(
        auto.next_private_spend_address().unwrap().diversifier_index,
        change + 1
    );
    assert_eq!(available(&auto), expected);

    let destination = directory.path().join("recovered.wallet");
    let fresh =
        WalletStore::recover_keys_to_fresh_wallet(backup, "test", &destination, "fresh").unwrap();
    fresh.extend_private_spend_recovery(1, change).unwrap();
    drop(fresh);
    let restored = WalletStore::open(&destination, "fresh").unwrap();
    fixture.replay(&restored);
    assert_eq!(available(&restored), expected);
    // The daemon and CLI use the same amount and metadata projection.
    let display = restored.private_spend_balance_json().unwrap();
    assert_eq!(display["ordinary_available"]["atoms"], "49999000");
    assert_eq!(display["synced_hash"], hex::encode(spent.hash));
    let unspent = restored.private_spend_notes_json(false).unwrap();
    assert_eq!(unspent.as_array().unwrap().len(), 1);
    assert_eq!(unspent[0]["atoms"], "49999000");
    assert_eq!(unspent[0]["created_height"], spent.height);
    let history = restored.private_spend_notes_json(true).unwrap();
    assert_eq!(history.as_array().unwrap().len(), 2);
    assert_eq!(history[0]["spent"], true);
    assert_eq!(history[1], unspent[0]);
    drop(restored);
    let reopened = WalletStore::open(&destination, "fresh").unwrap();
    assert_eq!(available(&reopened), expected);
    assert_eq!(
        reopened
            .next_private_spend_address()
            .unwrap()
            .diversifier_index,
        change + 1
    );
    reopened
        .rollback_poseidon2_v8_to(received.height, received.hash)
        .unwrap();
    assert_eq!(available(&reopened).atoms, 100_000_000);
    let rolled_back = reopened.private_spend_notes_json(true).unwrap();
    assert_eq!(rolled_back.as_array().unwrap().len(), 1);
    assert_eq!(rolled_back[0]["spent"], false);
    apply_recovery_block(&reopened, spent);
    assert_eq!(available(&reopened), expected);
    assert_eq!(reopened.private_spend_notes_json(true).unwrap(), history);
    let notes = reopened.private_spend_notes().unwrap();
    assert_eq!(notes.len(), 2);
    assert!(notes[0].spent && !notes[1].spent);
    assert_eq!(notes[1].opening().unwrap().recipient_index, change);
    assert_eq!(
        notes[1].commitment,
        live.private_spend_notes().unwrap()[1].commitment
    );
    assert_eq!(fs::read(backup).unwrap(), original);
}

#[test]
fn private_spend_replay_restores_encrypted_change_after_interrupted_suffix() {
    let directory = tempfile::tempdir().unwrap();
    let fixture = stale_change(directory.path());
    let destination = directory.path().join("checkpointed.wallet");
    let fresh = WalletStore::recover_private_spend_with_lookahead(
        &fixture.backup,
        "test",
        &destination,
        "fresh",
        20,
    )
    .unwrap();
    fresh
        .ensure_poseidon2_v8_launch_genesis_for_retained_test(context(), [1; 7])
        .unwrap();
    let before = std::fs::read(&destination).unwrap();
    let mut replay = fresh.start_private_spend_replay().unwrap();
    replay
        .apply_retained_test(&fixture.received, context())
        .unwrap();
    replay
        .apply_retained_test(&fixture.spent, context())
        .unwrap();
    // No complete checkpoint yet. Dropping must not persist the scanned
    // notes, discovered change index, or an advanced chain tip separately.
    assert_eq!(std::fs::read(&destination).unwrap(), before);
    drop(replay);
    let reopened = WalletStore::open(&destination, "fresh").unwrap();
    assert_eq!(reopened.poseidon2_v8_tip().unwrap().height, 0);
    assert_eq!(available(&reopened).atoms, 0);
    assert_eq!(
        reopened.private_spend_restore_search().unwrap(),
        Some((1, 20))
    );
    let mut replay = reopened.start_private_spend_replay().unwrap();
    replay
        .apply_retained_test(&fixture.received, context())
        .unwrap();
    replay
        .apply_retained_test(&fixture.spent, context())
        .unwrap();
    let finished = replay.finish().unwrap();
    assert_eq!(available(&finished), available(&fixture.live));
    assert_eq!(
        finished.private_spend_notes_json(true).unwrap(),
        fixture.live.private_spend_notes_json(true).unwrap()
    );
    drop(finished);
    let reopened = WalletStore::open(&destination, "fresh").unwrap();
    assert_eq!(available(&reopened).atoms, 49_999_000);
    assert_eq!(
        reopened
            .next_private_spend_address()
            .unwrap()
            .diversifier_index,
        fixture.change + 1
    );
}

#[test]
fn private_spend_recovery_from_partial_backup_keeps_earlier_gaps_across_reorg() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = stale_change(dir.path());
    let owner = keys();
    let other = RootSecret::from_bytes([144; 32]).derive();
    let parent = fixture.live.poseidon2_v8_tip().unwrap();
    let delayed = block(
        parent,
        153,
        vec![action_to(
            parent,
            [&owner, &other],
            [
                payload_at(&owner, 2, ordinary(&owner), 1_000_000, 105),
                payload_at(&other, 2, ordinary(&other), 0, 106),
            ],
            [[74; 7], [75; 7]],
            0,
            165,
        )],
    );
    apply_recovery_block(&fixture.live, &delayed);
    let expected = fixture.live.private_spend_notes_json(true).unwrap();

    // Interrupt immediately after the discovery at 3. A backup of this
    // prefix must still find the later payment at 2 on a fresh replay.
    let partial = dir.path().join("partial.wallet");
    let first = fixture.restore(&partial, 20);
    assert_eq!(available(&first).atoms, 49_999_000);
    drop(first);
    let saved = std::fs::read(&partial).unwrap();
    let path = dir.path().join("again.wallet");
    let again =
        WalletStore::recover_private_spend_with_lookahead(&partial, "fresh", &path, "again", 20)
            .unwrap();
    fixture.replay(&again);
    apply_recovery_block(&again, &delayed);
    assert_eq!(available(&again).atoms, 50_999_000);
    assert_eq!(again.private_spend_notes_json(true).unwrap(), expected);
    assert_eq!(std::fs::read(&partial).unwrap(), saved);
    drop(again);

    // Resume the interrupted file directly and detach both discoveries.
    // The cursor must not rewind and replay must not double-count either note.
    let first = WalletStore::open(&partial, "fresh").unwrap();
    apply_recovery_block(&first, &delayed);
    assert_eq!(first.private_spend_notes_json(true).unwrap(), expected);
    first
        .rollback_poseidon2_v8_to(fixture.received.height, fixture.received.hash)
        .unwrap();
    drop(first);
    let resumed = WalletStore::open(&partial, "fresh").unwrap();
    assert_eq!(available(&resumed).atoms, 100_000_000);
    assert_eq!(
        resumed
            .next_private_spend_address()
            .unwrap()
            .diversifier_index,
        4
    );
    apply_recovery_block(&resumed, &fixture.spent);
    apply_recovery_block(&resumed, &delayed);
    assert_eq!(resumed.private_spend_notes_json(true).unwrap(), expected);
}

#[test]
fn private_spend_recovery_second_change_requires_coverage_of_its_own_index() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = stale_change(dir.path());
    let owner = keys();
    let other = RootSecret::from_bytes([144; 32]).derive();
    let live = &fixture.live;
    let next = live.next_private_spend_address().unwrap().diversifier_index;
    assert_eq!(next, 4);
    let parent = live.poseidon2_v8_tip().unwrap();
    let second = block(
        parent,
        154,
        vec![action_to(
            parent,
            [&other, &owner],
            [
                payload_at(&other, 2, ordinary(&other), 20_000_000, 107),
                payload_at(&owner, next, ordinary(&owner), 29_998_000, 108),
            ],
            [live.private_spend_notes().unwrap()[1].nullifier, [76; 7]],
            1000,
            167,
        )],
    );
    apply_recovery_block(live, &second);
    assert_eq!(available(live).atoms, 29_998_000);
    let narrow = fixture.restore(&dir.path().join("narrow.wallet"), 3);
    assert_eq!(available(&narrow).atoms, 49_999_000);
    apply_recovery_block(&narrow, &second);
    assert_eq!(available(&narrow).atoms, 0);
    assert_eq!(narrow.private_spend_restore_search().unwrap(), Some((1, 3)));
    let wide = fixture.restore(&dir.path().join("wide.wallet"), 4);
    apply_recovery_block(&wide, &second);
    assert_eq!(available(&wide), available(live));
    assert_eq!(
        wide.private_spend_notes_json(true).unwrap(),
        live.private_spend_notes_json(true).unwrap()
    );
    assert_eq!(
        wide.next_private_spend_address().unwrap().diversifier_index,
        5
    );
}

#[test]
fn private_spend_recovery_miss_and_failed_discovery_leave_cursor_unchanged() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let fixture = stale_change(dir.path());
    let miss_path = dir.path().join("miss.wallet");
    let miss = fixture.restore(&miss_path, 2);
    assert_eq!(available(&miss).atoms, 0);
    drop(miss);
    let miss = WalletStore::open(&miss_path, "fresh").unwrap();
    assert_eq!(
        miss.next_private_spend_address().unwrap().diversifier_index,
        1
    );

    let path = dir.path().join("retry.wallet");
    let store = WalletStore::recover_private_spend_with_lookahead(
        &fixture.backup,
        "test",
        &path,
        "fresh",
        3,
    )
    .unwrap();
    store
        .ensure_poseidon2_v8_launch_genesis_for_retained_test(context(), [1; 7])
        .unwrap();
    apply_recovery_block(&store, &fixture.received);
    let before = fs::read(&path).unwrap();
    let tip = store.poseidon2_v8_tip().unwrap();
    // A directory at the destination forces atomic replacement to fail.
    let saved = dir.path().join("saved.wallet");
    fs::rename(&path, &saved).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(matches!(
        store
            .apply_poseidon2_v8_launch_canonical_block_for_retained_test(&fixture.spent, context()),
        Err(crate::WalletError::Serialization(_))
    ));
    fs::remove_dir(&path).unwrap();
    fs::rename(&saved, &path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(store.poseidon2_v8_tip().unwrap(), tip);
    assert_eq!(available(&store).atoms, 100_000_000);
    assert_eq!(
        store
            .next_private_spend_address()
            .unwrap()
            .diversifier_index,
        1
    );
    apply_recovery_block(&store, &fixture.spent);
    assert_eq!(available(&store), available(&fixture.live));
    assert_eq!(
        store
            .next_private_spend_address()
            .unwrap()
            .diversifier_index,
        4
    );
}

#[cfg(test)]
mod solo_recovery {
    use super::*;
    use crate::private_spend_build::{
        prepare, OutputRequest, SpendInput, SpendOperation, SpendReference,
    };
    use std::{fs, path::Path};

    const HEIGHT: u64 = 4096;

    fn destination(root: &DerivedKeys, chain: [u8; 32], height: u64) -> crate::ShieldedAddress {
        root.solo_payout_keys(chain, height)
            .poseidon2_v8_address(0)
            .unwrap()
            .shielded_address()
    }

    fn synced_copy(path: &Path) -> Vec<Poseidon2V8CanonicalBlock> {
        let wallet =
            WalletStore::create_from_root(path, "source", RootSecret::from_bytes([143; 32]))
                .unwrap();
        sync_transfers(&wallet)
    }

    // Five ordinary transfers. The schedule height is independent of both
    // inclusion heights. Every output uses index zero in its own key domain.
    fn sync_transfers(wallet: &WalletStore) -> Vec<Poseidon2V8CanonicalBlock> {
        wallet.private_spend_address(0).unwrap();
        wallet
            .ensure_poseidon2_v8_launch_genesis_for_retained_test(context(), [1; 7])
            .unwrap();
        let root = wallet.derived_keys().unwrap().unwrap();
        let child = root.solo_payout_keys(CHAIN, HEIGHT);
        let other = RootSecret::from_bytes([144; 32]).derive();
        let other_chain = root.solo_payout_keys([145; 32], HEIGHT);
        let other_height = root.solo_payout_keys(CHAIN, 3);
        let schedule = wallet.solo_payout_schedule(CHAIN, HEIGHT, 1).unwrap();
        assert_eq!(
            schedule.address_at(HEIGHT).unwrap(),
            &destination(&root, CHAIN, HEIGHT)
        );
        let mut blocks = Vec::new();
        for (recipients, values) in [
            ([&other, &other], [1, 2]),
            ([&child, &other], [60_000, 3]),
            ([&other_height, &other_chain], [4, 5]),
            ([&other, &child], [6, 40_000]),
            ([&root, &other], [10_000, 7]),
        ] {
            let tip = wallet.poseidon2_v8_tip().unwrap();
            let tag = 200 + 2 * tip.height;
            let payment = action_to(
                tip,
                recipients,
                [0, 1].map(|i| {
                    payload_at(
                        recipients[i],
                        0,
                        ordinary(recipients[i]),
                        values[i],
                        tag + i as u64,
                    )
                }),
                [[tag; 7], [tag + 1; 7]],
                0,
                tag,
            );
            let next = block(tip, 180 + tip.height as u8, vec![payment]);
            apply_recovery_block(wallet, &next);
            blocks.push(next);
        }
        assert_eq!(
            (available(wallet).atoms, available(wallet).notes),
            (10_000, 1)
        );
        assert_eq!(wallet.private_spend_notes().unwrap()[0].position, 8);
        blocks
    }

    #[test]
    fn private_spend_solo_recovery_honors_explicit_start_across_a_replaced_birthday() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("birthday.wallet");
        // H3 was observed before creation, then replaced by a branch with a
        // transfer at H2. The caller's inclusive start controls this scan.
        let wallet =
            WalletStore::create_full_at_tip(&path, "source", GENESIS, 3, [222; 32]).unwrap();
        let blocks = sync_transfers(&wallet);
        let address = destination(&wallet.derived_keys().unwrap().unwrap(), CHAIN, HEIGHT);
        drop(wallet);
        let source = WalletStore::open_read_only(&path, "source").unwrap();
        let mut later = source
            .begin_solo_recovery(context(), HEIGHT, &address, 4)
            .unwrap();
        for block in &blocks[3..] {
            later.scan_for_retained_test(block).unwrap();
        }
        let preview = later.preview().unwrap();
        assert_eq!(preview["from_height"], 4);
        assert_eq!(preview["matches"].as_array().unwrap().len(), 1);
        assert_eq!(preview["matches"][0]["created_height"], 4);
        let mut earlier = source
            .begin_solo_recovery(context(), HEIGHT, &address, 2)
            .unwrap();
        for block in &blocks[1..] {
            earlier.scan_for_retained_test(block).unwrap();
        }
        let saved = dir.path().join("saved.wallet");
        earlier.save_to(&saved, "new").unwrap();
        let copy = WalletStore::open_read_only(&saved, "new").unwrap();
        assert_eq!(
            copy.private_spend_balance_json().unwrap()["birthday_height"],
            3
        );
        assert_eq!(available(&copy).atoms, 110_000);
    }

    #[test]
    fn private_spend_solo_recovery_refuses_overwrite_and_changed_source_at_same_tip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.wallet");
        let blocks = synced_copy(&path);
        let source = WalletStore::open_read_only(&path, "source").unwrap();
        let address = destination(&keys(), CHAIN, HEIGHT);
        let scan = || {
            let mut recovery = source
                .begin_solo_recovery(context(), HEIGHT, &address, 2)
                .unwrap();
            for block in &blocks[1..] {
                recovery.scan_for_retained_test(block).unwrap();
            }
            recovery
        };
        let existing = dir.path().join("existing.wallet");
        fs::write(&existing, b"preserve").unwrap();
        let before = fs::read(&path).unwrap();
        assert!(scan().save_to(&existing, "new").is_err());
        assert!(scan().save_to(&path, "new").is_err());
        assert_eq!(fs::read(&existing).unwrap(), b"preserve");
        assert_eq!(fs::read(&path).unwrap(), before);

        let stale = scan();
        let writer = WalletStore::open(&path, "source").unwrap();
        writer.next_private_spend_address().unwrap();
        assert_eq!(writer.poseidon2_v8_tip().unwrap(), stale.tip());
        drop(writer);
        let after = fs::read(&path).unwrap();
        assert_ne!(before, after);
        let unused = dir.path().join("stale.wallet");
        assert!(stale.save_to(&unused, "new").is_err());
        assert!(!unused.exists());
        assert_eq!(fs::read(&path).unwrap(), after);
    }

    #[test]
    fn private_spend_solo_recovery_validates_destination_and_requires_complete_scan() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.wallet");
        let blocks = synced_copy(&path);
        let bytes = fs::read(&path).unwrap();
        let source = WalletStore::open_read_only(&path, "source").unwrap();
        let root = keys();
        let other = RootSecret::from_bytes([144; 32]).derive();
        let address = destination(&root, CHAIN, HEIGHT);
        for wrong in [
            destination(&root, CHAIN, HEIGHT - 1),
            destination(&root, [145; 32], HEIGHT),
            destination(&other, CHAIN, HEIGHT),
            source.primary_address().unwrap(),
        ] {
            assert!(source
                .begin_solo_recovery(context(), HEIGHT, &wrong, 2)
                .is_err());
        }
        assert!(source
            .begin_solo_recovery(context(), 2, &address, 2)
            .is_err());
        // The synthetic actions use a framing marker. Only the test scanner
        // may accept them, even with an exact match to the local journal.
        let mut production = source
            .begin_solo_recovery(context(), HEIGHT, &address, 2)
            .unwrap();
        assert!(production.scan(&blocks[1]).is_err());
        let mut incomplete = source
            .begin_solo_recovery(context(), HEIGHT, &address, 2)
            .unwrap();
        incomplete.scan_for_retained_test(&blocks[1]).unwrap();
        assert!(incomplete.preview().is_err());
        assert!(incomplete.scan_for_retained_test(&blocks[3]).is_err());
        let mut fork = source
            .begin_solo_recovery(context(), HEIGHT, &address, 2)
            .unwrap();
        let mut wrong = blocks[1].clone();
        wrong.hash[0] ^= 1;
        assert!(fork.scan_for_retained_test(&wrong).is_err());

        // Starting after the last child payment sees only the primary payment.
        let mut empty = source
            .begin_solo_recovery(context(), HEIGHT, &address, 5)
            .unwrap();
        empty.scan_for_retained_test(&blocks[4]).unwrap();
        assert!(empty.preview().unwrap()["matches"]
            .as_array()
            .unwrap()
            .is_empty());
        let unused = dir.path().join("empty.wallet");
        assert!(empty.save_to(&unused, "empty").is_err());
        assert!(!unused.exists());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn private_spend_solo_recovery_bootstrap_preserves_selection_and_rejects_relabeling() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("before");
        let blocks = synced_copy(&path);
        let source = WalletStore::open_read_only(&path, "source").unwrap();
        let address = destination(&keys(), CHAIN, HEIGHT);
        let mut recovery = source
            .begin_solo_recovery(context(), HEIGHT, &address, 2)
            .unwrap();
        for block in &blocks[1..] {
            recovery.scan_for_retained_test(block).unwrap();
        }
        let saved = dir.path().join("opt-in");
        recovery.save_to(&saved, "copy").unwrap();
        let mut bytes = fs::read(&saved).unwrap();
        assert_eq!(&bytes[..4], &23u32.to_le_bytes());
        bytes[..4].copy_from_slice(&22u32.to_le_bytes());
        let mislabeled = dir.path().join("mislabeled");
        fs::write(&mislabeled, bytes).unwrap();
        assert!(WalletStore::open_read_only(&mislabeled, "copy").is_err());

        let restored = dir.path().join("fresh");
        let store =
            WalletStore::recover_private_spend_with_lookahead(&saved, "copy", &restored, "new", 2)
                .unwrap();
        assert!(store.private_spend_notes().unwrap().is_empty());
        let other = LaunchWalletContext::new([12; 32], GENESIS, [7; 64], 1, 100).unwrap();
        assert!(store
            .initialize_pinned_launch_context_for_retained_test(other)
            .is_err());
        store
            .ensure_poseidon2_v8_launch_genesis_for_retained_test(context(), [1; 7])
            .unwrap();
        for block in &blocks {
            apply_recovery_block(&store, block);
        }
        drop(store);
        let reopened = WalletStore::open_read_only(&restored, "new").unwrap();
        assert_eq!(available(&reopened).atoms, 110_000);
        assert_eq!(
            reopened.private_spend_restore_search().unwrap(),
            Some((1, 2))
        );
        let child = reopened
            .private_spend_notes()
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(child.solo_height, Some(HEIGHT));
        let mut mislabeled = child.clone();
        mislabeled.solo_height = Some(HEIGHT - 1);
        assert!(mislabeled.validate(&keys()).is_err());
        mislabeled.solo_height = None;
        assert!(mislabeled.validate(&keys()).is_err());
    }

    #[test]
    fn private_spend_solo_recovery_preserves_primary_and_spends_with_the_scheduled_key() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("source.wallet");
        let blocks = synced_copy(&original);
        let before = fs::read(&original).unwrap();
        let root = keys();
        let address = destination(&root, CHAIN, HEIGHT);
        let path = dir.path().join("recovered.wallet");
        let source = WalletStore::open_read_only(&original, "source").unwrap();
        let mut recovery = source
            .begin_solo_recovery(context(), HEIGHT, &address, 2)
            .unwrap();
        for block in &blocks[1..] {
            recovery.scan_for_retained_test(block).unwrap();
        }
        let preview = recovery.preview().unwrap();
        assert_eq!(preview["destination_verified"], true);
        assert_eq!(preview["saved"], false);
        assert_eq!(preview["schedule_height"], HEIGHT);
        assert_eq!(preview["synced_height"], 5);
        assert_eq!(preview["synced_hash"], hex::encode(blocks[4].hash));
        let matches = preview["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 2);
        for (row, height, position, atoms) in
            [(&matches[0], 2, 2, "60000"), (&matches[1], 4, 7, "40000")]
        {
            assert_eq!(row["created_height"], height);
            assert_eq!(row["position"], position);
            assert_eq!(row["atoms"], atoms);
            assert_eq!(row["spent"], false);
            assert_eq!(row["reserved"], false);
        }
        recovery.save_to(&path, "recovered").unwrap();
        assert_eq!(fs::read(&original).unwrap(), before);
        assert_eq!(available(&source).atoms, 10_000);

        let store = WalletStore::open(&path, "recovered").unwrap();
        assert_eq!(
            store.poseidon2_v8_tip().unwrap(),
            source.poseidon2_v8_tip().unwrap()
        );
        assert_eq!(
            (available(&store).atoms, available(&store).notes),
            (110_000, 3)
        );
        assert_eq!(
            store
                .next_private_spend_address()
                .unwrap()
                .diversifier_index,
            1
        );
        let notes = store.private_spend_notes().unwrap();
        let note_at = |position| notes.iter().find(|n| n.position == position).unwrap();
        let child = note_at(2);
        let primary = note_at(8);
        assert_eq!(child.solo_height, Some(HEIGHT));
        assert_eq!(note_at(7).solo_height, Some(HEIGHT));
        assert_eq!(primary.solo_height, None);
        for (row, note) in matches.iter().zip([child, note_at(7)]) {
            assert_eq!(
                row["commitment"],
                hex::encode(note.commitment.map(u64::to_le_bytes).as_flattened())
            );
        }

        // Use the same input API as the CLI. A root and a child input share
        // one canonical anchor, and each needs its own spending authority.
        let tip = store.poseidon2_v8_tip().unwrap();
        let path_for = |n: &StoredPrivateSpendNote| {
            let witness = store
                .poseidon2_v8_canonical_note_witness_at(n.commitment, n.position)
                .unwrap()
                .unwrap();
            assert_eq!(witness.anchor, tip.anchor);
            witness.path
        };
        for height in [None, Some(2), Some(HEIGHT + 1)] {
            let mut wrong = child.clone();
            wrong.solo_height = height;
            assert!(SpendInput::stored(&wrong, &root, path_for(child)).is_err());
        }
        let other = RootSecret::from_bytes([144; 32]).derive();
        assert!(SpendInput::stored(child, &other, path_for(child)).is_err());
        let prepared = prepare(
            SpendReference {
                chain_id: CHAIN,
                parent_hash: tip.block_hash,
                parent_height: tip.height,
                merkle_root: tip.anchor,
            },
            1000,
            [child, primary].map(|note| SpendInput::stored(note, &root, path_for(note)).unwrap()),
            [
                OutputRequest {
                    recipient: other.poseidon2_v8_address(0).unwrap().shielded_address(),
                    value: 69_000,
                },
                OutputRequest {
                    recipient: store.primary_address().unwrap(),
                    value: 0,
                },
            ],
            SpendOperation::Ordinary,
        )
        .unwrap();
        let nullifiers = prepared.public_statement().nullifiers;
        assert_eq!(nullifiers, [child.nullifier, primary.nullifier]);
        let id = store.reserve_private_spend(context(), &prepared).unwrap();
        assert!(store.reserve_private_spend(context(), &prepared).is_err());
        let history = store.private_spend_notes_json(true).unwrap();
        drop(store);

        let snapshot = WalletStore::open_read_only(&path, "recovered").unwrap();
        let mut repeat = snapshot
            .begin_solo_recovery(context(), HEIGHT, &address, 2)
            .unwrap();
        for block in &blocks[1..] {
            repeat.scan_for_retained_test(block).unwrap();
        }
        let repeated = repeat.preview().unwrap();
        assert_eq!(repeated["matches"].as_array().unwrap().len(), 2);
        assert_eq!(repeated["matches"][0]["reserved"], true);
        assert_eq!(repeated["matches"][1]["reserved"], false);
        let saved = dir.path().join("repeated.wallet");
        repeat.save_to(&saved, "repeated").unwrap();
        let store = WalletStore::open(&saved, "repeated").unwrap();
        assert_eq!(store.private_spend_notes_json(true).unwrap(), history);
        assert_eq!(store.private_spend_attempts().unwrap()[0].id, id);
        assert_eq!(
            store
                .private_spend_balance()
                .unwrap()
                .ordinary_reserved
                .atoms,
            70_000
        );
        assert_eq!(available(&store).atoms, 40_000);
        assert!(store.reserve_private_spend(context(), &prepared).is_err());

        // A synthetic competing transfer consumes these two inputs. The
        // prepared attempt stays local. Neither a proof nor an RPC is used.
        let spent = block(
            tip,
            190,
            vec![action_to(
                tip,
                [&other, &other],
                [
                    payload_at(&other, 0, ordinary(&other), 69_000, 222),
                    payload_at(&other, 0, ordinary(&other), 0, 223),
                ],
                nullifiers,
                1000,
                222,
            )],
        );
        apply_recovery_block(&store, &spent);
        assert!(store.private_spend_attempts().unwrap()[0].inputs_consumed);
        assert_eq!(
            store
                .private_spend_balance()
                .unwrap()
                .ordinary_reserved
                .atoms,
            0
        );
        assert_eq!(available(&store).atoms, 40_000);
        drop(store);
        let spent_snapshot = WalletStore::open_read_only(&saved, "repeated").unwrap();
        let mut rescan = spent_snapshot
            .begin_solo_recovery(context(), HEIGHT, &address, 2)
            .unwrap();
        for block in blocks[1..].iter().chain([&spent]) {
            rescan.scan_for_retained_test(block).unwrap();
        }
        let rows = rescan.preview().unwrap();
        assert_eq!(rows["matches"][0]["spent"], true);
        assert_eq!(rows["matches"][1]["spent"], false);
        let store = WalletStore::open(&saved, "repeated").unwrap();
        store
            .rollback_poseidon2_v8_to(tip.height, tip.block_hash)
            .unwrap();
        assert_eq!(store.private_spend_notes_json(true).unwrap(), history);
        store.cancel_private_spend_preparation(id).unwrap();
        assert_eq!(available(&store).atoms, 110_000);

        // Reopen after detaching both old payments. The opt-in must recover
        // the replay as well as a new transfer to this same scheduled child.
        store.rollback_poseidon2_v8_to(1, blocks[0].hash).unwrap();
        drop(store);
        let store = WalletStore::open(&saved, "repeated").unwrap();
        assert!(store.private_spend_notes().unwrap().is_empty());
        for block in &blocks[1..] {
            apply_recovery_block(&store, block);
        }
        assert_eq!(available(&store).atoms, 110_000);
        let owner = root.solo_payout_keys(CHAIN, HEIGHT);
        let later = block(
            tip,
            191,
            vec![action_to(
                tip,
                [&owner, &root],
                [
                    payload_at(&owner, 0, ordinary(&owner), 30_000, 224),
                    payload_at(&root, 0, ordinary(&root), 1_000, 225),
                ],
                [[224; 7], [225; 7]],
                0,
                224,
            )],
        );
        apply_recovery_block(&store, &later);
        drop(store);
        let store = WalletStore::open_read_only(&saved, "repeated").unwrap();
        assert_eq!(
            (available(&store).atoms, available(&store).notes),
            (141_000, 5)
        );
        let notes = store.private_spend_notes().unwrap();
        assert_eq!(notes[3].solo_height, Some(HEIGHT));
        assert_eq!(notes[4].solo_height, None);
        assert_eq!(fs::read(&original).unwrap(), before);
    }
}

#[test]
fn private_spend_trusted_node_mirror_persists_policy_payload_and_rolls_back_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private-test.wallet");
    let store =
        WalletStore::create_from_root(&path, "test", RootSecret::from_bytes([143; 32])).unwrap();
    store.private_spend_address(INDEX).unwrap();
    store
        .ensure_poseidon2_v8_launch_genesis_for_retained_test(context(), [1; 7])
        .unwrap();
    let keys = keys();
    let genesis = store.poseidon2_v8_tip().unwrap();
    let first = block(
        genesis,
        150,
        vec![action(
            genesis,
            &keys,
            [
                payload(&keys, ordinary(&keys), 0, 51),
                payload(&keys, ordinary(&keys), 219_940_000, 52),
            ],
            [[71; 7], [72; 7]],
            161,
        )],
    );
    let projection = decode_private_spend_launch(
        decode_canonical_action_exact(&first.action_bytes[0]).unwrap(),
        context(),
        genesis,
        &[genesis],
        false,
    )
    .unwrap();
    match projection {
        DecodedPoseidon2V8Action::Launch(p) => {
            assert_eq!(p.nullifiers, vec![[71; 7], [72; 7]]);
            assert_eq!(p.private_commitments.len(), 2);
            assert!(p.outputs.is_empty());
            assert!(!p.recover_ordinary_outputs);
        }
        _ => panic!("expected common private-spend projection"),
    }
    let delta = store
        .apply_poseidon2_v8_launch_canonical_block_for_retained_test(&first, context())
        .unwrap();
    assert_eq!(delta.commitments, 2);
    assert_eq!(delta.ciphertexts, 2);
    assert_eq!((delta.recovered, delta.spent), (2, 0));
    let payout = store.private_spend_balance().unwrap().ordinary_available;
    assert_eq!(payout.atoms, 219_940_000);
    let records = store.private_spend_notes().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!((records[0].position, records[1].position), (0, 1));
    assert!(store.poseidon2_v8_owned_notes().unwrap().is_empty());
    let tip = store.poseidon2_v8_tip().unwrap();
    let second = block(
        tip,
        151,
        vec![action(
            tip,
            &keys,
            [
                payload(&keys, htlc(&keys), 0, 53),
                payload(&keys, accumulator(), 0, 54),
            ],
            [records[0].nullifier, [73; 7]],
            163,
        )],
    );
    let delta = store
        .apply_poseidon2_v8_launch_canonical_block_for_retained_test(&second, context())
        .unwrap();
    assert_eq!((delta.recovered, delta.spent), (2, 1));
    assert!(store.private_spend_notes().unwrap()[0].spent);
    drop(store);
    let reopened = WalletStore::open(&path, "test").unwrap();
    assert_eq!(
        reopened
            .private_spend_balance()
            .unwrap()
            .ordinary_available
            .atoms,
        payout.atoms
    );
    let records = reopened.private_spend_notes().unwrap();
    assert_eq!(records.len(), 4);
    assert!(
        matches!(&records[2].opening().unwrap().state,NoteState::Htlc(h) if h.secret==[15;32] && h.timeout==90)
    );
    assert!(
        matches!(&records[3].opening().unwrap().state,NoteState::TreasuryAccumulator(t) if t.approved==[1,1,0] && t.intent[53]==54)
    );
    let before_tip = reopened.poseidon2_v8_tip().unwrap();
    let before = bincode::serialize(&records).unwrap();
    let good = action(
        before_tip,
        &keys,
        [
            payload(&keys, ordinary(&keys), 1, 55),
            payload(&keys, ordinary(&keys), 2, 56),
        ],
        [[74; 7], [75; 7]],
        165,
    );
    let mut bad = decode_canonical_action_exact(&good).unwrap();
    bad.fee = 1;
    bad.tx_hash = pending_action_hash(&bad);
    let invalid = block(before_tip, 152, vec![good, bad.encode()]);
    assert!(reopened
        .apply_poseidon2_v8_launch_canonical_block_for_retained_test(&invalid, context())
        .is_err());
    assert_eq!(reopened.poseidon2_v8_tip().unwrap(), before_tip);
    assert_eq!(
        bincode::serialize(&reopened.private_spend_notes().unwrap()).unwrap(),
        before
    );
    // Reconciliation visits the same journal on every block. No prior
    // recovery or previously spent input should be reported again.
    let empty = block(before_tip, 153, vec![]);
    let delta = reopened
        .apply_poseidon2_v8_launch_canonical_block_for_retained_test(&empty, context())
        .unwrap();
    assert_eq!(delta, Poseidon2V8SyncDelta::default());
    reopened
        .rollback_poseidon2_v8_to(first.height, first.hash)
        .unwrap();
    let remaining = reopened.private_spend_notes().unwrap();
    assert_eq!(remaining.len(), 2);
    assert!(!remaining[0].spent);
    reopened.rollback_poseidon2_v8_to(0, GENESIS).unwrap();
    assert!(reopened.private_spend_notes().unwrap().is_empty());
    assert_eq!(
        reopened
            .private_spend_balance()
            .unwrap()
            .ordinary_available
            .atoms,
        0
    );
}

#[test]
fn private_spend_mirror_pending_reward_does_not_shift_outputs_and_releases_after_actions() {
    use rand::SeedableRng;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private-reward-maturity.wallet");
    let root = RootSecret::from_bytes([143; 32]);
    let store = WalletStore::create_from_root(&path, "test", root).unwrap();
    store.private_spend_address(INDEX).unwrap();
    let context = LaunchWalletContext::new(CHAIN, GENESIS, [146; 64], 1, 1_000).unwrap();
    store
        .ensure_poseidon2_v8_launch_genesis_for_retained_test(context, [1; 7])
        .unwrap();
    let keys = keys();
    let reward = crate::poseidon2_v8_coinbase::build_poseidon2_v8_coinbase_args(
        &keys.poseidon2_v8_address(INDEX).unwrap().shielded_address(),
        13,
        &mut rand::rngs::StdRng::seed_from_u64(191),
    )
    .unwrap();
    let ciphertext = NoteCiphertext::from_chain_bytes(&reward.miner_note.encrypted_note.encode())
        .unwrap()
        .to_da_bytes()
        .unwrap();
    let mut reward_wire = PendingActionWire {
        tx_hash: [0; 48],
        binding: protocol_versioning::SMALLWOOD_POSEIDON2_PRODUCTION_VERSION_BINDING.into(),
        family_id: FAMILY_SHIELDED_POOL,
        action_id: ACTION_MINT_POSEIDON2_V8_COINBASE,
        anchor: [0; 48],
        nullifiers: vec![],
        commitments: vec![],
        ciphertext_hashes: vec![ciphertext_hash_bytes(&ciphertext)],
        ciphertext_sizes: vec![u32::try_from(ciphertext.len()).unwrap()],
        public_args: reward.encode(),
        fee: 0,
        candidate_artifact: None,
    };
    reward_wire.tx_hash = pending_action_hash(&reward_wire);
    let genesis = store.poseidon2_v8_tip().unwrap();
    let first = block(
        genesis,
        150,
        vec![
            action(
                genesis,
                &keys,
                [
                    payload(&keys, ordinary(&keys), 7, 61),
                    payload(&keys, ordinary(&keys), 8, 62),
                ],
                [[81; 7], [82; 7]],
                193,
            ),
            reward_wire.encode(),
        ],
    );
    let first_delta = store
        .apply_poseidon2_v8_launch_canonical_block_for_retained_test(&first, context)
        .unwrap();
    assert_eq!(first_delta.commitments, 2);
    assert_eq!(first_delta.recovered, 2);
    assert!(store.poseidon2_v8_owned_notes().unwrap().is_empty());
    assert_eq!(
        store
            .private_spend_notes()
            .unwrap()
            .iter()
            .map(|note| note.position)
            .collect::<Vec<_>>(),
        [0, 1],
    );

    // Reward h=1 becomes a leaf at the end of h=120. Empty canonical
    // history reaches that boundary; no synthetic tip skips the delay.
    let release_height = protocol_versioning::COINBASE_MATURITY;
    for height in 2..release_height {
        let next = block(store.poseidon2_v8_tip().unwrap(), height as u8, vec![]);
        store
            .apply_poseidon2_v8_launch_canonical_block_for_retained_test(&next, context)
            .unwrap();
        assert!(store.poseidon2_v8_owned_notes().unwrap().is_empty());
    }
    let before_release = store.poseidon2_v8_tip().unwrap();
    assert_eq!(before_release.height + 1, release_height);
    let released = block(
        before_release,
        220,
        vec![action(
            before_release,
            &keys,
            [
                payload(&keys, ordinary(&keys), 9, 63),
                payload(&keys, ordinary(&keys), 10, 64),
            ],
            [[83; 7], [84; 7]],
            195,
        )],
    );
    let delta = store
        .apply_poseidon2_v8_launch_canonical_block_for_retained_test(&released, context)
        .unwrap();
    assert_eq!(delta.commitments, 3);
    assert_eq!((delta.recovered, delta.spent), (3, 0));
    assert_eq!(
        store
            .private_spend_notes()
            .unwrap()
            .iter()
            .map(|note| note.position)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3],
    );
    let rewards = store.poseidon2_v8_owned_notes().unwrap();
    assert_eq!(rewards.len(), 1);
    assert_eq!(rewards[0].position, 4);
    assert_eq!(rewards[0].commitment, reward.miner_note.commitment);
    assert_eq!(rewards[0].created_height, first.height);
    assert_eq!(rewards[0].created_block_hash, first.hash);
    drop(store);

    let reopened = WalletStore::open(&path, "test").unwrap();
    assert_eq!(reopened.poseidon2_v8_owned_notes().unwrap(), rewards);
    reopened
        .rollback_poseidon2_v8_to(before_release.height, before_release.block_hash)
        .unwrap();
    assert_eq!(reopened.poseidon2_v8_tip().unwrap(), before_release);
    assert_eq!(reopened.private_spend_notes().unwrap().len(), 2);
    assert!(reopened.poseidon2_v8_owned_notes().unwrap().is_empty());

    // A competing release block has no private outputs: the restored pending
    // reward therefore occupies position 2, with the original reward identity.
    let replacement = block(before_release, 221, vec![]);
    let delta = reopened
        .apply_poseidon2_v8_launch_canonical_block_for_retained_test(&replacement, context)
        .unwrap();
    assert_eq!((delta.recovered, delta.spent), (1, 0));
    let replacement_rewards = reopened.poseidon2_v8_owned_notes().unwrap();
    assert_eq!(replacement_rewards.len(), 1);
    assert_eq!(replacement_rewards[0].position, 2);
    assert_eq!(replacement_rewards[0].commitment, rewards[0].commitment);
    assert_eq!(replacement_rewards[0].created_block_hash, first.hash);
    reopened.rollback_poseidon2_v8_to(0, GENESIS).unwrap();
    assert!(reopened.private_spend_notes().unwrap().is_empty());
    assert!(reopened.poseidon2_v8_owned_notes().unwrap().is_empty());
}
