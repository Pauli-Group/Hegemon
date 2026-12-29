use super::*;
use crate::native::{native_submit_action_route_supported, public_submit_action_route_allowed};
use protocol_kernel::bridge::bridge_deposit::Deposit;
use transaction_circuit::{
    private_spend::{note_commitment, set_note_owner, Note},
    smallwood_poseidon2_v8_coinbase::{
        poseidon2_v8_default_note_nodes, poseidon2_v8_single_key_authorization_digest,
    },
};
use wallet::{
    private_spend::{recover_private_spend_note, IssuedPrivateSpendAddresses},
    private_spend_build::{
        bridge_deposit::prepare_deposit, OutputRequest, SpendInput, SpendReference,
    },
    RootSecret,
};

const PAYMENT: Payment = Payment {
    recipient: [0x50; 20],
    atoms: 100_000_000,
};
const FEE: u64 = 2_000;
const CHANGE: u64 = 29_998_000;
fn network() -> (NativeNetworkIdentity, LocalRoute) {
    let manifest = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/bridge-deposit/development-manifest.json"
    )))
    .unwrap();
    let network = NativeNetworkIdentity::from_manifest(manifest).unwrap();
    (network, TESTNET_ROUTE)
}

#[test]
fn activation_follows_the_candidate_height_and_persisted_route() {
    let db = sled::Config::new().temporary(true).open().unwrap();
    let (network, route) = network();
    let journal = db.open_tree("testnet-bridge-deposits-v1").unwrap();
    let legacy = (
        route.source,
        route.genesis,
        route.settlement,
        proof::relation_id(),
    )
        .encode();
    journal.insert(b"pins", legacy.as_slice()).unwrap();
    let store = TestnetDeposits::open(&db, &network, route).unwrap();
    let startup = store.startup;
    for (height, enabled) in [
        (120, false),
        (121, true),
        (122, true),
        (120, false),
        (121, true),
    ] {
        assert_eq!(fixture_active(startup, height), enabled);
        #[cfg(feature = "bridge-deposit-fixtures")]
        assert_eq!(
            startup.authorizes_route(height, BINDING, FAMILY_SHIELDED_POOL, ACTION),
            enabled
        );
    }
    drop(store);
    TestnetDeposits::open(&db, &network, route).unwrap();
    for (chain, height) in [(11_155_111u64, 121u64), (31337, 120)] {
        journal
            .insert(b"pins", (&legacy, chain, height).encode())
            .unwrap();
        assert!(TestnetDeposits::open(&db, &network, route).is_err());
    }
}

#[test]
fn restricted_to_explicit_local_testnet() {
    let db = sled::Config::new().temporary(true).open().unwrap();
    let (n, r) = network();
    assert!(TestnetDeposits::open(&db, &NativeNetworkIdentity::legacy(), r).is_err());
    assert!(TestnetDeposits::open(&db, &NativeNetworkIdentity::development(), r).is_err());
    // Even a consistent, private-only development fork with its own valid
    // genesis and matching route must not inherit the testnet's authority.
    let mut other = n.manifest().unwrap().clone();
    other.genesis_timestamp_ms += 1_000;
    let bits = other.pow_bits;
    let fork = NativeNetworkIdentity::from_manifest(other).unwrap();
    let alternate = LocalRoute {
        source: fork.chain_id(),
        genesis: genesis_meta_for_network(bits, &fork).unwrap().hash,
        ..r
    };
    assert!(TestnetDeposits::open(&db, &fork, alternate).is_err());
    assert!(TestnetDeposits::open(
        &db,
        &n,
        LocalRoute {
            genesis: [1; 32],
            ..r
        }
    )
    .is_err());
    assert!(TestnetDeposits::open(
        &db,
        &n,
        LocalRoute {
            source: [1; 32],
            ..r
        }
    )
    .is_err());
    // The private dispatcher must parse the request. Public submission still
    // rejects it before decoding the carrier or reserving proof work.
    assert!(native_submit_action_route_supported(
        FAMILY_SHIELDED_POOL,
        ACTION
    ));
    assert!(!public_submit_action_route_allowed(
        FAMILY_SHIELDED_POOL,
        ACTION
    ));
    assert!(pending(r.source, PAYMENT, b"no debit").is_err());
    TestnetDeposits::open(&db, &n, r).unwrap();
    assert!(TestnetDeposits::open(
        &db,
        &n,
        LocalRoute {
            evm_chain_id: 11_155_111,
            ..r
        }
    )
    .is_err());
    assert!(TestnetDeposits::open(
        &db,
        &n,
        LocalRoute {
            settlement: [1; 20],
            ..r
        }
    )
    .is_err());
}

fn hash(height: u64) -> [u8; 32] {
    let mut bytes = [0x55; 32];
    bytes[..8].copy_from_slice(&height.to_le_bytes());
    bytes
}

fn fund(local: &TestnetDeposits, note: Note) {
    // Exercise the native store's actual 120-block maturity rule. This is
    // synthetic issuance, never an assertion about a mined header or reward.
    let reward = Poseidon2V8Commitment::new(note_commitment(note).unwrap()).unwrap();
    let blocks = (1..=120)
        .map(|height| {
            let parent = if height == 1 {
                local.route.genesis
            } else {
                hash(height - 1)
            };
            let ctx =
                Poseidon2V8BlockContext::new(height - 1, parent, height, hash(height)).unwrap();
            Poseidon2V8UnverifiedBlock::new_with_trailing_coinbase(
                ctx,
                &[],
                (height == 1).then_some(reward),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    local
        .state
        .replay_verified_suffix(&blocks, &mut local.startup.connector())
        .unwrap();
    assert_eq!(local.state.note_tip().unwrap().leaf_count(), 1);
}

#[test]
#[ignore = "genuine Smallwood proof with encrypted wallet change, run with --release --ignored"]
fn wallet_to_native_lock_replay_and_reorg() {
    let (n, r) = network();
    let db = sled::Config::new().temporary(true).open().unwrap();
    let local = TestnetDeposits::open(&db, &n, r).unwrap();
    let keys = RootSecret::from_bytes([113; 32]).derive();
    let mut note = Note {
        value: 130_000_000,
        recipient_key: [17; 4],
        rho: [43; 4],
        randomness: [10; 4],
        ..Note::ZERO
    };
    let owner =
        poseidon2_v8_single_key_authorization_digest(keys.spend.poseidon2_v8_words().unwrap())
            .unwrap();
    set_note_owner(&mut note, owner);
    fund(&local, note);
    let before = local.state.note_tip().unwrap();
    let reference = SpendReference {
        chain_id: r.source,
        parent_hash: hash(120),
        parent_height: 120,
        merkle_root: before.root().limbs(),
    };
    let defaults = poseidon2_v8_default_note_nodes();
    let prepare = |route| {
        let input = SpendInput::legacy(
            note,
            0,
            core::array::from_fn(|i| defaults[i]),
            &keys,
            r.source,
        )
        .unwrap();
        let change = [CHANGE, 0].map(|value| OutputRequest {
            recipient: keys.poseidon2_v8_address(0).unwrap().shielded_address(),
            value,
        });
        prepare_deposit(
            route,
            reference,
            [input, SpendInput::dummy().unwrap()],
            change,
            FEE,
            PAYMENT,
        )
    };
    assert!(prepare(LocalRoute {
        settlement: [0x99; 20],
        ..r
    })
    .is_err());
    assert!(prepare(LocalRoute {
        genesis: [0x99; 32],
        ..r
    })
    .is_err());
    assert!(prepare(LocalRoute {
        evm_chain_id: 11_155_111,
        ..r
    })
    .is_err());
    let prepared = prepare(r).unwrap();
    let raw = prepared.prove().unwrap();
    let action = pending(r.source, PAYMENT, &raw).unwrap();
    #[cfg(feature = "bridge-deposit-fixtures")]
    {
        assert!(lock_from_action(&action, 120, 0).is_err());
        assert!(lock_from_action(&action, 121, 0).is_ok());
        assert!(lock_from_action(&action, 120, 0).is_err());
    }
    assert_eq!(action.fee, FEE);
    assert_eq!(
        framing_cap(&action.public_args),
        Some(wire::MAX_CARRIER_BYTES)
    );
    let (_, carrier) = decode(&action.public_args, r.source).unwrap();
    let deposit = Deposit::derive(r, carrier.public.nullifiers, PAYMENT).unwrap();
    assert_eq!(&deposit, prepared.deposit());
    let marks = carrier
        .public
        .nullifiers
        .map(|m| Poseidon2V8Nullifier::new(m).unwrap());
    // Wallet outputs are shuffled before encryption. Decrypt in the original
    // slots and compare the two values without assuming a fixed change slot.
    let mut amounts = [0; 2];
    for (i, amount) in amounts.iter_mut().enumerate() {
        let recovered = recover_private_spend_note(
            &keys,
            &IssuedPrivateSpendAddresses::default(),
            proof::relation_id(),
            r.source,
            i as u8,
            carrier.public.commitments[i],
            carrier.ciphertexts[i],
        )
        .unwrap()
        .unwrap();
        *amount = recovered.payload.note.value;
    }
    amounts.sort_unstable();
    assert_eq!(amounts, [0, CHANGE]);
    let block = Poseidon2V8BlockContext::new(120, hash(120), 121, hash(121)).unwrap();
    let single = std::slice::from_ref(&action);
    let msg = deposit.message(121, 0).unwrap();
    let root = bridge_message_root(std::slice::from_ref(&msg));
    assert!(local.apply(block, &[], 1, root).is_err());
    assert!(local.apply(block, single, 0, root).is_err());
    assert!(local
        .apply(block, &vec![action.clone(); 19], 19, root)
        .is_err());
    let mut inflated = action.clone();
    inflated.fee += PAYMENT.atoms;
    inflated.tx_hash = pending_action_hash(&inflated);
    assert!(local.apply(block, &[inflated], 1, root).is_err());
    // A relayer can recompute the carrier ID and the header root. Neither
    // authorizes a different payment using someone else's valid spend proof.
    let redirect = Payment {
        recipient: [0x51; 20],
        ..PAYMENT
    };
    let redirected = pending(r.source, redirect, &raw).unwrap();
    let forged_msg = Deposit::derive(r, carrier.public.nullifiers, redirect)
        .unwrap()
        .message(121, 0)
        .unwrap();
    assert!(local
        .apply(block, &[redirected], 1, bridge_message_root(&[forged_msg]))
        .is_err());
    let dup_root = bridge_message_root(&[msg.clone(), deposit.message(121, 1).unwrap()]);
    assert!(local
        .apply(block, &[action.clone(), action.clone()], 2, dup_root)
        .is_err());
    let mut altered = raw.clone();
    altered[wire::FIXED_BYTES + 10] ^= 1;
    let forged = pending(r.source, PAYMENT, &altered).unwrap();
    assert!(local.apply(block, &[forged], 1, root).is_err());
    let mut wrong = root;
    wrong[47] ^= 1;
    assert_eq!(
        local.apply(block, single, 1, wrong).unwrap_err(),
        "deposit message root"
    );
    assert_eq!(local.state.note_tip().unwrap(), before);
    assert!(!local.journal.contains_key(hash(121)).unwrap());
    assert!(marks
        .iter()
        .all(|m| !local.state.is_nullifier_spent(*m).unwrap()));
    let locks = local.apply(block, single, 1, root).unwrap();
    // Public message only. No note, plaintext, key or Merkle path is exported.
    println!(
        "M4_RECEIPT {}",
        serde_json::json!({
            "message": hex::encode(locks[0].message.encode()),
            "id": hex::encode(locks[0].id),
            "root": hex::encode(root),
        })
    );
    assert_eq!(
        locks,
        vec![Lock {
            id: deposit.id(),
            atoms: PAYMENT.atoms,
            message: msg
        }]
    );
    assert!(marks
        .iter()
        .all(|m| local.state.is_nullifier_spent(*m).unwrap()));
    assert_eq!(local.state.note_tip().unwrap().leaf_count(), 3);
    assert_eq!(
        &*local.journal.get(hash(121)).unwrap().unwrap(),
        locks.encode()
    );
    let next = Poseidon2V8BlockContext::new(121, hash(121), 122, hash(122)).unwrap();
    let next_root = bridge_message_root(&[deposit.message(122, 0).unwrap()]);
    assert!(local.apply(next, single, 1, next_root).is_err());
    assert_eq!(local.state.tip().unwrap().height(), 121);
    // Reopen and roll back both tables, then re-include the same spend.
    drop(local);
    let reopened = TestnetDeposits::open(&db, &n, r).unwrap();
    reopened.disconnect(hash(121)).unwrap();
    assert_eq!(reopened.state.note_tip().unwrap(), before);
    assert!(marks
        .iter()
        .all(|m| !reopened.state.is_nullifier_spent(*m).unwrap()));
    assert!(!reopened.journal.contains_key(hash(121)).unwrap());
    let competing = Poseidon2V8BlockContext::new(120, hash(120), 121, hash(901)).unwrap();
    let alternate = Poseidon2V8UnverifiedBlock::new(competing, &[]).unwrap();
    reopened
        .state
        .apply_verified_block(alternate, &mut reopened.startup.connector())
        .unwrap();
    let included = Poseidon2V8BlockContext::new(121, hash(901), 122, hash(902)).unwrap();
    let moved = reopened.apply(included, single, 1, next_root).unwrap();
    assert_eq!(moved[0].id, locks[0].id);
    assert_ne!(
        moved[0].message.message_hash(),
        locks[0].message.message_hash()
    );
    let freshdb = sled::Config::new().temporary(true).open().unwrap();
    let fresh = TestnetDeposits::open(&freshdb, &n, r).unwrap();
    fund(&fresh, note);
    assert!(fresh.apply(block, single, 1, wrong).is_err());
    // Force a late journal failure after preparing a valid note-state update.
    fresh.journal.insert(hash(121), b"conflict").unwrap();
    assert!(fresh
        .apply(block, single, 1, root)
        .unwrap_err()
        .contains("deposit journal conflict"));
    assert_eq!(fresh.state.note_tip().unwrap(), before);
    assert!(marks
        .iter()
        .all(|m| !fresh.state.is_nullifier_spent(*m).unwrap()));
    assert_eq!(
        &*fresh.journal.remove(hash(121)).unwrap().unwrap(),
        b"conflict"
    );
    assert_eq!(fresh.apply(block, single, 1, root).unwrap(), locks);
}
