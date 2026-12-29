use super::*;
use crate::private_spend::qualification::{fixture, refresh_fixture};

#[test]
fn v1_identifier_survives_source_edits() {
    // Identifier already persisted in the 73859012 carrier and retry journal.
    assert_eq!(hex::encode(relation_id()), "7b0f0b03e8c5882824a9a1ec7625a25e3130da26fc69dd645e6f88f2f00f9079e9294c891e2a183dedc02ae81561b013");
}

#[test]
fn reviewed_v1_implementation() {
    // Review gate only. Never feed this fingerprint into wire or wallet data.
    // A compatible edit can refresh the review pin. A change to the relation
    // needs a new wire version and an explicit historical verification path.
    let mut source = blake3::Hasher::new();
    source.update(include_bytes!("../bridge_deposit.rs"));
    source.update(&[0]);
    source.update(include_bytes!(
        "../../../../../protocol/kernel/src/bridge/bridge_deposit.rs"
    ));
    assert_eq!(
        source.finalize().to_hex().as_str(),
        "b54150109d91ef34fb45a05348b2b7edd07c14da8580d535b0c8d1d3fd434f81",
        "review deposit v1 implementation changes before updating the review pin"
    );
}

const PAYMENT: Payment = Payment {
    recipient: [0x50; 20],
    atoms: 100_000_000,
};
fn example() -> (PrivateSpendPublic, PrivateSpendWitness, LocalRoute) {
    let (mut p, mut w) = fixture(0);
    p.fee = 2000;
    w.inputs[0].note.value = 130_000_000;
    w.outputs[0].value = 29_998_000;
    refresh_fixture(&mut p, &mut w);
    let route = LocalRoute {
        source: p.chain_id,
        genesis: [0x20; 32],
        evm_chain_id: protocol_kernel::bridge::bridge_deposit::ANVIL_CHAIN_ID,
        settlement: [0x40; 20],
    };
    (p, w, route)
}

#[test]
fn debit_is_proved_and_input_layout_pinned() {
    let (p, w, r) = example();
    assert_eq!(hex::encode(private_spend::relation_digest()), BASE);
    let s = Statement::new(&p, r, PAYMENT).unwrap();
    assert_eq!(s.debit.fee, 100_002_000);
    let a = OrdinaryOnly::new(&s.debit).unwrap();
    let packed = a.lower(&s.debit, &w).unwrap();
    let mut inputs = s.debit.words().to_vec();
    inputs.extend(w.words().unwrap());
    assert_eq!(&packed[..inputs.len()], inputs);
    assert_eq!(inputs[ORDINARY], 1);
    for flag in [POLICY, POLICY + 1] {
        let mut altered = w.clone();
        if flag == POLICY {
            altered.policy.create = 1;
        } else {
            altered.policy.spend = 1;
        }
        assert_eq!(altered.words().unwrap()[flag - PUBLIC_WORDS], 1);
        let packed = a.inner.lower(&s.debit, &altered).unwrap();
        assert_eq!(packed[flag], 1);
    }
    // Valid ordinary change without the debit must fail the deposit equation.
    let mut free = w.clone();
    free.outputs[0].value += PAYMENT.atoms;
    let mut p2 = p.clone();
    refresh_fixture(&mut p2, &mut free);
    assert!(private_spend::compile(&p2, &free).is_ok());
    assert!(prove(&p2, &free, r, PAYMENT).is_err());
}

#[test]
fn forbids_disclosure_and_overflow() {
    let (mut p, _, r) = example();
    p.secret_release = 1;
    assert!(Statement::new(&p, r, PAYMENT).is_err());
    p.secret_release = 0;
    p.fee = u64::MAX;
    assert!(Statement::new(&p, r, PAYMENT).is_err());
    p.fee = MAX_ATOMS - PAYMENT.atoms + 1;
    assert!(Statement::new(&p, r, PAYMENT).is_err());
    p.fee -= 1;
    assert!(Statement::new(&p, r, PAYMENT).is_ok());
}

#[test]
#[ignore = "real Smallwood prover, run with --release --ignored"]
fn proof_binds_payout_and_prevents_relabelling() {
    let (p, w, r) = example();
    let proof = prove(&p, &w, r, PAYMENT).unwrap();
    let d = verify(&p, r, PAYMENT, &proof).unwrap();
    assert_eq!(d, Deposit::derive(r, p.nullifiers, PAYMENT).unwrap());
    // The settlement address and payment are identical on the two chains.
    let sepolia = LocalRoute {
        evm_chain_id: 11_155_111,
        ..r
    };
    assert!(verify(&p, sepolia, PAYMENT, &proof).is_err());
    let other = prove(&p, &w, sepolia, PAYMENT).unwrap();
    let verified = verify(&p, sepolia, PAYMENT, &other).unwrap();
    assert_ne!(d.id(), verified.id());
    assert_eq!(d.payload(), verified.payload());
    assert!(verify(&p, r, PAYMENT, &other).is_err());
    let s = Statement::new(&p, r, PAYMENT).unwrap();
    assert!(private_spend::verify_candidate(&s.debit, &proof).is_err());
    assert!(verify(
        &p,
        r,
        Payment {
            recipient: [2; 20],
            ..PAYMENT
        },
        &proof
    )
    .is_err());
    assert!(verify(
        &p,
        LocalRoute {
            settlement: [3; 20],
            ..r
        },
        PAYMENT,
        &proof
    )
    .is_err());
    let mut shifted = p.clone();
    shifted.fee += 1;
    assert!(verify(
        &shifted,
        r,
        Payment {
            atoms: PAYMENT.atoms - 1,
            ..PAYMENT
        },
        &proof
    )
    .is_err());
    let ordinary = private_spend::prove_candidate(&s.debit, &w).unwrap();
    assert!(verify(&p, r, PAYMENT, &ordinary).is_err());
}
