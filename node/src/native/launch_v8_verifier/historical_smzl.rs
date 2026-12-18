//! Public CPU history only. The archived lock is evidence, never a build input
//! to Cargo. Verify the shared program under both exact source manifests before
//! using the patched verifier on the historical wire format. The original
//! registry still decides authority, including the full digest and actual H0.
use sha2::{Digest, Sha512};
use transaction_circuit::private_spend;

const ORIGINAL_LOCK: &[u8] =
    include_bytes!("../../../../scripts/tests/fixtures/expired-release-scope/Cargo.lock.txt");
const ACTIVE_LOCK: &[u8] = include_bytes!("../../../../Cargo.lock");

#[derive(Clone, Copy)]
struct Programs {
    wire: [u8; 64],
    verifier: [u8; 64],
}

fn append(h: &mut Sha512, name: &str, bytes: &[u8]) {
    for field in [name.as_bytes(), bytes] {
        h.update((field.len() as u64).to_le_bytes());
        h.update(field);
    }
}

fn reconstruct(original: &[u8], active: &[u8]) -> Result<Programs, String> {
    #[cfg(all(
        feature = "combined-upgrade-rehearsal",
        feature = "development-candidate"
    ))]
    if hex::encode(sha2::Sha256::digest(original))
        != "1c243bf3858f4ee22fa4441c7a2ee6d49b16d264147b0f3a2de845e760821719"
        || hex::encode(sha2::Sha256::digest(active))
            != "8f4f4dc1ec04de2f32bf3728f037d2f784880a3b43a7a5027d728d0fb64aaf2d"
    {
        return Err("combined rehearsal archived or active lock mismatch".into());
    }
    // Original order and raw relative labels from private_spend::relation_digest.
    // Reconstructing the active hash, too, detects any drift in this list.
    let mut h = Sha512::new();
    h.update(b"Hegemon.PrivateSpend.SourceManifest.v1");
    h.update(private_spend::RELATION_ID.as_bytes());
    macro_rules! shared {
        ($($name:literal),+ $(,)?) => {
            $(append(&mut h, $name, include_bytes!(concat!("../../../../circuits/transaction/src/", $name)));)+
        };
    }
    shared!(
        "private_spend.rs",
        "private_spend/types.rs",
        "private_spend/circuit.rs",
        "private_spend/helpers.rs",
        "private_spend/proof.rs",
        "smallwood_htlc/circuit.rs",
        "smallwood_htlc/sha256.rs",
        "smallwood_htlc.rs",
        "smallwood_engine.rs",
        "smallwood_semantics.rs",
        "smallwood_hx512_transcript.rs",
        "smallwood_v6_transcript.rs",
        "smallwood_poseidon2_v8_rng_refinement.rs",
        "smallwood_poseidon2_v8_hash_schedule.rs",
        "smallwood_poseidon2_v8_types.rs",
        "../../transaction-core/src/constants.rs",
        "../../transaction-core/src/poseidon2_width16.rs",
        "../../transaction-core/src/poseidon2.rs",
        "../../transaction-core/src/hashing_pq.rs",
        "../../hegemon-field/src/lib.rs",
        "../../../crypto/src/private_note_encryption.rs",
        "../../../crypto/src/private_note_payload.rs",
        "../../../crypto/src/ml_kem.rs",
        "../../../crypto/src/deterministic.rs",
        "../../../crypto/src/traits.rs",
        "../../../crypto/hash384/src/lib.rs",
        "../../../protocol/shielded-pool/src/private_spend_transport.rs",
        "../../../protocol/versioning/src/launch_candidate_identity.rs",
        "../../transaction-core/src/bounded_policy.rs",
        "lib.rs",
        "smallwood_htlc/affine.rs",
        "smallwood_htlc/boolean_guards.rs",
        "smallwood_htlc/source_cse.rs",
        "smallwood_htlc/sha_lowering.rs",
        "smallwood_htlc/compact_sha256.rs",
        "smallwood_htlc/compact_sha_certificate.rs",
        "smallwood_htlc/compact_sha_lowering.rs",
        "smallwood_htlc/packed_poseidon_lowering.rs",
        "private_spend_packed_poseidon.rs",
        "smallwood_poseidon2_v8_hash_constraints.rs",
    );
    let digest = |lock: &[u8]| -> [u8; 64] {
        let mut state = h.clone();
        append(&mut state, "../../../Cargo.lock", lock);
        state.finalize().into()
    };
    let ids = Programs {
        wire: digest(original),
        verifier: digest(active),
    };
    if hex::encode(ids.wire) != "b9d22c2f0cb49df519b34620c138d7f2d74fa135a76c7b526cd73a60bb5cd6cec2f910dde83b1a848684e123d02ab0bbc8bdb384b1bcaff1b489fd8794c14685"
        || hex::encode(ids.verifier) != "8773b7382914c59d3480369b63b9a180f9676735a23560b6b21f546c640b04d6a0386514290e5c08132fbcc28ca2dc3dfcf3ec187f2877bef83434bad95f8411"
        || ids.verifier != private_spend::relation_digest()
    {
        return Err("historical SMZL source or active verifier mismatch".into());
    }
    Ok(ids)
}

pub(super) fn wire_relation() -> Result<[u8; 64], String> {
    static PAIR: std::sync::OnceLock<Result<Programs, String>> = std::sync::OnceLock::new();
    PAIR.get_or_init(|| reconstruct(ORIGINAL_LOCK, ACTIVE_LOCK))
        .clone()
        .map(|pair| pair.wire)
}

#[test]
fn historical_smzl_rejects_replaced_locks() {
    let pair = reconstruct(ORIGINAL_LOCK, ACTIVE_LOCK).unwrap();
    assert_ne!(pair.wire, pair.verifier);
    assert!(reconstruct(ACTIVE_LOCK, ACTIVE_LOCK).is_err());
    assert!(reconstruct(ORIGINAL_LOCK, ORIGINAL_LOCK).is_err());
    assert!(reconstruct(ACTIVE_LOCK, ORIGINAL_LOCK).is_err());
}
