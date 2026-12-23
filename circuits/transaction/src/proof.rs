//! Transaction proof structures and proving/verification functions.
//!
//! This module provides the main interface for creating and verifying
//! transaction proofs across the version-bound backend seam.

#[cfg(feature = "bridge-deposit-testnet")]
pub mod bridge_deposit;

#[cfg(test)]
use hegemon_hash384::{blake2b_384, BLAKE2B_384_FRAME_V1};
use hegemon_hash384::{
    blake2b_384_domain_hash,
    domains::{
        TRANSACTION_PROOF_ARTIFACT_V2, TRANSACTION_PUBLIC_INPUTS_V2, TRANSACTION_STATEMENT_V2,
        TRANSACTION_VERIFIER_PROFILE_V2,
    },
};
use protocol_versioning::{
    tx_proof_backend_for_version, TxProofBackend, VersionBinding, DEFAULT_TX_PROOF_BACKEND,
    DEFAULT_VERSION_BINDING, LEGACY_SMALLWOOD_CANDIDATE_VERSION_BINDING,
    SMALLWOOD_CANDIDATE_VERSION_BINDING, SMALLWOOD_V3_VERSION_BINDING,
};
use serde::{Deserialize, Serialize};
use std::io::Cursor;

use crate::smallwood_frontend::{
    decode_smallwood_candidate_proof_for_version, prove_smallwood_candidate_with_auth,
    smallwood_candidate_verifier_profile_material, verify_smallwood_candidate_proof_bytes,
    verify_smallwood_candidate_transaction_proof, SmallwoodPrivateAuthWitness,
};
use crate::{
    constants::{
        is_balance_slot_padding_asset_id, is_canonical_asset_id, BALANCE_SLOTS,
        BALANCE_SLOT_PADDING_ASSET_ID, BALANCE_SLOT_PADDING_FIELD_ID, MAX_INPUTS, MAX_NOTE_VALUE,
        MAX_OUTPUTS, NATIVE_ASSET_ID,
    },
    error::TransactionCircuitError,
    hashing_pq::{balance_commitment_bytes, bytes48_to_felts, Commitment},
    keys::{ProvingKey, VerifyingKey},
    public_inputs::{BalanceSlot, TransactionPublicInputs},
    smallwood_engine::{
        SmallwoodArithmetization, SmallwoodNoGrindingProfileV1,
        SmallwoodNoGrindingSoundnessReportV1,
    },
    witness::TransactionWitness,
};

use crate::proof_options::TransactionProofParams;
use hegemon_field::Goldilocks;
use postcard::to_allocvec;
use transaction_core::TransactionVerifierInputs;

/// A transaction proof containing public inputs and backend-specific proof bytes.
///
/// The `stark_proof` field is legacy wire naming and contains the actual proof bytes.
/// The other fields are public inputs that can be verified against the proof.
///
/// For backend-specific verification, use `verify()` or
/// `verify_transaction_proof_bytes_for_backend()`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionProof {
    pub public_inputs: TransactionPublicInputs,
    #[serde(with = "crate::public_inputs::serde_vec_bytes48")]
    pub nullifiers: Vec<Commitment>,
    #[serde(with = "crate::public_inputs::serde_vec_bytes48")]
    pub commitments: Vec<Commitment>,
    pub balance_slots: Vec<BalanceSlot>,
    #[serde(default = "default_tx_proof_backend")]
    pub backend: TxProofBackend,
    /// The actual proof bytes (backend-specific format).
    /// This is the cryptographic proof that the transaction is valid.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stark_proof: Vec<u8>,
    /// Serialized verifier-facing public inputs for verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stark_public_inputs: Option<SerializedStarkInputs>,
}

/// Serialized STARK public inputs for verification.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SerializedStarkInputs {
    pub input_flags: Vec<u8>,
    pub output_flags: Vec<u8>,
    pub fee: u64,
    pub value_balance_sign: u8,
    pub value_balance_magnitude: u64,
    #[serde(with = "crate::public_inputs::serde_bytes48")]
    pub merkle_root: Commitment,
    #[serde(default)]
    pub balance_slot_asset_ids: Vec<u64>,
    #[serde(default)]
    pub stablecoin_enabled: u8,
    #[serde(default)]
    pub stablecoin_asset_id: u64,
    #[serde(default)]
    pub stablecoin_policy_version: u32,
    #[serde(default)]
    pub stablecoin_issuance_sign: u8,
    #[serde(default)]
    pub stablecoin_issuance_magnitude: u64,
    #[serde(
        default = "default_bytes48",
        with = "crate::public_inputs::serde_bytes48"
    )]
    pub stablecoin_policy_hash: Commitment,
    #[serde(
        default = "default_bytes48",
        with = "crate::public_inputs::serde_bytes48"
    )]
    pub stablecoin_oracle_commitment: Commitment,
    #[serde(
        default = "default_bytes48",
        with = "crate::public_inputs::serde_bytes48"
    )]
    pub stablecoin_attestation_commitment: Commitment,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerificationReport {
    pub verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionProofWrapperAdmissionInput {
    pub exact_consumption: bool,
    pub canonical_reencode: bool,
    pub backend_supported: bool,
    pub proof_bytes_present: bool,
    pub serialized_public_inputs_present: bool,
    pub public_inputs_valid: bool,
    pub nullifier_vector_agrees: bool,
    pub commitment_vector_agrees: bool,
    pub balance_slots_agree: bool,
    pub verifier_accepts: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionProofWrapperAdmissionRejection {
    NonExactConsumption,
    NonCanonicalReencode,
    UnsupportedBackend,
    MissingProofBytes,
    MissingSerializedPublicInputs,
    InvalidPublicInputs,
    NullifierVectorMismatch,
    CommitmentVectorMismatch,
    BalanceSlotMismatch,
    VerifierRejected,
}

impl TransactionProofWrapperAdmissionRejection {
    #[cfg(test)]
    fn label(self) -> &'static str {
        match self {
            Self::NonExactConsumption => "non_exact_consumption",
            Self::NonCanonicalReencode => "non_canonical_reencode",
            Self::UnsupportedBackend => "unsupported_backend",
            Self::MissingProofBytes => "missing_proof_bytes",
            Self::MissingSerializedPublicInputs => "missing_serialized_public_inputs",
            Self::InvalidPublicInputs => "invalid_public_inputs",
            Self::NullifierVectorMismatch => "nullifier_vector_mismatch",
            Self::CommitmentVectorMismatch => "commitment_vector_mismatch",
            Self::BalanceSlotMismatch => "balance_slot_mismatch",
            Self::VerifierRejected => "verifier_rejected",
        }
    }
}

fn transaction_proof_wrapper_admission_error(
    rejection: TransactionProofWrapperAdmissionRejection,
) -> TransactionCircuitError {
    let label = match rejection {
        TransactionProofWrapperAdmissionRejection::NonExactConsumption => "non-exact consumption",
        TransactionProofWrapperAdmissionRejection::NonCanonicalReencode => "non-canonical reencode",
        TransactionProofWrapperAdmissionRejection::UnsupportedBackend => "unsupported backend",
        TransactionProofWrapperAdmissionRejection::MissingProofBytes => "missing proof bytes",
        TransactionProofWrapperAdmissionRejection::MissingSerializedPublicInputs => {
            "missing serialized public inputs"
        }
        TransactionProofWrapperAdmissionRejection::InvalidPublicInputs => "invalid public inputs",
        TransactionProofWrapperAdmissionRejection::NullifierVectorMismatch => {
            "nullifier vector mismatch"
        }
        TransactionProofWrapperAdmissionRejection::CommitmentVectorMismatch => {
            "commitment vector mismatch"
        }
        TransactionProofWrapperAdmissionRejection::BalanceSlotMismatch => "balance slot mismatch",
        TransactionProofWrapperAdmissionRejection::VerifierRejected => "verifier rejected",
    };
    TransactionCircuitError::ConstraintViolationOwned(format!(
        "transaction proof wrapper admission failed: {label}"
    ))
}

pub fn evaluate_transaction_proof_wrapper_admission(
    input: TransactionProofWrapperAdmissionInput,
) -> Result<(), TransactionProofWrapperAdmissionRejection> {
    if !input.exact_consumption {
        return Err(TransactionProofWrapperAdmissionRejection::NonExactConsumption);
    }
    if !input.canonical_reencode {
        return Err(TransactionProofWrapperAdmissionRejection::NonCanonicalReencode);
    }
    if !input.backend_supported {
        return Err(TransactionProofWrapperAdmissionRejection::UnsupportedBackend);
    }
    if !input.proof_bytes_present {
        return Err(TransactionProofWrapperAdmissionRejection::MissingProofBytes);
    }
    if !input.serialized_public_inputs_present {
        return Err(TransactionProofWrapperAdmissionRejection::MissingSerializedPublicInputs);
    }
    if !input.public_inputs_valid {
        return Err(TransactionProofWrapperAdmissionRejection::InvalidPublicInputs);
    }
    if !input.nullifier_vector_agrees {
        return Err(TransactionProofWrapperAdmissionRejection::NullifierVectorMismatch);
    }
    if !input.commitment_vector_agrees {
        return Err(TransactionProofWrapperAdmissionRejection::CommitmentVectorMismatch);
    }
    if !input.balance_slots_agree {
        return Err(TransactionProofWrapperAdmissionRejection::BalanceSlotMismatch);
    }
    if !input.verifier_accepts {
        return Err(TransactionProofWrapperAdmissionRejection::VerifierRejected);
    }
    Ok(())
}

pub fn admit_transaction_proof_wrapper(
    input: TransactionProofWrapperAdmissionInput,
    verifier_result: Result<(), TransactionCircuitError>,
) -> Result<(), TransactionCircuitError> {
    if let Err(rejection) = evaluate_transaction_proof_wrapper_admission(input) {
        return Err(match rejection {
            TransactionProofWrapperAdmissionRejection::VerifierRejected => verifier_result
                .err()
                .unwrap_or_else(|| transaction_proof_wrapper_admission_error(rejection)),
            other => transaction_proof_wrapper_admission_error(other),
        });
    }
    verifier_result
}

impl TransactionProof {
    pub fn version_binding(&self) -> VersionBinding {
        self.public_inputs.version_binding()
    }

    pub fn proof_backend(&self) -> TxProofBackend {
        self.backend
    }

    pub fn proof_bytes(&self) -> &[u8] {
        &self.stark_proof
    }

    /// Check if this proof has a real STARK proof attached.
    pub fn has_stark_proof(&self) -> bool {
        !self.stark_proof.is_empty()
    }
}

pub fn decode_transaction_proof_bytes_exact(
    proof_bytes: &[u8],
) -> Result<TransactionProof, TransactionCircuitError> {
    let mut cursor = Cursor::new(proof_bytes);
    let proof: TransactionProof = bincode::deserialize_from(&mut cursor).map_err(|err| {
        TransactionCircuitError::ConstraintViolationOwned(format!(
            "failed to decode transaction proof wrapper: {err}"
        ))
    })?;
    if cursor.position() as usize != proof_bytes.len() {
        return Err(TransactionCircuitError::ConstraintViolation(
            "transaction proof wrapper has trailing bytes",
        ));
    }
    let canonical = bincode::serialize(&proof).map_err(|err| {
        TransactionCircuitError::ConstraintViolationOwned(format!(
            "failed to reserialize transaction proof wrapper: {err}"
        ))
    })?;
    if canonical != proof_bytes {
        return Err(TransactionCircuitError::ConstraintViolation(
            "transaction proof wrapper must use canonical serialization",
        ));
    }
    Ok(proof)
}

pub const TX_STATEMENT_HASH_DOMAIN: &[u8] = TRANSACTION_STATEMENT_V2;
pub const TX_PROOF_DIGEST_DOMAIN: &[u8] = TRANSACTION_PROOF_ARTIFACT_V2;
pub const TX_PUBLIC_INPUTS_DIGEST_DOMAIN: &[u8] = TRANSACTION_PUBLIC_INPUTS_V2;
pub const TX_VERIFIER_PROFILE_DOMAIN: &[u8] = TRANSACTION_VERIFIER_PROFILE_V2;
pub const PRODUCTION_CRYPTO_PROFILE_MARKER: &str = "HEGEMON_PRODUCTION_CRYPTO_PROFILE:CIRCUIT=4:CRYPTO=3:BACKEND=smallwood_candidate:ARITH=direct-packed64-compressed-level5:RHO=5:OPENINGS=5:BETA=2:DECS_EVALS=1048576:DECS_OPENINGS=23:DECS_ETA=5:FLOOR=260";

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct ProductionCryptoProfileAttestation {
    pub schema_version: u32,
    pub default_version: VersionBinding,
    pub default_backend: String,
    pub version_mapped_backend: String,
    pub producer_entrypoint: &'static str,
    pub verifier_entrypoint: &'static str,
    pub arithmetization: SmallwoodArithmetization,
    pub public_value_count: usize,
    pub exact_constraint_table_digest_hex: String,
    /// Historical JSON field name retained for release tooling compatibility.
    /// The value is the active domain-separated BLAKE2b-384 V2 profile digest.
    pub verifier_profile_sha384_hex: String,
    pub no_grinding_profile: SmallwoodNoGrindingProfileV1,
    pub soundness: SmallwoodNoGrindingSoundnessReportV1,
    pub required_soundness_floor_bits: u32,
    pub compiled_profile_marker: &'static str,
}

fn default_tx_proof_backend() -> TxProofBackend {
    DEFAULT_TX_PROOF_BACKEND
}

/// Reconstruct the verifier-facing field inputs from a transaction proof.
///
/// This is useful when callers need the STARK public inputs without re-verifying the proof.
pub fn transaction_verifier_inputs(
    proof: &TransactionProof,
) -> Result<TransactionVerifierInputs, TransactionCircuitError> {
    let stark_inputs =
        proof
            .stark_public_inputs
            .as_ref()
            .ok_or(TransactionCircuitError::ConstraintViolation(
                "missing STARK public inputs",
            ))?;

    transaction_verifier_inputs_from_parts(&proof.public_inputs, stark_inputs)
}

pub fn transaction_proof_wrapper_public_inputs_for_admission(
    proof: &TransactionProof,
    backend_supported: bool,
) -> Result<TransactionVerifierInputs, TransactionCircuitError> {
    let proof_bytes_present = !proof.stark_proof.is_empty();
    let serialized_public_inputs_present = proof.stark_public_inputs.is_some();
    let public_inputs_result = proof
        .stark_public_inputs
        .as_ref()
        .ok_or(TransactionCircuitError::ConstraintViolation(
            "missing STARK public inputs",
        ))
        .and_then(|stark_inputs| {
            let verifier_inputs =
                transaction_verifier_inputs_from_parts(&proof.public_inputs, stark_inputs)?;
            verifier_inputs.validate().map_err(|err| {
                TransactionCircuitError::ConstraintViolationOwned(format!(
                    "invalid STARK public inputs: {err}"
                ))
            })?;
            Ok(verifier_inputs)
        });
    let nullifier_vector_result = verify_wrapper_nullifier_vector(proof);
    let commitment_vector_result = verify_wrapper_commitment_vector(proof);
    let balance_result = verify_balance_slots(proof);

    if let Err(rejection) =
        evaluate_transaction_proof_wrapper_admission(TransactionProofWrapperAdmissionInput {
            exact_consumption: true,
            canonical_reencode: true,
            backend_supported,
            proof_bytes_present,
            serialized_public_inputs_present,
            public_inputs_valid: public_inputs_result.is_ok(),
            nullifier_vector_agrees: nullifier_vector_result.is_ok(),
            commitment_vector_agrees: commitment_vector_result.is_ok(),
            balance_slots_agree: balance_result.is_ok(),
            verifier_accepts: true,
        })
    {
        return Err(match rejection {
            TransactionProofWrapperAdmissionRejection::InvalidPublicInputs => public_inputs_result
                .err()
                .unwrap_or_else(|| transaction_proof_wrapper_admission_error(rejection)),
            TransactionProofWrapperAdmissionRejection::NullifierVectorMismatch => {
                nullifier_vector_result
                    .err()
                    .unwrap_or_else(|| transaction_proof_wrapper_admission_error(rejection))
            }
            TransactionProofWrapperAdmissionRejection::CommitmentVectorMismatch => {
                commitment_vector_result
                    .err()
                    .unwrap_or_else(|| transaction_proof_wrapper_admission_error(rejection))
            }
            TransactionProofWrapperAdmissionRejection::BalanceSlotMismatch => balance_result
                .err()
                .unwrap_or_else(|| transaction_proof_wrapper_admission_error(rejection)),
            other => transaction_proof_wrapper_admission_error(other),
        });
    }

    public_inputs_result
}

fn verify_wrapper_nullifier_vector(
    proof: &TransactionProof,
) -> Result<(), TransactionCircuitError> {
    if proof.nullifiers == proof.public_inputs.nullifiers {
        Ok(())
    } else {
        Err(TransactionCircuitError::ConstraintViolation(
            "transaction proof wrapper nullifier vector mismatch",
        ))
    }
}

fn verify_wrapper_commitment_vector(
    proof: &TransactionProof,
) -> Result<(), TransactionCircuitError> {
    if proof.commitments == proof.public_inputs.commitments {
        Ok(())
    } else {
        Err(TransactionCircuitError::ConstraintViolation(
            "transaction proof wrapper commitment vector mismatch",
        ))
    }
}

pub fn transaction_statement_hash(proof: &TransactionProof) -> [u8; 48] {
    transaction_statement_hash_from_public_inputs(&proof.public_inputs)
}

pub fn transaction_statement_hash_checked(
    proof: &TransactionProof,
) -> Result<[u8; 48], TransactionCircuitError> {
    transaction_statement_hash_from_public_inputs_checked(&proof.public_inputs)
}

pub fn transaction_statement_hash_from_public_inputs(public: &TransactionPublicInputs) -> [u8; 48] {
    transaction_statement_hash_from_public_inputs_checked(public)
        .expect("validated transaction public inputs fit statement hash layout")
}

pub fn transaction_statement_hash_from_public_inputs_checked(
    public: &TransactionPublicInputs,
) -> Result<[u8; 48], TransactionCircuitError> {
    transaction_statement_hash_from_parts(
        &public.merkle_root,
        &public.nullifiers,
        &public.commitments,
        &public.ciphertext_hashes,
        public.native_fee,
        public.value_balance,
        &public.balance_tag,
        public.circuit_version,
        public.crypto_suite,
        public.stablecoin.enabled as u8,
        public.stablecoin.asset_id,
        &public.stablecoin.policy_hash,
        &public.stablecoin.oracle_commitment,
        &public.stablecoin.attestation_commitment,
        public.stablecoin.issuance_delta,
        public.stablecoin.policy_version,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn transaction_statement_hash_from_parts(
    merkle_root: &Commitment,
    nullifiers: &[Commitment],
    commitments: &[Commitment],
    ciphertext_hashes: &[Commitment],
    native_fee: u64,
    value_balance: i128,
    balance_tag: &Commitment,
    circuit_version: protocol_versioning::CircuitVersion,
    crypto_suite: protocol_versioning::CryptoSuiteId,
    stablecoin_enabled: u8,
    stablecoin_asset_id: u64,
    stablecoin_policy_hash: &Commitment,
    stablecoin_oracle_commitment: &Commitment,
    stablecoin_attestation_commitment: &Commitment,
    stablecoin_issuance_delta: i128,
    stablecoin_policy_version: u32,
) -> Result<[u8; 48], TransactionCircuitError> {
    let preimage = transaction_statement_preimage_from_parts(
        merkle_root,
        nullifiers,
        commitments,
        ciphertext_hashes,
        native_fee,
        value_balance,
        balance_tag,
        circuit_version,
        crypto_suite,
        stablecoin_enabled,
        stablecoin_asset_id,
        stablecoin_policy_hash,
        stablecoin_oracle_commitment,
        stablecoin_attestation_commitment,
        stablecoin_issuance_delta,
        stablecoin_policy_version,
    )?;
    Ok(blake2b_384_domain_hash(
        TX_STATEMENT_HASH_DOMAIN,
        [preimage.as_slice()],
    ))
}

/// Return the fixed-order statement payload before the central BLAKE2b-384
/// frame, domain, and single-part length are applied.
///
/// This is not itself the raw hash transcript. Consumers must call
/// [`transaction_statement_hash_from_parts`] instead of hashing this payload
/// with a component-local construction.
#[allow(clippy::too_many_arguments)]
pub fn transaction_statement_preimage_from_parts(
    merkle_root: &Commitment,
    nullifiers: &[Commitment],
    commitments: &[Commitment],
    ciphertext_hashes: &[Commitment],
    native_fee: u64,
    value_balance: i128,
    balance_tag: &Commitment,
    circuit_version: protocol_versioning::CircuitVersion,
    crypto_suite: protocol_versioning::CryptoSuiteId,
    stablecoin_enabled: u8,
    stablecoin_asset_id: u64,
    stablecoin_policy_hash: &Commitment,
    stablecoin_oracle_commitment: &Commitment,
    stablecoin_attestation_commitment: &Commitment,
    stablecoin_issuance_delta: i128,
    stablecoin_policy_version: u32,
) -> Result<Vec<u8>, TransactionCircuitError> {
    if nullifiers.len() > MAX_INPUTS {
        return Err(TransactionCircuitError::ConstraintViolationOwned(format!(
            "transaction nullifier length {} exceeds MAX_INPUTS {MAX_INPUTS}",
            nullifiers.len()
        )));
    }
    if commitments.len() > MAX_OUTPUTS {
        return Err(TransactionCircuitError::ConstraintViolationOwned(format!(
            "transaction commitment length {} exceeds MAX_OUTPUTS {MAX_OUTPUTS}",
            commitments.len()
        )));
    }
    if ciphertext_hashes.len() > MAX_OUTPUTS {
        return Err(TransactionCircuitError::ConstraintViolationOwned(format!(
            "transaction ciphertext hash length {} exceeds MAX_OUTPUTS {MAX_OUTPUTS}",
            ciphertext_hashes.len()
        )));
    }

    let mut message = Vec::new();
    message.extend_from_slice(merkle_root);
    for nf in nullifiers {
        message.extend_from_slice(nf);
    }
    for _ in nullifiers.len()..MAX_INPUTS {
        message.extend_from_slice(&[0u8; 48]);
    }
    for cm in commitments {
        message.extend_from_slice(cm);
    }
    for _ in commitments.len()..MAX_OUTPUTS {
        message.extend_from_slice(&[0u8; 48]);
    }
    for ct in ciphertext_hashes {
        message.extend_from_slice(ct);
    }
    for _ in ciphertext_hashes.len()..MAX_OUTPUTS {
        message.extend_from_slice(&[0u8; 48]);
    }
    message.extend_from_slice(&native_fee.to_le_bytes());
    message.extend_from_slice(&value_balance.to_le_bytes());
    message.extend_from_slice(balance_tag);
    message.extend_from_slice(&circuit_version.to_le_bytes());
    message.extend_from_slice(&crypto_suite.to_le_bytes());
    message.push(stablecoin_enabled);
    message.extend_from_slice(&stablecoin_asset_id.to_le_bytes());
    message.extend_from_slice(stablecoin_policy_hash);
    message.extend_from_slice(stablecoin_oracle_commitment);
    message.extend_from_slice(stablecoin_attestation_commitment);
    message.extend_from_slice(&stablecoin_issuance_delta.to_le_bytes());
    message.extend_from_slice(&stablecoin_policy_version.to_le_bytes());
    Ok(message)
}

pub fn transaction_proof_digest(proof: &TransactionProof) -> [u8; 48] {
    transaction_proof_digest_from_parts(proof.backend, &proof.stark_proof)
}

pub fn transaction_proof_digest_from_parts(
    backend: TxProofBackend,
    proof_bytes: &[u8],
) -> [u8; 48] {
    let backend_wire_id = [backend.wire_id()];
    blake2b_384_domain_hash(
        TX_PROOF_DIGEST_DOMAIN,
        [backend_wire_id.as_slice(), proof_bytes],
    )
}

/// Return `backend_wire_id || proof_bytes`, the canonical artifact payload.
/// The active digest frames these as two distinct parts, so this concatenation
/// is for byte-spec/vector inspection only and must not be hashed directly.
pub fn transaction_proof_digest_preimage_from_parts(
    backend: TxProofBackend,
    proof_bytes: &[u8],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(proof_bytes.len() + 1);
    message.push(backend.wire_id());
    message.extend_from_slice(proof_bytes);
    message
}

pub fn transaction_public_inputs_digest_from_serialized(
    stark_inputs: &SerializedStarkInputs,
) -> Result<[u8; 48], TransactionCircuitError> {
    let canonical = transaction_public_inputs_digest_preimage_from_serialized(stark_inputs)?;
    Ok(blake2b_384_domain_hash(
        TX_PUBLIC_INPUTS_DIGEST_DOMAIN,
        [canonical.as_slice()],
    ))
}

/// Return canonical postcard bytes before the central V2 single-part frame.
pub fn transaction_public_inputs_digest_preimage_from_serialized(
    stark_inputs: &SerializedStarkInputs,
) -> Result<Vec<u8>, TransactionCircuitError> {
    let encoded = to_allocvec(stark_inputs).map_err(|err| {
        TransactionCircuitError::ConstraintViolationOwned(format!(
            "failed to serialize STARK public inputs: {err}"
        ))
    })?;
    Ok(encoded)
}

pub fn transaction_public_inputs_digest(
    proof: &TransactionProof,
) -> Result<[u8; 48], TransactionCircuitError> {
    let stark_inputs =
        proof
            .stark_public_inputs
            .as_ref()
            .ok_or(TransactionCircuitError::ConstraintViolation(
                "missing STARK public inputs",
            ))?;
    transaction_public_inputs_digest_from_serialized(stark_inputs)
}

pub fn transaction_verifier_profile_digest_for_version_and_backend(
    version: VersionBinding,
    backend: TxProofBackend,
    smallwood_arithmetization: Option<SmallwoodArithmetization>,
) -> [u8; 48] {
    let message = transaction_verifier_profile_preimage_for_version_and_backend(
        version,
        backend,
        smallwood_arithmetization,
    );
    blake2b_384_domain_hash(TX_VERIFIER_PROFILE_DOMAIN, [message.as_slice()])
}

/// Return the canonical verifier-profile payload before central V2 framing.
pub fn transaction_verifier_profile_preimage_for_version_and_backend(
    version: VersionBinding,
    backend: TxProofBackend,
    smallwood_arithmetization: Option<SmallwoodArithmetization>,
) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(backend.label().as_bytes());
    message.extend_from_slice(&version.circuit.to_le_bytes());
    message.extend_from_slice(&version.crypto.to_le_bytes());
    if matches!(backend, TxProofBackend::SmallwoodCandidate) {
        let arithmetization = smallwood_arithmetization.unwrap_or_else(|| {
            smallwood_arithmetization_for_version(version).unwrap_or(
                SmallwoodArithmetization::DirectPacked64CommittedBindingsInlineMerkleSkipInitialMdsV2,
            )
        });
        message.extend_from_slice(&smallwood_candidate_verifier_profile_material(
            version,
            arithmetization,
        ));
    }
    message
}

fn smallwood_arithmetization_for_version(
    version: VersionBinding,
) -> Option<SmallwoodArithmetization> {
    if version == SMALLWOOD_CANDIDATE_VERSION_BINDING {
        Some(SmallwoodArithmetization::DirectPacked64CompressedLevel5StrictZkSmz1)
    } else if version == SMALLWOOD_V3_VERSION_BINDING {
        Some(SmallwoodArithmetization::DirectPacked64CommittedBindingsInlineMerkleSkipInitialMdsV2)
    } else if version == LEGACY_SMALLWOOD_CANDIDATE_VERSION_BINDING {
        Some(SmallwoodArithmetization::DirectPacked64CompactBindingsInlineMerkleSkipInitialMdsV1)
    } else {
        None
    }
}

pub fn transaction_verifier_profile_digest_for_version(version: VersionBinding) -> [u8; 48] {
    let backend = tx_proof_backend_for_version(version).unwrap_or(DEFAULT_TX_PROOF_BACKEND);
    transaction_verifier_profile_digest_for_version_and_backend(
        version,
        backend,
        matches!(backend, TxProofBackend::SmallwoodCandidate)
            .then(|| smallwood_arithmetization_for_version(version))
            .flatten(),
    )
}

pub fn production_crypto_profile_attestation(
) -> Result<ProductionCryptoProfileAttestation, TransactionCircuitError> {
    let version = DEFAULT_VERSION_BINDING;
    if version != SMALLWOOD_CANDIDATE_VERSION_BINDING {
        return Err(TransactionCircuitError::ConstraintViolation(
            "default transaction version is not active SmallWood V4",
        ));
    }
    let mapped_backend = tx_proof_backend_for_version(version).ok_or(
        TransactionCircuitError::ConstraintViolation(
            "default transaction version has no proof backend",
        ),
    )?;
    if DEFAULT_TX_PROOF_BACKEND != TxProofBackend::SmallwoodCandidate
        || mapped_backend != TxProofBackend::SmallwoodCandidate
    {
        return Err(TransactionCircuitError::ConstraintViolation(
            "default transaction producer/verifier backend is not SmallWood",
        ));
    }
    let arithmetization = smallwood_arithmetization_for_version(version).ok_or(
        TransactionCircuitError::ConstraintViolation(
            "active SmallWood version has no arithmetization",
        ),
    )?;
    let production = crate::active_smallwood_production_profile_attestation()?;
    if production.arithmetization != arithmetization {
        return Err(TransactionCircuitError::ConstraintViolation(
            "version dispatch and production SmallWood arithmetization disagree",
        ));
    }
    Ok(ProductionCryptoProfileAttestation {
        schema_version: 1,
        default_version: version,
        default_backend: DEFAULT_TX_PROOF_BACKEND.label().to_owned(),
        version_mapped_backend: mapped_backend.label().to_owned(),
        producer_entrypoint: "transaction_circuit::proof::prove->smallwood_frontend::prove_smallwood_candidate_with_auth",
        verifier_entrypoint: "transaction_circuit::proof::verify_transaction_proof_bytes_for_backend->smallwood_frontend::verify_smallwood_candidate_proof_bytes",
        arithmetization,
        public_value_count: production.public_value_count,
        exact_constraint_table_digest_hex: hex::encode(production.exact_table_digest),
        verifier_profile_sha384_hex: hex::encode(transaction_verifier_profile_digest_for_version(
            version,
        )),
        no_grinding_profile: production.no_grinding_profile,
        soundness: production.soundness,
        required_soundness_floor_bits: 260,
        compiled_profile_marker: PRODUCTION_CRYPTO_PROFILE_MARKER,
    })
}

pub fn smallwood_arithmetization_from_backend_and_proof_bytes(
    backend: TxProofBackend,
    proof_bytes: &[u8],
    version: VersionBinding,
) -> Result<Option<SmallwoodArithmetization>, TransactionCircuitError> {
    if !matches!(backend, TxProofBackend::SmallwoodCandidate) {
        return Ok(None);
    }
    let candidate = decode_smallwood_candidate_proof_for_version(proof_bytes, version)?;
    Ok(Some(candidate.arithmetization))
}

pub fn smallwood_arithmetization_from_proof(
    proof: &TransactionProof,
) -> Result<Option<SmallwoodArithmetization>, TransactionCircuitError> {
    smallwood_arithmetization_from_backend_and_proof_bytes(
        proof.backend,
        &proof.stark_proof,
        proof.version_binding(),
    )
}

pub fn transaction_verifier_profile_digest(
    proof: &TransactionProof,
) -> Result<[u8; 48], TransactionCircuitError> {
    let smallwood_arithmetization = smallwood_arithmetization_from_proof(proof)?;
    Ok(transaction_verifier_profile_digest_for_version_and_backend(
        proof.version_binding(),
        proof.backend,
        smallwood_arithmetization,
    ))
}

fn verify_transaction_proof_bytes_for_backend_after_version_policy(
    backend: TxProofBackend,
    proof_bytes: &[u8],
    pub_inputs: &TransactionVerifierInputs,
    version: VersionBinding,
) -> Result<(), TransactionCircuitError> {
    match backend {
        TxProofBackend::RetiredUnsupported => Err(TransactionCircuitError::ConstraintViolation(
            "retired transaction proof backend",
        )),
        TxProofBackend::SmallwoodCandidate => {
            verify_smallwood_candidate_proof_bytes(proof_bytes, pub_inputs, version)
        }
    }
}

fn ensure_active_transaction_proof_version(
    version: VersionBinding,
) -> Result<(), TransactionCircuitError> {
    if version == SMALLWOOD_CANDIDATE_VERSION_BINDING {
        Ok(())
    } else {
        Err(TransactionCircuitError::ConstraintViolationOwned(format!(
            "production transaction proof verification requires active V4; {version:?} is historical-replay-only"
        )))
    }
}

fn ensure_historical_replay_transaction_proof_version(
    version: VersionBinding,
) -> Result<(), TransactionCircuitError> {
    if matches!(
        version,
        LEGACY_SMALLWOOD_CANDIDATE_VERSION_BINDING | SMALLWOOD_V3_VERSION_BINDING
    ) {
        Ok(())
    } else {
        Err(TransactionCircuitError::ConstraintViolationOwned(format!(
            "historical replay accepts only legacy V2/V3 transaction proofs; {version:?} is not historical"
        )))
    }
}

pub fn verify_transaction_proof_bytes_for_backend(
    backend: TxProofBackend,
    proof_bytes: &[u8],
    pub_inputs: &TransactionVerifierInputs,
    version: VersionBinding,
) -> Result<(), TransactionCircuitError> {
    ensure_active_transaction_proof_version(version)?;
    verify_transaction_proof_bytes_for_backend_after_version_policy(
        backend,
        proof_bytes,
        pub_inputs,
        version,
    )
}

/// Generate a SmallWood proof for a transaction.
pub fn prove(
    witness: &TransactionWitness,
    _proving_key: &ProvingKey,
) -> Result<TransactionProof, TransactionCircuitError> {
    prove_with_params(
        witness,
        _proving_key,
        TransactionProofParams::production_for_version(witness.version),
    )
}

pub fn prove_with_params(
    witness: &TransactionWitness,
    _proving_key: &ProvingKey,
    _params: TransactionProofParams,
) -> Result<TransactionProof, TransactionCircuitError> {
    prove_with_params_and_smallwood_auth(
        witness,
        _proving_key,
        _params,
        &SmallwoodPrivateAuthWitness::default(),
    )
}

pub fn prove_with_params_and_smallwood_auth(
    witness: &TransactionWitness,
    _proving_key: &ProvingKey,
    _params: TransactionProofParams,
    auth: &SmallwoodPrivateAuthWitness,
) -> Result<TransactionProof, TransactionCircuitError> {
    prove_smallwood_candidate_with_auth(witness, auth)
}

/// Verify a transaction proof.
///
/// This performs real STARK proof verification and requires proof bytes plus public inputs.
pub fn verify(
    proof: &TransactionProof,
    _verifying_key: &VerifyingKey,
) -> Result<VerificationReport, TransactionCircuitError> {
    ensure_active_transaction_proof_version(proof.version_binding())?;
    verify_after_version_policy(proof)
}

fn verify_after_version_policy(
    proof: &TransactionProof,
) -> Result<VerificationReport, TransactionCircuitError> {
    match proof.backend {
        TxProofBackend::RetiredUnsupported => Err(TransactionCircuitError::ConstraintViolation(
            "retired transaction proof backend",
        )),
        TxProofBackend::SmallwoodCandidate => verify_smallwood_candidate_transaction_proof(proof),
    }
}

/// Explicitly isolated verification entrypoints for historical chain replay.
/// These functions reject active V4 and must never be used for mempool, block
/// authoring, or current-state admission.
pub mod historical_replay {
    use super::*;

    pub fn verify_transaction_proof_bytes_for_backend(
        backend: TxProofBackend,
        proof_bytes: &[u8],
        pub_inputs: &TransactionVerifierInputs,
        version: VersionBinding,
    ) -> Result<(), TransactionCircuitError> {
        ensure_historical_replay_transaction_proof_version(version)?;
        verify_transaction_proof_bytes_for_backend_after_version_policy(
            backend,
            proof_bytes,
            pub_inputs,
            version,
        )
    }

    pub fn verify(
        proof: &TransactionProof,
        _verifying_key: &VerifyingKey,
    ) -> Result<VerificationReport, TransactionCircuitError> {
        ensure_historical_replay_transaction_proof_version(proof.version_binding())?;
        verify_after_version_policy(proof)
    }
}

pub fn transaction_proof_wrapper_verifier_inputs(
    proof: &TransactionProof,
) -> Result<TransactionVerifierInputs, TransactionCircuitError> {
    transaction_proof_wrapper_public_inputs_for_admission(
        proof,
        matches!(proof.backend, TxProofBackend::SmallwoodCandidate),
    )
}

pub fn serialized_stark_inputs_from_witness(
    witness: &TransactionWitness,
) -> Result<SerializedStarkInputs, TransactionCircuitError> {
    witness.validate()?;
    let public_inputs = witness.public_inputs()?;
    crate::smallwood_frontend::serialized_public_inputs_from_witness(witness, &public_inputs)
}

pub fn transaction_verifier_field_inputs_from_witness(
    witness: &TransactionWitness,
) -> Result<TransactionVerifierInputs, TransactionCircuitError> {
    witness.validate()?;
    let public_inputs = witness.public_inputs()?;
    let serialized =
        crate::smallwood_frontend::serialized_public_inputs_from_witness(witness, &public_inputs)?;
    transaction_verifier_inputs_from_parts(&public_inputs, &serialized)
}

pub(crate) fn transaction_verifier_inputs_from_parts(
    public_inputs: &TransactionPublicInputs,
    stark_inputs: &SerializedStarkInputs,
) -> Result<TransactionVerifierInputs, TransactionCircuitError> {
    validate_serialized_stark_monetary_ranges(stark_inputs)?;
    validate_serialized_stark_asset_canonicality(stark_inputs)?;
    let signed_magnitude_matches = |value: i128, sign: u8, magnitude: u64| -> bool {
        let expected_sign = u8::from(value < 0);
        let expected_magnitude = value.unsigned_abs();
        expected_sign == sign && expected_magnitude == u128::from(magnitude)
    };
    let normalize_balance_slot_asset_id =
        |asset_id: u64| Goldilocks::from_u64(asset_id).as_canonical_u64();
    validate_serialized_balance_slot_asset_ids(&public_inputs.balance_slots)?;

    if public_inputs.merkle_root != stark_inputs.merkle_root {
        return Err(TransactionCircuitError::ConstraintViolation(
            "public merkle root does not match serialized public inputs",
        ));
    }
    if public_inputs.native_fee != stark_inputs.fee {
        return Err(TransactionCircuitError::ConstraintViolation(
            "public fee does not match serialized public inputs",
        ));
    }
    if !signed_magnitude_matches(
        public_inputs.value_balance,
        stark_inputs.value_balance_sign,
        stark_inputs.value_balance_magnitude,
    ) {
        return Err(TransactionCircuitError::ConstraintViolation(
            "public value balance does not match serialized public inputs",
        ));
    }
    if !stark_inputs.balance_slot_asset_ids.is_empty()
        && public_inputs
            .balance_slots
            .iter()
            .map(|slot| normalize_balance_slot_asset_id(slot.asset_id))
            .collect::<Vec<_>>()
            != stark_inputs
                .balance_slot_asset_ids
                .iter()
                .copied()
                .map(normalize_balance_slot_asset_id)
                .collect::<Vec<_>>()
    {
        let public_assets = public_inputs
            .balance_slots
            .iter()
            .map(|slot| slot.asset_id)
            .collect::<Vec<_>>();
        return Err(TransactionCircuitError::ConstraintViolationOwned(format!(
            "public balance slot assets do not match serialized public inputs: public={public_assets:?} serialized={:?}",
            stark_inputs.balance_slot_asset_ids
        )));
    }
    if u8::from(public_inputs.stablecoin.enabled) != stark_inputs.stablecoin_enabled
        || public_inputs.stablecoin.asset_id != stark_inputs.stablecoin_asset_id
        || public_inputs.stablecoin.policy_version != stark_inputs.stablecoin_policy_version
        || !signed_magnitude_matches(
            public_inputs.stablecoin.issuance_delta,
            stark_inputs.stablecoin_issuance_sign,
            stark_inputs.stablecoin_issuance_magnitude,
        )
        || public_inputs.stablecoin.policy_hash != stark_inputs.stablecoin_policy_hash
        || public_inputs.stablecoin.oracle_commitment != stark_inputs.stablecoin_oracle_commitment
        || public_inputs.stablecoin.attestation_commitment
            != stark_inputs.stablecoin_attestation_commitment
    {
        return Err(TransactionCircuitError::ConstraintViolation(
            "public stablecoin binding does not match serialized public inputs",
        ));
    }

    let input_flags = stark_inputs
        .input_flags
        .iter()
        .map(|flag| Goldilocks::from_u64(*flag as u64))
        .collect();
    let output_flags = stark_inputs
        .output_flags
        .iter()
        .map(|flag| Goldilocks::from_u64(*flag as u64))
        .collect();

    let nullifiers = public_inputs
        .nullifiers
        .iter()
        .map(|nf| {
            bytes48_to_felts(nf).ok_or(TransactionCircuitError::ConstraintViolation(
                "invalid PQ nullifier encoding",
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let commitments = public_inputs
        .commitments
        .iter()
        .map(|cm| {
            bytes48_to_felts(cm).ok_or(TransactionCircuitError::ConstraintViolation(
                "invalid PQ commitment encoding",
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ciphertext_hashes = public_inputs
        .ciphertext_hashes
        .iter()
        .map(|ct| {
            bytes48_to_felts(ct).ok_or(TransactionCircuitError::ConstraintViolation(
                "invalid ciphertext hash encoding",
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let merkle_root = bytes48_to_felts(&stark_inputs.merkle_root).ok_or(
        TransactionCircuitError::ConstraintViolation("invalid PQ merkle root encoding"),
    )?;
    let stablecoin_policy_hash = bytes48_to_felts(&stark_inputs.stablecoin_policy_hash).ok_or(
        TransactionCircuitError::ConstraintViolation("invalid stablecoin policy hash encoding"),
    )?;
    let stablecoin_oracle_commitment = bytes48_to_felts(&stark_inputs.stablecoin_oracle_commitment)
        .ok_or(TransactionCircuitError::ConstraintViolation(
            "invalid stablecoin oracle commitment encoding",
        ))?;
    let stablecoin_attestation_commitment = bytes48_to_felts(
        &stark_inputs.stablecoin_attestation_commitment,
    )
    .ok_or(TransactionCircuitError::ConstraintViolation(
        "invalid stablecoin attestation commitment encoding",
    ))?;
    let balance_slot_asset_ids = if stark_inputs.balance_slot_asset_ids.is_empty() {
        public_inputs
            .balance_slots
            .iter()
            .map(|slot| slot.asset_id)
            .collect()
    } else {
        stark_inputs.balance_slot_asset_ids.clone()
    };
    if balance_slot_asset_ids.len() != BALANCE_SLOTS {
        return Err(TransactionCircuitError::ConstraintViolation(
            "invalid balance slot asset count",
        ));
    }
    let balance_slot_assets = [
        Goldilocks::from_u64(balance_slot_asset_ids[0]),
        Goldilocks::from_u64(balance_slot_asset_ids[1]),
        Goldilocks::from_u64(balance_slot_asset_ids[2]),
        Goldilocks::from_u64(balance_slot_asset_ids[3]),
    ];

    Ok(TransactionVerifierInputs {
        input_flags,
        output_flags,
        nullifiers,
        commitments,
        ciphertext_hashes,
        fee: Goldilocks::from_u64(stark_inputs.fee),
        value_balance_sign: Goldilocks::from_u64(stark_inputs.value_balance_sign as u64),
        value_balance_magnitude: Goldilocks::from_u64(stark_inputs.value_balance_magnitude),
        merkle_root,
        balance_slot_assets,
        stablecoin_enabled: Goldilocks::from_u64(stark_inputs.stablecoin_enabled as u64),
        stablecoin_asset: Goldilocks::from_u64(stark_inputs.stablecoin_asset_id),
        stablecoin_policy_version: Goldilocks::from_u64(
            stark_inputs.stablecoin_policy_version as u64,
        ),
        stablecoin_issuance_sign: Goldilocks::from_u64(
            stark_inputs.stablecoin_issuance_sign as u64,
        ),
        stablecoin_issuance_magnitude: Goldilocks::from_u64(
            stark_inputs.stablecoin_issuance_magnitude,
        ),
        stablecoin_policy_hash,
        stablecoin_oracle_commitment,
        stablecoin_attestation_commitment,
    })
}

pub fn validate_serialized_stark_monetary_ranges(
    stark_inputs: &SerializedStarkInputs,
) -> Result<(), TransactionCircuitError> {
    for (label, value) in [
        ("fee", stark_inputs.fee),
        (
            "value balance magnitude",
            stark_inputs.value_balance_magnitude,
        ),
        (
            "stablecoin issuance magnitude",
            stark_inputs.stablecoin_issuance_magnitude,
        ),
    ] {
        if u128::from(value) > MAX_NOTE_VALUE {
            return Err(TransactionCircuitError::ConstraintViolationOwned(format!(
                "serialized {label} exceeds the in-circuit value range"
            )));
        }
    }
    Ok(())
}

/// Reject non-canonical serialized asset identifiers before converting them to
/// Goldilocks field elements.
///
/// This check must be shared by every verifier entry point. Performing only the
/// post-conversion [`TransactionVerifierInputs::validate`] check would accept
/// distinct raw `u64` identifiers that reduce to the same field element.
pub fn validate_serialized_stark_asset_canonicality(
    stark_inputs: &SerializedStarkInputs,
) -> Result<(), TransactionCircuitError> {
    if !stark_inputs.balance_slot_asset_ids.is_empty() {
        validate_raw_balance_slot_asset_ids(&stark_inputs.balance_slot_asset_ids)?;
    }

    match stark_inputs.stablecoin_enabled {
        0 => {
            if stark_inputs.stablecoin_asset_id != 0 {
                return Err(TransactionCircuitError::ConstraintViolation(
                    "serialized stablecoin asset id must be zero when disabled",
                ));
            }
        }
        1 => {
            if stark_inputs.stablecoin_asset_id == NATIVE_ASSET_ID
                || !is_canonical_asset_id(stark_inputs.stablecoin_asset_id)
            {
                return Err(TransactionCircuitError::ConstraintViolation(
                    "serialized stablecoin asset id is not canonical and non-native",
                ));
            }
        }
        _ => {
            return Err(TransactionCircuitError::ConstraintViolation(
                "serialized stablecoin enabled flag must be 0 or 1",
            ));
        }
    }

    Ok(())
}

fn validate_serialized_balance_slot_asset_ids(
    slots: &[BalanceSlot],
) -> Result<(), TransactionCircuitError> {
    if slots.len() != BALANCE_SLOTS {
        return Err(TransactionCircuitError::ConstraintViolation(
            "invalid balance slot asset count",
        ));
    }
    if slots
        .first()
        .map(|slot| slot.asset_id != NATIVE_ASSET_ID)
        .unwrap_or(true)
    {
        return Err(TransactionCircuitError::ConstraintViolation(
            "slot 0 asset must be native asset",
        ));
    }

    let mut saw_padding = false;
    let mut prev_asset = NATIVE_ASSET_ID;
    for slot in slots.iter().skip(1) {
        if is_balance_slot_padding_asset_id(slot.asset_id) {
            saw_padding = true;
            if slot.delta != 0 {
                return Err(TransactionCircuitError::ConstraintViolation(
                    "balance slot padding delta must be zero",
                ));
            }
            continue;
        }
        if saw_padding {
            return Err(TransactionCircuitError::ConstraintViolation(
                "balance slot padding must be a suffix",
            ));
        }
        if !is_canonical_asset_id(slot.asset_id) || slot.asset_id <= prev_asset {
            return Err(TransactionCircuitError::ConstraintViolation(
                "balance slot assets must be canonical and strictly increasing",
            ));
        }
        prev_asset = slot.asset_id;
    }

    Ok(())
}

fn validate_raw_balance_slot_asset_ids(asset_ids: &[u64]) -> Result<(), TransactionCircuitError> {
    if asset_ids.len() != BALANCE_SLOTS {
        return Err(TransactionCircuitError::ConstraintViolation(
            "invalid balance slot asset count",
        ));
    }
    if asset_ids[0] != NATIVE_ASSET_ID {
        return Err(TransactionCircuitError::ConstraintViolation(
            "slot 0 asset must be native asset",
        ));
    }

    let mut saw_padding = false;
    let mut prev_asset = NATIVE_ASSET_ID;
    for asset_id in asset_ids.iter().skip(1).copied() {
        if asset_id == BALANCE_SLOT_PADDING_FIELD_ID {
            saw_padding = true;
            continue;
        }
        if saw_padding {
            return Err(TransactionCircuitError::ConstraintViolation(
                "balance slot padding must be a suffix",
            ));
        }
        if !is_canonical_asset_id(asset_id) || asset_id <= prev_asset {
            return Err(TransactionCircuitError::ConstraintViolation(
                "balance slot assets must be canonical and strictly increasing",
            ));
        }
        prev_asset = asset_id;
    }

    Ok(())
}

fn default_bytes48() -> Commitment {
    [0u8; 48]
}

/// Reconstruct the canonical balance commitment from the exact fields proved by
/// the transaction backend.
///
/// Native tx-leaf verification receives the compact verifier input vector rather
/// than the full [`TransactionProof`] wrapper. Keeping this derivation here makes
/// the wrapper and native verifier use the same balance commitment primitive and
/// prevents an outer proof from binding an arbitrary, self-consistent tag.
pub fn expected_balance_tag_from_verifier_inputs(
    inputs: &TransactionVerifierInputs,
) -> Result<Commitment, TransactionCircuitError> {
    inputs.validate().map_err(|err| {
        TransactionCircuitError::ConstraintViolationOwned(format!(
            "invalid verifier inputs for balance tag: {err}"
        ))
    })?;

    let signed_value = |sign: Goldilocks,
                        magnitude: Goldilocks,
                        label: &str|
     -> Result<i128, TransactionCircuitError> {
        let magnitude = i128::from(magnitude.as_canonical_u64());
        match sign.as_canonical_u64() {
            0 => Ok(magnitude),
            1 => Ok(-magnitude),
            _ => Err(TransactionCircuitError::ConstraintViolationOwned(format!(
                "{label} sign must be 0 or 1"
            ))),
        }
    };

    let value_balance = signed_value(
        inputs.value_balance_sign,
        inputs.value_balance_magnitude,
        "value balance",
    )?;
    let stablecoin_issuance = signed_value(
        inputs.stablecoin_issuance_sign,
        inputs.stablecoin_issuance_magnitude,
        "stablecoin issuance",
    )?;
    let native_delta = i128::from(inputs.fee.as_canonical_u64()) - value_balance;
    let stablecoin_enabled = inputs.stablecoin_enabled == Goldilocks::ONE;
    let stablecoin_asset = inputs.stablecoin_asset.as_canonical_u64();

    let slots: [BalanceSlot; BALANCE_SLOTS] = core::array::from_fn(|slot| {
        let asset = inputs.balance_slot_assets[slot];
        let field_asset = asset.as_canonical_u64();
        let asset_id = if field_asset == BALANCE_SLOT_PADDING_FIELD_ID {
            BALANCE_SLOT_PADDING_ASSET_ID
        } else {
            field_asset
        };
        let delta = if asset_id == NATIVE_ASSET_ID {
            native_delta
        } else if stablecoin_enabled && asset_id == stablecoin_asset {
            stablecoin_issuance
        } else {
            0
        };
        BalanceSlot { asset_id, delta }
    });

    balance_commitment_bytes(native_delta, &slots)
        .map_err(|err| TransactionCircuitError::BalanceDeltaOutOfRange(err.asset_id, err.magnitude))
}

/// Verify that balance_slots match public_inputs.balance_slots
pub(crate) fn verify_balance_slots(
    proof: &TransactionProof,
) -> Result<(), TransactionCircuitError> {
    use crate::constants::NATIVE_ASSET_ID;
    use crate::public_inputs::BalanceSlot;

    validate_serialized_balance_slot_asset_ids(&proof.public_inputs.balance_slots)?;
    if proof.public_inputs.stablecoin.enabled
        && !is_canonical_asset_id(proof.public_inputs.stablecoin.asset_id)
    {
        return Err(TransactionCircuitError::ConstraintViolation(
            "stablecoin asset id must be canonical",
        ));
    }

    if proof.public_inputs.balance_slots.len() != proof.balance_slots.len() {
        return Err(TransactionCircuitError::ConstraintViolation(
            "balance slot count mismatch",
        ));
    }

    let mut stablecoin_slot_seen = false;
    for (idx, expected) in proof.public_inputs.balance_slots.iter().enumerate() {
        let actual = proof
            .balance_slots
            .get(idx)
            .cloned()
            .unwrap_or(BalanceSlot {
                asset_id: u64::MAX,
                delta: 0,
            });

        if actual.asset_id != expected.asset_id || actual.delta != expected.delta {
            return Err(TransactionCircuitError::BalanceMismatch(expected.asset_id));
        }

        // For native asset, verify delta equals fee
        if expected.asset_id == NATIVE_ASSET_ID {
            let expected_native =
                proof.public_inputs.native_fee as i128 - proof.public_inputs.value_balance;
            if expected.delta != expected_native {
                return Err(TransactionCircuitError::BalanceMismatch(expected.asset_id));
            }
        } else if proof.public_inputs.stablecoin.enabled
            && expected.asset_id == proof.public_inputs.stablecoin.asset_id
        {
            stablecoin_slot_seen = true;
            if expected.delta != proof.public_inputs.stablecoin.issuance_delta {
                return Err(TransactionCircuitError::BalanceMismatch(expected.asset_id));
            }
        } else if expected.delta != 0 {
            // Non-native assets must balance to zero
            return Err(TransactionCircuitError::BalanceMismatch(expected.asset_id));
        }
    }

    if proof.public_inputs.stablecoin.enabled && !stablecoin_slot_seen {
        return Err(TransactionCircuitError::BalanceMismatch(
            proof.public_inputs.stablecoin.asset_id,
        ));
    }

    let native_delta = proof
        .public_inputs
        .balance_slots
        .iter()
        .find(|slot| slot.asset_id == NATIVE_ASSET_ID)
        .map(|slot| slot.delta)
        .unwrap_or(0);
    let expected_balance_tag =
        balance_commitment_bytes(native_delta, &proof.public_inputs.balance_slots).map_err(
            |err| TransactionCircuitError::BalanceDeltaOutOfRange(err.asset_id, err.magnitude),
        )?;
    if proof.public_inputs.balance_tag != expected_balance_tag {
        return Err(TransactionCircuitError::ConstraintViolation(
            "balance tag does not match balance slots",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_inputs::{BalanceSlot, StablecoinPolicyBinding, TransactionPublicInputs};
    use crate::SmallwoodCandidateProof;
    use protocol_versioning::DEFAULT_VERSION_BINDING;
    use std::collections::BTreeSet;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanPublicInputVectorFile {
        schema_version: u32,
        public_input_shape_cases: Vec<LeanPublicInputShapeCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanPublicInputShapeCase {
        name: String,
        input_flags: Vec<u64>,
        output_flags: Vec<u64>,
        nullifiers: Vec<u64>,
        commitments: Vec<u64>,
        ciphertext_hashes: Vec<u64>,
        balance_slot_assets: Vec<u64>,
        value_balance_sign: u64,
        stablecoin_enabled: u64,
        stablecoin_asset: u64,
        stablecoin_issuance_sign: u64,
        expected_valid: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanPublicInputBindingVectorFile {
        schema_version: u32,
        public_input_binding_cases: Vec<LeanPublicInputBindingCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanPublicInputBindingCase {
        name: String,
        public_merkle_root: u64,
        serialized_merkle_root: u64,
        public_fee: u64,
        serialized_fee: u64,
        public_value_balance: i64,
        serialized_value_balance_sign: u8,
        serialized_value_balance_magnitude: u64,
        public_balance_slot_assets: Vec<u64>,
        serialized_balance_slot_assets: Vec<u64>,
        public_stablecoin_enabled: u8,
        serialized_stablecoin_enabled: u8,
        public_stablecoin_asset: u64,
        serialized_stablecoin_asset: u64,
        public_stablecoin_policy_version: u32,
        serialized_stablecoin_policy_version: u32,
        public_stablecoin_issuance_delta: i64,
        serialized_stablecoin_issuance_sign: u8,
        serialized_stablecoin_issuance_magnitude: u64,
        public_stablecoin_policy_hash: u64,
        serialized_stablecoin_policy_hash: u64,
        public_stablecoin_oracle_commitment: u64,
        serialized_stablecoin_oracle_commitment: u64,
        public_stablecoin_attestation_commitment: u64,
        serialized_stablecoin_attestation_commitment: u64,
        expected_bound_balance_slot_assets: Vec<u64>,
        expected_valid: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanStatementHashVectorFile {
        schema_version: u32,
        statement_hash_cases: Vec<LeanStatementHashCase>,
        public_inputs_digest_cases: Vec<LeanPublicInputsDigestCase>,
        proof_digest_cases: Vec<LeanProofDigestCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanStatementHashCase {
        name: String,
        merkle_root_seed: u64,
        nullifier_seeds: Vec<u64>,
        commitment_seeds: Vec<u64>,
        ciphertext_hash_seeds: Vec<u64>,
        fee: u64,
        value_balance_sign: u8,
        value_balance_magnitude: u64,
        balance_tag_seed: u64,
        circuit_version: u64,
        crypto_suite: u64,
        stablecoin_enabled: u8,
        stablecoin_asset: u64,
        stablecoin_policy_hash_seed: u64,
        stablecoin_oracle_commitment_seed: u64,
        stablecoin_attestation_commitment_seed: u64,
        stablecoin_issuance_sign: u8,
        stablecoin_issuance_magnitude: u64,
        stablecoin_policy_version: u64,
        expected_preimage_hex: String,
        expected_transcript_hex: String,
        expected_valid: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanPublicInputsDigestCase {
        name: String,
        input_flags: Vec<u8>,
        output_flags: Vec<u8>,
        fee: u64,
        value_balance_sign: u8,
        value_balance_magnitude: u64,
        merkle_root_seed: u64,
        balance_slot_asset_ids: Vec<u64>,
        stablecoin_enabled: u8,
        stablecoin_asset: u64,
        stablecoin_policy_version: u64,
        stablecoin_issuance_sign: u8,
        stablecoin_issuance_magnitude: u64,
        stablecoin_policy_hash_seed: u64,
        stablecoin_oracle_commitment_seed: u64,
        stablecoin_attestation_commitment_seed: u64,
        expected_preimage_hex: String,
        expected_transcript_hex: String,
        expected_valid: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanProofDigestCase {
        name: String,
        backend_wire_id: u8,
        proof_bytes_hex: String,
        expected_preimage_hex: String,
        expected_transcript_hex: String,
        expected_valid: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanProofWrapperAdmissionVectorFile {
        schema_version: u32,
        proof_wrapper_admission_cases: Vec<LeanProofWrapperAdmissionCase>,
        proof_wrapper_metadata_projection_cases: Vec<LeanProofWrapperMetadataProjectionCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanProofWrapperWireVectorFile {
        schema_version: u32,
        transaction_proof_wrapper_wire_cases: Vec<LeanProofWrapperWireCase>,
        transaction_proof_wrapper_wire_to_admission_cases: Vec<LeanProofWrapperWireToAdmissionCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanProofWrapperWireCase {
        name: String,
        raw_hex: String,
        canonical_hex: String,
        expected_len: usize,
        parser_accepts: bool,
        consumed_all_bytes: bool,
        canonical_reencode_matches: bool,
        expected_valid: bool,
        expected_rejection: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanProofWrapperWireToAdmissionCase {
        name: String,
        raw_hex: String,
        canonical_hex: String,
        expected_wire_valid: bool,
        expected_admission_valid: bool,
        expected_admission_rejection: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanProofWrapperAdmissionCase {
        name: String,
        exact_consumption: bool,
        canonical_reencode: bool,
        backend_supported: bool,
        proof_bytes_present: bool,
        serialized_public_inputs_present: bool,
        public_inputs_valid: bool,
        nullifier_vector_agrees: bool,
        commitment_vector_agrees: bool,
        balance_slots_agree: bool,
        verifier_accepts: bool,
        expected_valid: bool,
        expected_rejection: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LeanProofWrapperMetadataProjectionCase {
        name: String,
        mutation: String,
        wrapper_nullifiers_equal_bound_statement: bool,
        wrapper_commitments_equal_bound_statement: bool,
        wrapper_balance_slots_equal_bound_statement: bool,
        serialized_public_inputs_equal_bound_projection: bool,
        public_nullifier_rows_within_statement_boundary: bool,
        public_ciphertext_rows_within_statement_boundary: bool,
        public_asset_rows_within_statement_boundary: bool,
        expected_projection_valid: bool,
    }

    #[test]
    fn public_inputs_reject_padding_field_alias_asset_id() {
        let balance_slots = vec![
            BalanceSlot {
                asset_id: crate::constants::NATIVE_ASSET_ID,
                delta: 0,
            },
            BalanceSlot {
                asset_id: crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
                delta: 0,
            },
            BalanceSlot {
                asset_id: crate::constants::BALANCE_SLOT_PADDING_ASSET_ID,
                delta: 0,
            },
            BalanceSlot {
                asset_id: crate::constants::BALANCE_SLOT_PADDING_ASSET_ID,
                delta: 0,
            },
        ];

        let result = TransactionPublicInputs::new(
            [0u8; 48],
            vec![[0u8; 48]; crate::constants::MAX_INPUTS],
            vec![[0u8; 48]; crate::constants::MAX_OUTPUTS],
            vec![[0u8; 48]; crate::constants::MAX_OUTPUTS],
            balance_slots,
            0,
            0,
            StablecoinPolicyBinding::default(),
            DEFAULT_VERSION_BINDING,
        );
        assert!(
            result.is_err(),
            "raw public inputs must reject the padding field alias as a real asset"
        );
    }

    #[test]
    fn serialized_public_inputs_reject_padding_field_alias_asset_id() {
        let mut public_inputs = TransactionPublicInputs::default();
        public_inputs.balance_slots[1].asset_id = crate::constants::BALANCE_SLOT_PADDING_FIELD_ID;
        let serialized = SerializedStarkInputs {
            input_flags: vec![0; crate::constants::MAX_INPUTS],
            output_flags: vec![0; crate::constants::MAX_OUTPUTS],
            fee: 0,
            value_balance_sign: 0,
            value_balance_magnitude: 0,
            merkle_root: [0u8; 48],
            balance_slot_asset_ids: vec![
                crate::constants::NATIVE_ASSET_ID,
                crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
                crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
                crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
            ],
            stablecoin_enabled: 0,
            stablecoin_asset_id: 0,
            stablecoin_policy_version: 0,
            stablecoin_issuance_sign: 0,
            stablecoin_issuance_magnitude: 0,
            stablecoin_policy_hash: [0u8; 48],
            stablecoin_oracle_commitment: [0u8; 48],
            stablecoin_attestation_commitment: [0u8; 48],
        };

        let result = transaction_verifier_inputs_from_parts(&public_inputs, &serialized);
        assert!(
            result.is_err(),
            "external public inputs must reject the padding field alias as a real asset"
        );
    }

    #[test]
    fn serialized_public_inputs_accept_padding_field_alias_suffix() {
        let public_inputs = TransactionPublicInputs::default();
        let serialized = SerializedStarkInputs {
            input_flags: vec![0; crate::constants::MAX_INPUTS],
            output_flags: vec![0; crate::constants::MAX_OUTPUTS],
            fee: 0,
            value_balance_sign: 0,
            value_balance_magnitude: 0,
            merkle_root: [0u8; 48],
            balance_slot_asset_ids: vec![
                crate::constants::NATIVE_ASSET_ID,
                crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
                crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
                crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
            ],
            stablecoin_enabled: 0,
            stablecoin_asset_id: 0,
            stablecoin_policy_version: 0,
            stablecoin_issuance_sign: 0,
            stablecoin_issuance_magnitude: 0,
            stablecoin_policy_hash: [0u8; 48],
            stablecoin_oracle_commitment: [0u8; 48],
            stablecoin_attestation_commitment: [0u8; 48],
        };

        transaction_verifier_inputs_from_parts(&public_inputs, &serialized)
            .expect("serialized padding field aliases must be accepted as padding");
    }

    #[test]
    fn serialized_public_inputs_reject_oversized_monetary_fields_before_field_reduction() {
        let oversized = crate::constants::MAX_NOTE_VALUE as u64 + 1;
        for field in 0..3 {
            let mut serialized = dummy_serialized_inputs();
            match field {
                0 => serialized.fee = oversized,
                1 => serialized.value_balance_magnitude = oversized,
                _ => serialized.stablecoin_issuance_magnitude = oversized,
            }
            assert!(
                validate_serialized_stark_monetary_ranges(&serialized).is_err(),
                "oversized serialized monetary input reached Goldilocks reduction"
            );
        }
    }

    #[test]
    fn serialized_public_inputs_reject_noncanonical_padding_sentinel() {
        let public_inputs = TransactionPublicInputs::default();
        let serialized = SerializedStarkInputs {
            input_flags: vec![0; crate::constants::MAX_INPUTS],
            output_flags: vec![0; crate::constants::MAX_OUTPUTS],
            fee: 0,
            value_balance_sign: 0,
            value_balance_magnitude: 0,
            merkle_root: [0u8; 48],
            balance_slot_asset_ids: vec![
                crate::constants::NATIVE_ASSET_ID,
                crate::constants::BALANCE_SLOT_PADDING_ASSET_ID,
                crate::constants::BALANCE_SLOT_PADDING_ASSET_ID,
                crate::constants::BALANCE_SLOT_PADDING_ASSET_ID,
            ],
            stablecoin_enabled: 0,
            stablecoin_asset_id: 0,
            stablecoin_policy_version: 0,
            stablecoin_issuance_sign: 0,
            stablecoin_issuance_magnitude: 0,
            stablecoin_policy_hash: [0u8; 48],
            stablecoin_oracle_commitment: [0u8; 48],
            stablecoin_attestation_commitment: [0u8; 48],
        };

        let result = transaction_verifier_inputs_from_parts(&public_inputs, &serialized);
        assert!(
            result.is_err(),
            "verifier-facing serialized public inputs must be canonical field representatives"
        );
    }

    fn dummy_serialized_inputs() -> SerializedStarkInputs {
        SerializedStarkInputs {
            input_flags: vec![0; MAX_INPUTS],
            output_flags: vec![0; MAX_OUTPUTS],
            fee: 0,
            value_balance_sign: 0,
            value_balance_magnitude: 0,
            merkle_root: [0u8; 48],
            balance_slot_asset_ids: vec![
                0,
                crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
                crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
                crate::constants::BALANCE_SLOT_PADDING_FIELD_ID,
            ],
            stablecoin_enabled: 0,
            stablecoin_asset_id: 0,
            stablecoin_policy_version: 0,
            stablecoin_issuance_sign: 0,
            stablecoin_issuance_magnitude: 0,
            stablecoin_policy_hash: [0u8; 48],
            stablecoin_oracle_commitment: [0u8; 48],
            stablecoin_attestation_commitment: [0u8; 48],
        }
    }

    fn dummy_proof() -> TransactionProof {
        let public_inputs = TransactionPublicInputs {
            circuit_version: DEFAULT_VERSION_BINDING.circuit,
            crypto_suite: DEFAULT_VERSION_BINDING.crypto,
            ..TransactionPublicInputs::default()
        };
        TransactionProof {
            nullifiers: public_inputs.nullifiers.clone(),
            commitments: public_inputs.commitments.clone(),
            balance_slots: public_inputs.balance_slots.clone(),
            public_inputs,
            backend: TxProofBackend::SmallwoodCandidate,
            stark_proof: vec![1, 2, 3, 4],
            stark_public_inputs: Some(dummy_serialized_inputs()),
        }
    }

    fn wrapper_admissible_dummy_proof() -> TransactionProof {
        let mut public_inputs = TransactionPublicInputs::default();
        public_inputs.nullifiers = vec![bytes48(11), [0u8; 48]];
        public_inputs.commitments = vec![bytes48(22), [0u8; 48]];
        public_inputs.ciphertext_hashes = vec![bytes48(33), [0u8; 48]];
        public_inputs.balance_tag =
            balance_commitment_bytes(0, &public_inputs.balance_slots).expect("balance tag");
        public_inputs.circuit_version = DEFAULT_VERSION_BINDING.circuit;
        public_inputs.crypto_suite = DEFAULT_VERSION_BINDING.crypto;

        let mut serialized = dummy_serialized_inputs();
        serialized.input_flags = vec![1, 0];
        serialized.output_flags = vec![1, 0];

        TransactionProof {
            nullifiers: public_inputs.nullifiers.clone(),
            commitments: public_inputs.commitments.clone(),
            balance_slots: public_inputs.balance_slots.clone(),
            public_inputs,
            backend: TxProofBackend::SmallwoodCandidate,
            stark_proof: vec![1, 2, 3, 4],
            stark_public_inputs: Some(serialized),
        }
    }

    #[test]
    fn verifier_input_balance_tag_matches_wrapper_semantics_for_native_and_stablecoin_slots() {
        let padding = Goldilocks::from_u64(BALANCE_SLOT_PADDING_ASSET_ID);
        let mut inputs = TransactionVerifierInputs {
            input_flags: vec![Goldilocks::ONE, Goldilocks::ZERO],
            balance_slot_assets: [
                Goldilocks::from_u64(NATIVE_ASSET_ID),
                Goldilocks::from_u64(118),
                padding,
                padding,
            ],
            fee: Goldilocks::from_u64(5),
            ..TransactionVerifierInputs::default()
        };
        inputs.nullifiers[0][0] = Goldilocks::ONE;

        let native_slots = vec![
            BalanceSlot {
                asset_id: NATIVE_ASSET_ID,
                delta: 5,
            },
            BalanceSlot {
                asset_id: 118,
                delta: 0,
            },
            BalanceSlot {
                asset_id: BALANCE_SLOT_PADDING_ASSET_ID,
                delta: 0,
            },
            BalanceSlot {
                asset_id: BALANCE_SLOT_PADDING_ASSET_ID,
                delta: 0,
            },
        ];
        assert_eq!(
            expected_balance_tag_from_verifier_inputs(&inputs).expect("native balance tag"),
            balance_commitment_bytes(5, &native_slots).expect("wrapper native balance tag")
        );

        inputs.stablecoin_enabled = Goldilocks::ONE;
        inputs.stablecoin_asset = Goldilocks::from_u64(118);
        inputs.stablecoin_issuance_sign = Goldilocks::ONE;
        inputs.stablecoin_issuance_magnitude = Goldilocks::from_u64(7);
        let mut stablecoin_slots = native_slots;
        stablecoin_slots[1].delta = -7;
        assert_eq!(
            expected_balance_tag_from_verifier_inputs(&inputs).expect("stablecoin balance tag"),
            balance_commitment_bytes(5, &stablecoin_slots).expect("wrapper stablecoin balance tag")
        );
    }

    fn load_proof_wrapper_wire_vectors() -> LeanProofWrapperWireVectorFile {
        if let Ok(path) = std::env::var("HEGEMON_LEAN_PROOF_WRAPPER_WIRE_VECTORS") {
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("read Lean proof-wrapper wire vectors {path}: {err}"));
            return serde_json::from_str(&raw).unwrap_or_else(|err| {
                panic!("parse Lean proof-wrapper wire vectors {path}: {err}")
            });
        }

        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir
            .parent()
            .and_then(std::path::Path::parent)
            .expect("transaction crate must live under circuits/transaction");
        let output = std::process::Command::new("lake")
            .args(["exe", "gen_proof_wrapper_wire_vectors"])
            .current_dir(root.join("formal/lean"))
            .output()
            .unwrap_or_else(|err| panic!("failed to run Lean proof-wrapper wire generator: {err}"));
        assert!(
            output.status.success(),
            "Lean proof-wrapper wire generator failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout)
            .expect("parse generated Lean proof-wrapper wire vectors")
    }

    #[test]
    fn lean_generated_public_input_shape_vectors_match_production() {
        let Ok(path) = std::env::var("HEGEMON_LEAN_PUBLIC_INPUT_VECTORS") else {
            eprintln!(
                "HEGEMON_LEAN_PUBLIC_INPUT_VECTORS not set; skipping generated Lean vector check"
            );
            return;
        };
        let raw = std::fs::read_to_string(&path).expect("read generated Lean public input vectors");
        let vectors: LeanPublicInputVectorFile =
            serde_json::from_str(&raw).expect("parse generated Lean public input vectors");
        assert_eq!(vectors.schema_version, 1);
        assert!(
            !vectors.public_input_shape_cases.is_empty(),
            "Lean public input shape cases must not be empty"
        );

        let mut names = BTreeSet::new();
        for case in &vectors.public_input_shape_cases {
            assert!(names.insert(case.name.clone()));
            let actual = verifier_inputs_from_lean_case(case).validate().is_ok();
            assert_eq!(
                actual, case.expected_valid,
                "{} production public input shape validation drifted from Lean spec",
                case.name
            );
        }
    }

    fn verifier_inputs_from_lean_case(
        case: &LeanPublicInputShapeCase,
    ) -> TransactionVerifierInputs {
        assert_eq!(
            case.balance_slot_assets.len(),
            BALANCE_SLOTS,
            "Lean balance slot vector is fixed-width for Rust verifier"
        );
        TransactionVerifierInputs {
            input_flags: case.input_flags.iter().copied().map(felt).collect(),
            output_flags: case.output_flags.iter().copied().map(felt).collect(),
            nullifiers: case.nullifiers.iter().copied().map(hash6).collect(),
            commitments: case.commitments.iter().copied().map(hash6).collect(),
            ciphertext_hashes: case.ciphertext_hashes.iter().copied().map(hash6).collect(),
            fee: Goldilocks::ZERO,
            value_balance_sign: felt(case.value_balance_sign),
            value_balance_magnitude: Goldilocks::ZERO,
            merkle_root: hash6(0),
            balance_slot_assets: [
                felt(case.balance_slot_assets[0]),
                felt(case.balance_slot_assets[1]),
                felt(case.balance_slot_assets[2]),
                felt(case.balance_slot_assets[3]),
            ],
            stablecoin_enabled: felt(case.stablecoin_enabled),
            stablecoin_asset: felt(case.stablecoin_asset),
            stablecoin_policy_version: Goldilocks::ZERO,
            stablecoin_issuance_sign: felt(case.stablecoin_issuance_sign),
            stablecoin_issuance_magnitude: Goldilocks::ZERO,
            stablecoin_policy_hash: hash6(0),
            stablecoin_oracle_commitment: hash6(0),
            stablecoin_attestation_commitment: hash6(0),
        }
    }

    fn felt(value: u64) -> Goldilocks {
        Goldilocks::from_u64(value)
    }

    fn hash6(value: u64) -> [Goldilocks; 6] {
        let mut out = [Goldilocks::ZERO; 6];
        out[0] = felt(value);
        out
    }

    #[test]
    fn lean_generated_public_input_binding_vectors_match_production() {
        let Ok(path) = std::env::var("HEGEMON_LEAN_PUBLIC_INPUT_BINDING_VECTORS") else {
            eprintln!(
                "HEGEMON_LEAN_PUBLIC_INPUT_BINDING_VECTORS not set; skipping generated Lean vector check"
            );
            return;
        };
        let raw = std::fs::read_to_string(&path)
            .expect("read generated Lean public input binding vectors");
        let vectors: LeanPublicInputBindingVectorFile =
            serde_json::from_str(&raw).expect("parse generated Lean public input binding vectors");
        assert_eq!(vectors.schema_version, 1);
        assert!(
            !vectors.public_input_binding_cases.is_empty(),
            "Lean public input binding cases must not be empty"
        );

        let mut names = BTreeSet::new();
        for case in &vectors.public_input_binding_cases {
            assert!(names.insert(case.name.clone()));
            let public_inputs = public_inputs_from_binding_case(case);
            let serialized = serialized_inputs_from_binding_case(case);
            let actual = transaction_verifier_inputs_from_parts(&public_inputs, &serialized);
            assert_eq!(
                actual.is_ok(),
                case.expected_valid,
                "{} production public/serialized binding drifted from Lean spec: {actual:?}",
                case.name
            );
            if case.expected_valid {
                let verifier_inputs = actual.expect("valid binding produces verifier inputs");
                verifier_inputs
                    .validate()
                    .expect("valid binding case is verifier-admissible");
                assert_eq!(
                    canonical_felts(&verifier_inputs.balance_slot_assets),
                    case.expected_bound_balance_slot_assets,
                    "{} bound balance slot assets changed",
                    case.name
                );
                assert_eq!(
                    verifier_inputs.merkle_root,
                    hash6(case.serialized_merkle_root)
                );
                assert_eq!(verifier_inputs.fee.as_canonical_u64(), case.serialized_fee);
                assert_eq!(
                    verifier_inputs.value_balance_sign.as_canonical_u64(),
                    u64::from(case.serialized_value_balance_sign)
                );
                assert_eq!(
                    verifier_inputs.value_balance_magnitude.as_canonical_u64(),
                    case.serialized_value_balance_magnitude
                );
                assert_eq!(
                    verifier_inputs.stablecoin_enabled.as_canonical_u64(),
                    u64::from(case.serialized_stablecoin_enabled)
                );
                assert_eq!(
                    verifier_inputs.stablecoin_asset.as_canonical_u64(),
                    case.serialized_stablecoin_asset
                );
                assert_eq!(
                    verifier_inputs.stablecoin_policy_version.as_canonical_u64(),
                    u64::from(case.serialized_stablecoin_policy_version)
                );
                assert_eq!(
                    verifier_inputs.stablecoin_issuance_sign.as_canonical_u64(),
                    u64::from(case.serialized_stablecoin_issuance_sign)
                );
                assert_eq!(
                    verifier_inputs
                        .stablecoin_issuance_magnitude
                        .as_canonical_u64(),
                    case.serialized_stablecoin_issuance_magnitude
                );
                assert_eq!(
                    verifier_inputs.stablecoin_policy_hash,
                    hash6(case.serialized_stablecoin_policy_hash)
                );
                assert_eq!(
                    verifier_inputs.stablecoin_oracle_commitment,
                    hash6(case.serialized_stablecoin_oracle_commitment)
                );
                assert_eq!(
                    verifier_inputs.stablecoin_attestation_commitment,
                    hash6(case.serialized_stablecoin_attestation_commitment)
                );
            }
        }
    }

    #[test]
    fn lean_generated_proof_wrapper_admission_vectors_match_production() {
        let Ok(path) = std::env::var("HEGEMON_LEAN_PROOF_WRAPPER_ADMISSION_VECTORS") else {
            eprintln!(
                "HEGEMON_LEAN_PROOF_WRAPPER_ADMISSION_VECTORS not set; skipping generated Lean vector check"
            );
            return;
        };
        let raw = std::fs::read_to_string(&path)
            .expect("read generated Lean proof-wrapper admission vectors");
        let vectors: LeanProofWrapperAdmissionVectorFile =
            serde_json::from_str(&raw).expect("parse generated Lean proof-wrapper vectors");
        assert_eq!(vectors.schema_version, 1);
        assert!(
            !vectors.proof_wrapper_admission_cases.is_empty(),
            "Lean proof-wrapper admission cases must not be empty"
        );

        let mut names = BTreeSet::new();
        for case in &vectors.proof_wrapper_admission_cases {
            assert!(names.insert(case.name.clone()));
            verify_lean_proof_wrapper_admission_case(case);
        }

        assert!(
            !vectors.proof_wrapper_metadata_projection_cases.is_empty(),
            "Lean proof-wrapper metadata projection cases must not be empty"
        );
        let mut metadata_names = BTreeSet::new();
        for case in &vectors.proof_wrapper_metadata_projection_cases {
            assert!(metadata_names.insert(case.name.clone()));
            verify_lean_proof_wrapper_metadata_projection_case(case);
        }
    }

    fn verify_lean_proof_wrapper_admission_case(case: &LeanProofWrapperAdmissionCase) {
        let input = TransactionProofWrapperAdmissionInput {
            exact_consumption: case.exact_consumption,
            canonical_reencode: case.canonical_reencode,
            backend_supported: case.backend_supported,
            proof_bytes_present: case.proof_bytes_present,
            serialized_public_inputs_present: case.serialized_public_inputs_present,
            public_inputs_valid: case.public_inputs_valid,
            nullifier_vector_agrees: case.nullifier_vector_agrees,
            commitment_vector_agrees: case.commitment_vector_agrees,
            balance_slots_agree: case.balance_slots_agree,
            verifier_accepts: case.verifier_accepts,
        };
        let result = evaluate_transaction_proof_wrapper_admission(input);
        assert_eq!(
            result.is_ok(),
            case.expected_valid,
            "{} proof-wrapper admission validity drifted from Lean spec",
            case.name
        );
        let actual_rejection = result.err().map(|rejection| rejection.label().to_string());
        assert_eq!(
            actual_rejection.as_deref(),
            case.expected_rejection.as_deref(),
            "{} proof-wrapper admission rejection label drifted from Lean spec",
            case.name
        );
    }

    fn verify_lean_proof_wrapper_metadata_projection_case(
        case: &LeanProofWrapperMetadataProjectionCase,
    ) {
        let expected_from_flags = case.wrapper_nullifiers_equal_bound_statement
            && case.wrapper_commitments_equal_bound_statement
            && case.wrapper_balance_slots_equal_bound_statement
            && case.serialized_public_inputs_equal_bound_projection
            && case.public_nullifier_rows_within_statement_boundary
            && case.public_ciphertext_rows_within_statement_boundary
            && case.public_asset_rows_within_statement_boundary;
        assert_eq!(
            expected_from_flags, case.expected_projection_valid,
            "{} Lean metadata projection flags disagree with expected validity",
            case.name
        );

        let mut proof = wrapper_admissible_dummy_proof();
        apply_proof_wrapper_metadata_projection_mutation(&mut proof, &case.mutation);
        let actual = transaction_proof_wrapper_public_inputs_for_admission(&proof, true);
        assert_eq!(
            actual.is_ok(),
            case.expected_projection_valid,
            "{} production proof-wrapper metadata projection drifted from Lean spec: {actual:?}",
            case.name
        );
    }

    fn apply_proof_wrapper_metadata_projection_mutation(
        proof: &mut TransactionProof,
        mutation: &str,
    ) {
        match mutation {
            "none" => {}
            "wrapper_nullifier_drift" => proof.nullifiers[0] = bytes48(44),
            "wrapper_commitment_drift" => proof.commitments[0] = bytes48(55),
            "wrapper_balance_slot_drift" => proof.balance_slots[1].delta = 1,
            "serialized_public_input_projection_drift" => {
                proof
                    .stark_public_inputs
                    .as_mut()
                    .expect("serialized public inputs")
                    .fee = 1;
            }
            "public_nullifier_row_outside_boundary" => {
                proof.public_inputs.nullifiers.push(bytes48(66));
                proof.nullifiers = proof.public_inputs.nullifiers.clone();
            }
            "public_ciphertext_row_outside_boundary" => {
                proof.public_inputs.ciphertext_hashes.push(bytes48(77));
            }
            "public_asset_row_outside_boundary" => {
                proof.public_inputs.balance_slots.insert(
                    1,
                    BalanceSlot {
                        asset_id: 7,
                        delta: 0,
                    },
                );
                proof.balance_slots = proof.public_inputs.balance_slots.clone();
                proof
                    .stark_public_inputs
                    .as_mut()
                    .expect("serialized public inputs")
                    .balance_slot_asset_ids
                    .insert(1, 7);
            }
            "serialized_asset_row_outside_boundary" => {
                proof
                    .stark_public_inputs
                    .as_mut()
                    .expect("serialized public inputs")
                    .balance_slot_asset_ids
                    .push(7);
            }
            other => panic!("unknown proof-wrapper metadata projection mutation: {other}"),
        }
    }

    #[test]
    fn lean_generated_transaction_proof_wrapper_wire_vectors_match_production() {
        let vectors = load_proof_wrapper_wire_vectors();
        assert_eq!(vectors.schema_version, 2);
        assert!(
            !vectors.transaction_proof_wrapper_wire_cases.is_empty(),
            "Lean proof-wrapper wire bundle must contain at least one case"
        );

        let expected_dummy = bincode::serialize(&dummy_proof()).expect("encode dummy proof");
        let mut names = BTreeSet::new();
        for case in &vectors.transaction_proof_wrapper_wire_cases {
            assert!(names.insert(case.name.clone()));
            verify_lean_proof_wrapper_wire_case(case, &expected_dummy);
        }

        assert!(
            !vectors
                .transaction_proof_wrapper_wire_to_admission_cases
                .is_empty(),
            "Lean proof-wrapper wire-to-admission bundle must contain at least one case"
        );
        let mut admission_names = BTreeSet::new();
        for case in &vectors.transaction_proof_wrapper_wire_to_admission_cases {
            assert!(admission_names.insert(case.name.clone()));
            verify_lean_proof_wrapper_wire_to_admission_case(case);
        }
    }

    #[test]
    fn transaction_proof_wrapper_exact_decode_matches_bincode_oracle_on_mutation_corpus() {
        let canonical = bincode::serialize(&dummy_proof()).expect("encode dummy proof");
        let corpus = proof_wrapper_bincode_oracle_corpus(&canonical);
        assert!(
            corpus.len() >= 512,
            "transaction proof-wrapper corpus must stay broad enough to catch parser drift"
        );

        for (idx, raw) in corpus.iter().enumerate() {
            let expected = proof_wrapper_bincode_oracle_accepts(raw);
            let actual = decode_transaction_proof_bytes_exact(raw).is_ok();
            assert_eq!(
                actual,
                expected,
                "TransactionProof wrapper oracle mismatch at corpus index {idx}, len={}, prefix={}",
                raw.len(),
                hex::encode(&raw[..raw.len().min(16)])
            );
        }
    }

    fn proof_wrapper_bincode_oracle_accepts(raw: &[u8]) -> bool {
        let mut cursor = Cursor::new(raw);
        let Ok(decoded) = bincode::deserialize_from::<_, TransactionProof>(&mut cursor) else {
            return false;
        };
        if cursor.position() as usize != raw.len() {
            return false;
        }
        let Ok(canonical) = bincode::serialize(&decoded) else {
            return false;
        };
        canonical == raw
    }

    fn proof_wrapper_bincode_oracle_corpus(canonical: &[u8]) -> Vec<Vec<u8>> {
        let mut corpus = vec![
            Vec::new(),
            vec![0],
            vec![0xff],
            vec![0; 8],
            vec![0xff; 8],
            b"not-a-proof-wrapper".to_vec(),
            canonical.to_vec(),
        ];

        for len in [
            1usize,
            2,
            3,
            4,
            5,
            8,
            16,
            31,
            32,
            33,
            48,
            63,
            64,
            65,
            96,
            127,
            128,
            129,
            255,
            256,
            257,
            511,
            512,
            513,
            1024,
            canonical.len().saturating_sub(1),
            canonical.len(),
            canonical.len().saturating_add(1),
        ] {
            for seed_offset in 0..12u64 {
                corpus.push(deterministic_proof_wrapper_noise(
                    0x0054_5850_524f_4f46 ^ len as u64 ^ seed_offset.wrapping_mul(0x9e37_79b9),
                    len,
                ));
            }
        }

        for byte in [0x00, 0x55, 0xaa, 0xff] {
            let mut trailing = canonical.to_vec();
            trailing.push(byte);
            corpus.push(trailing);
        }

        for cut in proof_wrapper_cut_points(canonical.len()) {
            corpus.push(canonical[..cut].to_vec());
        }

        for offset in proof_wrapper_mutation_offsets(canonical.len()) {
            for mask in [0x01, 0x7f, 0x80, 0xff] {
                let mut mutated = canonical.to_vec();
                mutated[offset] ^= mask;
                corpus.push(mutated);
            }
        }

        for offset in proof_wrapper_mutation_offsets(canonical.len())
            .into_iter()
            .take(64)
        {
            let mut inserted = canonical.to_vec();
            inserted.insert(offset, 0);
            corpus.push(inserted);
        }

        corpus
    }

    fn deterministic_proof_wrapper_noise(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.push((state >> 32) as u8);
        }
        out
    }

    fn proof_wrapper_cut_points(len: usize) -> BTreeSet<usize> {
        let mut cuts = BTreeSet::new();
        for cut in 0..=len.min(128) {
            cuts.insert(cut);
        }
        for boundary in [
            1usize, 2, 3, 4, 5, 8, 16, 32, 48, 64, 96, 128, 256, 512, 1024, len,
        ] {
            for delta in [0usize, 1, 2, 3, 7, 8] {
                if let Some(cut) = boundary.checked_sub(delta) {
                    if cut <= len {
                        cuts.insert(cut);
                    }
                }
                let cut = boundary.saturating_add(delta);
                if cut <= len {
                    cuts.insert(cut);
                }
            }
        }
        cuts
    }

    fn proof_wrapper_mutation_offsets(len: usize) -> BTreeSet<usize> {
        let mut offsets = BTreeSet::new();
        if len == 0 {
            return offsets;
        }
        for offset in 0..len.min(128) {
            offsets.insert(offset);
        }
        for offset in [
            0usize,
            1,
            2,
            3,
            4,
            5,
            8,
            16,
            31,
            32,
            47,
            48,
            63,
            64,
            95,
            96,
            127,
            128,
            255,
            256,
            511,
            512,
            1023,
            1024,
            len / 2,
            len - 1,
        ] {
            if offset < len {
                offsets.insert(offset);
            }
        }
        offsets
    }

    fn verify_lean_proof_wrapper_wire_to_admission_case(
        case: &LeanProofWrapperWireToAdmissionCase,
    ) {
        let raw = decode_hex_bytes(&case.raw_hex);
        let canonical = decode_hex_bytes(&case.canonical_hex);
        let decoded = decode_transaction_proof_bytes_exact(&raw);
        assert_eq!(
            decoded.is_ok(),
            case.expected_wire_valid,
            "{} exact proof-wrapper wire validity drifted: {decoded:?}",
            case.name
        );

        let proof = decoded.expect("wire-to-admission cases are exact-decode valid");
        let reencoded = bincode::serialize(&proof).expect("reencode proof wrapper");
        assert_eq!(
            reencoded, canonical,
            "{} decoded proof wrapper reencoded to non-Lean canonical bytes",
            case.name
        );
        assert_eq!(
            raw, canonical,
            "{} exact-decode-valid wire-to-admission fixture must be canonical",
            case.name
        );

        let admission = transaction_proof_wrapper_public_inputs_for_admission(&proof, true);
        assert_eq!(
            admission.is_ok(),
            case.expected_admission_valid,
            "{} decoded proof-wrapper admission validity drifted: {admission:?}",
            case.name
        );
        let actual_rejection = admission
            .err()
            .map(|err| proof_wrapper_decoded_admission_rejection_label(&err));
        assert_eq!(
            actual_rejection.as_deref(),
            case.expected_admission_rejection.as_deref(),
            "{} decoded proof-wrapper admission rejection drifted",
            case.name
        );

        if case.expected_admission_rejection.as_deref() == Some("nullifier_vector_mismatch") {
            assert_ne!(
                proof.nullifiers, proof.public_inputs.nullifiers,
                "{} must exercise top-level/public nullifier drift",
                case.name
            );
        }
    }

    fn proof_wrapper_decoded_admission_rejection_label(err: &TransactionCircuitError) -> String {
        let message = err.to_string();
        if message.contains("nullifier vector mismatch") {
            "nullifier_vector_mismatch".to_string()
        } else if message.contains("commitment vector mismatch") {
            "commitment_vector_mismatch".to_string()
        } else if message.contains("balance slot mismatch") {
            "balance_slot_mismatch".to_string()
        } else if message.contains("missing proof bytes") {
            "missing_proof_bytes".to_string()
        } else if message.contains("missing STARK public inputs")
            || message.contains("missing serialized public inputs")
        {
            "missing_serialized_public_inputs".to_string()
        } else if message.contains("invalid STARK public inputs") {
            "invalid_public_inputs".to_string()
        } else {
            "unknown".to_string()
        }
    }

    fn verify_lean_proof_wrapper_wire_case(case: &LeanProofWrapperWireCase, expected_dummy: &[u8]) {
        let raw = decode_hex_bytes(&case.raw_hex);
        let canonical = decode_hex_bytes(&case.canonical_hex);
        assert_eq!(
            raw.len(),
            case.expected_len,
            "{} Lean raw byte length drifted",
            case.name
        );

        if case.name == "valid-dummy-proof-wrapper" {
            assert_eq!(
                raw, expected_dummy,
                "{} Lean canonical bincode fixture drifted from production dummy proof",
                case.name
            );
        }

        let actual = decode_transaction_proof_bytes_exact(&raw);
        assert_eq!(
            actual.is_ok(),
            case.expected_valid,
            "{} exact transaction proof wrapper decode validity drifted from Lean spec: {actual:?}",
            case.name
        );

        match actual {
            Ok(decoded) => {
                assert!(
                    case.parser_accepts
                        && case.consumed_all_bytes
                        && case.canonical_reencode_matches,
                    "{} Lean marked a valid production wrapper without all codec gates",
                    case.name
                );
                let reencoded = bincode::serialize(&decoded).expect("reencode proof wrapper");
                assert_eq!(
                    reencoded, canonical,
                    "{} decoded proof wrapper reencoded to non-Lean canonical bytes",
                    case.name
                );
                assert_eq!(
                    raw, canonical,
                    "{} accepted proof wrapper raw bytes must be canonical",
                    case.name
                );
            }
            Err(err) => {
                let actual_rejection = proof_wrapper_wire_rejection_label(&err);
                assert_eq!(
                    Some(actual_rejection.as_str()),
                    case.expected_rejection.as_deref(),
                    "{} exact transaction proof wrapper rejection label drifted: {err:?}",
                    case.name
                );
                if case.parser_accepts && !case.consumed_all_bytes {
                    assert!(
                        raw.starts_with(&canonical),
                        "{} trailing fixture must carry the canonical prefix",
                        case.name
                    );
                    assert!(
                        raw.len() > canonical.len(),
                        "{} trailing fixture must extend canonical bytes",
                        case.name
                    );
                }
            }
        }
    }

    fn proof_wrapper_wire_rejection_label(err: &TransactionCircuitError) -> String {
        let message = err.to_string();
        if message.contains("trailing bytes") {
            "trailing_bytes".to_string()
        } else if message.contains("canonical serialization") {
            "non_canonical_encoding".to_string()
        } else {
            "parser_rejected".to_string()
        }
    }

    fn public_inputs_from_binding_case(
        case: &LeanPublicInputBindingCase,
    ) -> TransactionPublicInputs {
        TransactionPublicInputs {
            merkle_root: bytes48(case.public_merkle_root),
            nullifiers: vec![bytes48(11), bytes48(0)],
            commitments: vec![bytes48(22), bytes48(0)],
            ciphertext_hashes: vec![bytes48(33), bytes48(0)],
            balance_slots: case
                .public_balance_slot_assets
                .iter()
                .copied()
                .map(|asset_id| BalanceSlot { asset_id, delta: 0 })
                .collect(),
            native_fee: case.public_fee,
            value_balance: i128::from(case.public_value_balance),
            stablecoin: StablecoinPolicyBinding {
                enabled: case.public_stablecoin_enabled != 0,
                asset_id: case.public_stablecoin_asset,
                policy_hash: bytes48(case.public_stablecoin_policy_hash),
                oracle_commitment: bytes48(case.public_stablecoin_oracle_commitment),
                attestation_commitment: bytes48(case.public_stablecoin_attestation_commitment),
                issuance_delta: i128::from(case.public_stablecoin_issuance_delta),
                policy_version: case.public_stablecoin_policy_version,
            },
            balance_tag: [0u8; 48],
            circuit_version: DEFAULT_VERSION_BINDING.circuit,
            crypto_suite: DEFAULT_VERSION_BINDING.crypto,
        }
    }

    fn serialized_inputs_from_binding_case(
        case: &LeanPublicInputBindingCase,
    ) -> SerializedStarkInputs {
        SerializedStarkInputs {
            input_flags: vec![1, 0],
            output_flags: vec![1, 0],
            fee: case.serialized_fee,
            value_balance_sign: case.serialized_value_balance_sign,
            value_balance_magnitude: case.serialized_value_balance_magnitude,
            merkle_root: bytes48(case.serialized_merkle_root),
            balance_slot_asset_ids: case.serialized_balance_slot_assets.clone(),
            stablecoin_enabled: case.serialized_stablecoin_enabled,
            stablecoin_asset_id: case.serialized_stablecoin_asset,
            stablecoin_policy_version: case.serialized_stablecoin_policy_version,
            stablecoin_issuance_sign: case.serialized_stablecoin_issuance_sign,
            stablecoin_issuance_magnitude: case.serialized_stablecoin_issuance_magnitude,
            stablecoin_policy_hash: bytes48(case.serialized_stablecoin_policy_hash),
            stablecoin_oracle_commitment: bytes48(case.serialized_stablecoin_oracle_commitment),
            stablecoin_attestation_commitment: bytes48(
                case.serialized_stablecoin_attestation_commitment,
            ),
        }
    }

    fn canonical_felts(values: &[Goldilocks]) -> Vec<u64> {
        values.iter().map(Goldilocks::as_canonical_u64).collect()
    }

    fn bytes48(value: u64) -> [u8; 48] {
        let mut out = [0u8; 48];
        out[0..8].copy_from_slice(&value.to_be_bytes());
        out
    }

    fn patterned_bytes48(seed: u64) -> [u8; 48] {
        let mut out = [0u8; 48];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = seed.wrapping_add((index as u64).wrapping_mul(17)) as u8;
        }
        out
    }

    fn decode_hex_bytes(value: &str) -> Vec<u8> {
        let hex = value
            .strip_prefix("0x")
            .expect("Lean vectors use 0x-prefixed hex");
        assert!(
            hex.len().is_multiple_of(2),
            "hex value must have an even number of digits"
        );
        (0..hex.len())
            .step_by(2)
            .map(|idx| {
                u8::from_str_radix(&hex[idx..idx + 2], 16).expect("Lean vector hex bytes are valid")
            })
            .collect()
    }

    fn framed_blake2b_384_transcript(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut transcript = Vec::new();
        transcript.extend_from_slice(BLAKE2B_384_FRAME_V1);
        transcript.extend_from_slice(
            &u64::try_from(domain.len())
                .expect("test domain length fits u64")
                .to_le_bytes(),
        );
        transcript.extend_from_slice(domain);
        for part in parts {
            transcript.extend_from_slice(
                &u64::try_from(part.len())
                    .expect("test part length fits u64")
                    .to_le_bytes(),
            );
            transcript.extend_from_slice(part);
        }
        transcript
    }

    fn legacy_blake3_xof48(parts: &[&[u8]]) -> [u8; 48] {
        let mut hasher = blake3::Hasher::new();
        for part in parts {
            hasher.update(part);
        }
        let mut out = [0u8; 48];
        hasher.finalize_xof().fill(&mut out);
        out
    }

    fn signed_magnitude(sign: u8, magnitude: u64) -> Result<i128, TransactionCircuitError> {
        match sign {
            0 => Ok(i128::from(magnitude)),
            1 => Ok(-i128::from(magnitude)),
            other => Err(TransactionCircuitError::ConstraintViolationOwned(format!(
                "invalid signed-magnitude sign flag {other}"
            ))),
        }
    }

    fn statement_preimage_from_lean_case(
        case: &LeanStatementHashCase,
    ) -> Result<Vec<u8>, TransactionCircuitError> {
        let nullifiers = case
            .nullifier_seeds
            .iter()
            .copied()
            .map(patterned_bytes48)
            .collect::<Vec<_>>();
        let commitments = case
            .commitment_seeds
            .iter()
            .copied()
            .map(patterned_bytes48)
            .collect::<Vec<_>>();
        let ciphertext_hashes = case
            .ciphertext_hash_seeds
            .iter()
            .copied()
            .map(patterned_bytes48)
            .collect::<Vec<_>>();
        transaction_statement_preimage_from_parts(
            &patterned_bytes48(case.merkle_root_seed),
            &nullifiers,
            &commitments,
            &ciphertext_hashes,
            case.fee,
            signed_magnitude(case.value_balance_sign, case.value_balance_magnitude)?,
            &patterned_bytes48(case.balance_tag_seed),
            case.circuit_version.try_into().map_err(|_| {
                TransactionCircuitError::ConstraintViolation("circuit version overflow")
            })?,
            case.crypto_suite.try_into().map_err(|_| {
                TransactionCircuitError::ConstraintViolation("crypto suite overflow")
            })?,
            case.stablecoin_enabled,
            case.stablecoin_asset,
            &patterned_bytes48(case.stablecoin_policy_hash_seed),
            &patterned_bytes48(case.stablecoin_oracle_commitment_seed),
            &patterned_bytes48(case.stablecoin_attestation_commitment_seed),
            signed_magnitude(
                case.stablecoin_issuance_sign,
                case.stablecoin_issuance_magnitude,
            )?,
            case.stablecoin_policy_version.try_into().map_err(|_| {
                TransactionCircuitError::ConstraintViolation("stablecoin policy version overflow")
            })?,
        )
    }

    fn serialized_public_inputs_from_lean_case(
        case: &LeanPublicInputsDigestCase,
    ) -> Result<SerializedStarkInputs, TransactionCircuitError> {
        Ok(SerializedStarkInputs {
            input_flags: case.input_flags.clone(),
            output_flags: case.output_flags.clone(),
            fee: case.fee,
            value_balance_sign: case.value_balance_sign,
            value_balance_magnitude: case.value_balance_magnitude,
            merkle_root: patterned_bytes48(case.merkle_root_seed),
            balance_slot_asset_ids: case.balance_slot_asset_ids.clone(),
            stablecoin_enabled: case.stablecoin_enabled,
            stablecoin_asset_id: case.stablecoin_asset,
            stablecoin_policy_version: case.stablecoin_policy_version.try_into().map_err(|_| {
                TransactionCircuitError::ConstraintViolation("stablecoin policy version overflow")
            })?,
            stablecoin_issuance_sign: case.stablecoin_issuance_sign,
            stablecoin_issuance_magnitude: case.stablecoin_issuance_magnitude,
            stablecoin_policy_hash: patterned_bytes48(case.stablecoin_policy_hash_seed),
            stablecoin_oracle_commitment: patterned_bytes48(case.stablecoin_oracle_commitment_seed),
            stablecoin_attestation_commitment: patterned_bytes48(
                case.stablecoin_attestation_commitment_seed,
            ),
        })
    }

    fn dummy_smallwood_proof(arithmetization: SmallwoodArithmetization) -> TransactionProof {
        let public_inputs = TransactionPublicInputs::default();
        let stark_proof = bincode::serialize(&SmallwoodCandidateProof {
            arithmetization,
            ark_proof: vec![1, 2, 3, 4],
            auxiliary_witness_words: Vec::new(),
        })
        .expect("encode dummy smallwood proof");
        TransactionProof {
            nullifiers: public_inputs.nullifiers.clone(),
            commitments: public_inputs.commitments.clone(),
            balance_slots: public_inputs.balance_slots.clone(),
            public_inputs,
            backend: TxProofBackend::SmallwoodCandidate,
            stark_proof,
            stark_public_inputs: Some(dummy_serialized_inputs()),
        }
    }

    fn dummy_legacy_smallwood_proof(arithmetization: SmallwoodArithmetization) -> TransactionProof {
        let mut proof = dummy_smallwood_proof(arithmetization);
        proof.stark_proof =
            crate::smallwood_frontend::encode_legacy_smallwood_candidate_proof_for_test(
                arithmetization,
                vec![1, 2, 3, 4],
            )
            .expect("encode legacy dummy smallwood proof");
        proof
    }

    fn wrapper_admissible_dummy_smallwood_proof() -> TransactionProof {
        let mut proof = wrapper_admissible_dummy_proof();
        proof.backend = TxProofBackend::SmallwoodCandidate;
        proof.stark_proof = bincode::serialize(&SmallwoodCandidateProof {
            arithmetization: SmallwoodArithmetization::DirectPacked64CompressedLevel5StrictZkSmz1,
            ark_proof: vec![1, 2, 3, 4],
            auxiliary_witness_words: Vec::new(),
        })
        .expect("encode dummy smallwood proof");
        proof
    }

    #[test]
    fn verifier_profile_digest_matches_version_helper() {
        let proof = wrapper_admissible_dummy_smallwood_proof();
        assert_eq!(
            transaction_verifier_profile_digest(&proof).expect("profile digest"),
            transaction_verifier_profile_digest_for_version(proof.version_binding())
        );
    }

    #[test]
    fn compact_smz1_testnet_profile_does_not_claim_production_attestation() {
        let err = production_crypto_profile_attestation()
            .expect_err("compact SMZ1 testnet profile must remain production-fail-closed");
        assert!(
            err.to_string()
                .contains("production relation/security integration is not authorized"),
            "unexpected production-attestation error: {err}"
        );

        let mut proof = wrapper_admissible_dummy_smallwood_proof();
        proof.stark_proof = bincode::serialize(&SmallwoodCandidateProof {
            arithmetization: SmallwoodArithmetization::DirectPacked64V1,
            ark_proof: vec![1, 2, 3, 4],
            auxiliary_witness_words: Vec::new(),
        })
        .expect("encode historical SmallWood wrapper");
        let verifier_inputs = transaction_verifier_inputs(&proof).expect("dummy verifier inputs");
        let err = verify_transaction_proof_bytes_for_backend(
            TxProofBackend::SmallwoodCandidate,
            &proof.stark_proof,
            &verifier_inputs,
            SMALLWOOD_CANDIDATE_VERSION_BINDING,
        )
        .expect_err("active admission must reject every historical SmallWood profile");
        assert!(
            err.to_string().contains("is not accepted for version"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn production_and_historical_replay_verifiers_are_disjoint() {
        let mut legacy = dummy_legacy_smallwood_proof(
            SmallwoodArithmetization::DirectPacked64CompactBindingsInlineMerkleSkipInitialMdsV1,
        );
        legacy.public_inputs.circuit_version = LEGACY_SMALLWOOD_CANDIDATE_VERSION_BINDING.circuit;
        legacy.public_inputs.crypto_suite = LEGACY_SMALLWOOD_CANDIDATE_VERSION_BINDING.crypto;
        let verifying_key = crate::keys::generate_keys().1;

        let production_err = verify(&legacy, &verifying_key)
            .expect_err("production verifier must reject historical V2 before proof work");
        assert!(production_err
            .to_string()
            .contains("historical-replay-only"));

        let active = wrapper_admissible_dummy_smallwood_proof();
        let replay_err = historical_replay::verify(&active, &verifying_key)
            .expect_err("historical replay verifier must reject active V4");
        assert!(replay_err.to_string().contains("is not historical"));
    }

    #[test]
    fn historical_v2_verifier_profile_digest_matches_version_helper() {
        let mut proof = dummy_legacy_smallwood_proof(
            SmallwoodArithmetization::DirectPacked64CompactBindingsInlineMerkleSkipInitialMdsV1,
        );
        proof.public_inputs.circuit_version = LEGACY_SMALLWOOD_CANDIDATE_VERSION_BINDING.circuit;
        proof.public_inputs.crypto_suite = LEGACY_SMALLWOOD_CANDIDATE_VERSION_BINDING.crypto;
        assert_eq!(
            transaction_verifier_profile_digest(&proof).expect("profile digest"),
            transaction_verifier_profile_digest_for_version(proof.version_binding())
        );
    }

    #[test]
    fn verifier_profile_digest_rejects_cross_version_smallwood_wrappers() {
        let mut current_wrapped_v2 = dummy_smallwood_proof(
            SmallwoodArithmetization::DirectPacked64CompactBindingsInlineMerkleSkipInitialMdsV1,
        );
        current_wrapped_v2.public_inputs.circuit_version =
            LEGACY_SMALLWOOD_CANDIDATE_VERSION_BINDING.circuit;
        current_wrapped_v2.public_inputs.crypto_suite =
            LEGACY_SMALLWOOD_CANDIDATE_VERSION_BINDING.crypto;
        let err = transaction_verifier_profile_digest(&current_wrapped_v2)
            .expect_err("V2 must reject the current wrapper");
        assert!(err.to_string().contains("requires the legacy wrapper"));

        let mut legacy_wrapped_v3 = dummy_legacy_smallwood_proof(
            SmallwoodArithmetization::DirectPacked64CommittedBindingsInlineMerkleSkipInitialMdsV2,
        );
        legacy_wrapped_v3.public_inputs.circuit_version = SMALLWOOD_V3_VERSION_BINDING.circuit;
        legacy_wrapped_v3.public_inputs.crypto_suite = SMALLWOOD_V3_VERSION_BINDING.crypto;
        let err = transaction_verifier_profile_digest(&legacy_wrapped_v3)
            .expect_err("V3 must reject the legacy wrapper");
        assert!(err.to_string().contains("requires the current wrapper"));
    }

    #[test]
    fn active_verifier_profile_digest_is_pinned_to_repaired_smz1_profile() {
        let proof = dummy_smallwood_proof(
            SmallwoodArithmetization::DirectPacked64CompressedLevel5StrictZkSmz1,
        );
        let direct = transaction_verifier_profile_digest(&proof).expect("profile digest");
        let bridge = transaction_verifier_profile_digest_for_version(proof.version_binding());
        assert_eq!(
            direct, bridge,
            "active profile must be pinned to the repaired SMZ1 relation and wire"
        );
        assert_eq!(
            direct,
            transaction_verifier_profile_digest_for_version_and_backend(
                proof.version_binding(),
                proof.backend,
                Some(SmallwoodArithmetization::DirectPacked64CompressedLevel5StrictZkSmz1,),
            )
        );
    }

    #[test]
    fn malformed_smallwood_wrapper_fails_closed_for_profile_digest() {
        let mut proof = dummy_smallwood_proof(SmallwoodArithmetization::Bridge64V1);
        proof.stark_proof = vec![0xff, 0x00, 0xaa];
        let err = transaction_verifier_profile_digest(&proof).expect_err("malformed wrapper fails");
        assert!(
            err.to_string()
                .contains("failed to decode smallwood candidate proof wrapper"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn trailing_bytes_in_smallwood_wrapper_fail_closed_for_profile_digest() {
        let mut proof = dummy_smallwood_proof(SmallwoodArithmetization::Bridge64V1);
        proof
            .stark_proof
            .extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let err =
            transaction_verifier_profile_digest(&proof).expect_err("trailing wrapper bytes fail");
        assert!(
            err.to_string()
                .contains("smallwood candidate proof wrapper has trailing bytes"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn decode_transaction_proof_bytes_exact_rejects_trailing_bytes() {
        let encoded = bincode::serialize(&dummy_proof()).expect("encode proof");
        let mut malformed = encoded.clone();
        malformed.extend_from_slice(&[0xaa, 0xbb]);
        let err = decode_transaction_proof_bytes_exact(&malformed)
            .expect_err("trailing bytes must be rejected");
        assert!(
            err.to_string()
                .contains("transaction proof wrapper has trailing bytes"),
            "unexpected error: {err:?}"
        );
        let decoded = decode_transaction_proof_bytes_exact(&encoded).expect("exact decode");
        assert_eq!(decoded, dummy_proof());
    }

    #[test]
    fn wrapper_public_inputs_reject_presence_and_balance_failures() {
        let mut proof = wrapper_admissible_dummy_proof();
        transaction_proof_wrapper_verifier_inputs(&proof)
            .expect("admissible dummy wrapper reaches verifier input construction");

        proof.stark_proof.clear();
        let err =
            transaction_proof_wrapper_verifier_inputs(&proof).expect_err("missing proof rejects");
        assert!(err.to_string().contains("missing proof bytes"));

        let mut proof = wrapper_admissible_dummy_proof();
        proof.stark_public_inputs = None;
        let err = transaction_proof_wrapper_verifier_inputs(&proof)
            .expect_err("missing serialized inputs reject");
        assert!(err.to_string().contains("missing serialized public inputs"));

        let mut proof = wrapper_admissible_dummy_proof();
        proof.backend = TxProofBackend::RetiredUnsupported;
        let err = transaction_proof_wrapper_verifier_inputs(&proof)
            .expect_err("unsupported backend rejects");
        assert!(err.to_string().contains("unsupported backend"));

        let mut proof = wrapper_admissible_dummy_proof();
        proof
            .stark_public_inputs
            .as_mut()
            .expect("serialized inputs")
            .value_balance_sign = 2;
        let err = transaction_proof_wrapper_verifier_inputs(&proof)
            .expect_err("invalid serialized public inputs reject");
        assert!(err
            .to_string()
            .contains("public value balance does not match serialized public inputs"));

        let mut proof = wrapper_admissible_dummy_proof();
        proof.nullifiers[0] = bytes48(0x4e46);
        let err = transaction_proof_wrapper_verifier_inputs(&proof)
            .expect_err("wrapper nullifier vector drift rejects");
        assert!(
            err.to_string().contains("nullifier vector mismatch"),
            "unexpected error: {err:?}"
        );

        let mut proof = wrapper_admissible_dummy_proof();
        proof.commitments[0] = bytes48(0x434d);
        let err = transaction_proof_wrapper_verifier_inputs(&proof)
            .expect_err("wrapper commitment vector drift rejects");
        assert!(
            err.to_string().contains("commitment vector mismatch"),
            "unexpected error: {err:?}"
        );

        let mut proof = wrapper_admissible_dummy_proof();
        proof.balance_slots[0].delta = 1;
        let err = transaction_proof_wrapper_verifier_inputs(&proof)
            .expect_err("wrapper balance slot drift rejects");
        assert!(err.to_string().contains("balance delta"));
    }

    #[test]
    fn balance_slot_verifier_rejects_stablecoin_padding_field_alias_exception() {
        let mut proof = wrapper_admissible_dummy_proof();
        let alias = crate::constants::BALANCE_SLOT_PADDING_FIELD_ID;
        proof.public_inputs.stablecoin = StablecoinPolicyBinding {
            enabled: true,
            asset_id: alias,
            policy_hash: [0u8; 48],
            oracle_commitment: [0u8; 48],
            attestation_commitment: [0u8; 48],
            issuance_delta: -5,
            policy_version: 1,
        };
        proof.public_inputs.balance_slots = vec![
            BalanceSlot {
                asset_id: crate::constants::NATIVE_ASSET_ID,
                delta: 0,
            },
            BalanceSlot {
                asset_id: alias,
                delta: -5,
            },
            BalanceSlot {
                asset_id: crate::constants::BALANCE_SLOT_PADDING_ASSET_ID,
                delta: 0,
            },
            BalanceSlot {
                asset_id: crate::constants::BALANCE_SLOT_PADDING_ASSET_ID,
                delta: 0,
            },
        ];
        proof.balance_slots = proof.public_inputs.balance_slots.clone();
        proof.public_inputs.balance_tag =
            balance_commitment_bytes(0, &proof.public_inputs.balance_slots)
                .expect("test balance tag");

        let err = verify_balance_slots(&proof)
            .expect_err("padding field alias cannot be an authorized mint asset");
        assert!(
            err.to_string()
                .contains("balance slot assets must be canonical"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn smallwood_verification_uses_wrapper_admission() {
        let verifying_key = VerifyingKey {
            max_inputs: MAX_INPUTS,
            max_outputs: MAX_OUTPUTS,
            balance_slots: BALANCE_SLOTS,
        };

        let mut proof = wrapper_admissible_dummy_smallwood_proof();
        proof.stark_public_inputs = None;
        let err = verify(&proof, &verifying_key)
            .expect_err("smallwood wrapper missing serialized inputs must reject");
        assert!(
            err.to_string().contains("missing serialized public inputs"),
            "unexpected error: {err:?}"
        );

        let mut proof = wrapper_admissible_dummy_smallwood_proof();
        proof.stark_proof.clear();
        let err = verify(&proof, &verifying_key)
            .expect_err("smallwood wrapper missing proof must reject");
        assert!(
            err.to_string().contains("missing proof bytes"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn statement_hash_changes_when_fee_changes() {
        let proof = dummy_proof();
        let mut changed = proof.clone();
        changed.public_inputs.native_fee = 9;
        assert_ne!(
            transaction_statement_hash(&proof),
            transaction_statement_hash(&changed)
        );
    }

    #[test]
    fn transaction_v2_digest_kat_rejects_legacy_and_interim_domains_without_proof_drift() {
        const LEGACY_STATEMENT_DOMAIN: &[u8] = b"tx-statement-v1";
        const LEGACY_PROOF_DOMAIN: &[u8] = b"tx-proof-digest-v1";
        const LEGACY_PUBLIC_INPUTS_DOMAIN: &[u8] = b"tx-public-inputs-digest-v1";
        const LEGACY_PROFILE_DOMAIN: &[u8] = b"hegemon.inline-tx-p3-profile.v1";

        let proof = dummy_proof();
        let exact_wrapper_before = bincode::serialize(&proof).expect("serialize proof wrapper");
        let exact_proof_before = proof.stark_proof.clone();

        let statement_payload = transaction_statement_preimage_from_parts(
            &proof.public_inputs.merkle_root,
            &proof.public_inputs.nullifiers,
            &proof.public_inputs.commitments,
            &proof.public_inputs.ciphertext_hashes,
            proof.public_inputs.native_fee,
            proof.public_inputs.value_balance,
            &proof.public_inputs.balance_tag,
            proof.public_inputs.circuit_version,
            proof.public_inputs.crypto_suite,
            proof.public_inputs.stablecoin.enabled as u8,
            proof.public_inputs.stablecoin.asset_id,
            &proof.public_inputs.stablecoin.policy_hash,
            &proof.public_inputs.stablecoin.oracle_commitment,
            &proof.public_inputs.stablecoin.attestation_commitment,
            proof.public_inputs.stablecoin.issuance_delta,
            proof.public_inputs.stablecoin.policy_version,
        )
        .expect("statement payload");
        let proof_payload =
            transaction_proof_digest_preimage_from_parts(proof.backend, proof.proof_bytes());
        let public_payload = transaction_public_inputs_digest_preimage_from_serialized(
            proof
                .stark_public_inputs
                .as_ref()
                .expect("serialized inputs"),
        )
        .expect("public-input payload");
        let profile_payload = transaction_verifier_profile_preimage_for_version_and_backend(
            proof.version_binding(),
            proof.backend,
            Some(SmallwoodArithmetization::DirectPacked64CompressedLevel5),
        );

        let current_statement = transaction_statement_hash(&proof);
        let current_proof = transaction_proof_digest(&proof);
        let current_public = transaction_public_inputs_digest(&proof).expect("public-input digest");
        let current_profile = transaction_verifier_profile_digest_for_version_and_backend(
            proof.version_binding(),
            proof.backend,
            Some(SmallwoodArithmetization::DirectPacked64CompressedLevel5),
        );

        assert_eq!(
            transaction_proof_digest_from_parts(
                TxProofBackend::SmallwoodCandidate,
                &[0, 1, 2, 3, 255],
            )
            .as_slice(),
            decode_hex_bytes(
                "0x900f308f9dfc505d7620740142b1fedd75c6b7f73ad147e7db475784d1def582d6c3fa2541c799d687f22b00e36120f2"
            )
        );

        let backend_wire_id = [proof.backend.wire_id()];
        assert_ne!(
            current_statement,
            legacy_blake3_xof48(&[LEGACY_STATEMENT_DOMAIN, statement_payload.as_slice()])
        );
        assert_ne!(
            current_proof,
            legacy_blake3_xof48(&[
                LEGACY_PROOF_DOMAIN,
                backend_wire_id.as_slice(),
                proof.proof_bytes(),
            ])
        );
        assert_ne!(
            current_public,
            legacy_blake3_xof48(&[LEGACY_PUBLIC_INPUTS_DOMAIN, public_payload.as_slice()])
        );
        assert_ne!(
            current_profile,
            legacy_blake3_xof48(&[LEGACY_PROFILE_DOMAIN, profile_payload.as_slice()])
        );

        assert_ne!(
            current_statement,
            blake2b_384_domain_hash(LEGACY_STATEMENT_DOMAIN, [statement_payload.as_slice()])
        );
        assert_ne!(
            current_proof,
            blake2b_384_domain_hash(
                LEGACY_PROOF_DOMAIN,
                [backend_wire_id.as_slice(), proof.proof_bytes()],
            )
        );
        assert_ne!(
            current_public,
            blake2b_384_domain_hash(LEGACY_PUBLIC_INPUTS_DOMAIN, [public_payload.as_slice()])
        );
        assert_ne!(
            current_profile,
            blake2b_384_domain_hash(LEGACY_PROFILE_DOMAIN, [profile_payload.as_slice()])
        );
        assert_ne!(
            current_proof,
            blake2b_384_domain_hash(TX_PROOF_DIGEST_DOMAIN, [proof_payload.as_slice()],),
            "collapsing backend and proof into one framed part must not alias the active two-part transcript"
        );

        assert_eq!(proof.stark_proof, exact_proof_before);
        assert_eq!(
            bincode::serialize(&proof).expect("reserialize proof wrapper"),
            exact_wrapper_before,
            "V2 receipt digests must not alter exact SmallWood proof or wrapper bytes"
        );
    }

    #[test]
    fn lean_generated_statement_hash_vectors_match_production() {
        let Ok(path) = std::env::var("HEGEMON_LEAN_STATEMENT_HASH_VECTORS") else {
            eprintln!(
                "HEGEMON_LEAN_STATEMENT_HASH_VECTORS not set; skipping generated Lean vector check"
            );
            return;
        };
        let raw =
            std::fs::read_to_string(&path).expect("read generated Lean statement hash vectors");
        let vectors: LeanStatementHashVectorFile =
            serde_json::from_str(&raw).expect("parse generated Lean statement hash vectors");
        assert_eq!(vectors.schema_version, 2);
        assert!(
            !vectors.statement_hash_cases.is_empty(),
            "Lean statement hash cases must not be empty"
        );
        assert!(
            !vectors.public_inputs_digest_cases.is_empty(),
            "Lean public-input digest cases must not be empty"
        );
        assert!(
            !vectors.proof_digest_cases.is_empty(),
            "Lean proof digest cases must not be empty"
        );

        let mut names = BTreeSet::new();
        for case in &vectors.statement_hash_cases {
            assert!(names.insert(case.name.clone()));
            let actual = statement_preimage_from_lean_case(case);
            assert_eq!(
                actual.is_ok(),
                case.expected_valid,
                "{} statement hash preimage validity drifted from Lean spec: {actual:?}",
                case.name
            );
            if case.expected_valid {
                let actual_preimage = actual.expect("valid Lean case has Rust preimage");
                let expected_preimage = decode_hex_bytes(&case.expected_preimage_hex);
                assert_eq!(
                    actual_preimage, expected_preimage,
                    "{} statement hash preimage drifted from Lean spec",
                    case.name
                );
                let actual_transcript = framed_blake2b_384_transcript(
                    TX_STATEMENT_HASH_DOMAIN,
                    &[actual_preimage.as_slice()],
                );
                assert_eq!(
                    actual_transcript,
                    decode_hex_bytes(&case.expected_transcript_hex),
                    "{} statement hash framing drifted from Lean spec",
                    case.name
                );
                let from_parts = statement_preimage_from_lean_case(case)
                    .and_then(|_| {
                        transaction_statement_hash_from_parts(
                            &patterned_bytes48(case.merkle_root_seed),
                            &case
                                .nullifier_seeds
                                .iter()
                                .copied()
                                .map(patterned_bytes48)
                                .collect::<Vec<_>>(),
                            &case
                                .commitment_seeds
                                .iter()
                                .copied()
                                .map(patterned_bytes48)
                                .collect::<Vec<_>>(),
                            &case
                                .ciphertext_hash_seeds
                                .iter()
                                .copied()
                                .map(patterned_bytes48)
                                .collect::<Vec<_>>(),
                            case.fee,
                            signed_magnitude(
                                case.value_balance_sign,
                                case.value_balance_magnitude,
                            )?,
                            &patterned_bytes48(case.balance_tag_seed),
                            case.circuit_version.try_into().map_err(|_| {
                                TransactionCircuitError::ConstraintViolation(
                                    "circuit version overflow",
                                )
                            })?,
                            case.crypto_suite.try_into().map_err(|_| {
                                TransactionCircuitError::ConstraintViolation(
                                    "crypto suite overflow",
                                )
                            })?,
                            case.stablecoin_enabled,
                            case.stablecoin_asset,
                            &patterned_bytes48(case.stablecoin_policy_hash_seed),
                            &patterned_bytes48(case.stablecoin_oracle_commitment_seed),
                            &patterned_bytes48(case.stablecoin_attestation_commitment_seed),
                            signed_magnitude(
                                case.stablecoin_issuance_sign,
                                case.stablecoin_issuance_magnitude,
                            )?,
                            case.stablecoin_policy_version.try_into().map_err(|_| {
                                TransactionCircuitError::ConstraintViolation(
                                    "stablecoin policy version overflow",
                                )
                            })?,
                        )
                    })
                    .expect("valid Lean case hashes");
                assert_eq!(
                    from_parts,
                    blake2b_384_domain_hash(TX_STATEMENT_HASH_DOMAIN, [actual_preimage.as_slice()],)
                );
                assert_eq!(from_parts, blake2b_384(&actual_transcript));
            }
        }

        let mut public_input_names = BTreeSet::new();
        for case in &vectors.public_inputs_digest_cases {
            assert!(public_input_names.insert(case.name.clone()));
            let stark_inputs = serialized_public_inputs_from_lean_case(case);
            assert_eq!(
                stark_inputs.is_ok(),
                case.expected_valid,
                "{} public-input digest case validity drifted from Lean spec: {stark_inputs:?}",
                case.name
            );
            if case.expected_valid {
                let stark_inputs = stark_inputs.expect("valid Lean case has serialized inputs");
                let actual_preimage =
                    transaction_public_inputs_digest_preimage_from_serialized(&stark_inputs)
                        .expect("public-input digest preimage");
                let expected_preimage = decode_hex_bytes(&case.expected_preimage_hex);
                assert_eq!(
                    actual_preimage, expected_preimage,
                    "{} public-input digest preimage drifted from Lean spec",
                    case.name
                );
                let actual_transcript = framed_blake2b_384_transcript(
                    TX_PUBLIC_INPUTS_DIGEST_DOMAIN,
                    &[actual_preimage.as_slice()],
                );
                assert_eq!(
                    actual_transcript,
                    decode_hex_bytes(&case.expected_transcript_hex),
                    "{} public-input digest framing drifted from Lean spec",
                    case.name
                );
                assert_eq!(
                    transaction_public_inputs_digest_from_serialized(&stark_inputs)
                        .expect("public-input digest"),
                    blake2b_384_domain_hash(
                        TX_PUBLIC_INPUTS_DIGEST_DOMAIN,
                        [actual_preimage.as_slice()],
                    ),
                    "{} public-input digest hash drifted from checked preimage",
                    case.name
                );
                assert_eq!(
                    transaction_public_inputs_digest_from_serialized(&stark_inputs)
                        .expect("public-input digest"),
                    blake2b_384(&actual_transcript)
                );
            }
        }

        let mut proof_digest_names = BTreeSet::new();
        for case in &vectors.proof_digest_cases {
            assert!(proof_digest_names.insert(case.name.clone()));
            let backend = TxProofBackend::try_from(case.backend_wire_id);
            assert_eq!(
                backend.is_ok(),
                case.expected_valid,
                "{} proof digest backend validity drifted from Lean spec: {backend:?}",
                case.name
            );
            if case.expected_valid {
                let backend = backend.expect("valid Lean proof digest backend");
                let proof_bytes = decode_hex_bytes(&case.proof_bytes_hex);
                let actual_preimage =
                    transaction_proof_digest_preimage_from_parts(backend, &proof_bytes);
                let expected_preimage = decode_hex_bytes(&case.expected_preimage_hex);
                assert_eq!(
                    actual_preimage, expected_preimage,
                    "{} proof digest preimage drifted from Lean spec",
                    case.name
                );
                let backend_wire_id = [backend.wire_id()];
                let actual_transcript = framed_blake2b_384_transcript(
                    TX_PROOF_DIGEST_DOMAIN,
                    &[backend_wire_id.as_slice(), proof_bytes.as_slice()],
                );
                assert_eq!(
                    actual_transcript,
                    decode_hex_bytes(&case.expected_transcript_hex),
                    "{} proof digest framing drifted from Lean spec",
                    case.name
                );
                assert_eq!(
                    transaction_proof_digest_from_parts(backend, &proof_bytes),
                    blake2b_384_domain_hash(
                        TX_PROOF_DIGEST_DOMAIN,
                        [backend_wire_id.as_slice(), proof_bytes.as_slice()],
                    ),
                    "{} proof digest hash drifted from checked preimage",
                    case.name
                );
                assert_eq!(
                    transaction_proof_digest_from_parts(backend, &proof_bytes),
                    blake2b_384(&actual_transcript)
                );
            }
        }
    }

    #[test]
    fn proof_digest_distinguishes_retired_backend_tombstone() {
        let proof = dummy_proof();
        let mut changed = proof.clone();
        changed.backend = TxProofBackend::RetiredUnsupported;
        assert_ne!(
            transaction_proof_digest(&proof),
            transaction_proof_digest(&changed)
        );
    }

    #[test]
    fn public_inputs_digest_requires_serialized_inputs() {
        let mut proof = dummy_proof();
        proof.stark_public_inputs = None;
        let error = transaction_public_inputs_digest(&proof).expect_err("missing inputs fail");
        assert!(error.to_string().contains("missing STARK public inputs"));
    }

    #[test]
    fn public_inputs_from_parts_normalizes_balance_slot_padding_sentinel() {
        let public_inputs = TransactionPublicInputs::default();
        let verifier_inputs =
            transaction_verifier_inputs_from_parts(&public_inputs, &dummy_serialized_inputs())
                .expect("balance slot padding sentinel should normalize through the field");
        assert_eq!(verifier_inputs.balance_slot_assets[0].as_canonical_u64(), 0);
    }
}
