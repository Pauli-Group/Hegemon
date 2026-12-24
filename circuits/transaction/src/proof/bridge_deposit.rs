//! Opt-in testnet relation for a private ordinary spend with an irreversible
//! public debit. The SMZL source, release identity and verifier stay unchanged.
//! The verifier builds the exact same augmented constraints as the prover.
use crate::{
    private_spend::{
        self, PrivateSpendAdapter, PrivateSpendPublic, PrivateSpendWitness, PUBLIC_WORDS,
    },
    smallwood_engine::{
        projected_native_private_spend_smzd_inner_proof_bytes,
        prove_statement_with_transcript_backend_profile_and_domain,
        verify_statement_with_transcript_backend_profile_and_domain, SmallwoodArithmetization,
        SmallwoodDecsEvaluationDomain::Radix2DisjointCoset,
        SmallwoodTranscriptBackend::Sha512NativePrivateSpendSmzd,
        NATIVE_PRIVATE_SPEND_SMZD_SMALLWOOD_NO_GRINDING_PROFILE as PROFILE,
        SMALLWOOD_NATIVE_PRIVATE_SPEND_SMZD_FIXED_INNER_PROOF_BYTES as PROOF_BYTES,
    },
    smallwood_semantics::{SmallwoodConstraintAdapter, SmallwoodNonlinearEvalView},
    TransactionCircuitError as Error,
};
use protocol_kernel::bridge::bridge_deposit::{Deposit, LocalRoute, Payment, MAX_ATOMS};

// The packed affine lowering preserves *all* inputs as one contiguous prefix.
// Pin that exact layout before adding three linear constraints on private flags.
// See private_spend/types.rs::words and smallwood_htlc/affine.rs::build.
const BASE: &str = "8773b7382914c59d3480369b63b9a180f9676735a23560b6b21f546c640b04d6a0386514290e5c08132fbcc28ca2dc3dfcf3ec187f2877bef83434bad95f8411";
const ORDINARY: usize = PUBLIC_WORDS;
const INPUT: usize = 2 + 18 + 1 + 32 * 7 + 5 + 5;
const TREASURY: usize = 5 + 3 * 7 * 3 + 3 + 3 + private_spend::INTENT_WORDS;
const HTLC: usize = 5 + 8 + 7 + 7 + 4 + 4 + 1 + 256 + 1;
const POLICY: usize = ORDINARY + 6 + 2 * INPUT + 2 * 18 + 2 * 7 + TREASURY + HTLC;
const RESTRICTIONS: [(usize, u64); 3] = [(ORDINARY, 1), (POLICY, 0), (POLICY + 1, 0)];

struct OrdinaryOnly {
    inner: PrivateSpendAdapter,
    offsets: Vec<u32>,
    indices: Vec<u32>,
    coefficients: Vec<u64>,
    targets: Vec<u64>,
}

impl OrdinaryOnly {
    fn new(public: &PrivateSpendPublic) -> Result<Self, Error> {
        if hex::encode(private_spend::relation_digest()) != BASE {
            return Err(Error::ConstraintViolation("deposit base relation changed"));
        }
        let inner = PrivateSpendAdapter::from_public(public)?;
        let mut offsets = inner.linear_constraint_offsets().to_vec();
        let mut indices = inner.linear_constraint_indices().to_vec();
        let mut coefficients = inner.linear_constraint_coefficients().to_vec();
        let mut targets = inner.linear_targets().to_vec();
        for (slot, value) in RESTRICTIONS {
            indices.push(slot as u32);
            coefficients.push(1);
            targets.push(value);
            offsets.push(
                u32::try_from(indices.len())
                    .map_err(|_| Error::ConstraintViolation("deposit constraint length"))?,
            );
        }
        let result = Self {
            inner,
            offsets,
            indices,
            coefficients,
            targets,
        };
        projected_native_private_spend_smzd_inner_proof_bytes(&result)?;
        Ok(result)
    }

    fn lower(&self, p: &PrivateSpendPublic, w: &PrivateSpendWitness) -> Result<Vec<u64>, Error> {
        let packed = self.inner.lower(p, w)?;
        self.inner.verify_packed_witness(&packed)?;
        if RESTRICTIONS.iter().any(|&(i, v)| packed.get(i) != Some(&v)) {
            return Err(Error::ConstraintViolation(
                "deposit requires ordinary mode without policy",
            ));
        }
        Ok(packed)
    }
}

// Delegate the complete original nonlinear relation. Only the linear system
// changes. These extra rows are checked even for an untrusted remote prover.
impl SmallwoodConstraintAdapter for OrdinaryOnly {
    fn arithmetization(&self) -> SmallwoodArithmetization {
        self.inner.arithmetization()
    }
    fn row_count(&self) -> usize {
        self.inner.row_count()
    }
    fn packing_factor(&self) -> usize {
        self.inner.packing_factor()
    }
    fn constraint_degree(&self) -> usize {
        self.inner.constraint_degree()
    }
    fn linear_constraint_count(&self) -> usize {
        self.targets.len()
    }
    fn constraint_count(&self) -> usize {
        self.inner.constraint_count()
    }
    fn linear_constraint_offsets(&self) -> &[u32] {
        &self.offsets
    }
    fn linear_constraint_indices(&self) -> &[u32] {
        &self.indices
    }
    fn linear_constraint_coefficients(&self) -> &[u64] {
        &self.coefficients
    }
    fn linear_targets(&self) -> &[u64] {
        &self.targets
    }
    fn auxiliary_witness_words(&self) -> &[u64] {
        self.inner.auxiliary_witness_words()
    }
    fn auxiliary_witness_limb_count(&self) -> Option<usize> {
        self.inner.auxiliary_witness_limb_count()
    }
    fn nonlinear_eval_view<'a>(
        &self,
        x: u64,
        rows: &'a [u64],
        aux: &'a [u64],
    ) -> SmallwoodNonlinearEvalView<'a> {
        self.inner.nonlinear_eval_view(x, rows, aux)
    }
    fn compute_constraints_u64(
        &self,
        view: SmallwoodNonlinearEvalView<'_>,
        out: &mut [u64],
    ) -> Result<(), Error> {
        self.inner.compute_constraints_u64(view, out)
    }
}

struct Statement {
    debit: PrivateSpendPublic,
    deposit: Deposit,
    binding: Vec<u8>,
}

impl Statement {
    fn new(p: &PrivateSpendPublic, route: LocalRoute, payment: Payment) -> Result<Self, Error> {
        if p.chain_id != route.source || p.secret_release != 0 || p.released_secret != [0; 32] {
            return Err(Error::ConstraintViolation(
                "deposit source or secret release",
            ));
        }
        let deposit =
            Deposit::derive(route, p.nullifiers, payment).map_err(Error::ConstraintViolation)?;
        // The private equation subtracts the total debit. Only the real fee in
        // the original statement is eligible for the block reward.
        let mut debit = p.clone();
        debit.fee = p
            .fee
            .checked_add(payment.atoms)
            .filter(|&x| x <= MAX_ATOMS)
            .ok_or(Error::ConstraintViolation("deposit debit exceeds 56 bits"))?;
        // Keep the fixed 86-word transcript. Words 0..77 include the real fee.
        // The last nine replace unused disclosure fields in the transcript
        // only. Word 77 can never be an ordinary secret release bit (0 or 1).
        // Eight 48-bit limbs bind all 384 intent bits without field reduction.
        let mut words = p.words();
        words[77] = (1u64 << 56) | payment.atoms;
        for (dst, chunk) in words[78..].iter_mut().zip(deposit.intent().chunks_exact(6)) {
            let mut padded = [0; 8];
            padded[..6].copy_from_slice(chunk);
            *dst = u64::from_le_bytes(padded);
        }
        let binding = words.into_iter().flat_map(u64::to_le_bytes).collect();
        Ok(Self {
            debit,
            deposit,
            binding,
        })
    }
}

/// Stable wire and wallet identifier from the original v1 testnet release.
/// A new statement, transcript or encoding requires a new version and an
/// explicit activation. Never register this identifier on SMZL mainnet.
/// OrdinaryOnly::new still checks the approved private spend implementation.
pub const fn relation_id() -> [u8; 48] {
    [
        0x7b, 0x0f, 0x0b, 0x03, 0xe8, 0xc5, 0x88, 0x28, 0x24, 0xa9, 0xa1, 0xec, 0x76, 0x25, 0xa2,
        0x5e, 0x31, 0x30, 0xda, 0x26, 0xfc, 0x69, 0xdd, 0x64, 0x5e, 0x6f, 0x88, 0xf2, 0xf0, 0x0f,
        0x90, 0x79, 0xe9, 0x29, 0x4c, 0x89, 0x1e, 0x2a, 0x18, 0x3d, 0xed, 0xc0, 0x2a, 0xe8, 0x15,
        0x61, 0xb0, 0x13,
    ]
}

pub fn prove(
    p: &PrivateSpendPublic,
    w: &PrivateSpendWitness,
    route: LocalRoute,
    payment: Payment,
) -> Result<Vec<u8>, Error> {
    let s = Statement::new(p, route, payment)?;
    let a = OrdinaryOnly::new(&s.debit)?;
    let packed = a.lower(&s.debit, w)?;
    prove_statement_with_transcript_backend_profile_and_domain(
        &a,
        &packed,
        &s.binding,
        PROFILE,
        Sha512NativePrivateSpendSmzd,
        Radix2DisjointCoset,
    )
}

pub fn verify(
    p: &PrivateSpendPublic,
    route: LocalRoute,
    payment: Payment,
    proof: &[u8],
) -> Result<Deposit, Error> {
    if proof.len() != PROOF_BYTES
        || proof.get(..4) != Some(private_spend::CANDIDATE_PROOF_MAGIC.as_slice())
    {
        return Err(Error::ConstraintViolation("deposit proof framing"));
    }
    let s = Statement::new(p, route, payment)?;
    let a = OrdinaryOnly::new(&s.debit)?;
    verify_statement_with_transcript_backend_profile_and_domain(
        &a,
        &s.binding,
        proof,
        PROFILE,
        Sha512NativePrivateSpendSmzd,
        Radix2DisjointCoset,
    )?;
    Ok(s.deposit)
}

#[cfg(all(test, feature = "private-spend-dev-artifacts"))]
mod tests;
