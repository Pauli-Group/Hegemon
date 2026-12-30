//! Local-only delivery. Reuse the encrypted private journal, transaction
//! writer and canonical receipt reconciliation. No live transport is installed.
use super::*;
use crate::poseidon2_v8_sync::launch_sync::{deposit_projection, deposit_route};
use crate::private_spend_rpc::DevelopmentPrivateSpendAuthority as Authority;
use protocol_kernel::bridge::bridge_deposit::Deposit;
use transaction_circuit::proof::bridge_deposit as proof;

// The positional journal already has a variable-sized source pin. Make this
// pin disjoint from an ordinary spend and bind the payment before proving.
const TAG: &[u8; 8] = b"HGBDJA01";
fn source(deposit: &Deposit) -> Vec<u8> {
    [TAG.as_slice(), &proof::relation_id(), &deposit.intent()].concat()
}

impl StoredPrivateAttempt {
    pub(super) fn local_deposit(&self, ctx: LaunchWalletContext) -> bool {
        deposit_route(ctx, self.parent_height.saturating_add(1)).is_ok()
            && self.source.len() == 104
            && self.source.starts_with(TAG)
            && self.source[8..56] == proof::relation_id()
    }

    // On every reopen validate the action ID, both nullifiers, original intent,
    // fee, reference and the exact transport relation against the reservation.
    pub(super) fn check_deposit_action(
        &self,
        ctx: LaunchWalletContext,
        action: &[u8],
        verify: bool,
    ) -> Result<([u8; 48], usize), WalletError> {
        if !self.local_deposit(ctx) {
            return Err(err("deposit network or source mismatch"));
        }
        let route = deposit_route(ctx, self.parent_height.saturating_add(1))?;
        let (tx, payment, carrier) = deposit_projection(action, ctx)?;
        let expected = transport::ExpectedContext::new(route.source, proof::relation_id())
            .map_err(|_| err("deposit transport context"))?;
        let decoded = transport::decode_exact(expected, &carrier)
            .map_err(|_| err("invalid deposit carrier"))?;
        let p = public_from(&decoded.public);
        let deposit = Deposit::derive(route, p.nullifiers, payment).map_err(err)?;
        if source(&deposit) != self.source
            || self.public_binding != p.binding_bytes()
            || self.parent_height != p.reference_parent_height
            || self.parent_hash != p.reference_parent_hash
            || self.root != p.merkle_root
            || self
                .inputs
                .iter()
                .any(|i| !p.nullifiers.contains(&i.nullifier))
            || (self.status != StoredStatus::Prepared && self.action_id != tx)
        {
            return Err(err("deposit differs from reservation"));
        }
        if verify
            && proof::verify(&p, route, payment, decoded.proof)
                .map_err(|_| err("deposit proof invalid"))?
                != deposit
        {
            return Err(err("wrong deposit intent"));
        }
        Ok((tx, decoded.proof.len()))
    }
}

fn ready<'a>(
    s: &'a WalletState,
    token: &Authority,
    id: [u8; 32],
) -> Result<(&'a StoredPrivateAttempt, u64), WalletError> {
    let ctx = token.context();
    pinned(s, ctx)?;
    s.validate_private_spend_source_pin()?;
    s.require_private_spend_inputs_exclusive(id)?;
    let r = s
        .private_spend_attempts
        .iter()
        .find(|r| r.id == id)
        .ok_or(err("unknown deposit attempt"))?;
    if !r.local_deposit(ctx)
        || token.assets_enabled()
        || token.recovery_enabled()
        || r.status.retired()
        || r.mined_in.is_some()
        || r.inputs
            .iter()
            .any(|i| s.poseidon2_v8.has_canonical_nullifier(i.nullifier))
    {
        return Err(err("deposit unavailable or already spent"));
    }
    let height = current_reference(s, ctx, r.parent_height, r.parent_hash, r.root)?;
    deposit_route(ctx, height)?;
    token.authorize_current(height)?;
    Ok((r, height))
}

impl WalletStore {
    pub(crate) fn reserve_development_deposit(
        &self,
        ctx: LaunchWalletContext,
        spend: &PreparedPrivateSpend,
        deposit: &Deposit,
    ) -> Result<[u8; 32], WalletError> {
        self.reserve_with_source(ctx, spend, source(deposit))
    }

    pub(crate) fn retain_development_deposit(
        &self,
        token: &Authority,
        id: [u8; 32],
        action: Vec<u8>,
    ) -> Result<(), WalletError> {
        let (tx, len) = self.with_state(|s| {
            let (r, _) = ready(s, token, id)?;
            if r.status != StoredStatus::Prepared {
                return Err(err("already retained deposit"));
            }
            r.check_deposit_action(token.context(), &action, true)
        })?;
        self.with_private_journal_mut(|s| {
            let (r, height) = ready(s, token, id)?;
            token.authorize(token.context(), height, len)?;
            if r.status != StoredStatus::Prepared {
                return Err(err("reservation changed while proving"));
            }
            let r = s
                .private_spend_attempts
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or(err("missing deposit"))?;
            r.action = action;
            r.action_id = tx.to_vec();
            r.status = StoredStatus::Candidate;
            Ok(())
        })
    }

    /// For the isolated experiment only. The caller must sync a trusted,
    /// independent validator, check the destination for payment of either tag
    /// and obtain explicit user consent for this ID and tip. Reusing a real
    /// nullifier after disclosure can link future spends. This never rebuilds
    /// a payment or refunds a mined deposit. A rollback revives the hold.
    pub fn retire_expired_local_deposit(
        &self,
        token: &Authority,
        id: [u8; 32],
        expected_tip: Poseidon2V8CanonicalTip,
        confirmed_unpaid_and_accept_linkage: bool,
    ) -> Result<(), WalletError> {
        if !confirmed_unpaid_and_accept_linkage
            || token.assets_enabled()
            || token.recovery_enabled()
        {
            return Err(err(
                "confirm the expired deposit is unpaid and accept linkability",
            ));
        }
        token.authorize_current(expected_tip.height)?;
        self.retire_expired_private_spends(
            token.context(),
            &[id],
            expected_tip,
            Retirement::LocalDeposit,
            true,
        )
    }

    /// Discover local IDs after restart. Use private_spend_attempts for their
    /// status and canonical inclusion. IDs never belong in a network request.
    pub fn local_deposit_ids(&self, token: &Authority) -> Result<Vec<[u8; 32]>, WalletError> {
        self.with_state(|s| {
            pinned(s, token.context())?;
            Ok(s.private_spend_attempts
                .iter()
                .filter(|r| r.local_deposit(token.context()))
                .map(|r| r.id)
                .collect())
        })
    }

    /// Check a persisted action against the requested payee even after inclusion.
    #[cfg(feature = "bridge-4c-sepolia")]
    pub fn check_bridge_payment(
        &self,
        token: &Authority,
        id: [u8; 32],
        payment: protocol_kernel::bridge::bridge_deposit::Payment,
    ) -> Result<(), WalletError> {
        self.with_state(|s| {
            let ctx = token.context();
            pinned(s, ctx)?;
            let r = s
                .private_spend_attempts
                .iter()
                .find(|a| a.id == id)
                .ok_or(err("missing deposit"))?;
            r.check_deposit_action(ctx, &r.action, false)?;
            if deposit_projection(&r.action, ctx)?.1 != payment {
                return Err(err("different deposit recipient or amount"));
            }
            Ok(())
        })
    }

    /// The caller selects a private test transport. No RPC is selected here.
    /// The local transport returns an exact ID on acknowledgement, None for
    /// a lost reply, or an error to stop. After three lost replies leave the
    /// inputs reserved. The same method resumes a persisted attempt.
    pub fn submit_local_deposit(
        &self,
        token: &Authority,
        id: [u8; 32],
        mut send: impl FnMut(&[u8]) -> Result<Option<[u8; 48]>, WalletError>,
    ) -> Result<[u8; 48], WalletError> {
        for _ in 0..3 {
            let bytes = self.with_private_journal_mut(|s| {
                let (r, height) = ready(s, token, id)?;
                if !matches!(
                    r.status,
                    StoredStatus::Candidate
                        | StoredStatus::ExposureRecorded
                        | StoredStatus::Submitted
                ) {
                    return Err(err("deposit has no deliverable action"));
                }
                let (_, len) = r.check_deposit_action(token.context(), &r.action, false)?;
                token.authorize(token.context(), height, len)?;
                let r = s
                    .private_spend_attempts
                    .iter_mut()
                    .find(|r| r.id == id)
                    .ok_or(err("missing deposit"))?;
                r.status = StoredStatus::ExposureRecorded;
                Ok(r.action.clone())
            })?;
            // The encrypted atomic write precedes every external call. Never
            // hold the wallet lock across the transport or its callback.
            if let Some(tx) = send(&bytes)? {
                self.mark_private_spend_submitted(id, tx)?;
                return Ok(tx);
            }
        }
        Err(err("deposit delivery uncertain, resume this same attempt"))
    }
}
