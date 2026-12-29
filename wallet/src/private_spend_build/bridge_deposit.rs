//! Local development wallet builder. Delivery uses the encrypted attempt journal.
use super::*;
use protocol_kernel::bridge::bridge_deposit::{
    Deposit, LocalRoute, Payment, MAX_ATOMS, TESTNET_ROUTE,
};
use transaction_circuit::proof::bridge_deposit as proof;

/// Keeping the prepared spend alive preserves both nullifiers across retries.
/// Persist the exact public carrier before handing it to a relayer.
pub struct PreparedDeposit {
    spend: PreparedPrivateSpend,
    route: LocalRoute,
    payment: Payment,
    deposit: Deposit,
}

// Permute once, before slot-bound encryption and the durable reservation.
// Separate bits avoid correlating the real input slot with the change slot.
fn permute<I, O>(inputs: &mut [I; 2], outputs: &mut [O; 2], bits: u8) {
    if bits & 1 != 0 {
        inputs.swap(0, 1);
    }
    if bits & 2 != 0 {
        outputs.swap(0, 1);
    }
}

pub fn prepare_deposit(
    route: LocalRoute,
    reference: SpendReference,
    mut inputs: [SpendInput; 2],
    mut change: [OutputRequest; 2],
    fee: u64,
    payment: Payment,
) -> Result<PreparedDeposit, WalletError> {
    use protocol_kernel::bridge::bridge_deposit::schedule;
    let manifest = if route == TESTNET_ROUTE {
        schedule::ANVIL_MANIFEST
    } else {
        schedule::MANIFEST
    };
    if schedule::wallet(
        route.source,
        route.genesis,
        manifest,
        reference.parent_height.saturating_add(1),
        proof::relation_id(),
    ) != Some(route)
        || route.source != reference.chain_id
        || payment.atoms == 0
        || payment.recipient == [0; 20]
    {
        return Err(invalid("invalid local deposit route or payment"));
    }
    let debit = fee
        .checked_add(payment.atoms)
        .filter(|&v| v <= MAX_ATOMS)
        .ok_or_else(|| invalid("deposit plus fee exceeds 56 bits"))?;
    let mut bits = [0u8];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bits)
        .map_err(|_| invalid("deposit shuffle entropy unavailable"))?;
    permute(&mut inputs, &mut change, bits[0]);
    let treasury = empty_treasury();
    let htlc = Default::default();
    let outputs = encrypt_for_relation(
        proof::relation_id(),
        reference,
        change,
        0,
        &treasury,
        &htlc,
        &Default::default(),
    )?;
    // First check the private equation with the total debit. The carrier and
    // public transcript expose only the actual miner fee in the fee field.
    let mut spend = assemble(reference, debit, inputs, outputs, 0, treasury, htlc)?;
    spend.public.fee = fee;
    let deposit = Deposit::derive(route, spend.public.nullifiers, payment).map_err(invalid)?;
    Ok(PreparedDeposit {
        spend,
        route,
        payment,
        deposit,
    })
}

impl PreparedDeposit {
    pub fn deposit(&self) -> &Deposit {
        &self.deposit
    }
    /// Reserve the inputs before producing a carrier. A detached local
    /// deposit stays reserved so an already exposed spend can be retried.
    #[cfg(feature = "private-spend-dev-artifacts")]
    pub fn reserve(
        &self,
        store: &crate::WalletStore,
        context: LaunchWalletContext,
    ) -> Result<[u8; 32], WalletError> {
        if crate::poseidon2_v8_sync::launch_sync::deposit_route(
            context,
            self.spend.public.reference_parent_height.saturating_add(1),
        )? != self.route
        {
            return Err(invalid("deposit reservation for a different network"));
        }
        store.reserve_development_deposit(context, &self.spend, &self.deposit)
    }

    /// Prove once. Atomically store the canonical action before any delivery.
    #[cfg(feature = "private-spend-dev-artifacts")]
    pub fn retain(
        &self,
        store: &crate::WalletStore,
        token: &crate::private_spend_rpc::DevelopmentPrivateSpendAuthority,
        id: [u8; 32],
    ) -> Result<(), WalletError> {
        let carrier = self.prove()?;
        let action = crate::poseidon2_v8_sync::launch_sync::encode_local_deposit(
            token.context(),
            self.payment,
            &carrier,
        )?;
        store.retain_development_deposit(token, id, action)
    }

    pub fn prove(&self) -> Result<Vec<u8>, WalletError> {
        let p = &self.spend.public;
        let bytes = proof::prove(p, &self.spend.witness, self.route, self.payment)
            .map_err(|_| invalid("deposit proof failed"))?;
        let checked = proof::verify(p, self.route, self.payment, &bytes)
            .map_err(|_| invalid("deposit proof self-check failed"))?;
        if checked != self.deposit {
            return Err(invalid("deposit changed after preparation"));
        }
        self.spend.carrier_for(proof::relation_id(), &bytes)
    }
}

#[test]
fn independent_slot_orders_keep_both_tags_and_id() {
    let payment = Payment {
        recipient: [9; 20],
        atoms: 1,
    };
    let inputs = [[1u64; 7], [2; 7]];
    let expected = Deposit::derive(TESTNET_ROUTE, inputs, payment).unwrap();
    let mut counts = [[0usize; 2]; 2];
    for bits in 0..=u8::MAX {
        let mut ins = inputs;
        let mut outs = [42, 0];
        permute(&mut ins, &mut outs, bits);
        counts[usize::from(ins[0] == inputs[0])][usize::from(outs[0] == 42)] += 1;
        assert_eq!(
            Deposit::derive(TESTNET_ROUTE, ins, payment).unwrap(),
            expected
        );
    }
    assert_eq!(counts, [[64, 64], [64, 64]]);
}
