//! Testnet-only deposit action and validation against the real V8 state store.
//! A source-controlled activation can select the dedicated development chain.
//! The Anvil route remains test-only. Public submission never admits this action.
use super::*;
use crate::native::{
    genesis_meta_for_network,
    network_profile::NativeNetworkProfile,
    pending_action_hash,
    poseidon2_v8_state::{
        Poseidon2V8Checkpoint, Poseidon2V8StateStore, Poseidon2V8UnverifiedBlock,
    },
};
use private_spend_transport as wire;
use protocol_kernel::bridge::{
    bridge_deposit::{schedule, LocalRoute, Payment, MAX_ATOMS, MAX_MESSAGES, TESTNET_ROUTE},
    bridge_message_root, BridgeMessageV1,
};
use sled::transaction::{ConflictableTransactionError, Transactional};
use transaction_circuit::proof::bridge_deposit as proof;

pub(crate) const ACTION: u16 = u16::from_le_bytes(*b"BD");
pub(super) const MAGIC: &[u8; 8] = b"HGBDAX01";
const PREFIX: usize = 8 + 20 + 8;
const BINDING: KernelVersionBinding = KernelVersionBinding {
    circuit: ACTION,
    crypto: wire::CRYPTO_SUITE,
};

// Only the legacy offline Anvil harness has this manifest and route.
const MANIFEST: &str = "a84eb334d9a90b36c0bdc9292647371d07bb8c44ae2f8afa16048c055996aaeef45810fc0ae95fbae4d0ffee5e66109510aaccd684bfec0997db3804d4958249";

// The isolated Anvil fixture can first spend a mature reward in block 121.
// Use the candidate block height on every check, including replay and forks.
// The shipping node consults only the dedicated schedule.
const FIXTURE_ACTIVATION: u64 = schedule::FIRST_MATURE;

fn fixture_active(startup: LaunchStartup, height: u64) -> bool {
    height >= FIXTURE_ACTIVATION
        && startup.active_at(height)
        && startup.is_development_candidate()
        && startup.is_private_spend_only()
        && startup.assets.is_none()
        && startup.recovery.is_none()
        && startup.chain_id == TESTNET_ROUTE.source
        && startup.genesis_hash == TESTNET_ROUTE.genesis
        && hex::encode(startup.manifest_digest) == MANIFEST
}

fn decode(
    bytes: &[u8],
    source: [u8; 32],
) -> Result<(Payment, wire::DecodedPrivateSpend<'_>), String> {
    if !bytes.starts_with(MAGIC) || bytes.len() < PREFIX || bytes.len() > wire::MAX_CARRIER_BYTES {
        return Err("deposit action framing".into());
    }
    let payment = Payment {
        recipient: bytes[8..28].try_into().unwrap(),
        atoms: u64::from_le_bytes(bytes[28..PREFIX].try_into().unwrap()),
    };
    let context =
        wire::ExpectedContext::new(source, proof::relation_id()).map_err(|e| e.to_string())?;
    let carrier = wire::decode_exact(context, &bytes[PREFIX..]).map_err(|e| e.to_string())?;
    if payment.recipient == [0; 20]
        || payment.atoms == 0
        || payment.atoms > MAX_ATOMS.saturating_sub(carrier.public.fee)
        || carrier.public.secret_release != 0
        || carrier.public.released_secret != [0; 32]
    {
        return Err("invalid deposit terms or disclosure".into());
    }
    Ok((payment, carrier))
}

pub(crate) fn framing_cap(bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(MAGIC) {
        return None;
    }
    // Syntax only. The verifier separately supplies the trusted chain identity.
    let source = bytes.get(PREFIX + 72..PREFIX + 104)?.try_into().ok()?;
    decode(bytes, source).ok()?;
    Some(wire::MAX_CARRIER_BYTES)
}

/// The sender supplies no ledger output, fee override or bridge message.
pub(crate) fn pending(
    source: [u8; 32],
    payment: Payment,
    spend: &[u8],
) -> Result<PendingAction, String> {
    if spend.len() > wire::MAX_CARRIER_BYTES - PREFIX {
        return Err("deposit too large".into());
    }
    let mut args = Vec::from(*MAGIC);
    args.extend(payment.recipient);
    args.extend(payment.atoms.to_le_bytes());
    args.extend(spend);
    let (_, carrier) = decode(&args, source)?;
    let mut action = PendingAction {
        tx_hash: ActionId48::ZERO,
        binding: BINDING,
        family_id: FAMILY_SHIELDED_POOL,
        action_id: ACTION,
        anchor: [0; 48],
        nullifiers: vec![],
        commitments: vec![],
        ciphertext_hashes: carrier.public.ciphertext_commitments.to_vec(),
        ciphertext_sizes: vec![wire::CIPHERTEXT_BYTES as u32; 2],
        fee: carrier.public.fee,
        public_args: args,
        candidate_artifact: None,
    };
    action.tx_hash = pending_action_hash(&action);
    Ok(action)
}

#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub(crate) struct Lock {
    pub id: [u8; 48],
    pub atoms: u64,
    pub message: BridgeMessageV1,
}

struct Verifier {
    native: NativeLaunchVerifier,
    route: LocalRoute,
    locks: Vec<Lock>,
}

impl Poseidon2V8ExactLeafVerifier for Verifier {
    fn native_leaf_profile(&self) -> Poseidon2V8NativeLeafProfile {
        self.native.native_leaf_profile()
    }
    fn launch_proof_lifetime_limit(&self) -> Option<u64> {
        self.native.launch_proof_lifetime_limit()
    }
    fn launch_proof_action_limit(&self) -> Option<usize> {
        self.native.launch_proof_action_limit()
    }
    fn launch_reference_context(&self) -> Option<LaunchReferenceContext> {
        self.native.launch_reference_context()
    }
    fn set_launch_references(&mut self, refs: CanonicalLaunchReferences) -> Result<(), String> {
        self.native.set_launch_references(refs)
    }
    fn verify_exact_v8_leaf(
        &mut self,
        block: Poseidon2V8BlockContext,
        index: usize,
        bytes: &[u8],
    ) -> Result<Poseidon2V8PublicTransition, String> {
        let startup = self.native.startup;
        if !fixture_active(startup, block.height())
            || bytes.len() > startup.max_proof_bytes()
            || index >= MAX_MESSAGES
            || index != self.locks.len()
        {
            return Err("deposit outside testnet limits".into());
        }
        let (transition, d, payment) = checked_debit(&self.native, block, bytes, self.route)?;
        self.locks.push(Lock {
            id: d.id(),
            atoms: payment.atoms,
            message: d.message(block.height(), index)?,
        });
        Ok(transition)
    }
}

/// Local import/replay harness. Never derives a route from transaction data.
/// The caller supplies the trusted testnet pins and the header's exact count
/// and root. PoW and block selection remain the surrounding node's job.
pub(crate) struct TestnetDeposits {
    startup: LaunchStartup,
    route: LocalRoute,
    state: Poseidon2V8StateStore,
    journal: sled::Tree,
}

impl TestnetDeposits {
    pub(crate) fn open(
        db: &sled::Db,
        network: &NativeNetworkIdentity,
        route: LocalRoute,
    ) -> Result<Self, String> {
        if network.profile() != NativeNetworkProfile::Development
            || network.manifest_digest().map(hex::encode).as_deref() != Some(MANIFEST)
            || route != TESTNET_ROUTE
            || network.chain_id() != route.source
        {
            return Err("deposit testnet identity required".into());
        }
        let manifest = network.manifest().ok_or("missing development manifest")?;
        let actual = genesis_meta_for_network(manifest.pow_bits, network)
            .map_err(|e| e.to_string())?
            .hash;
        if actual != route.genesis {
            return Err("deposit genesis mismatch".into());
        }
        let startup = LaunchStartup::from_source(network, actual)?.ok_or("missing proof source")?;
        if !startup.is_development_candidate()
            || !startup.is_private_spend_only()
            || startup.assets.is_some()
            || startup.recovery.is_some()
        {
            return Err("expected private-only development source".into());
        }
        let journal = db
            .open_tree("testnet-bridge-deposits-v1")
            .map_err(|e| e.to_string())?;
        let legacy = (
            route.source,
            route.genesis,
            route.settlement,
            proof::relation_id(),
        )
            .encode();
        let pins = (&legacy, route.evm_chain_id, FIXTURE_ACTIVATION).encode();
        let previous = journal.get(b"pins").map_err(|e| e.to_string())?;
        // The old format implicitly meant the exact local Anvil route. Only
        // this fixture can upgrade that binding, never a new destination.
        if previous.as_deref() != Some(pins.as_slice()) {
            if let Some(stored) = previous.as_deref() {
                if stored != legacy.as_slice()
                    || route.evm_chain_id != 31337
                    || FIXTURE_ACTIVATION != 121
                {
                    return Err("stored deposit pins mismatch".into());
                }
            }
            journal
                .compare_and_swap(b"pins", previous.as_deref(), Some(pins.as_slice()))
                .map_err(|e| e.to_string())?
                .map_err(|_| "deposit pins changed concurrently".to_string())?;
        }
        let state = Poseidon2V8StateStore::open(
            db,
            Poseidon2V8Checkpoint::new(0, actual, startup.stable_root),
            startup.note_root,
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            startup,
            route,
            state,
            journal,
        })
    }

    pub(crate) fn apply(
        &self,
        block: Poseidon2V8BlockContext,
        actions: &[PendingAction],
        count: u32,
        root: [u8; 48],
    ) -> Result<Vec<Lock>, String> {
        if actions.is_empty()
            || actions.len() > MAX_MESSAGES
            || actions.len() > self.startup.max_actions
            || count as usize != actions.len()
        {
            return Err("deposit message count".into());
        }
        let mut leaves = Vec::with_capacity(actions.len());
        for a in actions {
            let (payment, carrier) = decode(&a.public_args, self.route.source)?;
            let rebuilt = pending(self.route.source, payment, carrier.raw)?;
            if a.tx_hash != rebuilt.tx_hash || a.encode() != rebuilt.encode() {
                return Err("noncanonical deposit action or fee".into());
            }
            leaves.push(a.public_args.as_slice());
        }
        let candidate =
            Poseidon2V8UnverifiedBlock::new(block, &leaves).map_err(|e| e.to_string())?;
        let mut verifier = Verifier {
            native: self.startup.connector(),
            route: self.route,
            locks: Vec::new(),
        };
        let plan = self
            .state
            .plan_verified_reorganization(&[], &[candidate], &mut verifier)
            .map_err(|e| e.to_string())?;
        let locks = verifier.locks;
        let messages: Vec<_> = locks.iter().map(|lock| lock.message.clone()).collect();
        if locks.len() != actions.len() || bridge_message_root(&messages) != root {
            return Err("deposit message root".into());
        }
        self.commit(plan, block.block_hash(), Some(locks.encode()))?;
        Ok(locks)
    }

    pub(crate) fn disconnect(&self, hash: [u8; 32]) -> Result<(), String> {
        let plan = self
            .state
            .plan_verified_reorganization(&[hash], &[], &mut self.startup.connector())
            .map_err(|e| e.to_string())?;
        self.commit(plan, hash, None)
    }

    fn commit(
        &self,
        plan: crate::native::poseidon2_v8_state::Poseidon2V8CanonicalPlan,
        hash: [u8; 32],
        append: Option<Vec<u8>>,
    ) -> Result<(), String> {
        (self.state.tree(), &self.journal)
            .transaction(|(state, journal)| {
                Poseidon2V8StateStore::apply_canonical_plan_in_transaction(state, &plan)?;
                let previous = match &append {
                    Some(data) => journal.insert(&hash, data.as_slice())?,
                    None => journal.remove(&hash)?,
                };
                if previous.is_some() == append.is_some() {
                    return Err(ConflictableTransactionError::Abort(
                        "deposit journal conflict".to_string(),
                    ));
                }
                Ok(())
            })
            .map_err(|e| e.to_string())?;
        self.journal.flush().map_err(|e| e.to_string())?;
        self.state
            .verify_canonical_plan_readback(&plan)
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[cfg(all(test, feature = "bridge-deposit-fixtures"))]
mod tests;

fn checked_debit(
    native: &NativeLaunchVerifier,
    block: Poseidon2V8BlockContext,
    bytes: &[u8],
    route: LocalRoute,
) -> Result<
    (
        Poseidon2V8PublicTransition,
        protocol_kernel::bridge::bridge_deposit::Deposit,
        Payment,
    ),
    String,
> {
    let (payment, carrier) = decode(bytes, route.source)?;
    let statement = private_spend_statement(&carrier.public);
    let refs = native
        .references
        .as_ref()
        .ok_or("missing canonical deposit references")?;
    let checked = refs.validate_private_spend(&statement, block)?;
    for ciphertext in carrier.ciphertexts {
        canonical_private_ciphertext(ciphertext)?;
    }
    let deposit =
        proof::verify(&statement, route, payment, carrier.proof).map_err(|e| e.to_string())?;
    let transition = attach_checked_reference(
        private_spend_transition(native.startup, &statement)?,
        checked,
        block,
    )?;
    Ok((transition, deposit, payment))
}

// The compiler sees an empty dedicated schedule until a reviewed upgrade.
// Even an all-features binary has no Anvil or public-wallet-testnet authority.
mod scheduled {
    use super::*;
    use protocol_kernel::bridge::bridge_deposit::Deposit;

    pub(crate) fn route_at(startup: LaunchStartup, height: u64) -> Option<LocalRoute> {
        if !startup.active_at(height)
            || !startup.is_development_candidate()
            || !startup.is_private_spend_only()
            || startup.assets.is_some()
            || startup.recovery.is_some()
        {
            return None;
        }
        #[cfg(all(test, feature = "bridge-deposit-fixtures"))]
        if fixture_active(startup, height) {
            return Some(TESTNET_ROUTE);
        }
        schedule::dedicated(
            startup.chain_id,
            startup.genesis_hash,
            startup.manifest_digest,
            height,
            proof::relation_id(),
        )
    }

    pub(crate) fn authorized(
        startup: LaunchStartup,
        height: u64,
        binding: KernelVersionBinding,
    ) -> bool {
        binding == BINDING && route_at(startup, height).is_some()
    }

    // Structural preflight only. Contextual decoding below uses the trusted route.
    pub(crate) fn preflight(a: &PendingAction) -> Result<(), String> {
        let source = a
            .public_args
            .get(PREFIX + 72..PREFIX + 104)
            .ok_or("short deposit")?
            .try_into()
            .map_err(|_| "deposit source")?;
        let (payment, carrier) = decode(&a.public_args, source)?;
        let expected = pending(source, payment, carrier.raw)?;
        if expected.encode() != a.encode() {
            return Err("noncanonical shielded deposit".into());
        }
        Ok(())
    }

    pub(crate) fn from_rpc(
        startup: LaunchStartup,
        height: u64,
        binding: KernelVersionBinding,
        args: &[u8],
    ) -> Result<PendingAction, String> {
        let route = route_at(startup, height).ok_or("deposit inactive")?;
        if binding != BINDING || args.len() > startup.max_proof_bytes() {
            return Err("invalid deposit binding or size".into());
        }
        let (payment, carrier) = decode(args, route.source)?;
        pending(route.source, payment, carrier.raw)
    }

    pub(crate) fn view(
        startup: LaunchStartup,
        height: u64,
        a: &PendingAction,
    ) -> Result<NativeLaunchActionView<'_>, String> {
        if !authorized(startup, height, a.binding)
            || a.public_args.len() > startup.max_proof_bytes()
        {
            return Err("deposit outside scheduled authority".into());
        }
        preflight(a)?;
        let (_, carrier) = decode(&a.public_args, startup.chain_id)?;
        let statement = private_spend_statement(&carrier.public);
        require_unchecked_reference_age(startup, height, statement.reference_parent_height, false)?;
        let transition =
            private_spend_transition(startup, &statement)?.with_launch_application_hint(height - 1);
        Ok(NativeLaunchActionView {
            exact_leaf: &a.public_args,
            transition,
            fee: statement.fee,
        })
    }

    pub(crate) fn verify_deposit_leaf(
        native: &NativeLaunchVerifier,
        block: Poseidon2V8BlockContext,
        bytes: &[u8],
    ) -> Result<Poseidon2V8PublicTransition, String> {
        if !authorized(native.startup, block.height(), BINDING)
            || bytes.len() > native.startup.max_proof_bytes()
        {
            return Err("deposit outside scheduled authority".into());
        }
        let route = route_at(native.startup, block.height()).ok_or("deposit inactive")?;
        checked_debit(native, block, bytes, route).map(|(t, _, _)| t)
    }

    // Projection is deterministic and grants no spend authority. The canonical
    // block contains the lock record. Removing that block removes the lock.
    pub(crate) fn project(
        route: LocalRoute,
        a: &PendingAction,
        height: u64,
        index: usize,
    ) -> Result<Lock, String> {
        preflight(a)?;
        let (payment, carrier) = decode(&a.public_args, route.source)?;
        let d = Deposit::derive(route, carrier.public.nullifiers, payment)?;
        Ok(Lock {
            id: d.id(),
            atoms: payment.atoms,
            message: d.message(height, index)?,
        })
    }
}
pub(crate) use scheduled::*;

#[cfg(all(test, feature = "bridge-deposit-fixtures"))]
pub(crate) fn lock_from_action(
    a: &PendingAction,
    height: u64,
    index: usize,
) -> Result<Lock, String> {
    if height < FIXTURE_ACTIVATION {
        return Err("deposit before local activation".into());
    }
    let route = schedule::dedicated(
        schedule::SOURCE,
        schedule::GENESIS,
        schedule::MANIFEST,
        height,
        proof::relation_id(),
    )
    .unwrap_or(TESTNET_ROUTE);
    project(route, a, height, index)
}
