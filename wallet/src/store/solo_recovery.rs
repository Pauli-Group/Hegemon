//! Targeted historical recovery for an ordinary transfer to a solo schedule.
//! The schedule height selects an independent keyset. Only the canonical
//! occurrence determines the note's creation height and tree position.
use super::*;
use crate::poseidon2_v8_sync::LaunchWalletContext;
use crate::private_spend::StoredPrivateSpendNote;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

pub(super) fn snapshot_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// Preserve all older positional layouts. An authenticated first word of 23
// prevents interpreting this as either a historical WalletState or V22.
#[derive(Serialize, Deserialize)]
struct SoloPayload<S> {
    metadata: WalletPayloadV22<S>,
    chain: [u8; 32],
    height: u64,
    positions: Vec<u64>,
}

pub(super) fn serialize_v23(
    metadata: WalletPayloadV22<&WalletState>,
) -> Result<Vec<u8>, WalletError> {
    let state = metadata.state;
    let issued = &state.private_spend_issued;
    let payload = SoloPayload {
        metadata,
        chain: issued
            .solo_chain
            .ok_or(WalletError::InvalidState("missing solo chain"))?,
        height: issued
            .solo_height
            .ok_or(WalletError::InvalidState("missing solo height"))?,
        positions: state
            .private_spend_notes
            .iter()
            .filter(|n| n.solo_height.is_some())
            .map(|n| n.position)
            .collect(),
    };
    Ok(bincode::serialize(&payload)?)
}

pub(super) fn deserialize_v23(bytes: &[u8]) -> Result<WalletState, WalletError> {
    if !bytes.starts_with(&SOLO_FILE_VERSION.to_le_bytes()) {
        return Err(WalletError::InvalidState(
            "solo wallet metadata version mismatch",
        ));
    }
    let mut payload: SoloPayload<WalletState> = deserialize_exact(bytes)?;
    let state = &mut payload.metadata.state;
    state.private_spend_issued.solo_chain = Some(payload.chain);
    state.private_spend_issued.solo_height = Some(payload.height);
    let count = payload.positions.len();
    let mut positions: HashSet<_> = payload.positions.into_iter().collect();
    if count != positions.len() {
        return Err(WalletError::InvalidState(
            "duplicate solo recovery position",
        ));
    }
    for note in &mut state.private_spend_notes {
        if positions.remove(&note.position) {
            note.solo_height = Some(payload.height);
        }
    }
    if !positions.is_empty() {
        return Err(WalletError::InvalidState(
            "missing solo recovery occurrence",
        ));
    }
    restore_metadata(payload.metadata)
}

impl WalletState {
    pub(super) fn validate_solo_binding(&self) -> Result<(), WalletError> {
        let issued = &self.private_spend_issued;
        match (issued.solo_chain, issued.solo_height) {
            (None, None) => {}
            (Some(chain), Some(height))
                if height > 0 && self.mode == WalletMode::Full && self.derived.is_some() =>
            {
                // A key-only bootstrap may precede the first launch pin.
                if let Some(pin) = &self.native_launch_context {
                    if pin.current_context()?.chain_id() != chain {
                        return Err(WalletError::InvalidState(
                            "solo schedule differs from pinned chain",
                        ));
                    }
                }
            }
            _ => return Err(WalletError::InvalidState("invalid solo recovery selection")),
        }
        for note in &self.private_spend_notes {
            if let Some(height) = note.solo_height {
                if Some(height) != issued.solo_height || Some(note.chain_id) != issued.solo_chain {
                    return Err(WalletError::InvalidState("solo note differs from schedule"));
                }
                let mirror = &self.poseidon2_v8;
                let before = mirror.canonical_block_leaf_count_before(
                    note.created_height,
                    note.created_block_hash,
                );
                let after = mirror
                    .canonical_block_leaf_count_after(note.created_height, note.created_block_hash);
                if !matches!((before, after), (Some(lo), Some(hi)) if (lo..hi).contains(&note.position))
                {
                    return Err(WalletError::InvalidState(
                        "solo note outside creation block",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// An in-memory backfill over a single immutable, synced wallet snapshot.
/// Saving always creates a separate encrypted full wallet.
pub struct SoloRecovery<'a> {
    source: &'a WalletStore,
    context: LaunchWalletContext,
    height: u64,
    first: u64,
    tip: Poseidon2V8CanonicalTip,
    last: u64,
    matches: BTreeMap<u64, StoredPrivateSpendNote>,
}

impl WalletStore {
    pub fn begin_solo_recovery(
        &self,
        context: LaunchWalletContext,
        height: u64,
        destination: &ShieldedAddress,
        from_height: u64,
    ) -> Result<SoloRecovery<'_>, WalletError> {
        if !self.read_only || self.is_legacy_read_only() {
            return Err(WalletError::InvalidArgument(
                "open a synchronized full wallet copy read-only",
            ));
        }
        self.require_launch_context(context)?;
        let tip = self.poseidon2_v8_tip()?;
        if height == 0 || from_height == 0 || from_height > tip.height {
            return Err(WalletError::InvalidArgument(
                "invalid solo height or first scan block",
            ));
        }
        self.with_state(|state| {
            validate_legacy_wallet_key_material(state)?;
            let keys = state.derived.as_ref().ok_or(WalletError::WatchOnly)?;
            if state.mode != WalletMode::Full
                || state.poseidon2_v8.canonical_hash(0) != Some(context.genesis_hash())
                || state
                    .private_spend_issued
                    .solo_height
                    .is_some_and(|h| h != height)
            {
                return Err(WalletError::InvalidState(
                    "wallet differs from solo recovery selection",
                ));
            }
            let child = keys.solo_payout_keys(context.chain_id(), height);
            if child.poseidon2_v8_address(0)?.shielded_address() != *destination {
                return Err(WalletError::InvalidArgument(
                    "solo schedule destination does not match this wallet and height",
                ));
            }
            Ok(())
        })?;
        Ok(SoloRecovery {
            source: self,
            context,
            height,
            first: from_height,
            tip,
            last: from_height - 1,
            matches: BTreeMap::new(),
        })
    }
}

impl SoloRecovery<'_> {
    pub fn tip(&self) -> Poseidon2V8CanonicalTip {
        self.tip
    }

    pub fn scan(&mut self, block: &Poseidon2V8CanonicalBlock) -> Result<(), WalletError> {
        self.scan_with(
            block,
            Poseidon2V8WalletState::recover_solo_private_spend_block,
        )
    }

    #[cfg(test)]
    pub(crate) fn scan_for_retained_test(
        &mut self,
        block: &Poseidon2V8CanonicalBlock,
    ) -> Result<(), WalletError> {
        self.scan_with(
            block,
            Poseidon2V8WalletState::recover_solo_private_spend_block_for_retained_test,
        )
    }

    fn scan_with(
        &mut self,
        block: &Poseidon2V8CanonicalBlock,
        recover: impl FnOnce(
            &Poseidon2V8WalletState,
            &Poseidon2V8CanonicalBlock,
            &DerivedKeys,
            u64,
            LaunchWalletContext,
        ) -> Result<Vec<StoredPrivateSpendNote>, WalletError>,
    ) -> Result<(), WalletError> {
        if self.last.checked_add(1) != Some(block.height) || block.height > self.tip.height {
            return Err(WalletError::InvalidArgument(
                "non-contiguous solo recovery scan",
            ));
        }
        let notes = self.source.with_state(|state| {
            let mirror = &state.poseidon2_v8;
            if mirror.canonical_hash(block.height) != Some(block.hash)
                || mirror.canonical_hash(self.last) != Some(block.parent_hash)
            {
                return Err(WalletError::InvalidState(
                    "solo scan differs from wallet mirror",
                ));
            }
            let keys = state.derived.as_ref().ok_or(WalletError::WatchOnly)?;
            let mut notes = recover(mirror, block, keys, self.height, self.context)?;
            for note in &mut notes {
                if note.solo_height != Some(self.height)
                    || note.chain_id != self.context.chain_id()
                    || note.created_height != block.height
                    || note.created_block_hash != block.hash
                    || mirror
                        .canonical_note_witness_at(note.commitment, note.position)?
                        .is_none()
                {
                    return Err(WalletError::InvalidState(
                        "solo recovery occurrence mismatch",
                    ));
                }
                note.validate(keys)?;
                note.spent = mirror.has_canonical_nullifier(note.nullifier);
            }
            Ok(notes)
        })?;
        for note in notes {
            if self.matches.insert(note.position, note).is_some() {
                return Err(WalletError::InvalidState(
                    "duplicate solo recovery occurrence",
                ));
            }
        }
        self.last = block.height;
        Ok(())
    }

    fn check_complete(&self, state: &WalletState) -> Result<(), WalletError> {
        if self.last != self.tip.height {
            return Err(WalletError::InvalidState("incomplete solo recovery scan"));
        }
        for old in &state.private_spend_notes {
            if let Some(note) = self.matches.get(&old.position) {
                if old.solo_height != Some(self.height)
                    || old.commitment != note.commitment
                    || old.nullifier != note.nullifier
                    || old.created_height != note.created_height
                    || old.created_block_hash != note.created_block_hash
                    || old.spent != note.spent
                {
                    return Err(WalletError::InvalidState(
                        "conflicting solo recovery occurrence",
                    ));
                }
            } else if old.solo_height == Some(self.height) && old.created_height >= self.first {
                return Err(WalletError::InvalidState(
                    "missing previously recovered solo transfer",
                ));
            }
        }
        Ok(())
    }

    /// Report only local public occurrence identifiers and amounts. Never
    /// serialize an opening, key, nullifier, address, or the encrypted journal.
    pub fn preview(&self) -> Result<Value, WalletError> {
        self.source.with_state(|state| {
            self.check_complete(state)?;
            let reserved = state.reserved_poseidon2_v8_nullifiers();
            let mut matches = Vec::with_capacity(self.matches.len());
            for n in self.matches.values() {
                let p = n.opening()?;
                matches.push(json!({
                    "atoms": p.note.value.to_string(),
                    "asset_id": p.note.asset_id.to_string(),
                    "created_height": n.created_height,
                    "created_block_hash": hex::encode(n.created_block_hash),
                    "position": n.position,
                    "commitment": hex::encode(n.commitment.map(u64::to_le_bytes).as_flattened()),
                    "spent": n.spent,
                    "reserved": !n.spent && reserved.contains(&n.nullifier),
                }));
            }
            Ok(json!({
                "schedule_height": self.height, "from_height": self.first,
                "synced_height": self.tip.height, "synced_hash": hex::encode(self.tip.block_hash),
                "destination_verified": true, "matches": matches, "saved": false,
            }))
        })
    }

    pub fn save_to(self, path: impl AsRef<Path>, passphrase: &str) -> Result<(), WalletError> {
        if self.matches.is_empty() || passphrase.is_empty() {
            return Err(WalletError::InvalidArgument(
                "saving requires a match and a nonempty passphrase",
            ));
        }
        if fs::symlink_metadata(path.as_ref()).is_ok() {
            return Err(WalletError::StoreAlreadyExists);
        }
        // Detect a writer that reserved or spent funds during the backfill.
        let (source, _guard) = lock_wallet_file(&self.source.path)?;
        if Some(snapshot_digest(&fs::read(source)?)) != self.source.snapshot_digest {
            return Err(WalletError::InvalidState(
                "source changed during solo recovery",
            ));
        }
        let mut copy = self.source.with_state(|state| {
            self.check_complete(state)?;
            Ok(state.clone())
        })?;
        copy.private_spend_issued.solo_chain = Some(self.context.chain_id());
        copy.private_spend_issued.solo_height = Some(self.height);
        let mut additions = self.matches;
        for old in &copy.private_spend_notes {
            additions.remove(&old.position);
        }
        copy.private_spend_notes.extend(additions.into_values());
        copy.private_spend_notes.sort_by_key(|n| n.position);
        validate_wallet_state(&copy)?;
        WalletStore::create_with_state(path, passphrase, copy, true)?;
        Ok(())
    }
}
