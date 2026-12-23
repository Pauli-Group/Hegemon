//! Durable checkpoints during an exclusively owned private-spend sync.
//!
//! The active store remains locked, but no spending/address/status API is
//! exposed until the checked replay is finished and its final state is saved.
//! Dropping a failed/interrupted replay discards only its unpublished suffix.
use super::*;
use crate::private_spend_rpc::SourcePrivateSpendAuthority;

// At least 32 blocks between full snapshots. Above 8192 blocks, increase the
// interval proportionally to the durable height. This bounds replayed work
// after interruption to roughly 1/256 of that height, while requiring only
// O(log N) full snapshots above the initial fixed-size prefix in a full scan.
fn checkpoint_interval(durable_height: u64) -> u64 {
    (durable_height / 256).max(32)
}

/// An owning handle for canonical replay, not a general-purpose wallet.
/// No new reservations, submissions or address issuance can occur while
/// writes are deferred. No extra disk format or copy of the wallet is needed.
pub struct PrivateSpendReplay {
    store: WalletStore,
    durable_height: u64,
    failed: bool,
}

impl WalletStore {
    /// The caller initializes the verified network and rolls back a detached
    /// prefix first. Unlike the fresh-birthday shortcut this scans every block
    /// for existing keys and does not skip any ownership processing.
    pub fn start_private_spend_replay(mut self) -> Result<PrivateSpendReplay, WalletError> {
        self.ensure_writable()?;
        if self.staging_birth || self.staging_replay {
            return Err(WalletError::InvalidState(
                "wallet is already staging replay",
            ));
        }
        let durable_height = self.poseidon2_v8_tip()?.height;
        self.finish_birth_scan();
        self.staging_replay = true;
        Ok(PrivateSpendReplay {
            store: self,
            durable_height,
            failed: false,
        })
    }
}

impl PrivateSpendReplay {
    pub fn tip(&self) -> Result<Poseidon2V8CanonicalTip, WalletError> {
        self.store.poseidon2_v8_tip()
    }

    pub fn apply_source(
        &mut self,
        block: &Poseidon2V8CanonicalBlock,
        source: &SourcePrivateSpendAuthority,
    ) -> Result<Poseidon2V8SyncDelta, WalletError> {
        self.apply(|store| store.apply_private_spend_source_block(block, source))
    }

    #[cfg(feature = "private-spend-dev-artifacts")]
    pub fn apply_development(
        &mut self,
        block: &Poseidon2V8CanonicalBlock,
        source: &crate::private_spend_rpc::DevelopmentPrivateSpendAuthority,
    ) -> Result<Poseidon2V8SyncDelta, WalletError> {
        self.apply(|store| store.apply_private_spend_development_block(block, source))
    }

    #[cfg(test)]
    pub(crate) fn apply_retained_test(
        &mut self,
        block: &Poseidon2V8CanonicalBlock,
        context: crate::poseidon2_v8_sync::LaunchWalletContext,
    ) -> Result<Poseidon2V8SyncDelta, WalletError> {
        self.apply(|store| {
            store.apply_poseidon2_v8_launch_canonical_block_for_retained_test(block, context)
        })
    }

    fn apply<T>(
        &mut self,
        apply_block: impl FnOnce(&WalletStore) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        self.require_healthy()?;
        // Mark this handle unusable before attempting either the transition or
        // persistence. Even a write error after rename must force reopen.
        self.failed = true;
        let result = apply_block(&self.store)?;
        let height = self.tip()?.height;
        if height.saturating_sub(self.durable_height) >= checkpoint_interval(self.durable_height) {
            self.store.write_locked()?;
            self.durable_height = height;
        }
        self.failed = false;
        Ok(result)
    }

    fn require_healthy(&self) -> Result<(), WalletError> {
        if self.failed {
            return Err(WalletError::InvalidState(
                "failed wallet replay must be reopened",
            ));
        }
        Ok(())
    }

    /// Call only after checking the exact requested chain tip against the
    /// node. All reconciled reservations/notes become durable before returning
    /// the original writer to a caller that can construct or submit a payment.
    pub fn finish(mut self) -> Result<WalletStore, WalletError> {
        self.require_healthy()?;
        if self.tip()?.height != self.durable_height {
            self.store.write_locked()?;
        }
        self.store.staging_replay = false;
        Ok(self.store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [7; 32];

    fn block(height: u64, parent_hash: [u8; 32], tag: u8) -> Poseidon2V8CanonicalBlock {
        let mut hash = [tag; 32];
        hash[..8].copy_from_slice(&height.to_le_bytes());
        Poseidon2V8CanonicalBlock {
            height,
            hash,
            parent_hash,
            action_bytes: vec![],
        }
    }

    // Empty historical blocks exercise the same mutation, reconciliation and
    // snapshot publication path without granting synthetic proof authority.
    fn apply(
        replay: &mut PrivateSpendReplay,
        tag: u8,
    ) -> Result<Poseidon2V8CanonicalBlock, WalletError> {
        let tip = replay.tip()?;
        let b = block(tip.height + 1, tip.block_hash, tag);
        replay.apply(|s| s.apply_poseidon2_v8_canonical_block(&b))?;
        Ok(b)
    }

    #[test]
    fn interrupted_replay_keeps_last_durable_prefix_and_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet");
        let store = WalletStore::create_full(&path, "test").unwrap();
        store.ensure_poseidon2_v8_genesis(GENESIS).unwrap();
        let address = store.next_private_spend_address().unwrap();
        let original = fs::read(&path).unwrap();
        let mut replay = store.start_private_spend_replay().unwrap();
        for _ in 0..31 {
            apply(&mut replay, 1).unwrap();
        }
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(matches!(
            WalletStore::open(&path, "test"),
            Err(WalletError::StoreBusy)
        ));
        let checkpoint = apply(&mut replay, 1).unwrap();
        assert_ne!(fs::read(&path).unwrap(), original);
        let persisted = fs::read(&path).unwrap();
        for _ in 0..7 {
            apply(&mut replay, 1).unwrap();
        }
        assert_eq!(fs::read(&path).unwrap(), persisted);
        drop(replay);
        let reopened = WalletStore::open(&path, "test").unwrap();
        assert_eq!(reopened.poseidon2_v8_tip().unwrap().height, 32);
        assert_eq!(
            reopened.poseidon2_v8_tip().unwrap().block_hash,
            checkpoint.hash
        );
        assert_eq!(
            reopened
                .private_spend_address(address.diversifier_index)
                .unwrap(),
            address
        );
        let mut replay = reopened.start_private_spend_replay().unwrap();
        for _ in 0..7 {
            apply(&mut replay, 1).unwrap();
        }
        let store = replay.finish().unwrap();
        let expected = store.poseidon2_v8_tip().unwrap();
        assert_eq!(expected.height, 39);
        assert!(!store.staging_replay);
        drop(store);
        let reopened = WalletStore::open(&path, "test").unwrap();
        assert_eq!(reopened.poseidon2_v8_tip().unwrap(), expected);
    }

    #[test]
    fn invalid_block_cannot_publish_suffix_and_reorg_replays_durable_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet");
        let store = WalletStore::create_full(&path, "test").unwrap();
        store.ensure_poseidon2_v8_genesis(GENESIS).unwrap();
        let mut replay = store.start_private_spend_replay().unwrap();
        for _ in 0..33 {
            apply(&mut replay, 1).unwrap();
        }
        let bad = block(34, [99; 32], 1);
        assert!(replay
            .apply(|s| s.apply_poseidon2_v8_canonical_block(&bad))
            .is_err());
        assert!(replay.finish().is_err());
        let store = WalletStore::open(&path, "test").unwrap();
        assert_eq!(store.poseidon2_v8_tip().unwrap().height, 32);
        let ancestor = store.poseidon2_v8_canonical_hash(30).unwrap().unwrap();
        store.rollback_poseidon2_v8_to(30, ancestor).unwrap();
        let mut replay = store.start_private_spend_replay().unwrap();
        for _ in 0..5 {
            apply(&mut replay, 2).unwrap();
        }
        let store = replay.finish().unwrap();
        let expected = store.poseidon2_v8_tip().unwrap();
        let branch_block = block(32, [0; 32], 2);
        assert_eq!(
            store.poseidon2_v8_canonical_hash(32).unwrap(),
            Some(branch_block.hash)
        );
        drop(store);
        assert_eq!(
            WalletStore::open(&path, "test")
                .unwrap()
                .poseidon2_v8_tip()
                .unwrap(),
            expected
        );
    }

    #[test]
    fn checkpoint_write_failure_cannot_return_a_spendable_handle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet");
        let store = WalletStore::create_full(&path, "test").unwrap();
        store.ensure_poseidon2_v8_genesis(GENESIS).unwrap();
        let before = fs::read(&path).unwrap();
        let mut replay = store.start_private_spend_replay().unwrap();
        for _ in 0..31 {
            apply(&mut replay, 1).unwrap();
        }
        // Force atomic replacement to fail without disturbing the real wallet.
        let directory = dir.path().join("blocked");
        fs::create_dir(&directory).unwrap();
        replay.store.path = directory;
        assert!(apply(&mut replay, 1).is_err());
        assert!(replay.finish().is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(
            WalletStore::open(&path, "test")
                .unwrap()
                .poseidon2_v8_tip()
                .unwrap()
                .height,
            0
        );
    }

    #[test]
    fn checkpoint_policy_bounds_replay_and_cumulative_snapshot_growth() {
        // Count writes using only the fixed 64 bytes of hashes per block.
        // This is an operation count, not a timing/disk benchmark.
        fn snapshot_bytes(target: u64) -> (u64, u64) {
            let (mut height, mut bytes, mut writes) = (0, 0, 0);
            while height < target {
                height = target.min(height + checkpoint_interval(height));
                bytes += 64 * height;
                writes += 1;
            }
            (bytes, writes)
        }
        let (small, small_writes) = snapshot_bytes(100_000);
        let (large, large_writes) = snapshot_bytes(1_000_000);
        assert!(small < 2_000_000_000 && small_writes < 1_000);
        assert!(large < 20_000_000_000 && large_writes < 1_600);
        assert!(large < 12 * small);
        assert_eq!(checkpoint_interval(0), 32);
        assert_eq!(checkpoint_interval(1_000_000), 3906);
    }
}
