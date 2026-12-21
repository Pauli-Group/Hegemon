use super::{WalletError, WalletMode, WalletStore};

impl WalletStore {
    /// Trial decryption costs scale with the number of registered indices.
    pub const MAX_PRIVATE_SPEND_RECOVERY_INDICES: u32 = 1024;

    /// Inclusive bounds tried in addition to the actual address registry.
    pub fn private_spend_restore_search(&self) -> Result<Option<(u32, u32)>, WalletError> {
        self.with_state(|state| Ok(state.private_spend_issued.restore_search))
    }

    /// Register every local address index in `start..=end` before the first scan.
    /// This reserves the indices permanently, including any unused ones. Prior
    /// sparse registrations survive, and the next fresh address skips the range.
    ///
    /// Call again to add more ranges before syncing. The wallet mirror does not
    /// retain historical ciphertexts, so widening a completed scan requires
    /// recovering to another fresh destination and replaying from genesis.
    pub fn extend_private_spend_recovery(&self, start: u32, end: u32) -> Result<(), WalletError> {
        self.ensure_writable()?;
        if start > end || end - start >= Self::MAX_PRIVATE_SPEND_RECOVERY_INDICES {
            return Err(WalletError::InvalidArgument(
                "recovery range must contain 1 to 1024 consecutive indices",
            ));
        }
        let next = end.checked_add(1).ok_or(WalletError::InvalidArgument(
            "recovery range must leave room for the address cursor",
        ))?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| WalletError::InvalidState("wallet poisoned"))?;
        if state.mode != WalletMode::Full || state.derived.is_none() {
            return Err(WalletError::WatchOnly);
        }
        if state.private_spend_birth.is_some()
            || state.native_launch_context.is_some()
            || state.poseidon2_v8.canonical_hash(0).is_some()
            || state.genesis_hash.is_some()
            || state.last_synced_height != 0
            || !state.commitments.is_empty()
        {
            return Err(WalletError::InvalidState(
                "use bootstrap-recover into a fresh destination and add recovery ranges before the first sync",
            ));
        }
        if !state.pending.is_empty()
            || !state.private_spend_attempts.is_empty()
            || !state.reserved_poseidon2_v8_nullifiers().is_empty()
        {
            return Err(WalletError::InvalidState(
                "reconcile outstanding attempts before recovery",
            ));
        }
        self.persist_private_spend_indices(&mut state, start..next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ActionId48;
    use std::fs;

    #[test]
    fn private_spend_recovery_preserves_old_trials_but_does_not_fill_sparse_jumps() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("origin");
        let first = dir.path().join("first");
        let gap = dir.path().join("gap");
        drop(WalletStore::create_full_if_missing(&source, "test").unwrap());
        let scanning =
            WalletStore::recover_private_spend_with_lookahead(&source, "test", &first, "test", 20)
                .unwrap();
        // A lower allocation cursor must not narrow a previous search,
        // even when the next recovery asks for no new trial addresses.
        scanning.private_spend_address(3).unwrap();
        drop(scanning);
        let resumed =
            WalletStore::recover_keys_to_fresh_wallet(&first, "test", &gap, "test").unwrap();
        assert_eq!(
            resumed.private_spend_restore_search().unwrap(),
            Some((4, 20))
        );
        assert_eq!(
            resumed
                .next_private_spend_address()
                .unwrap()
                .diversifier_index,
            4
        );
        resumed.extend_private_spend_recovery(80, 81).unwrap();
        drop(resumed);
        let wide = WalletStore::recover_private_spend_with_lookahead(
            &gap,
            "test",
            dir.path().join("last"),
            "test",
            20,
        )
        .unwrap();
        assert_eq!(
            wide.private_spend_restore_search().unwrap(),
            Some((82, 101))
        );
        wide.with_state(|s| {
            assert!(s
                .private_spend_issued
                .issued_indices()
                .eq((0..=20).chain([80, 81])));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            wide.next_private_spend_address().unwrap().diversifier_index,
            82
        );
    }

    #[test]
    fn private_spend_recovery_limits_sparse_indices_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("restore.wallet");
        let store = WalletStore::create_full_if_missing(&path, "test").unwrap();
        store.private_spend_address(4_000).unwrap();
        let before = fs::read(&path).unwrap();
        for (start, end) in [(7, 6), (1, 1025), (0, u32::MAX), (u32::MAX, u32::MAX)] {
            assert!(matches!(
                store.extend_private_spend_recovery(start, end),
                Err(WalletError::InvalidArgument(_))
            ));
        }
        assert_eq!(fs::read(&path).unwrap(), before);
        store.extend_private_spend_recovery(1, 1024).unwrap();
        store.extend_private_spend_recovery(1024, 1026).unwrap();
        store.extend_private_spend_recovery(2048, 2048).unwrap();
        drop(store);
        let reopened = WalletStore::open(&path, "test").unwrap();
        let indices = reopened
            .with_state(|s| Ok(s.private_spend_issued.issued_indices().collect::<Vec<_>>()))
            .unwrap();
        assert!(indices.into_iter().eq((0..=1026).chain([2048, 4000])));
        assert_eq!(
            reopened
                .next_private_spend_address()
                .unwrap()
                .diversifier_index,
            4001
        );
    }

    #[test]
    fn private_spend_recovery_rejects_read_only_watch_only_and_pending_wallets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("restore.wallet");
        let store = WalletStore::create_full_if_missing(&path, "test").unwrap();
        let watch = WalletStore::import_viewing_key(
            dir.path().join("watch.wallet"),
            "test",
            store.incoming_key().unwrap(),
        )
        .unwrap();
        assert!(matches!(
            watch.extend_private_spend_recovery(1, 5),
            Err(WalletError::WatchOnly)
        ));
        let snapshot = WalletStore::open_read_only(&path, "test").unwrap();
        assert!(snapshot.extend_private_spend_recovery(1, 5).is_err());
        store
            .record_pending_submission(ActionId48::new([1; 48]), vec![[2; 48]], vec![], vec![], 0)
            .unwrap();
        let before = fs::read(&path).unwrap();
        assert!(store.extend_private_spend_recovery(1, 5).is_err());
        assert_eq!(store.pending_transactions().unwrap().len(), 1);
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn private_spend_recovery_write_failure_restores_registry_and_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("restore.wallet");
        let mut store = WalletStore::create_full_if_missing(&path, "test").unwrap();
        store.private_spend_address(5).unwrap();
        let before = fs::read(&path).unwrap();
        // The parent of this path is a regular file, so staging must fail.
        store.path = path.join("unwritable.wallet");
        assert!(store.extend_private_spend_recovery(6, 10).is_err());
        store
            .with_state(|s| {
                assert!(s.private_spend_issued.issued_indices().eq([0, 5]));
                assert_eq!(s.next_address_index, 6);
                Ok(())
            })
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}
