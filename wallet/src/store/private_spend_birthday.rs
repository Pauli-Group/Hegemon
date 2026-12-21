//! The stored birthday documents the initial scan. It never grants a
//! restored or reopened handle permission to skip looking for payments.
use super::*;
use std::sync::atomic::Ordering;

impl WalletState {
    pub(super) fn validate_private_spend_birthday(&self) -> Result<(), WalletError> {
        let Some((genesis, height, hash)) = self.private_spend_birth else {
            return Ok(());
        };
        if self.mode != WalletMode::Full
            || self.derived.is_none()
            || (height == 0 && genesis != hash)
            || self
                .poseidon2_v8
                .canonical_hash(0)
                .is_some_and(|g| g != genesis)
            || self
                .native_launch_context
                .as_ref()
                .map(|c| c.current_context())
                .transpose()?
                .is_some_and(|c| c.genesis_hash() != genesis)
        {
            return Err(WalletError::InvalidState("invalid private wallet birthday"));
        }
        // The observed block can later be detached. Its hash is provenance,
        // never an instruction to roll back to a particular chain.
        Ok(())
    }
}

/// Exclusive, disposable replay of the history observed before generating
/// fresh keys. No addresses, balances, other store operations or partial
/// commits are exposed. Dropping the scan leaves the encrypted file at H0.
pub struct FreshBirthScan {
    store: WalletStore,
    height: u64,
    hash: [u8; 32],
}

impl FreshBirthScan {
    pub fn apply(
        &self,
        block: &Poseidon2V8CanonicalBlock,
        source: &crate::private_spend_rpc::SourcePrivateSpendAuthority,
    ) -> Result<(), WalletError> {
        if block.height > self.height {
            return Err(WalletError::InvalidArgument("block past wallet birthday"));
        }
        self.store.apply_private_spend_source_block(block, source)?;
        Ok(())
    }

    /// Only the exact, linked birth prefix can be committed without trials.
    /// On a replacement branch return to the original H0 snapshot so the
    /// caller can scan the whole branch with ownership checks enabled.
    pub fn finish(mut self) -> Result<WalletStore, WalletError> {
        let tip = self.store.poseidon2_v8_tip()?;
        self.store.staging_birth = false;
        self.store.finish_birth_scan();
        if tip.height != self.height || tip.block_hash != self.hash {
            let genesis = self
                .store
                .poseidon2_v8_canonical_hash(0)?
                .ok_or(WalletError::InvalidState("wallet genesis missing"))?;
            self.store.rollback_poseidon2_v8_to(0, genesis)?;
        } else {
            self.store.write_locked()?;
        }
        Ok(self.store)
    }
}

impl WalletStore {
    /// Only for fresh random keys, generated *after* observing the trusted
    /// node's pinned tip. Imported keys never enter this constructor.
    pub fn create_full_at_tip<P: AsRef<Path>>(
        path: P,
        passphrase: &str,
        genesis: [u8; 32],
        height: u64,
        hash: [u8; 32],
    ) -> Result<Self, WalletError> {
        if height == 0 && hash != genesis {
            return Err(WalletError::InvalidArgument(
                "birthday differs from genesis",
            ));
        }
        let root = RootSecret::from_rng(&mut OsRng);
        let mut wallet = Self::create_from_root_inner(
            path,
            passphrase,
            root,
            true,
            Some((genesis, height, hash)),
        )?;
        *wallet.initial_birth_scan.get_mut() = height > 0;
        Ok(wallet)
    }

    /// Consumes the fresh handle. A reopened, used or restored wallet
    /// cannot acquire the shortcut, even with a stored birthday.
    pub fn start_fresh_birth_scan(
        mut self,
        source: &crate::private_spend_rpc::SourcePrivateSpendAuthority,
    ) -> Result<FreshBirthScan, WalletError> {
        if !*self.initial_birth_scan.get_mut() {
            return Err(WalletError::InvalidState("fresh birthday scan unavailable"));
        }
        let (_, height, hash) = self
            .with_state(|s| Ok(s.private_spend_birth))?
            .ok_or(WalletError::InvalidState("wallet birthday missing"))?;
        self.initialize_private_spend_source_context(source)?;
        if self.poseidon2_v8_tip()?.height != 0 {
            return Err(WalletError::InvalidState(
                "birthday requires a fresh mirror",
            ));
        }
        self.staging_birth = true;
        Ok(FreshBirthScan {
            store: self,
            height,
            hash,
        })
    }

    pub(super) fn finish_birth_scan(&self) {
        self.initial_birth_scan.store(false, Ordering::Relaxed);
    }

    pub(super) fn scan_block_ownership(
        &self,
        state: &WalletState,
        genesis: [u8; 32],
        block: &Poseidon2V8CanonicalBlock,
    ) -> Result<bool, WalletError> {
        let Some((birth_genesis, height, hash)) = state.private_spend_birth else {
            return Ok(true);
        };
        if genesis != birth_genesis {
            return Err(WalletError::InvalidState("birthday network mismatch"));
        }
        if !self.staging_birth || !self.initial_birth_scan.load(Ordering::Relaxed) {
            return Ok(true);
        }
        if block.height >= height {
            self.finish_birth_scan();
            // A replacement at the observed height could have arrived later.
            return Ok(block.height != height || block.hash != hash);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn should_scan(wallet: &WalletStore, height: u64, hash: u8) -> bool {
        let block = Poseidon2V8CanonicalBlock {
            height,
            hash: [hash; 32],
            parent_hash: [0; 32],
            action_bytes: vec![],
        };
        wallet
            .with_state(|s| wallet.scan_block_ownership(s, [1; 32], &block))
            .unwrap()
    }

    #[test]
    fn birthday_only_skips_on_the_fresh_handle_and_survives_reopen_as_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("new");
        let mut store =
            WalletStore::create_full_at_tip(&path, "test", [1; 32], 3, [3; 32]).unwrap();
        assert!(should_scan(&store, 1, 2));
        store.staging_birth = true;
        assert!(!should_scan(&store, 1, 2));
        assert!(!should_scan(&store, 3, 3));
        assert!(should_scan(&store, 4, 4));
        assert!(should_scan(&store, 2, 5));
        drop(store);
        let reopened = WalletStore::open(&path, "test").unwrap();
        assert_eq!(
            reopened.private_spend_balance_json().unwrap()["birthday_height"],
            3
        );
        assert!(should_scan(&reopened, 1, 2));
        drop(reopened);
        let recovered = WalletStore::recover_keys_to_fresh_wallet(
            &path,
            "test",
            temp.path().join("restore"),
            "test",
        )
        .unwrap();
        assert!(recovered.private_spend_balance_json().unwrap()["birthday_height"].is_null());
        assert!(should_scan(&recovered, 1, 2));
        assert!(WalletStore::create_full_at_tip(&path, "test", [1; 32], 3, [3; 32]).is_err());
    }

    #[test]
    fn birthday_disables_on_replacement_issuance_or_rollback() {
        let temp = tempfile::tempdir().unwrap();
        assert!(WalletStore::create_full_at_tip(
            temp.path().join("bad"),
            "test",
            [1; 32],
            0,
            [2; 32]
        )
        .is_err());
        for name in ["fork", "address", "rollback", "primary", "keys"] {
            let mut w = WalletStore::create_full_at_tip(
                temp.path().join(name),
                "test",
                [1; 32],
                3,
                [3; 32],
            )
            .unwrap();
            assert!(w.extend_private_spend_recovery(0, 1).is_err());
            assert!(w.ensure_poseidon2_v8_genesis([9; 32]).is_err());
            w.ensure_poseidon2_v8_genesis([1; 32]).unwrap();
            w.staging_birth = true;
            match name {
                "primary" => {
                    w.primary_address().unwrap();
                }
                "keys" => {
                    w.derived_keys().unwrap();
                }
                "fork" => assert!(should_scan(&w, 3, 4)),
                "address" => {
                    w.private_spend_address(0).unwrap();
                }
                _ => w.rollback_poseidon2_v8_to(0, [1; 32]).unwrap(),
            }
            assert!(should_scan(&w, 2, 1));
        }
    }
}
