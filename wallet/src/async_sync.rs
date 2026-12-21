//! Async Wallet Sync Engine for native node RPC
//!
//! This module provides an async synchronization engine that syncs wallet state
//! using the Hegemon WebSocket RPC client. It replaces the blocking sync engine
//! for use with async runtimes.
//!
//! # Trust boundary
//!
//! Wallet state mirrors a local full node or a trusted operator's full node.
//! The node is trusted for consensus, chain selection, transaction-proof
//! verification, and state validity. Wallet hash/body/root consistency checks
//! compare data returned by that RPC; they do not independently establish chain
//! validity or provide generic untrusted-RPC/light-client security. Such support
//! would require authenticated headers and chain selection plus all relevant
//! proof, consensus, and state-transition checks, beyond a STARK verifier call.
//!
//! # Features
//!
//! - Real-time sync via block subscriptions
//! - Efficient paginated fetching
//! - Automatic note decryption and tracking
//!
//! # Example
//!
//! ```no_run
//! use std::sync::Arc;
//! use wallet::{NodeRpcClient, WalletStore};
//! use wallet::async_sync::AsyncWalletSyncEngine;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let client = Arc::new(NodeRpcClient::connect("ws://127.0.0.1:9944").await?);
//! let store = Arc::new(WalletStore::open("wallet.dat", "password")?);
//! let engine = AsyncWalletSyncEngine::new(client, store);
//! let outcome = engine.sync_once().await?;
//! println!("Synced {} notes", outcome.recovered);
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;

// StreamExt is required for Subscription::next()
#[allow(unused_imports)]
use futures::StreamExt;
use tokio::sync::RwLock;

use crate::error::WalletError;
use crate::node_rpc::{CiphertextEntry, NodeRpcClient};
use crate::notes::NoteCiphertext;
use crate::poseidon2_v8_sync::{
    LaunchWalletContext, Poseidon2V8CanonicalBlock, Poseidon2V8SyncDelta,
};
use crate::private_spend_rpc::SourcePrivateSpendAuthority;
use crate::store::WalletStore;
use crate::sync::SyncOutcome;
use crate::viewing::{FullViewingKey, IncomingViewingKey, RecoveredNote};

pub const WALLET_SYNC_EXPECTED_TREE_DEPTH: u64 =
    transaction_circuit::constants::CIRCUIT_MERKLE_DEPTH as u64;
pub const WALLET_SYNC_MAX_SNAPSHOT_GAP: u64 = 1_048_576;

enum NativeScanRoute {
    Historical {
        chain_id: [u8; 32],
    },
    Source(SourcePrivateSpendAuthority),
    #[cfg(feature = "private-spend-dev-artifacts")]
    Development(crate::private_spend_rpc::DevelopmentPrivateSpendAuthority),
}

impl NativeScanRoute {
    fn source(
        config: &serde_json::Value,
        parameters: &serde_json::Value,
        genesis: [u8; 32],
        height: u64,
    ) -> Result<Self, WalletError> {
        // The release registry independently binds the public manifest and the
        // observed genesis to the allowed chain and transaction proof verifier.
        let manifest = serde_json::to_vec(&config["networkManifest"])
            .map_err(|e| WalletError::Serialization(e.to_string()))?;
        let token = SourcePrivateSpendAuthority::from_verified_node(
            &manifest, genesis, genesis, config, parameters, height,
        )?;
        Ok(Self::Source(token))
    }

    fn initialize(&self, store: &WalletStore, genesis: [u8; 32]) -> Result<(), WalletError> {
        match self {
            Self::Historical { .. } => store.ensure_poseidon2_v8_genesis(genesis),
            Self::Source(token) => store.initialize_private_spend_source_context(token),
            #[cfg(feature = "private-spend-dev-artifacts")]
            Self::Development(token) => store.initialize_private_spend_development_context(token),
        }
    }

    fn apply(
        &self,
        store: &WalletStore,
        genesis: [u8; 32],
        block: &Poseidon2V8CanonicalBlock,
    ) -> Result<Poseidon2V8SyncDelta, WalletError> {
        match self {
            Self::Historical { chain_id } => {
                store.apply_unpinned_rpc_block(block, genesis, *chain_id)
            }
            Self::Source(token) => store.apply_private_spend_source_block(block, token),
            #[cfg(feature = "private-spend-dev-artifacts")]
            Self::Development(token) => store.apply_private_spend_development_block(block, token),
        }
    }
}

fn require_rpc_identity(
    config: &serde_json::Value,
    genesis: [u8; 32],
    chain_id: [u8; 32],
    pinned: Option<LaunchWalletContext>,
) -> Result<(), WalletError> {
    if genesis == [0; 32]
        || chain_id == [0; 32]
        || config["chainId"] != format!("0x{}", hex::encode(chain_id))
    {
        return Err(WalletError::InvalidState(
            "RPC chain identity differs from genesis header",
        ));
    }
    let profile = &config["networkProfile"];
    if (profile == "legacy"
        && (!config["networkManifest"].is_null() || !config["networkManifestDigest"].is_null()))
        || (profile != "legacy" && config["networkManifest"]["profile"] != *profile)
    {
        return Err(WalletError::InvalidState(
            "RPC network profile differs from its manifest",
        ));
    }
    if let Some(pin) = pinned {
        if genesis != pin.genesis_hash()
            || chain_id != pin.chain_id()
            || config["networkManifestDigest"]
                != format!("0x{}", hex::encode(pin.manifest_digest()))
        {
            return Err(WalletError::InvalidState(
                "RPC network differs from pinned wallet context",
            ));
        }
    }
    Ok(())
}

/// Async wallet synchronization engine
///
/// This engine syncs wallet state with a Hegemon node using WebSocket RPC.
/// It supports both one-shot synchronization and continuous sync via subscriptions.
/// The client must represent a local or trusted operator full node; this engine
/// mirrors its validated chain rather than independently validating consensus.
pub struct AsyncWalletSyncEngine {
    /// RPC client for node communication
    client: Arc<NodeRpcClient>,
    /// Wallet store (wrapped for interior mutability)
    store: Arc<WalletStore>,
    /// Page size for fetching commitments/ciphertexts
    page_limit: usize,
    /// Skip genesis hash validation (for --force-rescan)
    skip_genesis_check: bool,
}

impl AsyncWalletSyncEngine {
    /// Create a new async sync engine
    ///
    /// # Arguments
    ///
    /// * `client` - native node RPC client
    /// * `store` - Wallet store
    pub fn new(client: Arc<NodeRpcClient>, store: Arc<WalletStore>) -> Self {
        Self {
            client,
            store,
            page_limit: 256,
            skip_genesis_check: false,
        }
    }

    /// Create with custom page limit
    pub fn with_page_limit(mut self, limit: usize) -> Self {
        self.page_limit = limit;
        self
    }

    /// Skip genesis hash validation (use after manual reset)
    pub fn with_skip_genesis_check(mut self, skip: bool) -> Self {
        self.skip_genesis_check = skip;
        self
    }

    async fn native_scan_route(
        &self,
        genesis: [u8; 32],
        height: u64,
    ) -> Result<NativeScanRoute, WalletError> {
        let config = self.client.node_config().await?;
        let chain_id = self.client.genesis_chain_id(genesis).await?;
        let pinned = self.store.pinned_launch_context()?;
        require_rpc_identity(&config, genesis, chain_id, pinned)?;
        let route = match config["networkProfile"].as_str() {
            Some("pre-mainnet" | "mainnet") => NativeScanRoute::source(
                &config,
                &self.client.private_spend_parameters().await?,
                genesis,
                height,
            )?,
            Some("development")
                if !config["networkManifest"]["development_candidate"].is_null() =>
            {
                // The configured RPC cannot opt a wallet into a Development candidate.
                #[cfg(feature = "private-spend-dev-artifacts")]
                if let Some(pin) = pinned {
                    let parameters = self.client.private_spend_parameters().await?;
                    let manifest = serde_json::to_vec(&config["networkManifest"])
                        .map_err(|e| WalletError::Serialization(e.to_string()))?;
                    let token = crate::private_spend_rpc::DevelopmentPrivateSpendAuthority::from_verified_node(
                        &manifest, pin.genesis_hash(), genesis, &config, &parameters, height,
                    )?;
                    self.store.require_launch_context(token.context())?;
                    return Ok(NativeScanRoute::Development(token));
                }
                return Err(WalletError::InvalidState(
                    "Development candidate requires wallet private-spend sync with its explicit network context",
                ));
            }
            Some("legacy" | "development") if pinned.is_none() => {
                NativeScanRoute::Historical { chain_id }
            }
            _ => {
                return Err(WalletError::InvalidState(
                    "unknown or inconsistent native RPC network profile",
                ))
            }
        };
        Ok(route)
    }

    /// Perform a single synchronization pass
    ///
    /// Fetches all new commitments, ciphertexts, and nullifiers from the node
    /// and updates the wallet store.
    /// Consensus and proof validity are entrusted to the local or trusted
    /// operator full node. RPC-data consistency checks are not independent
    /// chain validation.
    pub async fn sync_once(&self) -> Result<SyncOutcome, WalletError> {
        for attempt in 0..=1 {
            let mut outcome = SyncOutcome::default();

            // Validate genesis hash to detect chain resets
            let metadata = self.client.get_chain_metadata().await?;
            let route = self
                .native_scan_route(metadata.genesis_hash, metadata.block_number)
                .await?;
            if !self.skip_genesis_check {
                // Try to set genesis hash (will fail if mismatched)
                self.store.set_genesis_hash(metadata.genesis_hash)?;
            } else {
                // Force rescan mode: reset if genesis changed, but also ensure we record
                // the genesis hash even if this wallet has never synced before.
                match self.store.genesis_hash()? {
                    None => {
                        self.store.set_genesis_hash(metadata.genesis_hash)?;
                    }
                    Some(existing) if existing != metadata.genesis_hash => {
                        eprintln!(
                            "Chain genesis mismatch detected, resetting wallet sync state..."
                        );
                        self.store.reset_sync_state()?;
                        self.store.set_genesis_hash(metadata.genesis_hash)?;
                    }
                    _ => {}
                }
            }
            route.initialize(&self.store, metadata.genesis_hash)?;

            // Detect deep rewrites when genesis stays the same but historical blocks changed.
            // Without this check, a wallet can keep stale commitments and build invalid anchors.
            let stored_height = self.store.last_synced_height()?;
            if stored_height > 0 {
                if let Some(stored_hash) = self.store.last_synced_block_hash()? {
                    if let Some(observed_hash) = self.client.block_hash(stored_height).await? {
                        if observed_hash != stored_hash {
                            if attempt == 0 {
                                eprintln!(
                                    "Detected chain rewrite at height {} (wallet={}, node={}); resetting wallet sync state...",
                                    stored_height,
                                    hex::encode(stored_hash),
                                    hex::encode(observed_hash),
                                );
                                self.store.reset_legacy_sync_state_preserving_v8()?;
                                self.store.set_genesis_hash(metadata.genesis_hash)?;
                                continue;
                            }
                            return Err(WalletError::InvalidState("chain rewrite detected"));
                        }
                    }
                }
            }

            // Get current note status from node
            let note_status = self.client.note_status().await?;
            let mut commitment_cursor = self.store.next_commitment_index()?;
            validate_note_status_snapshot(
                &note_status,
                commitment_cursor,
                self.store.next_ciphertext_index()?,
                WALLET_SYNC_MAX_SNAPSHOT_GAP,
            )?;
            self.store.set_tree_depth(note_status.depth as u32)?;

            // Detect if our cursor is ahead of the chain. This can happen if:
            // - the node state was wiped/restarted (even with the same genesis hash), or
            // - we experienced a reorg that removed commitments we had already scanned.
            //
            // In either case, the safest behavior is to reset and rescan from scratch.
            if commitment_cursor > note_status.leaf_count {
                eprintln!(
                    "Wallet cursor ahead of chain ({} > {}); resetting wallet sync state...",
                    commitment_cursor, note_status.leaf_count
                );
                self.store.reset_legacy_sync_state_preserving_v8()?;
                self.store.set_genesis_hash(metadata.genesis_hash)?;
                commitment_cursor = 0;
            }

            // Sync commitments
            while commitment_cursor < note_status.leaf_count {
                let entries = self
                    .client
                    .commitments(commitment_cursor, self.page_limit)
                    .await?;
                if entries.is_empty() {
                    break;
                }
                let pairs: Vec<(u64, [u8; 48], crate::store::NoteSource)> = entries
                    .iter()
                    .map(|entry| (entry.index, entry.value, entry.source))
                    .collect();
                self.store.append_commitments_with_sources(&pairs)?;
                commitment_cursor = self.store.next_commitment_index()?;
                outcome.commitments += entries.len();
            }

            if commitment_cursor != note_status.leaf_count {
                if attempt == 0 {
                    eprintln!(
                        "Commitment sync incomplete (wallet_cursor={}, chain_leaf_count={}); resetting wallet sync state...",
                        commitment_cursor, note_status.leaf_count
                    );
                    self.store.reset_legacy_sync_state_preserving_v8()?;
                    self.store.set_genesis_hash(metadata.genesis_hash)?;
                    continue;
                }
                return Err(WalletError::InvalidState("commitment sync incomplete"));
            }

            let wallet_root = self.store.commitment_tree()?.root();
            let chain_root = parse_hash_48(&note_status.root)?;
            if wallet_root != chain_root {
                if attempt == 0 {
                    eprintln!(
                        "Wallet commitment root mismatch (wallet={}, chain={}); resetting wallet sync state...",
                        hex::encode(wallet_root),
                        hex::encode(chain_root),
                    );
                    self.store.reset_legacy_sync_state_preserving_v8()?;
                    self.store.set_genesis_hash(metadata.genesis_hash)?;
                    continue;
                }
                return Err(WalletError::InvalidState("wallet commitment root mismatch"));
            }

            if let Err(err) = self.store.validate_notes_against_commitments() {
                if self.store.repair_note_positions().is_ok()
                    && self.store.validate_notes_against_commitments().is_ok()
                {
                    eprintln!("Wallet notes repaired against commitments.");
                } else if attempt == 0 {
                    eprintln!(
                        "Wallet notes out of sync with commitments; resetting wallet sync state..."
                    );
                    self.store.reset_legacy_sync_state_preserving_v8()?;
                    self.store.set_genesis_hash(metadata.genesis_hash)?;
                    continue;
                } else {
                    return Err(err);
                }
            }

            if let Err(err) = self.store.validate_notes_internal_consistency() {
                if attempt == 0 {
                    eprintln!(
                        "Wallet note witness data is internally inconsistent; resetting wallet sync state..."
                    );
                    self.store.reset_legacy_sync_state_preserving_v8()?;
                    self.store.set_genesis_hash(metadata.genesis_hash)?;
                    continue;
                }
                return Err(err);
            }

            if self.store.commitment_sources_need_backfill()? && note_status.leaf_count > 0 {
                let mut source_cursor = 0u64;
                while source_cursor < note_status.leaf_count {
                    let entries = self
                        .client
                        .commitments(source_cursor, self.page_limit)
                        .await?;
                    if entries.is_empty() {
                        break;
                    }
                    let sources: Vec<(u64, crate::store::NoteSource)> = entries
                        .iter()
                        .map(|entry| (entry.index, entry.source))
                        .collect();
                    self.store.backfill_commitment_sources(&sources)?;
                    let next_cursor = entries
                        .last()
                        .map(|entry| entry.index.saturating_add(1))
                        .unwrap_or(source_cursor);
                    if next_cursor <= source_cursor {
                        break;
                    }
                    source_cursor = next_cursor;
                }
            }

            // Sync ciphertexts and attempt decryption
            let mut ciphertext_cursor = self.store.next_ciphertext_index()?;
            if ciphertext_cursor > note_status.next_index {
                eprintln!(
                    "Wallet ciphertext cursor ahead of chain ({} > {}); resetting wallet sync state...",
                    ciphertext_cursor, note_status.next_index
                );
                self.store.reset_legacy_sync_state_preserving_v8()?;
                self.store.set_genesis_hash(metadata.genesis_hash)?;
                ciphertext_cursor = 0;
            }
            while ciphertext_cursor < note_status.next_index {
                let mut entries = self
                    .client
                    .ciphertexts(ciphertext_cursor, self.page_limit)
                    .await?;
                cap_ciphertext_page_to_snapshot(&mut entries, note_status.next_index);
                if entries.is_empty() {
                    entries = self
                        .client
                        .archive_ciphertexts(ciphertext_cursor, self.page_limit)
                        .await?;
                    cap_ciphertext_page_to_snapshot(&mut entries, note_status.next_index);
                }

                if !ciphertext_page_is_contiguous(
                    ciphertext_cursor,
                    note_status.next_index,
                    &entries,
                )? {
                    entries = self
                        .client
                        .archive_ciphertexts(ciphertext_cursor, self.page_limit)
                        .await?;
                    cap_ciphertext_page_to_snapshot(&mut entries, note_status.next_index);
                }
                require_ciphertext_page_contiguous(
                    ciphertext_cursor,
                    note_status.next_index,
                    &entries,
                )?;

                let start_index = ciphertext_cursor;
                let mut expected = start_index;
                let mut recovered = Vec::with_capacity(entries.len());
                let ivk = self.store.incoming_key()?;
                let full_viewing_key = self.store.full_viewing_key()?;

                for entry in entries {
                    if entry.index != expected {
                        return Err(WalletError::InvalidState("ciphertext page gap"));
                    }
                    outcome.ciphertexts += 1;

                    // Debug: log ciphertext details vs expected
                    if std::env::var("WALLET_DEBUG_DECRYPT").is_ok() {
                        eprintln!(
                            "[DEBUG] Ciphertext #{}: version={} suite={} div_idx={}",
                            entry.index,
                            entry.ciphertext.version,
                            entry.ciphertext.crypto_suite,
                            entry.ciphertext.diversifier_index
                        );
                    }

                    recovered.push(
                        match decrypt_recovered_note(
                            full_viewing_key.as_ref(),
                            &ivk,
                            &entry.ciphertext,
                        ) {
                            Ok(note) => Some(note),
                            Err(WalletError::NoteMismatch(reason)) => {
                                // Note not for this wallet, skip
                                if std::env::var("WALLET_DEBUG_DECRYPT").is_ok() {
                                    eprintln!("  -> NoteMismatch: {}", reason);
                                }
                                None
                            }
                            Err(WalletError::DecryptionFailure) => {
                                if std::env::var("WALLET_DEBUG_DECRYPT").is_ok() {
                                    eprintln!("  -> DecryptionFailure (not for this wallet)");
                                }
                                None
                            }
                            Err(err) => return Err(err),
                        },
                    );

                    expected = expected
                        .checked_add(1)
                        .ok_or(WalletError::InvalidState("ciphertext index overflow"))?;
                }

                outcome.recovered += self.store.apply_ciphertext_batch(start_index, recovered)?;
                ciphertext_cursor = self.store.next_ciphertext_index()?;
            }

            // Sync nullifiers
            let nullifier_set = self.client.nullifiers().await?;
            outcome.spent += self.store.mark_nullifiers(&nullifier_set)?;

            // Update pending transactions
            let latest = self.client.latest_block().await?;
            self.store.refresh_pending(latest.height, &nullifier_set)?;
            let latest_hash = parse_hash_32(&latest.hash)?;
            self.sync_poseidon2_v8(
                &route,
                metadata.genesis_hash,
                latest.height,
                latest_hash,
                &mut outcome,
            )
            .await?;
            self.store.set_last_synced_block_hash(latest_hash)?;
            self.store.set_last_synced_height(latest.height)?;

            return Ok(outcome);
        }

        Err(WalletError::InvalidState("sync failed after reset"))
    }

    /// Mirror the trusted full node's V8 chain, including detach/attach recovery.
    /// Body/hash bindings and local replay consistency do not authenticate the
    /// RPC's chain choice or independently verify consensus and transaction proofs.
    async fn sync_poseidon2_v8(
        &self,
        route: &NativeScanRoute,
        genesis_hash: [u8; 32],
        target_height: u64,
        target_hash: [u8; 32],
        outcome: &mut SyncOutcome,
    ) -> Result<(), WalletError> {
        let initial_tip = self.store.poseidon2_v8_tip()?;
        let mut ancestor_height = initial_tip.height.min(target_height);
        loop {
            let wallet_hash = self
                .store
                .poseidon2_v8_canonical_hash(ancestor_height)?
                .ok_or(WalletError::InvalidState(
                    "V8 wallet journal height missing",
                ))?;
            if self.client.block_hash(ancestor_height).await? == Some(wallet_hash) {
                break;
            }
            if ancestor_height == 0 {
                return Err(WalletError::InvalidState(
                    "V8 wallet mirror has no canonical common ancestor",
                ));
            }
            ancestor_height -= 1;
        }
        if ancestor_height < initial_tip.height {
            let ancestor_hash = self
                .store
                .poseidon2_v8_canonical_hash(ancestor_height)?
                .ok_or(WalletError::InvalidState(
                    "V8 rollback ancestor disappeared",
                ))?;
            self.store
                .rollback_poseidon2_v8_to(ancestor_height, ancestor_hash)?;
            outcome.poseidon2_v8_detached_blocks =
                outcome.poseidon2_v8_detached_blocks.saturating_add(
                    usize::try_from(initial_tip.height - ancestor_height).unwrap_or(usize::MAX),
                );
        }

        let mut height = ancestor_height
            .checked_add(1)
            .ok_or(WalletError::InvalidState("V8 sync height overflow"))?;
        while height <= target_height {
            // Each non-empty page has a checked parent chain. Apply it one
            // block at a time so an interruption leaves a resumable prefix.
            let blocks = self
                .client
                .canonical_block_range(height, target_height)
                .await?;
            if blocks.is_empty() {
                return Err(WalletError::InvalidState("empty V8 canonical range"));
            }
            for block in blocks {
                if block.height != height || height > target_height {
                    return Err(WalletError::InvalidState("unexpected V8 range height"));
                }
                let delta = route.apply(&self.store, genesis_hash, &block)?;
                outcome.poseidon2_v8_blocks = outcome.poseidon2_v8_blocks.saturating_add(1);
                outcome.poseidon2_v8_commitments = outcome
                    .poseidon2_v8_commitments
                    .saturating_add(delta.commitments);
                outcome.poseidon2_v8_ciphertexts = outcome
                    .poseidon2_v8_ciphertexts
                    .saturating_add(delta.ciphertexts);
                outcome.poseidon2_v8_recovered = outcome
                    .poseidon2_v8_recovered
                    .saturating_add(delta.recovered);
                outcome.poseidon2_v8_spent = outcome.poseidon2_v8_spent.saturating_add(delta.spent);
                height = height
                    .checked_add(1)
                    .ok_or(WalletError::InvalidState("V8 sync height overflow"))?;
            }
        }
        let tip = self.store.poseidon2_v8_tip()?;
        if tip.height != target_height
            || tip.block_hash != target_hash
            || self.client.block_hash(target_height).await? != Some(target_hash)
        {
            return Err(WalletError::InvalidState(
                "V8 wallet sync target changed before commit",
            ));
        }
        Ok(())
    }

    /// Run continuous synchronization with block subscriptions
    ///
    /// Subscribes to new block headers and syncs after each new block.
    /// This runs indefinitely until the subscription fails or is cancelled.
    /// Notifications and chain validity retain the trusted-full-node boundary
    /// of [`Self::sync_once`].
    ///
    /// # Arguments
    ///
    /// * `on_sync` - Callback invoked after each sync with the outcome
    pub async fn run_continuous<F>(&self, mut on_sync: F) -> Result<(), WalletError>
    where
        F: FnMut(SyncOutcome),
    {
        // Initial sync
        let outcome = self.sync_once().await?;
        on_sync(outcome);

        // Subscribe to new blocks
        let mut subscription = self.client.subscribe_new_heads().await?;

        // Sync on each new block
        while let Some(result) = subscription.next().await {
            match result {
                Ok(_header) => {
                    match self.sync_once().await {
                        Ok(outcome) => on_sync(outcome),
                        Err(e) => {
                            // Log error but continue
                            eprintln!("Sync error: {}", e);
                        }
                    }
                }
                Err(e) => {
                    return Err(WalletError::Rpc(format!("Subscription error: {}", e)));
                }
            }
        }

        Ok(())
    }

    /// Run continuous sync triggered by node-reported finalized heads.
    ///
    /// Each notification triggers [`Self::sync_once`], which reads the node's
    /// latest state. The notification is not an independent finality proof;
    /// consensus and proof validation remain entrusted to the full node.
    pub async fn run_continuous_finalized<F>(&self, mut on_sync: F) -> Result<(), WalletError>
    where
        F: FnMut(SyncOutcome),
    {
        // Initial sync
        let outcome = self.sync_once().await?;
        on_sync(outcome);

        // Subscribe to finalized blocks
        let mut subscription = self.client.subscribe_finalized_heads().await?;

        while let Some(result) = subscription.next().await {
            match result {
                Ok(_header) => match self.sync_once().await {
                    Ok(outcome) => on_sync(outcome),
                    Err(e) => {
                        eprintln!("Sync error: {}", e);
                    }
                },
                Err(e) => {
                    return Err(WalletError::Rpc(format!("Subscription error: {}", e)));
                }
            }
        }

        Ok(())
    }
}

fn parse_hash_32(input: &str) -> Result<[u8; 32], WalletError> {
    let trimmed = input.strip_prefix("0x").unwrap_or(input);
    if trimmed.len() != 64 {
        return Err(WalletError::Serialization(format!(
            "invalid hash hex length: expected 64 chars, got {}",
            trimmed.len()
        )));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| WalletError::Serialization(format!("Invalid hash hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(WalletError::Serialization(format!(
            "invalid hash length: expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hash_48(input: &str) -> Result<[u8; 48], WalletError> {
    let trimmed = input.strip_prefix("0x").unwrap_or(input);
    if trimmed.len() != 96 {
        return Err(WalletError::Serialization(format!(
            "invalid 48-byte hex length: expected 96 chars, got {}",
            trimmed.len()
        )));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| WalletError::Serialization(format!("Invalid 48-byte hex: {e}")))?;
    if bytes.len() != 48 {
        return Err(WalletError::Serialization(format!(
            "invalid 48-byte hash length: expected 48 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub(crate) fn validate_note_status_snapshot(
    note_status: &crate::node_rpc::NoteStatus,
    commitment_cursor: u64,
    ciphertext_cursor: u64,
    max_snapshot_gap: u64,
) -> Result<(), WalletError> {
    if note_status.depth != WALLET_SYNC_EXPECTED_TREE_DEPTH {
        return Err(WalletError::InvalidState(
            "wallet note status depth mismatch",
        ));
    }
    let tree_capacity = 1u128
        .checked_shl(
            u32::try_from(note_status.depth)
                .map_err(|_| WalletError::InvalidState("wallet note status depth too large"))?,
        )
        .ok_or(WalletError::InvalidState(
            "wallet note status capacity overflow",
        ))?;
    if u128::from(note_status.leaf_count) > tree_capacity {
        return Err(WalletError::InvalidState(
            "wallet note status leaf count exceeds tree capacity",
        ));
    }
    if u128::from(note_status.next_index) > tree_capacity {
        return Err(WalletError::InvalidState(
            "wallet note status ciphertext index exceeds tree capacity",
        ));
    }
    if note_status.leaf_count.saturating_sub(commitment_cursor) > max_snapshot_gap {
        return Err(WalletError::InvalidState(
            "wallet note status commitment snapshot too large",
        ));
    }
    if note_status.next_index.saturating_sub(ciphertext_cursor) > max_snapshot_gap {
        return Err(WalletError::InvalidState(
            "wallet note status ciphertext snapshot too large",
        ));
    }
    Ok(())
}

fn ciphertext_page_is_contiguous(
    start: u64,
    next_index: u64,
    entries: &[CiphertextEntry],
) -> Result<bool, WalletError> {
    match require_ciphertext_page_contiguous(start, next_index, entries) {
        Ok(()) => Ok(true),
        Err(WalletError::InvalidState("ciphertext page missing"))
        | Err(WalletError::InvalidState("ciphertext page gap")) => Ok(false),
        Err(err) => Err(err),
    }
}

fn cap_ciphertext_page_to_snapshot(entries: &mut Vec<CiphertextEntry>, next_index: u64) {
    let Some(end) = entries.iter().position(|entry| entry.index >= next_index) else {
        return;
    };
    entries.truncate(end);
}

fn require_ciphertext_page_contiguous(
    start: u64,
    next_index: u64,
    entries: &[CiphertextEntry],
) -> Result<(), WalletError> {
    if start >= next_index {
        return Ok(());
    }
    if entries.is_empty() {
        return Err(WalletError::InvalidState("ciphertext page missing"));
    }

    let mut expected = start;
    for entry in entries {
        if entry.index != expected {
            return Err(WalletError::InvalidState("ciphertext page gap"));
        }
        expected = expected
            .checked_add(1)
            .ok_or(WalletError::InvalidState("ciphertext index overflow"))?;
        if expected > next_index {
            return Err(WalletError::InvalidState(
                "ciphertext page beyond chain tip",
            ));
        }
    }

    Ok(())
}

fn decrypt_recovered_note(
    full_viewing_key: Option<&FullViewingKey>,
    incoming_key: &IncomingViewingKey,
    ciphertext: &NoteCiphertext,
) -> Result<RecoveredNote, WalletError> {
    full_viewing_key
        .map(|fvk| fvk.decrypt_note(ciphertext))
        .unwrap_or_else(|| incoming_key.decrypt_note(ciphertext))
}

/// Sync engine with shared state for concurrent access
///
/// Wraps AsyncWalletSyncEngine with RwLock protection for use
/// in multi-threaded contexts (e.g., with a web server).
pub struct SharedSyncEngine {
    inner: RwLock<AsyncWalletSyncEngine>,
}

impl SharedSyncEngine {
    /// Create a new shared sync engine
    pub fn new(client: Arc<NodeRpcClient>, store: Arc<WalletStore>) -> Self {
        Self {
            inner: RwLock::new(AsyncWalletSyncEngine::new(client, store)),
        }
    }

    /// Perform a single synchronization pass against a local or trusted operator
    /// full node, with the trust boundary of [`AsyncWalletSyncEngine::sync_once`].
    pub async fn sync_once(&self) -> Result<SyncOutcome, WalletError> {
        let engine = self.inner.write().await;
        engine.sync_once().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::viewing::{FullViewingKey, IncomingViewingKey};
    use crate::{
        keys::RootSecret,
        notes::{MemoPlaintext, NoteCiphertext, NotePlaintext},
    };
    use rand::{rngs::StdRng, SeedableRng};
    use serde::Deserialize;

    fn release_rpc_fixture() -> (serde_json::Value, serde_json::Value, [u8; 32], [u8; 32]) {
        use serde_json::json;
        let manifest: serde_json::Value =
            serde_json::from_str(include_str!("../../config/mainnet/0.12/smzl.json")).unwrap();
        let release: serde_json::Value =
            serde_json::from_str(include_str!("../../config/mainnet/0.12/smzl.pins.json")).unwrap();
        let chain = parse_hash_32(release["chain_id"].as_str().unwrap()).unwrap();
        let genesis = parse_hash_32(release["genesis_hash"].as_str().unwrap()).unwrap();
        let config = json!({
            "chainId": format!("0x{}", hex::encode(chain)),
            "networkProfile": release["network"], "networkManifest": manifest,
            "networkManifestDigest": format!("0x{}", release["manifest_digest"].as_str().unwrap())
        });
        let parameters = json!({
            "relation_digest": hex::encode(transaction_circuit::private_spend::relation_digest()),
            "action_id": protocol_versioning::launch_candidate::PRIVATE_SPEND_ACTION_ID,
            "public_words": transaction_circuit::private_spend::PUBLIC_WORDS,
            "ciphertext_bytes": transaction_circuit::private_spend::CIPHERTEXT_BYTES,
        });
        (config, parameters, genesis, chain)
    }

    /// Synthetic local history and issuance, with the compiled release context
    /// and real proofs for both the incoming payment and the recovered spend.
    #[test]
    #[ignore = "builds and verifies two full PrivateSpend proofs"]
    fn solo_recovery_source_proof_spends_child() {
        use crate::poseidon2_v8_coinbase::build_poseidon2_v8_coinbase_args;
        use crate::poseidon2_v8_sync::{
            encode_private_spend_candidate_action, tests::one_note_reward_action,
        };
        use crate::private_spend_build::{
            prepare, OutputRequest, SpendInput, SpendOperation, SpendReference,
        };

        const INCLUSION: u64 = 676;
        const SCHEDULE: u64 = 4096;
        const FEE: u64 = 1_000;
        const PAYMENT: u64 = 50_000_000;
        const REWARD: u64 = 100_000_000;
        let (config, parameters, genesis, chain) = release_rpc_fixture();
        let route = NativeScanRoute::source(&config, &parameters, genesis, INCLUSION).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let source_path = dir.path().join("synthetic.wallet");
        let recovered_path = dir.path().join("recovered.wallet");
        let wallet = WalletStore::create_from_root(
            &source_path,
            "synthetic",
            RootSecret::from_bytes([0x91; 32]),
        )
        .unwrap();
        route.initialize(&wallet, genesis).unwrap();
        let context = wallet.pinned_launch_context().unwrap().unwrap();
        let primary = wallet.private_spend_address(0).unwrap();
        let schedule = wallet.solo_payout_schedule(chain, SCHEDULE, 1).unwrap();
        let destination = schedule.address_at(SCHEDULE).unwrap();
        let other = RootSecret::from_bytes([0x92; 32])
            .derive()
            .poseidon2_v8_address(0)
            .unwrap()
            .shielded_address();
        let append = |store: &WalletStore, action_bytes| {
            let parent = store.poseidon2_v8_tip().unwrap();
            let height = parent.height + 1;
            let mut hash = [0x93; 32];
            hash[..8].copy_from_slice(&height.to_le_bytes());
            let block = Poseidon2V8CanonicalBlock {
                height,
                hash,
                parent_hash: parent.block_hash,
                action_bytes,
            };
            route.apply(store, genesis, &block).unwrap();
            block
        };
        let reward =
            build_poseidon2_v8_coinbase_args(&primary, REWARD, &mut StdRng::seed_from_u64(94))
                .unwrap()
                .miner_note;
        append(&wallet, vec![one_note_reward_action(reward)]);
        for _ in 2..INCLUSION {
            append(&wallet, vec![]);
        }
        let transfer = |store: &WalletStore, input, nullifier, recipient, value, change| {
            let tip = store.poseidon2_v8_tip().unwrap();
            let prepared = prepare(
                SpendReference {
                    chain_id: chain,
                    parent_hash: tip.block_hash,
                    parent_height: tip.height,
                    merkle_root: tip.anchor,
                },
                FEE,
                [input, SpendInput::dummy().unwrap()],
                [
                    OutputRequest { recipient, value },
                    OutputRequest {
                        recipient: other.clone(),
                        value: change,
                    },
                ],
                SpendOperation::Ordinary,
            )
            .unwrap();
            assert_eq!(prepared.public_statement().nullifiers[0], nullifier);
            let carrier = prepared.prove_authorized(context).unwrap();
            let action = encode_private_spend_candidate_action(context, &carrier).unwrap();
            append(store, vec![action])
        };
        let funding = wallet.poseidon2_v8_owned_notes().unwrap().pop().unwrap();
        let keys = wallet.derived_keys().unwrap().unwrap();
        let payment = transfer(
            &wallet,
            SpendInput::from_owned_note(&funding, &keys, chain).unwrap(),
            funding.nullifier,
            destination.clone(),
            PAYMENT,
            REWARD - PAYMENT - FEE,
        );
        assert_eq!(payment.height, INCLUSION);
        let available =
            |s: &WalletStore| s.private_spend_balance().unwrap().ordinary_available.atoms;
        assert_eq!(available(&wallet), 0);
        drop(wallet);

        let source = WalletStore::open_read_only(&source_path, "synthetic").unwrap();
        let mut recovery = source
            .begin_solo_recovery(context, SCHEDULE, destination, INCLUSION)
            .unwrap();
        recovery.scan(&payment).unwrap();
        let preview = recovery.preview().unwrap();
        assert_eq!(preview["matches"].as_array().unwrap().len(), 1);
        assert_eq!(preview["matches"][0]["created_height"], INCLUSION);
        assert_eq!(preview["matches"][0]["atoms"], PAYMENT.to_string());
        recovery.save_to(&recovered_path, "recovered").unwrap();
        assert_eq!(available(&source), 0);

        let recovered = WalletStore::open(&recovered_path, "recovered").unwrap();
        assert_eq!(available(&recovered), u128::from(PAYMENT));
        let child = recovered.private_spend_notes().unwrap().pop().unwrap();
        assert_eq!(child.solo_height, Some(SCHEDULE));
        let witness = recovered
            .poseidon2_v8_canonical_note_witness_at(child.commitment, child.position)
            .unwrap()
            .unwrap();
        let keys = recovered.derived_keys().unwrap().unwrap();
        transfer(
            &recovered,
            SpendInput::stored(&child, &keys, witness.path).unwrap(),
            child.nullifier,
            primary,
            PAYMENT - FEE,
            0,
        );
        drop(recovered);
        let reopened = WalletStore::open_read_only(&recovered_path, "recovered").unwrap();
        assert_eq!(available(&reopened), u128::from(PAYMENT - FEE));
        assert!(reopened
            .private_spend_notes()
            .unwrap()
            .iter()
            .any(|n| n.nullifier == child.nullifier && n.spent));
    }

    #[test]
    fn restored_rpc_wallet_pins_exact_reward_chain_before_advancing() {
        let (config, parameters, genesis, chain) = release_rpc_fixture();
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join("before.wallet");
        let destination = dir.path().join("restored.wallet");
        drop(
            WalletStore::create_from_root(&backup, "backup", RootSecret::from_bytes([3; 32]))
                .unwrap(),
        );
        let store = WalletStore::recover_keys_to_fresh_wallet(
            &backup,
            "backup",
            &destination,
            "new passphrase",
        )
        .unwrap();
        assert!(store.pinned_launch_context().unwrap().is_none());
        assert!(require_rpc_identity(&config, genesis, [2; 32], None).is_err());
        assert!(NativeScanRoute::source(&config, &parameters, [1; 32], 0).is_err());
        require_rpc_identity(&config, genesis, chain, None).unwrap();
        NativeScanRoute::source(&config, &parameters, genesis, 0)
            .unwrap()
            .initialize(&store, genesis)
            .unwrap();
        drop(store);
        let reopened = WalletStore::open(&destination, "new passphrase").unwrap();
        let pin = reopened.pinned_launch_context().unwrap().unwrap();
        assert_eq!(pin.chain_id(), chain);
        assert_eq!(pin.genesis_hash(), genesis);
        assert!(require_rpc_identity(&config, [1; 32], chain, Some(pin)).is_err());
        assert_eq!(reopened.poseidon2_v8_tip().unwrap().height, 0);
    }

    #[test]
    fn fresh_birthday_checks_history_and_scans_a_replacement_after_rollback() {
        use crate::poseidon2_v8_coinbase::build_poseidon2_v8_coinbase_args;
        use crate::poseidon2_v8_sync::tests::one_note_reward_action;
        let (config, parameters, genesis, chain) = release_rpc_fixture();
        let route = NativeScanRoute::source(&config, &parameters, genesis, 1).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = WalletStore::create_full_at_tip(
            dir.path().join("fresh"),
            "test",
            genesis,
            1,
            [0x68; 32],
        )
        .unwrap();
        route.initialize(&store, genesis).unwrap();
        let mut block = Poseidon2V8CanonicalBlock {
            height: 1,
            hash: [0x68; 32],
            parent_hash: genesis,
            action_bytes: vec![vec![0xff]],
        };
        assert!(route.apply(&store, genesis, &block).is_err());
        assert_eq!(store.poseidon2_v8_tip().unwrap().height, 0);
        // This different branch can pay the new keys at the original height.
        let address = store
            .derived_keys()
            .unwrap()
            .unwrap()
            .solo_payout_keys(chain, 1)
            .poseidon2_v8_address(0)
            .unwrap();
        let note = build_poseidon2_v8_coinbase_args(
            &address.shielded_address(),
            37,
            &mut StdRng::seed_from_u64(2),
        )
        .unwrap()
        .miner_note;
        block.action_bytes = vec![one_note_reward_action(note)];
        block.hash = [0x69; 32];
        route.apply(&store, genesis, &block).unwrap();
        assert_eq!(
            store
                .private_spend_balance()
                .unwrap()
                .immature_coinbase
                .atoms,
            37
        );
        // A genuinely fresh handle applies the same public history, including
        // the reward maturity queue, without recognizing foreign ownership.
        let other = WalletStore::create_full_at_tip(
            dir.path().join("other"),
            "test",
            genesis,
            1,
            block.hash,
        )
        .unwrap();
        route.initialize(&other, genesis).unwrap();
        route.apply(&other, genesis, &block).unwrap();
        assert_eq!(
            other.poseidon2_v8_tip().unwrap(),
            store.poseidon2_v8_tip().unwrap()
        );
        assert_eq!(
            other
                .private_spend_balance()
                .unwrap()
                .immature_coinbase
                .atoms,
            0
        );
        store.rollback_poseidon2_v8_to(0, genesis).unwrap();
        block.hash = [0x70; 32];
        route.apply(&store, genesis, &block).unwrap();
        assert_eq!(
            store
                .private_spend_balance()
                .unwrap()
                .immature_coinbase
                .atoms,
            37
        );
    }

    #[test]
    fn birthday_skipped_prefix_never_survives_interruption_or_replacement() {
        use crate::poseidon2_v8_coinbase::build_poseidon2_v8_coinbase_args;
        use crate::poseidon2_v8_sync::tests::one_note_reward_action;
        let (config, parameters, genesis, chain) = release_rpc_fixture();
        let route = NativeScanRoute::source(&config, &parameters, genesis, 2).unwrap();
        let NativeScanRoute::Source(source) = &route else {
            unreachable!()
        };
        let dir = tempfile::tempdir().unwrap();
        for case in ["cancel", "shorter", "replacement", "matched"] {
            let path = dir.path().join(case);
            let store =
                WalletStore::create_full_at_tip(&path, "test", genesis, 2, [0x77; 32]).unwrap();
            let stage = store.start_fresh_birth_scan(source).unwrap();
            // The existing wallet CLI can open this snapshot while the
            // first writer holds its lock and display an address.
            let snapshot = WalletStore::open_read_only(&path, "test").unwrap();
            let keys = if case == "matched" {
                RootSecret::from_bytes([0x54; 32]).derive()
            } else {
                snapshot.derived_keys().unwrap().unwrap()
            };
            let address = keys
                .solo_payout_keys(chain, 1)
                .poseidon2_v8_address(0)
                .unwrap();
            let reward = build_poseidon2_v8_coinbase_args(
                &address.shielded_address(),
                37,
                &mut StdRng::seed_from_u64(2),
            )
            .unwrap()
            .miner_note;
            let first = Poseidon2V8CanonicalBlock {
                height: 1,
                hash: [0x68; 32],
                parent_hash: genesis,
                action_bytes: vec![one_note_reward_action(reward)],
            };
            let second = Poseidon2V8CanonicalBlock {
                height: 2,
                hash: if case == "matched" {
                    [0x77; 32]
                } else {
                    [0x78; 32]
                },
                parent_hash: first.hash,
                action_bytes: vec![],
            };
            let h0 = std::fs::read(&path).unwrap();
            stage.apply(&first, source).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), h0);
            let resumed = if case == "cancel" {
                drop(stage);
                WalletStore::open(&path, "test").unwrap()
            } else {
                if case != "shorter" {
                    stage.apply(&second, source).unwrap();
                }
                stage.finish().unwrap()
            };
            if case == "matched" {
                drop(resumed);
                let reopened = WalletStore::open(&path, "test").unwrap();
                assert_eq!(reopened.poseidon2_v8_tip().unwrap().block_hash, second.hash);
                assert!(reopened.start_fresh_birth_scan(source).is_err());
                continue;
            }
            assert_eq!(resumed.poseidon2_v8_tip().unwrap().height, 0);
            route.apply(&resumed, genesis, &first).unwrap();
            drop(resumed);
            let reopened = WalletStore::open(&path, "test").unwrap();
            assert_eq!(
                reopened
                    .private_spend_balance()
                    .unwrap()
                    .immature_coinbase
                    .atoms,
                37
            );
        }
    }

    #[test]
    fn upgraded_rpc_wallet_replays_historical_rewards_once() {
        use crate::poseidon2_v8_coinbase::build_poseidon2_v8_coinbase_args;
        use crate::poseidon2_v8_sync::tests::one_note_reward_action;
        let (config, parameters, genesis, chain) = release_rpc_fixture();
        let route = NativeScanRoute::source(&config, &parameters, genesis, 1).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("existing.wallet");
        let root = RootSecret::from_bytes([0x54; 32]);
        let address = root
            .derive()
            .solo_payout_keys(chain, 1)
            .poseidon2_v8_address(0)
            .unwrap();
        let note = build_poseidon2_v8_coinbase_args(
            &address.shielded_address(),
            37,
            &mut StdRng::seed_from_u64(2),
        )
        .unwrap()
        .miner_note;
        let block = Poseidon2V8CanonicalBlock {
            height: 1,
            hash: [0x68; 32],
            parent_hash: genesis,
            action_bytes: vec![one_note_reward_action(note)],
        };
        let store = WalletStore::create_from_root(&path, "test", root).unwrap();
        store.ensure_poseidon2_v8_genesis(genesis).unwrap();
        store.apply_poseidon2_v8_canonical_block(&block).unwrap();
        store.set_last_synced_height(1).unwrap();
        store.set_last_synced_block_hash(block.hash).unwrap();
        assert!(store.pinned_launch_context().unwrap().is_none());
        assert_eq!(store.poseidon2_v8_tip().unwrap().height, 1);
        assert_eq!(
            store
                .private_spend_balance()
                .unwrap()
                .immature_coinbase
                .notes,
            0
        );
        drop(store);

        let reopened = WalletStore::open(&path, "test").unwrap();
        route.initialize(&reopened, genesis).unwrap();
        assert_eq!(reopened.poseidon2_v8_tip().unwrap().height, 0);
        assert_eq!(reopened.last_synced_height().unwrap(), 1);
        assert_eq!(reopened.last_synced_block_hash().unwrap(), Some(block.hash));
        drop(reopened);
        let reopened = WalletStore::open(&path, "test").unwrap();
        route.apply(&reopened, genesis, &block).unwrap();
        route.initialize(&reopened, genesis).unwrap();
        let tip = reopened.poseidon2_v8_tip().unwrap();
        assert_eq!((tip.height, tip.stablecoin_root), (1, Some([0; 7])));
        let balance = reopened.private_spend_balance().unwrap();
        assert_eq!(
            (
                balance.immature_coinbase.notes,
                balance.immature_coinbase.atoms
            ),
            (1, 37)
        );
    }

    #[test]
    fn upgraded_rpc_wallet_rejects_conflicting_or_previously_pinned_history() {
        let (config, parameters, genesis, _) = release_rpc_fixture();
        let route = NativeScanRoute::source(&config, &parameters, genesis, 0).unwrap();
        let NativeScanRoute::Source(token) = &route else {
            unreachable!()
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conflict.wallet");
        let store =
            WalletStore::create_from_root(&path, "test", RootSecret::from_bytes([3; 32])).unwrap();
        store
            .ensure_poseidon2_v8_genesis_for_test(genesis, [7; 7])
            .unwrap();
        assert!(route.initialize(&store, genesis).is_err());
        assert!(store.pinned_launch_context().unwrap().is_none());
        assert_eq!(
            store.poseidon2_v8_tip().unwrap().stablecoin_root,
            Some([7; 7])
        );

        let path = dir.path().join("previously-pinned.wallet");
        let store =
            WalletStore::create_from_root(&path, "test", RootSecret::from_bytes([4; 32])).unwrap();
        store.ensure_poseidon2_v8_genesis(genesis).unwrap();
        store
            .initialize_pinned_launch_context(token.context())
            .unwrap();
        assert!(route.initialize(&store, genesis).is_err());
        assert_eq!(store.poseidon2_v8_tip().unwrap().stablecoin_root, None);
        assert_eq!(
            store.pinned_launch_context().unwrap(),
            Some(token.context())
        );
    }

    fn sample_ciphertext_entry(index: u64) -> CiphertextEntry {
        let root = RootSecret::from_bytes([index as u8; 32]);
        let keys = root.derive();
        let address = keys.address(0).unwrap().shielded_address();
        let mut rng = StdRng::seed_from_u64(index + 100);
        let note = NotePlaintext::random(1 + index, 0, MemoPlaintext::default(), &mut rng);
        let ciphertext = NoteCiphertext::encrypt(&address, &note, &mut rng).unwrap();
        CiphertextEntry { index, ciphertext }
    }

    #[test]
    fn test_sync_outcome_default() {
        let outcome = SyncOutcome::default();
        assert_eq!(outcome.commitments, 0);
        assert_eq!(outcome.ciphertexts, 0);
        assert_eq!(outcome.recovered, 0);
        assert_eq!(outcome.spent, 0);
    }

    #[test]
    fn sync_prefers_full_viewing_key_for_commitment_consistency() {
        let mut rng = StdRng::seed_from_u64(42);
        let root = RootSecret::from_rng(&mut rng);
        let keys = root.derive();
        let material = keys.address(0).expect("derive address");
        let address = material.shielded_address();

        let note = NotePlaintext::random(123, 0, MemoPlaintext::default(), &mut rng);
        let ciphertext = NoteCiphertext::encrypt(&address, &note, &mut rng).expect("encrypt note");

        let ivk = IncomingViewingKey::from_keys(&keys);
        let fvk = FullViewingKey::from_keys(&keys);

        let recovered_full =
            decrypt_recovered_note(Some(&fvk), &ivk, &ciphertext).expect("full key decrypt");
        assert_eq!(recovered_full.note_data.pk_auth, address.pk_auth);

        let recovered_incoming =
            decrypt_recovered_note(None, &ivk, &ciphertext).expect("incoming key decrypt");
        assert_eq!(recovered_incoming.note_data.pk_auth, [0u8; 32]);
    }

    #[test]
    fn ciphertext_page_validation_accepts_contiguous_pages() {
        let entries = vec![sample_ciphertext_entry(0), sample_ciphertext_entry(1)];
        require_ciphertext_page_contiguous(0, 4, &entries).expect("contiguous prefix");
        assert!(ciphertext_page_is_contiguous(0, 4, &entries).expect("classification succeeds"));

        let final_page = vec![sample_ciphertext_entry(3)];
        require_ciphertext_page_contiguous(3, 4, &final_page).expect("contiguous final page");
        require_ciphertext_page_contiguous(4, 4, &[]).expect("empty page past tip");
    }

    #[test]
    fn ciphertext_page_validation_rejects_missing_substituted_and_overrun_pages() {
        let missing = require_ciphertext_page_contiguous(0, 2, &[]).unwrap_err();
        assert!(matches!(
            missing,
            WalletError::InvalidState("ciphertext page missing")
        ));
        assert!(!ciphertext_page_is_contiguous(0, 2, &[]).unwrap());

        let substituted = vec![sample_ciphertext_entry(1)];
        let err = require_ciphertext_page_contiguous(0, 2, &substituted).unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidState("ciphertext page gap")
        ));
        assert!(!ciphertext_page_is_contiguous(0, 2, &substituted).unwrap());

        let gapped = vec![sample_ciphertext_entry(0), sample_ciphertext_entry(2)];
        let err = require_ciphertext_page_contiguous(0, 3, &gapped).unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidState("ciphertext page gap")
        ));

        let overrun = vec![
            sample_ciphertext_entry(0),
            sample_ciphertext_entry(1),
            sample_ciphertext_entry(2),
        ];
        let err = require_ciphertext_page_contiguous(0, 2, &overrun).unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidState("ciphertext page beyond chain tip")
        ));
    }

    #[test]
    fn ciphertext_page_cap_ignores_rows_beyond_sync_snapshot() {
        let mut entries = vec![
            sample_ciphertext_entry(0),
            sample_ciphertext_entry(1),
            sample_ciphertext_entry(2),
        ];

        cap_ciphertext_page_to_snapshot(&mut entries, 2);

        assert_eq!(entries.len(), 2);
        require_ciphertext_page_contiguous(0, 2, &entries).expect("snapshot prefix is complete");
        assert!(ciphertext_page_is_contiguous(0, 2, &entries).expect("classification succeeds"));
    }

    fn sample_note_status(
        leaf_count: u64,
        depth: u64,
        next_index: u64,
    ) -> crate::node_rpc::NoteStatus {
        crate::node_rpc::NoteStatus {
            leaf_count,
            depth,
            root: format!("0x{}", hex::encode([0u8; 48])),
            next_index,
        }
    }

    #[derive(Debug, Deserialize)]
    struct LeanCiphertextArchiveBoundaryVectorFile {
        schema_version: u32,
        wallet_sync_snapshot_admission_cases: Vec<LeanWalletSyncSnapshotAdmissionCase>,
    }

    #[derive(Debug, Deserialize)]
    struct LeanWalletSyncSnapshotAdmissionCase {
        name: String,
        expected_depth: u64,
        depth: u64,
        leaf_count: u64,
        next_index: u64,
        commitment_cursor: u64,
        ciphertext_cursor: u64,
        max_snapshot_gap: u64,
        expected_valid: bool,
        expected_error: Option<String>,
    }

    fn note_status_snapshot_error_label(err: WalletError) -> &'static str {
        match err {
            WalletError::InvalidState("wallet note status depth mismatch") => "depth_mismatch",
            WalletError::InvalidState("wallet note status leaf count exceeds tree capacity") => {
                "leaf_count_exceeds_tree_capacity"
            }
            WalletError::InvalidState(
                "wallet note status ciphertext index exceeds tree capacity",
            ) => "ciphertext_index_exceeds_tree_capacity",
            WalletError::InvalidState("wallet note status commitment snapshot too large") => {
                "commitment_snapshot_too_large"
            }
            WalletError::InvalidState("wallet note status ciphertext snapshot too large") => {
                "ciphertext_snapshot_too_large"
            }
            other => panic!("unexpected wallet sync snapshot error {other:?}"),
        }
    }

    #[test]
    fn lean_generated_wallet_sync_snapshot_vectors_match_production_helper() {
        let Ok(path) = std::env::var("HEGEMON_LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS") else {
            eprintln!(
                "HEGEMON_LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS not set; skipping wallet sync snapshot vector check"
            );
            return;
        };
        let raw = std::fs::read_to_string(&path)
            .expect("read generated Lean ciphertext archive boundary vectors");
        let vectors: LeanCiphertextArchiveBoundaryVectorFile =
            serde_json::from_str(&raw).expect("parse generated Lean wallet sync snapshot vectors");
        assert_eq!(vectors.schema_version, 1);
        assert!(
            !vectors.wallet_sync_snapshot_admission_cases.is_empty(),
            "Lean wallet sync snapshot admission cases must not be empty"
        );

        for case in &vectors.wallet_sync_snapshot_admission_cases {
            assert_eq!(
                case.expected_depth, WALLET_SYNC_EXPECTED_TREE_DEPTH,
                "{} Lean expected depth drifted from production helper",
                case.name
            );
            let actual = validate_note_status_snapshot(
                &sample_note_status(case.leaf_count, case.depth, case.next_index),
                case.commitment_cursor,
                case.ciphertext_cursor,
                case.max_snapshot_gap,
            );
            let actual_error = actual.err().map(note_status_snapshot_error_label);
            assert_eq!(
                actual_error.is_none(),
                case.expected_valid,
                "{} wallet sync snapshot validity drifted from production helper",
                case.name
            );
            assert_eq!(
                actual_error,
                case.expected_error.as_deref(),
                "{} wallet sync snapshot rejection drifted from production helper",
                case.name
            );
        }
    }

    #[test]
    fn note_status_snapshot_admission_rejects_unbounded_remote_counts() {
        validate_note_status_snapshot(
            &sample_note_status(10, WALLET_SYNC_EXPECTED_TREE_DEPTH, 10),
            0,
            0,
            WALLET_SYNC_MAX_SNAPSHOT_GAP,
        )
        .expect("bounded status accepted");

        let err = validate_note_status_snapshot(
            &sample_note_status(10, WALLET_SYNC_EXPECTED_TREE_DEPTH + 1, 10),
            0,
            0,
            WALLET_SYNC_MAX_SNAPSHOT_GAP,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidState("wallet note status depth mismatch")
        ));

        let over_capacity = 1u64 << WALLET_SYNC_EXPECTED_TREE_DEPTH;
        let err = validate_note_status_snapshot(
            &sample_note_status(
                over_capacity,
                WALLET_SYNC_EXPECTED_TREE_DEPTH,
                over_capacity.saturating_add(1),
            ),
            0,
            0,
            WALLET_SYNC_MAX_SNAPSHOT_GAP,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidState("wallet note status ciphertext index exceeds tree capacity")
        ));

        let err = validate_note_status_snapshot(
            &sample_note_status(
                WALLET_SYNC_MAX_SNAPSHOT_GAP + 2,
                WALLET_SYNC_EXPECTED_TREE_DEPTH,
                10,
            ),
            0,
            0,
            WALLET_SYNC_MAX_SNAPSHOT_GAP,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidState("wallet note status commitment snapshot too large")
        ));

        let err = validate_note_status_snapshot(
            &sample_note_status(
                10,
                WALLET_SYNC_EXPECTED_TREE_DEPTH,
                WALLET_SYNC_MAX_SNAPSHOT_GAP + 2,
            ),
            0,
            0,
            WALLET_SYNC_MAX_SNAPSHOT_GAP,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidState("wallet note status ciphertext snapshot too large")
        ));
    }
}
