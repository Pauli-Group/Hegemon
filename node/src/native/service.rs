//! Native service entry point, P2P startup, and sync loop.

use super::*;
#[cfg(test)]
mod shallow_sync_tests;
mod sync_body_backpressure;
#[cfg(test)]
std::thread_local! {
    pub(super) static SYNC_REPLAY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
mod sync_queue_qualification_tests {
    include!("sync_queue_qualification_tests.rs");
}
#[cfg(test)]
mod sync_control_backpressure_tests {
    include!("sync_control_backpressure_tests.rs");
}

pub async fn run(cli: NativeCli) -> Result<()> {
    #[cfg(feature = "development-candidate")]
    if cli.print_development_candidate_manifest {
        if cli.print_crypto_profile
            || cli
                .network
                .is_some_and(|profile| profile != NativeNetworkProfile::Development)
            || cli.network_manifest.is_some()
            || cli.development_candidate
        {
            return Err(anyhow!(
                "development candidate manifest generation accepts no other network, manifest, or candidate opt-in flags"
            ));
        }
        let address = cli.development_funding_address.as_deref().ok_or_else(|| {
            anyhow!("manifest generation requires --development-funding-address FULL_V8_ADDRESS")
        })?;
        let mut manifest =
            network_profile::private_spend_only_development_candidate_manifest(address)?;
        if let Some(path) = cli.development_assets_json.as_ref() {
            let size = std::fs::metadata(path)?.len();
            if size == 0 || size > 64 * 1024 {
                return Err(anyhow!(
                    "asset descriptor must contain 1..=65536 public bytes"
                ));
            }
            let descriptor: network_profile::DevelopmentAssetsV1 =
                serde_json::from_slice(&std::fs::read(path)?)?;
            descriptor.validate()?;
            manifest
                .development_candidate
                .as_mut()
                .ok_or_else(|| anyhow!("fresh Development candidate configuration missing"))?
                .assets = Some(descriptor);
            network_profile::NativeNetworkIdentity::from_manifest(manifest.clone())?;
        }
        if let Some(path) = cli.development_recovery_json.as_ref() {
            use std::io::Read as _;
            if manifest
                .development_candidate
                .as_ref()
                .and_then(|source| source.assets.as_ref())
                .is_none()
            {
                return Err(anyhow!(
                    "recovery manifest generation requires --development-assets-json"
                ));
            }
            let mut bytes = Vec::new();
            std::fs::File::open(path)?
                .take(64 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.is_empty() || bytes.len() > 64 * 1024 {
                return Err(anyhow!(
                    "recovery descriptor must contain 1..=65536 public bytes"
                ));
            }
            let descriptor: super::asset_recovery_profile::DevelopmentRecoveryV1 =
                serde_json::from_slice(&bytes)?;
            descriptor.validate()?;
            manifest
                .development_candidate
                .as_mut()
                .ok_or_else(|| anyhow!("fresh Development candidate configuration missing"))?
                .recovery = Some(descriptor);
            // Includes exact old-row cross-validation and the separate geometry
            // eligibility gate; an unqualified descriptor cannot mint a network.
            network_profile::NativeNetworkIdentity::from_manifest(manifest.clone())?;
        }
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        return Ok(());
    }
    #[cfg(feature = "development-candidate")]
    if cli.development_funding_address.is_some()
        || cli.development_assets_json.is_some()
        || cli.development_recovery_json.is_some()
    {
        return Err(anyhow!(
            "Development manifest inputs require --print-development-candidate-manifest"
        ));
    }
    if cli.print_crypto_profile {
        let profile = transaction_circuit::proof::production_crypto_profile_attestation()?;
        println!("{}", serde_json::to_string(&profile)?);
        return Ok(());
    }
    let config = NativeConfig::from_cli(cli)?;
    run_with_config(config).await
}

/// Run the same native services from the already resolved configuration. The
/// retained process harness passes the exact configuration checked by its guard.
pub(super) async fn run_with_config(config: NativeConfig) -> Result<()> {
    let node = NativeNode::open(config.clone())?;
    #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
    poseidon2_v8_verifier::retained_carrier_node_opened(&node);
    start_native_p2p(Arc::clone(&node), &config)?;

    info!(
        rpc = %config.rpc_addr,
        base_path = %config.base_path.display(),
        db_path = %config.db_path.display(),
        tmp = config.tmp,
        network_profile = config.network.profile().label(),
        chain_id = %hex32(&config.chain_id()),
        seeds = ?config.seeds,
        miner_address = ?config.miner_address.as_deref().map(|address| {
            if isolated_smzl_transport(&config) {
                "[rehearsal payout]"
            } else {
                address
            }
        }),
        solo_payout_rotation = config.solo_payout_schedule.is_some(),
        "starting native Hegemon node"
    );

    if config.mine {
        node.start_mining(config.mine_threads);
    }

    let listener = TcpListener::bind(config.rpc_addr)
        .await
        .with_context(|| format!("bind native JSON-RPC {}", config.rpc_addr))?;
    #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
    poseidon2_v8_verifier::retained_carrier_rpc_bound(listener.local_addr()?);
    let app = native_rpc_router(Arc::clone(&node));

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(Arc::clone(&node)))
    .await
    .context("native JSON-RPC server failed")?;

    Ok(())
}

/// Production router shared by service startup and isolated socket tests.
pub(crate) fn native_rpc_router(node: Arc<NativeNode>) -> Router {
    let public = node.rpc_policy().ok() == Some(RpcMethodPolicy::PublicSubmit);
    let app = Router::new()
        .route(
            "/",
            post(rpc_handler)
                .get(root_transport_handler)
                .options(options_handler),
        )
        .route("/health", get(health_transport_handler))
        .layer(DefaultBodyLimit::max(MAX_NATIVE_RPC_BODY_BYTES));
    // Public admission uses immediate rejection and worker-owned reservations.
    // Do not put its requests in tower's waiting readiness queue.
    let app = if public {
        app
    } else {
        app.layer(ConcurrencyLimitLayer::new(
            MAX_NATIVE_RPC_CONCURRENT_REQUESTS,
        ))
    };
    app.with_state(node)
}

// The operator path keeps the normal persistent identity. Explicit loopback
// selection restricts discovery as well as the listener and uses no seed file.
fn isolated_smzl_transport(config: &NativeConfig) -> bool {
    consensus_light_client::is_provisional_smzl(&config.chain_id())
        || (config.chain_id() == consensus_light_client::SMZL_CHAIN_ID
            && config
                .p2p_listen_addr
                .parse::<SocketAddr>()
                .is_ok_and(|a| a.ip().is_loopback()))
}

fn native_transport_identity(config: &NativeConfig) -> Result<PeerIdentity> {
    if isolated_smzl_transport(config) {
        // One in-memory identity per service. Reconnects clone this identity,
        // while restarting never reads or creates an operator seed file.
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let identity = PeerIdentity::generate_for_network(&seed, config.chain_id());
        seed.fill(0);
        return Ok(identity);
    }
    let seed = load_native_identity_seed(config)?;
    Ok(
        if config.network.profile() == NativeNetworkProfile::Legacy {
            PeerIdentity::generate(&seed)
        } else {
            PeerIdentity::generate_for_network(&seed, config.chain_id())
        },
    )
}

#[cfg(test)]
#[test]
fn v012_loopback_transport_identity_is_process_local() {
    use clap::Parser;

    let dir = tempfile::tempdir().unwrap();
    let cli = NativeCli::try_parse_from([
        "hegemon-node",
        "--network",
        "mainnet",
        "--network-manifest",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../config/mainnet/0.12/smzl.json"
        ),
        "--base-path",
        dir.path().to_str().unwrap(),
        "--listen-addr",
        "127.0.0.1:0",
    ])
    .unwrap();
    let config = NativeConfig::from_cli(cli).unwrap();
    let identity = native_transport_identity(&config).unwrap();
    assert_eq!(identity.peer_id(), identity.clone().peer_id());
    let restarted = native_transport_identity(&config).unwrap();
    assert_ne!(identity.peer_id(), restarted.peer_id());
    assert!(!dir.path().join(PQ_IDENTITY_SEED_FILE).exists());
}

pub(crate) fn start_native_p2p(node: Arc<NativeNode>, config: &NativeConfig) -> Result<()> {
    let listen_addr = config
        .p2p_listen_addr
        .parse::<SocketAddr>()
        .with_context(|| format!("parse p2p listen address {}", config.p2p_listen_addr))?;
    let gossip_router = GossipRouter::new(1024);
    let gossip_handle = gossip_router.handle();

    let peer_store = PeerStore::new(PeerStoreConfig::with_path(
        config.base_path.join("pq-peers.bin"),
    ));
    let identity = native_transport_identity(config)?;
    node.set_network_local_peer_id(identity.peer_id());
    let mut service = P2PService::new(
        identity,
        listen_addr,
        config.seeds.clone(),
        Vec::new(),
        gossip_handle,
        config.max_peers as usize,
        peer_store,
        RelayConfig::default(),
        NatTraversalConfig::disabled(listen_addr),
    );
    if isolated_smzl_transport(config) {
        service.restrict_to_loopback_seeds()?;
    }
    service.validate_seed_context()?;
    let sync_handle = service.register_protocol(NATIVE_SYNC_PROTOCOL_ID);
    service.set_peer_count_observer(Arc::clone(&node.network_peer_count));
    service.set_peer_snapshot_observer(Arc::clone(&node.network_peer_snapshot));
    node.set_sync_sender(sync_handle.sender());

    tokio::spawn(async move {
        if let Err(err) = service.run().await {
            warn!(error = %err, "native PQ service stopped");
        }
    });

    tokio::spawn(native_sync_loop(Arc::clone(&node), sync_handle));

    let mut gossip_rx = gossip_router.handle().subscribe();
    tokio::spawn(async move {
        loop {
            match gossip_rx.recv().await {
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    warn!(skipped, "native gossip receiver lagged");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    Ok(())
}

pub(crate) fn admit_native_sync_request_from_peer(
    node: &NativeNode,
    peer_id: PeerId,
) -> Result<(), NativeSyncAdmissionRejection> {
    node.admit_sync_request_from_peer(peer_id)
}

/// Reserve one bounded metadata-record fallback worker only after the exact
/// peer-bound request has passed its fail-closed preflight. The active V3
/// locator/action-body carrier does not call this helper; it is retained for
/// the PR203/204 scheduler and rejects until the fallback admission seam is
/// explicitly enabled.
pub(crate) fn begin_native_sync_chunk_serve_worker(
    node: &NativeNode,
    peer_id: PeerId,
    request: &NativeSyncBlockChunkRequest,
) -> Result<NativeSyncRange> {
    node.preflight_native_sync_chunk_serve_request(peer_id, request)?;
    let range = NativeSyncRange {
        from_height: request.height,
        to_height: request.height,
    };
    match node.begin_sync_response_for_peer(peer_id, range) {
        NativeSyncResponseStart::Started => Ok(range),
        NativeSyncResponseStart::DuplicateRange => Err(anyhow!(
            "native sync chunk serve worker already active for peer"
        )),
        NativeSyncResponseStart::AtCapacity => {
            Err(anyhow!("native sync chunk serve workers at capacity"))
        }
    }
}

/// Range loading holds at most one retained maximum-size block plus one
/// transient parent/next block while validating a canonical prefix. Encoding
/// then reuses the same reservation while converting that retained body into
/// the send cache. Reserve the full peak before any sled read or decode.
pub(crate) const NATIVE_SYNC_RANGE_LOAD_RESERVATION_BYTES: usize =
    MAX_NATIVE_SYNC_RESPONSE_MATERIALIZED_BYTES * 2;
pub(crate) const MAX_NATIVE_SYNC_RANGE_LOADS_IN_FLIGHT: usize = 2;
pub(crate) const MAX_NATIVE_SYNC_RANGE_LOAD_QUEUE: usize = 64;
pub(crate) const MAX_NATIVE_SYNC_RANGE_LOAD_RESERVED_BYTES: usize =
    NATIVE_SYNC_RANGE_LOAD_RESERVATION_BYTES * MAX_NATIVE_SYNC_RANGE_LOADS_IN_FLIGHT;

// Interim tag-4..7 body transcript retained only until the coordinated
// metadata/Pow/transport cutover. Fresh V3 helpers below use the central
// fixed-width BLAKE2b-384 transcript; the two wire eras must never adapt into
// one another or share a cache key.
const NATIVE_BLOCK_BODY_HASH_DOMAIN: &[u8] = b"hegemon-native-block-body-v3\0";

#[cfg(test)]
std::thread_local! {
    // Deliberately thread-local: transport tests measure synchronous work on
    // their own test thread and must not observe unrelated parallel tests.
    pub(crate) static NATIVE_BLOCK_BODY_HASH_INVOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
std::thread_local! {
    pub(crate) static NATIVE_BLOCK_BODY_SERIALIZE_INVOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn native_block_body_hash(bytes: &[u8]) -> [u8; 32] {
    #[cfg(test)]
    NATIVE_BLOCK_BODY_HASH_INVOCATIONS.with(|count| count.set(count.get() + 1));
    let mut hasher = blake3::Hasher::new();
    hasher.update(NATIVE_BLOCK_BODY_HASH_DOMAIN);
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

pub(crate) fn native_block_body_chunk_count(total_len: usize) -> Result<u32> {
    if total_len == 0 {
        return Err(anyhow!("native block body must not be empty"));
    }
    if total_len > MAX_NATIVE_BLOCK_META_BYTES {
        return Err(anyhow!(
            "native block body exceeds canonical metadata limit: {total_len} > {MAX_NATIVE_BLOCK_META_BYTES}"
        ));
    }
    let count = total_len.div_ceil(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES);
    if count == 0 || count > MAX_NATIVE_BLOCK_BODY_CHUNKS {
        return Err(anyhow!(
            "native block body chunk count exceeds limit: {count} > {MAX_NATIVE_BLOCK_BODY_CHUNKS}"
        ));
    }
    u32::try_from(count).context("native block body chunk count does not fit u32")
}

pub(crate) fn native_block_body_bytes_and_locator(
    meta: &NativeBlockMeta,
) -> Result<(Vec<u8>, NativeBlockBodyLocator)> {
    #[cfg(test)]
    NATIVE_BLOCK_BODY_SERIALIZE_INVOCATIONS.with(|count| count.set(count.get() + 1));
    let bytes = bincode::serialize(meta).context("encode canonical native block body")?;
    if bytes.len() > MAX_NATIVE_BLOCK_META_BYTES {
        return Err(anyhow!(
            "canonical native block body exceeds metadata limit: {} > {}",
            bytes.len(),
            MAX_NATIVE_BLOCK_META_BYTES
        ));
    }
    let locator = NativeBlockBodyLocator {
        schema_version: NATIVE_BLOCK_BODY_SCHEMA_VERSION,
        chain_id: meta.chain_id,
        rules_hash: meta.rules_hash,
        height: meta.height,
        block_hash: meta.hash,
        parent_hash: meta.parent_hash,
        cumulative_work: meta.cumulative_work,
        total_len: u64::try_from(bytes.len())
            .context("native block body length does not fit u64")?,
        body_hash: native_block_body_hash(&bytes),
        chunk_count: native_block_body_chunk_count(bytes.len())?,
    };
    Ok((bytes, locator))
}

pub(crate) fn native_block_body_v3_bytes_and_locator(
    meta: &NativeBlockMetaV3,
) -> Result<(Arc<[u8]>, NativeBlockBodyLocatorV3)> {
    let encoded = encode_native_block_body_v3(meta)?;
    #[cfg(test)]
    NATIVE_BLOCK_BODY_SERIALIZE_INVOCATIONS.with(|count| count.set(count.get() + 1));
    #[cfg(test)]
    NATIVE_BLOCK_BODY_HASH_INVOCATIONS.with(|count| count.set(count.get() + 1));
    let locator = NativeBlockBodyLocatorV3 {
        schema_version: NATIVE_BLOCK_BODY_SCHEMA_VERSION,
        chain_id: meta.chain_id,
        rules_hash: meta.rules_hash,
        height: meta.height,
        block_hash: meta.hash,
        parent_hash: meta.parent_hash,
        cumulative_work: meta.cumulative_work,
        total_len: encoded.len(),
        body_hash: encoded.hash(),
        chunk_count: native_block_body_chunk_count(encoded.bytes().len())?,
    };
    Ok((encoded.shared_bytes(), locator))
}

pub(crate) fn native_block_meta_materialized_budget_bytes(meta: &NativeBlockMeta) -> Result<usize> {
    let action_bytes = meta.action_bytes.iter().try_fold(0usize, |total, action| {
        total
            .checked_add(action.len())
            .ok_or_else(|| anyhow!("native block action-byte materialization overflow"))
    })?;
    action_bytes
        .checked_add(
            meta.action_bytes
                .len()
                .checked_mul(32)
                .ok_or_else(|| anyhow!("native block action-overhead materialization overflow"))?,
        )
        .and_then(|total| total.checked_add(1024 * 1024))
        .ok_or_else(|| anyhow!("native block materialization budget overflow"))
}

pub(crate) fn native_sync_response_materialization_next(
    retained_bytes: usize,
    next_body_bytes: usize,
    has_retained_block: bool,
) -> Result<Option<usize>> {
    let next_retained = retained_bytes
        .checked_add(next_body_bytes)
        .ok_or_else(|| anyhow!("native sync response materialized-byte overflow"))?;
    if has_retained_block && next_retained > MAX_NATIVE_SYNC_RESPONSE_MATERIALIZED_BYTES {
        Ok(None)
    } else {
        Ok(Some(next_retained))
    }
}

pub(crate) fn validate_native_block_body_locator(
    locator: &NativeBlockBodyLocator,
) -> Result<usize> {
    validate_native_block_body_locator_for_chain(locator, HEGEMON_CHAIN_ID_V1)
}

pub(crate) fn validate_native_block_body_locator_for_chain(
    locator: &NativeBlockBodyLocator,
    expected_chain_id: [u8; 32],
) -> Result<usize> {
    if locator.schema_version != NATIVE_BLOCK_BODY_SCHEMA_VERSION {
        return Err(anyhow!(
            "unsupported native block body schema version: {}",
            locator.schema_version
        ));
    }
    if locator.chain_id != expected_chain_id {
        return Err(anyhow!("native block body locator chain id mismatch"));
    }
    if locator.rules_hash
        != consensus_light_client::native_rules_hash(&locator.chain_id, locator.height)
    {
        return Err(anyhow!("native block body locator rules hash mismatch"));
    }
    let total_len = usize::try_from(locator.total_len)
        .map_err(|_| anyhow!("native block body declared length does not fit usize"))?;
    let expected_count = native_block_body_chunk_count(total_len)?;
    if locator.chunk_count != expected_count {
        return Err(anyhow!(
            "native block body locator chunk count mismatch: declared={}, expected={expected_count}",
            locator.chunk_count
        ));
    }
    Ok(total_len)
}

#[cfg(test)]
pub(crate) fn native_block_body_chunk(
    locator: &NativeBlockBodyLocator,
    body: &[u8],
    chunk_index: u32,
) -> Result<NativeBlockBodyChunk> {
    let total_len = validate_native_block_body_locator(locator)?;
    if body.len() != total_len {
        return Err(anyhow!(
            "native block body bytes do not match locator length"
        ));
    }
    if chunk_index >= locator.chunk_count {
        return Err(anyhow!(
            "native block body chunk index out of range: {chunk_index} >= {}",
            locator.chunk_count
        ));
    }
    let index = usize::try_from(chunk_index).context("chunk index does not fit usize")?;
    let start = index
        .checked_mul(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES)
        .ok_or_else(|| anyhow!("native block body chunk offset overflow"))?;
    let end = start
        .checked_add(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES)
        .map(|end| end.min(total_len))
        .ok_or_else(|| anyhow!("native block body chunk end overflow"))?;
    let bytes = body
        .get(start..end)
        .ok_or_else(|| anyhow!("native block body chunk range exceeds body"))?
        .to_vec();
    let chunk_len = u32::try_from(bytes.len()).context("chunk length does not fit u32")?;
    Ok(NativeBlockBodyChunk {
        block_hash: locator.block_hash,
        total_len: locator.total_len,
        body_hash: locator.body_hash,
        chunk_index,
        chunk_count: locator.chunk_count,
        chunk_len,
        bytes,
    })
}

pub(crate) fn validate_native_block_body_chunk(chunk: &NativeBlockBodyChunk) -> Result<usize> {
    let total_len = usize::try_from(chunk.total_len)
        .map_err(|_| anyhow!("native block body chunk total length does not fit usize"))?;
    let expected_count = native_block_body_chunk_count(total_len)?;
    if chunk.chunk_count != expected_count {
        return Err(anyhow!(
            "native block body chunk count mismatch: declared={}, expected={expected_count}",
            chunk.chunk_count
        ));
    }
    if chunk.chunk_index >= chunk.chunk_count {
        return Err(anyhow!(
            "native block body chunk index out of range: {} >= {}",
            chunk.chunk_index,
            chunk.chunk_count
        ));
    }
    if chunk.bytes.len() > MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES {
        return Err(anyhow!(
            "native block body chunk payload exceeds limit: {} > {}",
            chunk.bytes.len(),
            MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES
        ));
    }
    let index = usize::try_from(chunk.chunk_index).context("chunk index does not fit usize")?;
    let start = index
        .checked_mul(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES)
        .ok_or_else(|| anyhow!("native block body chunk offset overflow"))?;
    let expected_len = total_len
        .checked_sub(start)
        .map(|remaining| remaining.min(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES))
        .ok_or_else(|| anyhow!("native block body chunk starts beyond declared total"))?;
    let declared_len = usize::try_from(chunk.chunk_len)
        .map_err(|_| anyhow!("native block body chunk length does not fit usize"))?;
    if declared_len != expected_len || chunk.bytes.len() != expected_len {
        return Err(anyhow!(
            "native block body chunk length mismatch: declared={}, actual={}, expected={expected_len}",
            chunk.chunk_len,
            chunk.bytes.len()
        ));
    }
    Ok(expected_len)
}

pub(crate) fn validate_native_block_body_locator_v3(
    locator: &NativeBlockBodyLocatorV3,
    expected_rules_hash: RulesHash48,
) -> Result<usize> {
    validate_native_block_body_locator_v3_for_chain(
        locator,
        expected_rules_hash,
        HEGEMON_CHAIN_ID_V1,
    )
}

pub(crate) fn validate_native_block_body_locator_v3_for_chain(
    locator: &NativeBlockBodyLocatorV3,
    expected_rules_hash: RulesHash48,
    expected_chain_id: [u8; 32],
) -> Result<usize> {
    if locator.schema_version != NATIVE_BLOCK_BODY_SCHEMA_VERSION {
        return Err(anyhow!(
            "unsupported native V3 block body schema version: {}",
            locator.schema_version
        ));
    }
    if locator.chain_id != expected_chain_id {
        return Err(anyhow!("native V3 block body locator chain id mismatch"));
    }
    if locator.rules_hash != expected_rules_hash {
        return Err(anyhow!("native V3 block body locator rules hash mismatch"));
    }
    let total_len = usize::try_from(locator.total_len)
        .map_err(|_| anyhow!("native V3 block body declared length does not fit usize"))?;
    let expected_count = native_block_body_chunk_count(total_len)?;
    if locator.chunk_count != expected_count {
        return Err(anyhow!(
            "native V3 block body locator chunk count mismatch: declared={}, expected={expected_count}",
            locator.chunk_count
        ));
    }
    Ok(total_len)
}

#[cfg(test)]
pub(crate) fn native_block_body_chunk_v3(
    locator: &NativeBlockBodyLocatorV3,
    expected_rules_hash: RulesHash48,
    body: &[u8],
    chunk_index: u32,
) -> Result<NativeBlockBodyChunkV3> {
    let total_len = validate_native_block_body_locator_v3(locator, expected_rules_hash)?;
    if body.len() != total_len {
        return Err(anyhow!(
            "native V3 block body bytes do not match locator length"
        ));
    }
    if chunk_index >= locator.chunk_count {
        return Err(anyhow!(
            "native V3 block body chunk index out of range: {chunk_index} >= {}",
            locator.chunk_count
        ));
    }
    let index = usize::try_from(chunk_index).context("V3 chunk index does not fit usize")?;
    let start = index
        .checked_mul(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES)
        .ok_or_else(|| anyhow!("native V3 block body chunk offset overflow"))?;
    let end = start
        .checked_add(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES)
        .map(|end| end.min(total_len))
        .ok_or_else(|| anyhow!("native V3 block body chunk end overflow"))?;
    let bytes = body
        .get(start..end)
        .ok_or_else(|| anyhow!("native V3 block body chunk range exceeds body"))?
        .to_vec();
    let chunk_len = u32::try_from(bytes.len()).context("V3 chunk length does not fit u32")?;
    Ok(NativeBlockBodyChunkV3 {
        block_hash: locator.block_hash,
        total_len: locator.total_len,
        body_hash: locator.body_hash,
        chunk_index,
        chunk_count: locator.chunk_count,
        chunk_len,
        bytes,
    })
}

pub(crate) fn validate_native_block_body_chunk_v3(chunk: &NativeBlockBodyChunkV3) -> Result<usize> {
    let total_len = usize::try_from(chunk.total_len)
        .map_err(|_| anyhow!("native V3 block body chunk total length does not fit usize"))?;
    let expected_count = native_block_body_chunk_count(total_len)?;
    if chunk.chunk_count != expected_count {
        return Err(anyhow!(
            "native V3 block body chunk count mismatch: declared={}, expected={expected_count}",
            chunk.chunk_count
        ));
    }
    if chunk.chunk_index >= chunk.chunk_count {
        return Err(anyhow!(
            "native V3 block body chunk index out of range: {} >= {}",
            chunk.chunk_index,
            chunk.chunk_count
        ));
    }
    if chunk.bytes.len() > MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES {
        return Err(anyhow!(
            "native V3 block body chunk payload exceeds limit: {} > {}",
            chunk.bytes.len(),
            MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES
        ));
    }
    let index = usize::try_from(chunk.chunk_index).context("V3 chunk index does not fit usize")?;
    let start = index
        .checked_mul(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES)
        .ok_or_else(|| anyhow!("native V3 block body chunk offset overflow"))?;
    let expected_len = total_len
        .checked_sub(start)
        .map(|remaining| remaining.min(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES))
        .ok_or_else(|| anyhow!("native V3 block body chunk starts beyond declared total"))?;
    let declared_len = usize::try_from(chunk.chunk_len)
        .map_err(|_| anyhow!("native V3 block body chunk length does not fit usize"))?;
    if declared_len != expected_len || chunk.bytes.len() != expected_len {
        return Err(anyhow!(
            "native V3 block body chunk length mismatch: declared={}, actual={}, expected={expected_len}",
            chunk.chunk_len,
            chunk.bytes.len()
        ));
    }
    Ok(expected_len)
}

/// Complete the fresh V3 body trust boundary without adapting any interim
/// locator. Cheap schema/chain/rules/length checks precede the one full-body
/// hash; only an exact hash match reaches the bounded canonical V3 decoder.
pub(crate) fn decode_and_bind_native_block_body_v3_for_locator(
    locator: &NativeBlockBodyLocatorV3,
    expected_rules_hash: RulesHash48,
    body: Arc<[u8]>,
) -> Result<(NativeBlockMetaV3, EncodedNativeBlockBodyV3)> {
    let total_len = validate_native_block_body_locator_v3(locator, expected_rules_hash)?;
    if body.len() != total_len {
        return Err(anyhow!(
            "reassembled native V3 block body length mismatch: {} != {total_len}",
            body.len()
        ));
    }
    #[cfg(test)]
    NATIVE_BLOCK_BODY_HASH_INVOCATIONS.with(|count| count.set(count.get() + 1));
    let (meta, encoded) = decode_and_bind_native_block_body_v3_exact(
        body,
        locator.body_hash,
        "reassembled native V3 block body",
    )?;
    if meta.chain_id != locator.chain_id
        || meta.rules_hash != locator.rules_hash
        || meta.height != locator.height
        || meta.hash != locator.block_hash
        || meta.parent_hash != locator.parent_hash
        || meta.cumulative_work != locator.cumulative_work
    {
        return Err(anyhow!(
            "reassembled native V3 block body does not match announced locator"
        ));
    }
    Ok((meta, encoded))
}

#[derive(Debug)]
struct NativeBlockBodyAssembly {
    locator: NativeBlockBodyLocator,
    chunks: Vec<Option<Vec<u8>>>,
    received_chunks: usize,
    received_bytes: usize,
    started_at: Instant,
    last_progress: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct NativeBlockBodyReassembler {
    entries: BTreeMap<(PeerId, [u8; 32]), NativeBlockBodyAssembly>,
    reserved_bytes: usize,
}

#[derive(Debug)]
pub(crate) struct NativeCompletedBlockBody {
    locator: NativeBlockBodyLocator,
    chunks: Vec<Vec<u8>>,
    received_bytes: usize,
}

impl NativeCompletedBlockBody {
    #[cfg(test)]
    pub(crate) fn for_import_queue_budget_test(
        locator: NativeBlockBodyLocator,
        received_bytes: usize,
    ) -> Self {
        Self {
            locator,
            chunks: Vec::new(),
            received_bytes,
        }
    }
}

impl NativeBlockBodyReassembler {
    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    #[cfg(test)]
    pub(crate) fn set_reassembly_times_for_test(
        &mut self,
        peer_id: PeerId,
        block_hash: [u8; 32],
        started_at: Instant,
        last_progress: Instant,
    ) {
        let entry = self
            .entries
            .get_mut(&(peer_id, block_hash))
            .expect("test reassembly entry exists");
        entry.started_at = started_at;
        entry.last_progress = last_progress;
    }

    pub(crate) fn contains(&self, peer_id: PeerId, block_hash: [u8; 32]) -> bool {
        self.entries.contains_key(&(peer_id, block_hash))
    }

    pub(crate) fn prune_expired(&mut self, now: Instant) -> usize {
        let expired = self
            .entries
            .iter()
            .filter_map(|(key, entry)| {
                (now.saturating_duration_since(entry.last_progress)
                    >= NATIVE_BLOCK_BODY_REASSEMBLY_TTL
                    || now.saturating_duration_since(entry.started_at)
                        >= NATIVE_BLOCK_BODY_REASSEMBLY_MAX_LIFETIME)
                    .then_some(*key)
            })
            .collect::<Vec<_>>();
        for key in &expired {
            self.remove(key);
        }
        expired.len()
    }

    #[cfg(test)]
    pub(crate) fn register(
        &mut self,
        peer_id: PeerId,
        locator: NativeBlockBodyLocator,
        now: Instant,
    ) -> Result<bool> {
        validate_native_block_body_locator(&locator)?;
        self.register_with_started_at(peer_id, locator, now, now)
    }

    fn register_with_started_at(
        &mut self,
        peer_id: PeerId,
        locator: NativeBlockBodyLocator,
        now: Instant,
        started_at: Instant,
    ) -> Result<bool> {
        self.prune_expired(now);
        if now.saturating_duration_since(started_at) >= NATIVE_BLOCK_BODY_REASSEMBLY_MAX_LIFETIME {
            return Err(anyhow!(
                "native block body request exceeded absolute reassembly lifetime"
            ));
        }
        let total_len = validate_native_block_body_locator_for_chain(&locator, locator.chain_id)?;
        let key = (peer_id, locator.block_hash);
        if let Some(existing) = self.entries.get(&key) {
            if existing.locator == locator {
                return Ok(false);
            }
            return Err(anyhow!(
                "conflicting native block body locator for an active block"
            ));
        }
        let peer_entries = self
            .entries
            .keys()
            .filter(|(entry_peer, _)| *entry_peer == peer_id)
            .count();
        if peer_entries >= MAX_NATIVE_BLOCK_BODY_REASSEMBLIES_PER_PEER {
            return Err(anyhow!(
                "native block body per-peer reassembly limit reached"
            ));
        }
        if self.entries.len() >= MAX_NATIVE_BLOCK_BODY_REASSEMBLIES_GLOBAL {
            return Err(anyhow!("native block body global reassembly limit reached"));
        }
        let next_reserved = self
            .reserved_bytes
            .checked_add(total_len)
            .ok_or_else(|| anyhow!("native block body reserved-byte overflow"))?;
        if next_reserved > MAX_NATIVE_BLOCK_BODY_REASSEMBLY_RESERVED_BYTES {
            return Err(anyhow!(
                "native block body global reserved-byte limit reached"
            ));
        }
        let chunk_slots = usize::try_from(locator.chunk_count)
            .map_err(|_| anyhow!("native block body chunk count does not fit usize"))?;
        self.entries.insert(
            key,
            NativeBlockBodyAssembly {
                locator,
                chunks: vec![None; chunk_slots],
                received_chunks: 0,
                received_bytes: 0,
                started_at,
                last_progress: now,
            },
        );
        self.reserved_bytes = next_reserved;
        Ok(true)
    }

    pub(crate) fn abort(&mut self, peer_id: PeerId, block_hash: [u8; 32]) -> bool {
        self.remove(&(peer_id, block_hash)).is_some()
    }

    pub(crate) fn push_chunk(
        &mut self,
        peer_id: PeerId,
        chunk: NativeBlockBodyChunk,
        now: Instant,
    ) -> Result<Option<NativeCompletedBlockBody>> {
        self.prune_expired(now);
        validate_native_block_body_chunk(&chunk)?;
        let key = (peer_id, chunk.block_hash);
        let Some(entry) = self.entries.get_mut(&key) else {
            return Err(anyhow!("unsolicited native block body chunk"));
        };
        if chunk.total_len != entry.locator.total_len
            || chunk.body_hash != entry.locator.body_hash
            || chunk.chunk_count != entry.locator.chunk_count
        {
            self.remove(&key);
            return Err(anyhow!(
                "native block body chunk conflicts with requested locator"
            ));
        }
        let index = usize::try_from(chunk.chunk_index)
            .map_err(|_| anyhow!("native block body chunk index does not fit usize"))?;
        let Some(slot) = entry.chunks.get_mut(index) else {
            self.remove(&key);
            return Err(anyhow!("native block body chunk index exceeds assembly"));
        };
        if let Some(existing) = slot.as_ref() {
            if existing == &chunk.bytes {
                return Err(anyhow!("duplicate native block body chunk"));
            }
            self.remove(&key);
            return Err(anyhow!("conflicting duplicate native block body chunk"));
        }
        entry.received_bytes = entry
            .received_bytes
            .checked_add(chunk.bytes.len())
            .ok_or_else(|| anyhow!("native block body received-byte overflow"))?;
        if entry.received_bytes > usize::try_from(entry.locator.total_len).unwrap_or(usize::MAX) {
            self.remove(&key);
            return Err(anyhow!(
                "native block body received bytes exceed declared total"
            ));
        }
        *slot = Some(chunk.bytes);
        entry.received_chunks = entry.received_chunks.saturating_add(1);
        entry.last_progress = now;
        if entry.received_chunks < usize::try_from(entry.locator.chunk_count).unwrap_or(usize::MAX)
        {
            return Ok(None);
        }

        let entry = self
            .remove(&key)
            .expect("completed native block body entry must exist");
        let total_len = usize::try_from(entry.locator.total_len)
            .map_err(|_| anyhow!("native block body total length does not fit usize"))?;
        if entry.received_bytes != total_len {
            return Err(anyhow!(
                "native block body received length mismatch: {} != {total_len}",
                entry.received_bytes
            ));
        }
        let chunks = entry
            .chunks
            .into_iter()
            .map(|part| part.ok_or_else(|| anyhow!("native block body has a missing chunk")))
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(NativeCompletedBlockBody {
            locator: entry.locator,
            chunks,
            received_bytes: total_len,
        }))
    }

    fn remove(&mut self, key: &(PeerId, [u8; 32])) -> Option<NativeBlockBodyAssembly> {
        let removed = self.entries.remove(key)?;
        self.reserved_bytes = self
            .reserved_bytes
            .saturating_sub(usize::try_from(removed.locator.total_len).unwrap_or(usize::MAX));
        Some(removed)
    }
}

pub(crate) fn decode_completed_native_block_body(
    completed: NativeCompletedBlockBody,
) -> Result<NativeBlockMeta> {
    let total_len = validate_native_block_body_locator_for_chain(
        &completed.locator,
        completed.locator.chain_id,
    )?;
    if completed.received_bytes != total_len {
        return Err(anyhow!("native block body completed byte count mismatch"));
    }
    let mut bytes = Vec::with_capacity(total_len);
    for chunk in completed.chunks {
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != total_len {
        return Err(anyhow!("native block body reassembled length mismatch"));
    }
    if native_block_body_hash(&bytes) != completed.locator.body_hash {
        return Err(anyhow!("native block body canonical hash mismatch"));
    }
    validate_native_block_meta_bincode_budget(&bytes, "reassembled native block body")?;
    let meta = bincode_deserialize_exact_with_limit::<NativeBlockMeta>(
        &bytes,
        "reassembled V2 native block body",
        MAX_NATIVE_BLOCK_META_BYTES,
    )?;
    if meta.chain_id != completed.locator.chain_id
        || meta.rules_hash != completed.locator.rules_hash
        || meta.height != completed.locator.height
        || meta.hash != completed.locator.block_hash
        || meta.parent_hash != completed.locator.parent_hash
        || meta.cumulative_work != completed.locator.cumulative_work
    {
        return Err(anyhow!(
            "reassembled native block body does not match announced locator"
        ));
    }
    Ok(meta)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum NativeQueuedBlockBodyOrigin {
    Announce,
    Range {
        best_height: u64,
        response_range: NativeSyncRange,
        final_pending_body: bool,
        response_tip_hash: Option<[u8; 32]>,
        completed_request: NativeCompletedSyncRequest,
    },
}

#[derive(Clone, Debug)]
struct NativeQueuedBlockBody {
    locator: NativeBlockBodyLocator,
    origin: NativeQueuedBlockBodyOrigin,
    retries: u8,
    started_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct NativePeerBlockBodyQueue {
    active: Option<NativeQueuedBlockBody>,
    waiting: VecDeque<NativeQueuedBlockBody>,
}

#[derive(Debug)]
pub(crate) struct NativeBlockBodyTransport {
    expected_chain_id: [u8; 32],
    reassembler: NativeBlockBodyReassembler,
    peers: BTreeMap<PeerId, NativePeerBlockBodyQueue>,
    queued_bodies: usize,
    round_robin_cursor: Option<PeerId>,
}

#[derive(Debug, Default)]
pub(crate) struct NativeBlockBodyRetryBatch {
    pub(crate) requests: Vec<(PeerId, NativeBlockBodyLocator)>,
    pub(crate) aborted: Vec<(PeerId, Vec<NativeQueuedBlockBodyOrigin>)>,
}

pub(crate) fn complete_native_block_body_range_origins(
    node: &NativeNode,
    _peer_id: PeerId,
    origins: &[NativeQueuedBlockBodyOrigin],
) {
    let mut requests = Vec::new();
    for origin in origins {
        let NativeQueuedBlockBodyOrigin::Range {
            completed_request, ..
        } = origin
        else {
            continue;
        };
        if !requests.contains(completed_request) {
            requests.push(*completed_request);
        }
    }
    for completed in requests {
        node.defer_outbound_sync_request_retry(completed.request_target, completed.range);
    }
}

impl Default for NativeBlockBodyTransport {
    fn default() -> Self {
        Self::for_chain(HEGEMON_CHAIN_ID_V1)
    }
}

impl NativeBlockBodyTransport {
    pub(crate) fn for_chain(expected_chain_id: [u8; 32]) -> Self {
        Self {
            expected_chain_id,
            reassembler: NativeBlockBodyReassembler::default(),
            peers: BTreeMap::new(),
            queued_bodies: 0,
            round_robin_cursor: None,
        }
    }

    fn has_pending_peer_work(&self, peer_id: PeerId) -> bool {
        self.peers
            .get(&peer_id)
            .is_some_and(|queue| queue.active.is_some() || !queue.waiting.is_empty())
    }

    pub(crate) fn enqueue_announce(
        &mut self,
        peer_id: PeerId,
        locator: NativeBlockBodyLocator,
    ) -> Result<bool> {
        validate_native_block_body_locator_for_chain(&locator, self.expected_chain_id)?;
        if self.peer_contains_hash(peer_id, locator.block_hash) {
            return Ok(false);
        }
        if self
            .peers
            .get(&peer_id)
            .is_some_and(|queue| queue.active.is_some() || !queue.waiting.is_empty())
        {
            return Err(anyhow!(
                "native peer already has an announced block body in flight"
            ));
        }
        self.reserve_queue_slot(peer_id, 1)?;
        self.peers
            .entry(peer_id)
            .or_default()
            .waiting
            .push_back(NativeQueuedBlockBody {
                locator,
                origin: NativeQueuedBlockBodyOrigin::Announce,
                retries: 0,
                started_at: None,
            });
        self.queued_bodies = self.queued_bodies.saturating_add(1);
        Ok(true)
    }

    pub(crate) fn enqueue_range(
        &mut self,
        peer_id: PeerId,
        best_height: u64,
        locators: Vec<NativeBlockBodyLocator>,
        completed_request: NativeCompletedSyncRequest,
    ) -> Result<Option<NativeSyncRange>> {
        if locators.is_empty() {
            return Ok(None);
        }
        if locators.len() > MAX_NATIVE_SYNC_RESPONSE_BLOCKS_USIZE {
            return Err(anyhow!(
                "native block locator response exceeds block-count limit: {} > {}",
                locators.len(),
                MAX_NATIVE_SYNC_RESPONSE_BLOCKS_USIZE
            ));
        }
        let mut previous: Option<&NativeBlockBodyLocator> = None;
        let mut hashes = BTreeSet::new();
        for locator in &locators {
            validate_native_block_body_locator_for_chain(locator, self.expected_chain_id)?;
            if !hashes.insert(locator.block_hash) {
                return Err(anyhow!(
                    "native block locator response repeats a block hash"
                ));
            }
            if let Some(parent) = previous {
                let expected_height = parent
                    .height
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("native block locator height overflow"))?;
                if locator.height != expected_height || locator.parent_hash != parent.block_hash {
                    return Err(anyhow!(
                        "native block locator response is not an ordered contiguous chain"
                    ));
                }
            }
            previous = Some(locator);
        }
        let first = locators.first().expect("non-empty locator response");
        let last = locators.last().expect("non-empty locator response");
        if best_height < last.height {
            return Err(anyhow!(
                "native block locator response tip exceeds advertised best height"
            ));
        }
        let response_range = NativeSyncRange {
            from_height: first.height,
            to_height: last.height,
        };
        // Only malformed remote data is an error. A valid authorized response
        // can race local body work or encounter a full bounded queue; defer it
        // through the caller's nonterminal retry path without evicting the peer.
        // Validate every locator before this check so pressure cannot hide bad data.
        if self.has_pending_peer_work(peer_id)
            || self.reserve_queue_slot(peer_id, locators.len()).is_err()
        {
            return Ok(None);
        }
        let locator_count = locators.len();
        let queue = self.peers.entry(peer_id).or_default();
        for (index, locator) in locators.into_iter().enumerate() {
            let response_tip_hash = Some(locator.block_hash);
            queue.waiting.push_back(NativeQueuedBlockBody {
                locator,
                origin: NativeQueuedBlockBodyOrigin::Range {
                    best_height,
                    response_range,
                    final_pending_body: index.saturating_add(1) == locator_count,
                    response_tip_hash,
                    completed_request,
                },
                retries: 0,
                started_at: None,
            });
        }
        self.queued_bodies = self.queued_bodies.saturating_add(locator_count);
        Ok(Some(response_range))
    }

    pub(crate) fn start_next(
        &mut self,
        peer_id: PeerId,
        now: Instant,
    ) -> Result<Option<NativeBlockBodyLocator>> {
        let Some(queue) = self.peers.get_mut(&peer_id) else {
            return Ok(None);
        };
        if queue.active.is_some() {
            return Ok(None);
        }
        let Some(mut next) = queue.waiting.front().cloned() else {
            return Ok(None);
        };
        let started_at = next.started_at.unwrap_or(now);
        if now.saturating_duration_since(started_at) >= NATIVE_BLOCK_BODY_REASSEMBLY_MAX_LIFETIME {
            return Err(anyhow!(
                "native block body request exceeded absolute reassembly lifetime"
            ));
        }
        self.reassembler.register_with_started_at(
            peer_id,
            next.locator.clone(),
            now,
            started_at,
        )?;
        next.started_at = Some(started_at);
        queue.waiting.pop_front();
        queue.active = Some(next.clone());
        self.round_robin_cursor = Some(peer_id);
        Ok(Some(next.locator))
    }

    #[cfg(test)]
    pub(super) fn push_chunk_for_test(
        &mut self,
        peer_id: PeerId,
        chunk: NativeBlockBodyChunk,
        now: Instant,
    ) -> Result<Option<(NativeCompletedBlockBody, NativeQueuedBlockBodyOrigin)>> {
        self.push_chunk(peer_id, chunk, now)
    }

    fn push_chunk(
        &mut self,
        peer_id: PeerId,
        chunk: NativeBlockBodyChunk,
        now: Instant,
    ) -> Result<Option<(NativeCompletedBlockBody, NativeQueuedBlockBodyOrigin)>> {
        let block_hash = chunk.block_hash;
        let completed = self.reassembler.push_chunk(peer_id, chunk, now)?;
        let Some(completed) = completed else {
            return Ok(None);
        };
        let queue = self
            .peers
            .get_mut(&peer_id)
            .ok_or_else(|| anyhow!("completed native block body has no peer queue"))?;
        let active = queue
            .active
            .take()
            .ok_or_else(|| anyhow!("completed native block body has no active request"))?;
        if active.locator.block_hash != block_hash || completed.locator.block_hash != block_hash {
            return Err(anyhow!(
                "completed native block body does not match the active request"
            ));
        }
        self.queued_bodies = self.queued_bodies.saturating_sub(1);
        if queue.waiting.is_empty() {
            self.peers.remove(&peer_id);
        }
        Ok(Some((completed, active.origin)))
    }

    pub(crate) fn expire_and_retry(&mut self, now: Instant) -> NativeBlockBodyRetryBatch {
        self.reassembler.prune_expired(now);
        let peer_ids = self.peers.keys().copied().collect::<Vec<_>>();
        let mut terminal_peers = Vec::new();
        for peer_id in &peer_ids {
            let Some(queue) = self.peers.get_mut(peer_id) else {
                continue;
            };
            let absolute_expired = queue
                .active
                .as_ref()
                .and_then(|active| active.started_at)
                .or_else(|| queue.waiting.front().and_then(|waiting| waiting.started_at))
                .is_some_and(|started_at| {
                    now.saturating_duration_since(started_at)
                        >= NATIVE_BLOCK_BODY_REASSEMBLY_MAX_LIFETIME
                });
            if absolute_expired {
                terminal_peers.push(*peer_id);
                continue;
            }
            let expired = queue.active.as_ref().is_some_and(|active| {
                !self
                    .reassembler
                    .contains(*peer_id, active.locator.block_hash)
            });
            if !expired {
                continue;
            }
            let mut active = queue.active.take().expect("expired active body exists");
            if active.retries < 1 {
                active.retries = active.retries.saturating_add(1);
                queue.waiting.push_front(active);
            } else {
                queue.active = Some(active);
                terminal_peers.push(*peer_id);
            }
        }
        let mut batch = NativeBlockBodyRetryBatch::default();
        for peer_id in terminal_peers {
            let origins = self.abort_peer(peer_id);
            warn!(
                peer = %hex32(&peer_id),
                abandoned_bodies = origins.len(),
                "abandoned entire native block body queue after bounded timeout retry"
            );
            batch.aborted.push((peer_id, origins));
        }
        let mut eligible = self.peers.keys().copied().collect::<Vec<_>>();
        if let Some(cursor) = self.round_robin_cursor {
            let split = eligible.partition_point(|peer_id| *peer_id <= cursor);
            eligible.rotate_left(split);
        }
        for peer_id in eligible {
            match self.start_next(peer_id, now) {
                Ok(Some(locator)) => {
                    self.round_robin_cursor = Some(peer_id);
                    batch.requests.push((peer_id, locator));
                }
                Ok(None) => {}
                Err(err) => {
                    debug!(
                        peer = %hex32(&peer_id),
                        error = %err,
                        "native block body retry remains under global reassembly backpressure"
                    );
                }
            }
        }
        self.peers
            .retain(|_, queue| queue.active.is_some() || !queue.waiting.is_empty());
        batch
    }

    fn abort_peer(&mut self, peer_id: PeerId) -> Vec<NativeQueuedBlockBodyOrigin> {
        let Some(queue) = self.peers.remove(&peer_id) else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        if let Some(active) = queue.active {
            self.reassembler.abort(peer_id, active.locator.block_hash);
            removed.push(active.origin);
            self.queued_bodies = self.queued_bodies.saturating_sub(1);
        }
        for pending in queue.waiting {
            removed.push(pending.origin);
            self.queued_bodies = self.queued_bodies.saturating_sub(1);
        }
        removed
    }

    fn reserve_queue_slot(&self, peer_id: PeerId, additional: usize) -> Result<()> {
        let peer_queued = self
            .peers
            .get(&peer_id)
            .map(|queue| queue.waiting.len() + usize::from(queue.active.is_some()))
            .unwrap_or(0);
        if peer_queued.saturating_add(additional) > MAX_NATIVE_BLOCK_BODY_QUEUE_PER_PEER {
            return Err(anyhow!("native block body per-peer queue limit reached"));
        }
        if self.queued_bodies.saturating_add(additional) > MAX_NATIVE_BLOCK_BODY_QUEUE_GLOBAL {
            return Err(anyhow!("native block body global queue limit reached"));
        }
        Ok(())
    }

    fn peer_contains_hash(&self, peer_id: PeerId, block_hash: [u8; 32]) -> bool {
        self.peers.get(&peer_id).is_some_and(|queue| {
            queue
                .active
                .as_ref()
                .is_some_and(|active| active.locator.block_hash == block_hash)
                || queue
                    .waiting
                    .iter()
                    .any(|pending| pending.locator.block_hash == block_hash)
        })
    }

    fn active_reassembly_missing(&self, peer_id: PeerId) -> bool {
        self.peers
            .get(&peer_id)
            .and_then(|queue| queue.active.as_ref())
            .is_some_and(|active| {
                !self
                    .reassembler
                    .contains(peer_id, active.locator.block_hash)
            })
    }

    #[cfg(test)]
    pub(crate) fn queued_bodies_for_test(&self) -> usize {
        self.queued_bodies
    }
}

#[derive(Debug)]
struct NativeBlockBodyRequestRateState {
    window_start: Instant,
    requests: u32,
}

#[derive(Debug, Default)]
struct NativeBlockBodyRequestLimiter {
    peers: BTreeMap<PeerId, NativeBlockBodyRequestRateState>,
}

impl NativeBlockBodyRequestLimiter {
    fn admit(&mut self, peer_id: PeerId, now: Instant) -> bool {
        self.peers.retain(|_, state| {
            now.saturating_duration_since(state.window_start)
                <= NATIVE_BLOCK_BODY_REQUEST_RATE_STATE_TTL
        });
        if !self.peers.contains_key(&peer_id)
            && self.peers.len() >= MAX_NATIVE_BLOCK_BODY_REQUEST_RATE_PEERS
        {
            let oldest = self
                .peers
                .iter()
                .min_by_key(|(_, state)| state.window_start)
                .map(|(peer, _)| *peer);
            if let Some(oldest) = oldest {
                self.peers.remove(&oldest);
            }
        }
        let state = self
            .peers
            .entry(peer_id)
            .or_insert(NativeBlockBodyRequestRateState {
                window_start: now,
                requests: 0,
            });
        if now.saturating_duration_since(state.window_start)
            >= NATIVE_BLOCK_BODY_REQUEST_RATE_WINDOW
        {
            state.window_start = now;
            state.requests = 0;
        }
        if state.requests >= MAX_NATIVE_BLOCK_BODY_REQUESTS_PER_WINDOW {
            return false;
        }
        state.requests = state.requests.saturating_add(1);
        true
    }
}

#[derive(Debug)]
struct NativeBlockBodyEgressWindow {
    started_at: Instant,
    bytes: usize,
}

#[derive(Debug)]
pub(crate) struct NativeEncodedBlockBody {
    pub(crate) bytes: Arc<Vec<u8>>,
    pub(crate) locator: NativeBlockBodyLocator,
}

#[derive(Debug)]
pub(crate) struct NativeBlockBodySendCache {
    expected_chain_id: [u8; 32],
    entries: BTreeMap<[u8; 32], Arc<NativeEncodedBlockBody>>,
    order: VecDeque<[u8; 32]>,
    bytes: usize,
}

impl Default for NativeBlockBodySendCache {
    fn default() -> Self {
        Self::for_chain(HEGEMON_CHAIN_ID_V1)
    }
}

impl NativeBlockBodySendCache {
    pub(crate) fn for_chain(expected_chain_id: [u8; 32]) -> Self {
        Self {
            expected_chain_id,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            bytes: 0,
        }
    }

    fn get(&mut self, block_hash: [u8; 32]) -> Option<Arc<NativeEncodedBlockBody>> {
        let encoded = self.entries.get(&block_hash).cloned()?;
        self.order.retain(|hash| *hash != block_hash);
        self.order.push_back(block_hash);
        Some(encoded)
    }

    pub(crate) fn load_or_encode(
        &mut self,
        node: &NativeNode,
        block_hash: [u8; 32],
    ) -> Result<Arc<NativeEncodedBlockBody>> {
        if let Some(encoded) = self.get(block_hash) {
            return Ok(encoded);
        }

        let meta = node
            .header_by_hash(&block_hash)?
            .ok_or_else(|| anyhow!("requested native block body is unknown"))?;
        self.encode_meta(&meta)
    }

    pub(crate) fn encode_meta(
        &mut self,
        meta: &NativeBlockMeta,
    ) -> Result<Arc<NativeEncodedBlockBody>> {
        if let Some(encoded) = self.get(meta.hash) {
            return Ok(encoded);
        }
        if meta.chain_id != self.expected_chain_id
            || meta.rules_hash
                != consensus_light_client::native_rules_hash(&meta.chain_id, meta.height)
        {
            return Err(anyhow!(
                "requested native block does not use active chain/rules"
            ));
        }
        let (body, locator) = native_block_body_bytes_and_locator(meta)?;
        let body_len = body.len();
        while self.entries.len() >= MAX_NATIVE_BLOCK_BODY_SEND_CACHE_ENTRIES
            || self
                .bytes
                .checked_add(body_len)
                .is_none_or(|total| total > MAX_NATIVE_BLOCK_BODY_SEND_CACHE_BYTES)
        {
            let Some(evicted_hash) = self.order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&evicted_hash) {
                self.bytes = self.bytes.saturating_sub(evicted.bytes.len());
            }
        }
        if body_len > MAX_NATIVE_BLOCK_BODY_SEND_CACHE_BYTES {
            return Err(anyhow!(
                "native block body exceeds bounded send-cache capacity"
            ));
        }
        let encoded = Arc::new(NativeEncodedBlockBody {
            bytes: Arc::new(body),
            locator,
        });
        self.bytes = self
            .bytes
            .checked_add(body_len)
            .ok_or_else(|| anyhow!("native block body send-cache byte total overflow"))?;
        self.order.push_back(meta.hash);
        self.entries.insert(meta.hash, Arc::clone(&encoded));
        Ok(encoded)
    }
}

#[derive(Debug, Default)]
struct NativeBlockBodySendLimiterState {
    active_peers: BTreeSet<PeerId>,
    peer_windows: BTreeMap<PeerId, NativeBlockBodyEgressWindow>,
    global_window: Option<NativeBlockBodyEgressWindow>,
}

#[derive(Debug, Default)]
pub(crate) struct NativeBlockBodySendLimiter {
    state: Mutex<NativeBlockBodySendLimiterState>,
}

impl NativeBlockBodySendLimiter {
    pub(crate) fn try_acquire_and_reserve(
        self: &Arc<Self>,
        peer_id: PeerId,
        now: Instant,
    ) -> Option<NativeBlockBodySendGuard> {
        let mut state = self.state.lock();
        if state.active_peers.contains(&peer_id)
            || state.active_peers.len() >= MAX_NATIVE_BLOCK_BODY_SENDS_GLOBAL
        {
            return None;
        }
        state.peer_windows.retain(|_, window| {
            now.saturating_duration_since(window.started_at)
                <= NATIVE_BLOCK_BODY_REQUEST_RATE_STATE_TTL
        });
        let global = state
            .global_window
            .get_or_insert(NativeBlockBodyEgressWindow {
                started_at: now,
                bytes: 0,
            });
        if now.saturating_duration_since(global.started_at) >= NATIVE_BLOCK_BODY_REQUEST_RATE_WINDOW
        {
            global.started_at = now;
            global.bytes = 0;
        }
        let next_global = match global.bytes.checked_add(MAX_NATIVE_BLOCK_META_BYTES) {
            Some(next) if next <= MAX_NATIVE_BLOCK_BODY_EGRESS_BYTES_GLOBAL_WINDOW => next,
            _ => return None,
        };
        let peer = state
            .peer_windows
            .entry(peer_id)
            .or_insert(NativeBlockBodyEgressWindow {
                started_at: now,
                bytes: 0,
            });
        if now.saturating_duration_since(peer.started_at) >= NATIVE_BLOCK_BODY_REQUEST_RATE_WINDOW {
            peer.started_at = now;
            peer.bytes = 0;
        }
        let next_peer = match peer.bytes.checked_add(MAX_NATIVE_BLOCK_META_BYTES) {
            Some(next) if next <= MAX_NATIVE_BLOCK_BODY_EGRESS_BYTES_PER_PEER_WINDOW => next,
            _ => return None,
        };
        let peer_window_started_at = peer.started_at;
        peer.bytes = next_peer;
        let global = state
            .global_window
            .as_mut()
            .expect("global egress window exists");
        let global_window_started_at = global.started_at;
        global.bytes = next_global;
        state.active_peers.insert(peer_id);
        drop(state);
        Some(NativeBlockBodySendGuard {
            limiter: Arc::clone(self),
            peer_id,
            peer_window_started_at,
            global_window_started_at,
            reserved_bytes: MAX_NATIVE_BLOCK_META_BYTES,
            committed: false,
        })
    }

    fn peer_active(&self, peer_id: PeerId) -> bool {
        self.state.lock().active_peers.contains(&peer_id)
    }

    fn settle_reservation(
        &self,
        peer_id: PeerId,
        peer_window_started_at: Instant,
        global_window_started_at: Instant,
        reserved_bytes: usize,
        actual_bytes: usize,
    ) -> bool {
        if actual_bytes > reserved_bytes {
            return false;
        }
        let refund = reserved_bytes.saturating_sub(actual_bytes);
        let mut state = self.state.lock();
        if let Some(peer) = state.peer_windows.get_mut(&peer_id) {
            if peer.started_at == peer_window_started_at {
                peer.bytes = peer.bytes.saturating_sub(refund);
            }
        }
        if let Some(global) = state.global_window.as_mut() {
            if global.started_at == global_window_started_at {
                global.bytes = global.bytes.saturating_sub(refund);
            }
        }
        true
    }
}

pub(crate) struct NativeBlockBodySendGuard {
    limiter: Arc<NativeBlockBodySendLimiter>,
    peer_id: PeerId,
    peer_window_started_at: Instant,
    global_window_started_at: Instant,
    reserved_bytes: usize,
    committed: bool,
}

impl NativeBlockBodySendGuard {
    pub(crate) fn commit_actual(&mut self, actual_bytes: usize) -> bool {
        if self.committed {
            return false;
        }
        if !self.limiter.settle_reservation(
            self.peer_id,
            self.peer_window_started_at,
            self.global_window_started_at,
            self.reserved_bytes,
            actual_bytes,
        ) {
            return false;
        }
        self.reserved_bytes = actual_bytes;
        self.committed = true;
        true
    }
}

impl Drop for NativeBlockBodySendGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.limiter.settle_reservation(
                self.peer_id,
                self.peer_window_started_at,
                self.global_window_started_at,
                self.reserved_bytes,
                0,
            );
        }
        self.limiter.state.lock().active_peers.remove(&self.peer_id);
    }
}

#[derive(Debug, Default)]
struct NativeBlockBodySendQueue {
    waiting: VecDeque<(PeerId, [u8; 32])>,
    waiting_peers: BTreeSet<PeerId>,
}

#[derive(Debug, Default)]
pub(crate) struct NativeBestAnnounceCache {
    block_hash: Option<[u8; 32]>,
    height: u64,
    payload: Vec<u8>,
    large_block_locator: Option<NativeBlockBodyLocator>,
}

#[derive(Default)]
struct NativeImmediateForward {
    // Multiple winning imports can arrive while the single encoder is busy.
    pending: bool,
    preparing: bool,
    last_offered: Option<[u8; 32]>,
    retry_locator: Option<[u8; 32]>,
}

impl NativeImmediateForward {
    fn publish(
        &mut self,
        node: &NativeNode,
        tx: &ProtocolSender,
        cache: &NativeBestAnnounceCache,
        mut prepared: NativeBestAnnouncePayload,
    ) {
        let hash = prepared.1;
        if self.preparing && self.last_offered == Some(hash) {
            return;
        }
        let locator = cache
            .large_block_locator
            .as_ref()
            .filter(|l| l.block_hash == hash);
        if self.preparing {
            if let Some(locator) = locator {
                // A full queue or stale result must not spin the worker. The
                // next successful periodic hint for this hash can retry once.
                self.retry_locator = Some(hash);
                match encode_sync_message(&NativeSyncMessage::AnnounceLocator {
                    locator: locator.clone(),
                }) {
                    Ok(payload) => prepared.2 = payload,
                    Err(error) => {
                        debug!(%error, "failed to encode immediate native block locator");
                        return;
                    }
                }
            }
        }
        if queue_prepared_native_best_sync_announce(node, tx, prepared) {
            // A periodic height/hash hint cannot replace the first exact locator.
            if self.preparing || locator.is_none() {
                self.last_offered = Some(hash);
                self.retry_locator = None;
                self.pending = false;
            } else {
                self.pending |= self.retry_locator.take() == Some(hash);
                if self.last_offered != Some(hash) {
                    self.last_offered = None;
                }
            }
        }
    }
}

impl NativeBlockBodySendQueue {
    fn enqueue(&mut self, peer_id: PeerId, block_hash: [u8; 32]) -> Result<()> {
        if self.waiting_peers.contains(&peer_id) {
            return Err(anyhow!("native peer already has a block body send queued"));
        }
        if self.waiting.len() >= MAX_NATIVE_BLOCK_BODY_SEND_QUEUE_GLOBAL {
            return Err(anyhow!("native block body send queue is full"));
        }
        self.waiting.push_back((peer_id, block_hash));
        self.waiting_peers.insert(peer_id);
        Ok(())
    }

    fn pop_front(&mut self) -> Option<(PeerId, [u8; 32])> {
        let item = self.waiting.pop_front()?;
        self.waiting_peers.remove(&item.0);
        Some(item)
    }

    fn push_back(&mut self, item: (PeerId, [u8; 32])) {
        self.waiting_peers.insert(item.0);
        self.waiting.push_back(item);
    }

    fn len(&self) -> usize {
        self.waiting.len()
    }
}

#[cfg(test)]
pub(crate) fn native_block_announce_message(meta: &NativeBlockMeta) -> Result<NativeSyncMessage> {
    let (body, locator) = native_block_body_bytes_and_locator(meta)?;
    native_block_announce_message_from_encoded(meta, body.len(), locator)
}

pub(crate) fn native_block_announce_message_from_encoded(
    meta: &NativeBlockMeta,
    body_len: usize,
    locator: NativeBlockBodyLocator,
) -> Result<NativeSyncMessage> {
    #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
    if poseidon2_v8_verifier::retained_carrier_force_locators() {
        // Mined-block broadcasts bypass the periodic announcement cache. Keep
        // this sender-only test selection compact as well, so no inline body
        // can be queued before the peer requests its actual locator carrier.
        return Ok(NativeSyncMessage::AnnounceTip(NativeSyncTipAnnouncement {
            best_height: meta.height,
            best_hash: meta.hash,
        }));
    }
    if body_len <= MAX_NATIVE_INLINE_BLOCK_ANNOUNCE_BYTES {
        let inline = NativeSyncMessage::Announce(Box::new(meta.clone()));
        let payload = encode_sync_message(&inline)?;
        let wire_bytes = native_sync_protocol_frame_bytes(&payload)?;
        if wire_bytes <= MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES {
            return Ok(inline);
        }
    }
    Ok(NativeSyncMessage::AnnounceLocator { locator })
}

#[cfg(test)]
pub(crate) fn native_sync_response_message(
    best_height: u64,
    blocks: Vec<NativeBlockMeta>,
) -> Result<NativeSyncMessage> {
    let mut encoded = Vec::with_capacity(blocks.len());
    for block in &blocks {
        let (body, locator) = native_block_body_bytes_and_locator(block)?;
        encoded.push((body.len(), locator));
    }
    native_sync_response_message_from_encoded(best_height, blocks, encoded)
}

fn native_sync_response_message_from_encoded(
    best_height: u64,
    blocks: Vec<NativeBlockMeta>,
    encoded: Vec<(usize, NativeBlockBodyLocator)>,
) -> Result<NativeSyncMessage> {
    if encoded.len() != blocks.len() {
        return Err(anyhow!(
            "native sync response encoding count does not match block count"
        ));
    }
    #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
    if let Some(prefix) = poseidon2_v8_verifier::retained_carrier_inline_response_prefix(&blocks) {
        if prefix > 0 {
            // Preserve the requested canonical coinbase prefix inline. The
            // exact retained proof is never in this prefix: its bytes select
            // the next request's existing single-body locator carrier.
            return Ok(NativeSyncMessage::Response {
                best_height,
                blocks: blocks.into_iter().take(prefix).collect(),
            });
        } else if let Some((_, locator)) = encoded.first() {
            return Ok(NativeSyncMessage::ResponseLocators {
                best_height,
                blocks: vec![locator.clone()],
            });
        }
    }
    let mut sizer = NativeSyncResponseWireSizer::new(best_height)?;
    let mut inline_body_bytes = 0usize;
    let mut inline_count = 0usize;
    for (block, (body_len, _)) in blocks.iter().zip(encoded.iter()) {
        // A requested page has its own cumulative budget. The much smaller
        // unsolicited announcement cap would split ordinary multi-spend
        // history into single-body transfers, each with separate pacing.
        let next_body_bytes = inline_body_bytes
            .checked_add(*body_len)
            .ok_or_else(|| anyhow!("native sync inline body-byte total overflow"))?;
        if next_body_bytes > MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES {
            break;
        }
        let Some(wire_bytes) = sizer.try_push_block(block)? else {
            break;
        };
        if wire_bytes > MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES {
            break;
        }
        inline_body_bytes = next_body_bytes;
        inline_count += 1;
    }
    if inline_count > 0 || blocks.is_empty() {
        // A later oversized body must not force the small requested prefix
        // through the single-body carrier and its per-peer egress window.
        return Ok(NativeSyncMessage::Response {
            best_height,
            blocks: blocks.into_iter().take(inline_count).collect(),
        });
    }
    Ok(NativeSyncMessage::ResponseLocators {
        best_height,
        // The active exact-body receive path binds one body to each completed
        // request. The receiver follows this response with the next missing
        // height, so locator replies must advance one canonical body at a time.
        blocks: encoded
            .into_iter()
            .take(1)
            .map(|(_, locator)| locator)
            .collect(),
    })
}

pub(crate) fn native_sync_protocol_frame_bytes(payload: &[u8]) -> Result<usize> {
    let wire_message = WireMessage::Proto(ProtocolMessage {
        protocol: NATIVE_SYNC_PROTOCOL_ID,
        payload: payload.to_vec(),
    });
    let frame = wire::encode(&wire_message, wire::MAX_WIRE_FRAME_LEN)
        .context("encode native sync protocol wire message")?;
    let encrypted_len = frame
        .len()
        .checked_add(AES_GCM_TAG_BYTES)
        .ok_or_else(|| anyhow!("native sync encrypted frame length overflow"))?;
    if encrypted_len > wire::MAX_WIRE_FRAME_LEN {
        return Err(anyhow!(
            "native sync protocol wire frame would exceed encrypted transport cap: frame_bytes={} tag_bytes={} max_bytes={}",
            frame.len(),
            AES_GCM_TAG_BYTES,
            wire::MAX_WIRE_FRAME_LEN
        ));
    }
    Ok(encrypted_len)
}

/// Borrowed prefix of `NativeSyncMessage`. The first three discriminants and
/// field order are identical to the owned wire enum, so response sizing and
/// encoding do not clone retained block bodies.
#[allow(dead_code)]
#[derive(serde::Serialize)]
enum BorrowedNativeSyncMessage<'a> {
    Announce(&'a NativeBlockMeta),
    Request {
        from_height: u64,
        to_height: u64,
    },
    Response {
        best_height: u64,
        blocks: &'a [NativeBlockMeta],
    },
}

fn native_sync_protocol_payload_fits_transport(payload_bytes: usize) -> Result<bool> {
    if payload_bytes > MAX_NATIVE_SYNC_MESSAGE_BYTES {
        return Ok(false);
    }
    let empty_wire_message = WireMessage::Proto(ProtocolMessage {
        protocol: NATIVE_SYNC_PROTOCOL_ID,
        payload: Vec::new(),
    });
    let empty_frame_bytes = wire::encoded_len(&empty_wire_message, wire::MAX_WIRE_FRAME_LEN)
        .context("measure native sync protocol wire envelope")?;
    let outer_fixed_bytes = empty_frame_bytes
        .checked_sub(postcard_varint_usize_bytes(0))
        .ok_or_else(|| anyhow!("native sync protocol fixed length underflow"))?;
    let frame_bytes = outer_fixed_bytes
        .checked_add(postcard_varint_usize_bytes(payload_bytes))
        .and_then(|bytes| bytes.checked_add(payload_bytes))
        .ok_or_else(|| anyhow!("native sync protocol wire length overflow"))?;
    let encrypted_bytes = frame_bytes
        .checked_add(AES_GCM_TAG_BYTES)
        .ok_or_else(|| anyhow!("native sync encrypted frame length overflow"))?;
    Ok(encrypted_bytes <= wire::MAX_WIRE_FRAME_LEN)
}

/// Encode a full inline announce only when it fits both the receiver's inline
/// body limit and the encrypted transport cap; otherwise emit only the bounded
/// height/hash tip. The receiver treats that tip solely as unverified request-
/// planning evidence and obtains any large body through the exact carrier.
pub(crate) fn encode_native_sync_announce_or_tip(
    meta: &NativeBlockMeta,
) -> Result<(Vec<u8>, bool)> {
    let borrowed = BorrowedNativeSyncMessage::Announce(meta);
    let announce_bytes = wire::encoded_len(&borrowed, usize::MAX)
        .context("measure borrowed native sync announce")?;
    let inline_body_bytes =
        bincode::serialized_size(meta).context("measure bincode native sync announce body")?;
    if inline_body_bytes <= MAX_NATIVE_INLINE_BLOCK_ANNOUNCE_BYTES as u64
        && native_sync_protocol_payload_fits_transport(announce_bytes)?
    {
        return Ok((
            wire::encode(&borrowed, MAX_NATIVE_SYNC_MESSAGE_BYTES)
                .context("encode borrowed native sync announce")?,
            false,
        ));
    }
    let compact = NativeSyncMessage::AnnounceTip(NativeSyncTipAnnouncement {
        best_height: meta.height,
        best_hash: meta.hash,
    });
    Ok((encode_sync_message(&compact)?, true))
}

pub(crate) fn encode_borrowed_native_sync_response(
    best_height: u64,
    blocks: &[NativeBlockMeta],
) -> Result<Vec<u8>> {
    let response = BorrowedNativeSyncMessage::Response {
        best_height,
        blocks,
    };
    wire::encode(&response, MAX_NATIVE_SYNC_MESSAGE_BYTES)
        .context("encode borrowed native sync response")
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct NativeSyncResponseWireSizer {
    inner_fixed_bytes: usize,
    outer_fixed_bytes: usize,
    block_count: usize,
    block_body_bytes: usize,
}

impl NativeSyncResponseWireSizer {
    pub(crate) fn new(best_height: u64) -> Result<Self> {
        let empty_response = BorrowedNativeSyncMessage::Response {
            best_height,
            blocks: &[],
        };
        let empty_payload_bytes = wire::encoded_len(&empty_response, MAX_NATIVE_SYNC_MESSAGE_BYTES)
            .context("measure empty borrowed native sync response")?;
        let inner_fixed_bytes = empty_payload_bytes
            .checked_sub(postcard_varint_usize_bytes(0))
            .ok_or_else(|| anyhow!("native sync response fixed length underflow"))?;
        let empty_wire_message = WireMessage::Proto(ProtocolMessage {
            protocol: NATIVE_SYNC_PROTOCOL_ID,
            payload: Vec::new(),
        });
        let empty_frame_bytes = wire::encoded_len(&empty_wire_message, wire::MAX_WIRE_FRAME_LEN)
            .context("measure native sync protocol wire envelope")?;
        let outer_fixed_bytes = empty_frame_bytes
            .checked_sub(postcard_varint_usize_bytes(0))
            .ok_or_else(|| anyhow!("native sync protocol fixed length underflow"))?;
        Ok(Self {
            inner_fixed_bytes,
            outer_fixed_bytes,
            block_count: 0,
            block_body_bytes: 0,
        })
    }

    #[cfg(test)]
    pub(crate) fn push_block(&mut self, block: &NativeBlockMeta) -> Result<usize> {
        self.try_push_block(block)?.ok_or_else(|| {
            anyhow!(
                "native sync response would exceed encrypted transport cap: max_bytes={}",
                wire::MAX_WIRE_FRAME_LEN
            )
        })
    }

    pub(crate) fn try_push_block(&mut self, block: &NativeBlockMeta) -> Result<Option<usize>> {
        let framed_block_bytes =
            wire::encoded_len(block, usize::MAX).context("measure native sync response block")?;
        let block_body_bytes = framed_block_bytes
            .checked_sub(wire::NETWORK_WIRE_MAGIC.len())
            .ok_or_else(|| anyhow!("native sync response block length underflow"))?;
        let next_count = self
            .block_count
            .checked_add(1)
            .ok_or_else(|| anyhow!("native sync response block count overflow"))?;
        let next_body_bytes = self
            .block_body_bytes
            .checked_add(block_body_bytes)
            .ok_or_else(|| anyhow!("native sync response body length overflow"))?;
        let Some(wire_bytes) = self.wire_bytes_for_disposition(next_count, next_body_bytes)? else {
            return Ok(None);
        };
        self.block_count = next_count;
        self.block_body_bytes = next_body_bytes;
        Ok(Some(wire_bytes))
    }

    #[cfg(test)]
    pub(crate) fn wire_bytes(self) -> Result<usize> {
        self.wire_bytes_for_disposition(self.block_count, self.block_body_bytes)?
            .ok_or_else(|| {
                anyhow!(
                    "native sync response would exceed encrypted transport cap: max_bytes={}",
                    wire::MAX_WIRE_FRAME_LEN
                )
            })
    }

    fn wire_bytes_for_disposition(
        self,
        block_count: usize,
        block_body_bytes: usize,
    ) -> Result<Option<usize>> {
        let payload_bytes = self
            .inner_fixed_bytes
            .checked_add(postcard_varint_usize_bytes(block_count))
            .and_then(|bytes| bytes.checked_add(block_body_bytes))
            .ok_or_else(|| anyhow!("native sync response payload length overflow"))?;
        if payload_bytes > MAX_NATIVE_SYNC_MESSAGE_BYTES {
            return Ok(None);
        }
        let frame_bytes = self
            .outer_fixed_bytes
            .checked_add(postcard_varint_usize_bytes(payload_bytes))
            .and_then(|bytes| bytes.checked_add(payload_bytes))
            .ok_or_else(|| anyhow!("native sync protocol wire length overflow"))?;
        let encrypted_bytes = frame_bytes
            .checked_add(AES_GCM_TAG_BYTES)
            .ok_or_else(|| anyhow!("native sync encrypted frame length overflow"))?;
        if encrypted_bytes > wire::MAX_WIRE_FRAME_LEN {
            return Ok(None);
        }
        Ok(Some(encrypted_bytes))
    }
}

fn postcard_varint_usize_bytes(mut value: usize) -> usize {
    let mut bytes = 1usize;
    while value >= 128 {
        value >>= 7;
        bytes = bytes.saturating_add(1);
    }
    bytes
}

#[cfg(test)]
pub(crate) fn native_sync_response_wire_bytes(
    best_height: u64,
    blocks: &[NativeBlockMeta],
) -> Result<usize> {
    let mut sizer = NativeSyncResponseWireSizer::new(best_height)?;
    for block in blocks {
        sizer.push_block(block)?;
    }
    sizer.wire_bytes()
}

#[cfg(test)]
pub(crate) fn truncate_native_sync_response_blocks_to_wire_budget(
    best_height: u64,
    from_height: u64,
    blocks: &mut Vec<NativeBlockMeta>,
) {
    let original_len = blocks.len();
    loop {
        let Some(last) = blocks.last() else {
            return;
        };
        match native_sync_response_wire_bytes(best_height, blocks) {
            Ok(bytes) if bytes <= MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES || blocks.len() == 1 => {
                if blocks.len() < original_len {
                    warn!(
                        from_height,
                        to_height = last.height,
                        admitted_blocks = blocks.len(),
                        original_blocks = original_len,
                        target_bytes = MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES,
                        wire_bytes = bytes,
                        "truncated native sync response to fit live relay budget"
                    );
                }
                return;
            }
            Ok(bytes) => {
                let current_len = blocks.len();
                let estimated_len = ((current_len as u128)
                    .saturating_mul(MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES as u128)
                    / (bytes as u128))
                    .max(1) as usize;
                let shrink_to = estimated_len.min(current_len.saturating_sub(1)).max(1);
                blocks.truncate(shrink_to);
            }
            Err(err) => {
                warn!(
                    from_height,
                    attempted_blocks = blocks.len(),
                    max_bytes = MAX_NATIVE_SYNC_MESSAGE_BYTES,
                    error = %err,
                    "truncated native sync response before materializing an oversized wire payload"
                );
                blocks.pop();
            }
        }
    }
}

async fn send_native_block_body_request(
    transport: &mut NativeBlockBodyTransport,
    handle: &ProtocolHandle,
    peer_id: PeerId,
    locator: &NativeBlockBodyLocator,
) -> bool {
    let payload = match encode_sync_message(&NativeSyncMessage::BlockBodyRequest {
        block_hash: locator.block_hash,
    }) {
        Ok(payload) => payload,
        Err(err) => {
            warn!(error = %err, "failed to encode native block body request");
            transport.defer_unsent_body_request(peer_id, locator);
            return false;
        }
    };
    let queued = handle.sender().try_send(DirectedProtocolMessage {
        target: Some(peer_id),
        message: ProtocolMessage {
            protocol: NATIVE_SYNC_PROTOCOL_ID,
            payload,
        },
    });
    if let Err(err) = queued {
        debug!(error = %err, "deferred native block body request under local queue pressure");
        transport.defer_unsent_body_request(peer_id, locator);
        false
    } else {
        info!(peer = %hex32(&peer_id), message = "block_body_request", "queued native sync message");
        true
    }
}

async fn send_native_block_body_chunks_with_sender(
    sync_tx: &ProtocolSender,
    peer_id: PeerId,
    body: Arc<Vec<u8>>,
    locator: NativeBlockBodyLocator,
) -> Result<()> {
    let total_len = validate_native_block_body_locator_for_chain(&locator, locator.chain_id)?;
    if body.len() != total_len {
        return Err(anyhow!(
            "stored native block body length does not match its canonical locator"
        ));
    }
    for chunk_index in 0..locator.chunk_count {
        let index = usize::try_from(chunk_index).context("chunk index does not fit usize")?;
        let start = index
            .checked_mul(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES)
            .ok_or_else(|| anyhow!("native block body send offset overflow"))?;
        let end = start
            .checked_add(MAX_NATIVE_BLOCK_BODY_CHUNK_BYTES)
            .map(|end| end.min(total_len))
            .ok_or_else(|| anyhow!("native block body send end overflow"))?;
        let bytes = body
            .get(start..end)
            .ok_or_else(|| anyhow!("native block body send range exceeds body"))?
            .to_vec();
        let chunk = NativeBlockBodyChunk {
            block_hash: locator.block_hash,
            total_len: locator.total_len,
            body_hash: locator.body_hash,
            chunk_index,
            chunk_count: locator.chunk_count,
            chunk_len: u32::try_from(bytes.len()).context("chunk length does not fit u32")?,
            bytes,
        };
        validate_native_block_body_chunk(&chunk)?;
        let payload = encode_sync_message(&NativeSyncMessage::BlockBodyChunk { chunk })?;
        let encrypted_len = native_sync_protocol_frame_bytes(&payload)?;
        if encrypted_len >= wire::MAX_WIRE_FRAME_LEN / 2 {
            return Err(anyhow!(
                "native block body chunk frame is not comfortably below transport cap: {encrypted_len}"
            ));
        }
        sync_tx
            .send(DirectedProtocolMessage {
                target: Some(peer_id),
                message: ProtocolMessage {
                    protocol: NATIVE_SYNC_PROTOCOL_ID,
                    payload,
                },
            })
            .await
            .context("queue native block body chunk")?;
    }
    Ok(())
}

fn spawn_native_block_body_send(
    node: Arc<NativeNode>,
    sync_tx: ProtocolSender,
    mut send_guard: NativeBlockBodySendGuard,
    completion_tx: tokio::sync::mpsc::Sender<PeerId>,
    peer_id: PeerId,
    block_hash: [u8; 32],
) {
    tokio::spawn(async move {
        let result = async {
            let encoded = tokio::task::spawn_blocking(move || -> Result<_> {
                node.block_body_send_cache
                    .lock()
                    .load_or_encode(&node, block_hash)
            })
            .await
            .context("native block body encoding worker failed")??;
            if !send_guard.commit_actual(encoded.bytes.len()) {
                return Err(anyhow!(
                    "native block body exceeds reserved egress byte budget"
                ));
            }
            send_native_block_body_chunks_with_sender(
                &sync_tx,
                peer_id,
                Arc::clone(&encoded.bytes),
                encoded.locator.clone(),
            )
            .await
        }
        .await;
        if let Err(err) = result {
            debug!(
                peer = %hex32(&peer_id),
                block_hash = %hex32(&block_hash),
                error = %err,
                "native block body send did not complete"
            );
        }
        drop(send_guard);
        let _ = completion_tx.send(peer_id).await;
    });
}

fn pump_native_block_body_send_queue(
    queue: &mut NativeBlockBodySendQueue,
    node: &Arc<NativeNode>,
    sync_tx: &ProtocolSender,
    limiter: &Arc<NativeBlockBodySendLimiter>,
    completion_tx: &tokio::sync::mpsc::Sender<PeerId>,
) {
    let mut remaining = queue.len();
    while remaining > 0 {
        remaining -= 1;
        let Some((peer_id, block_hash)) = queue.pop_front() else {
            return;
        };
        let Some(send_guard) = limiter.try_acquire_and_reserve(peer_id, Instant::now()) else {
            queue.push_back((peer_id, block_hash));
            continue;
        };
        spawn_native_block_body_send(
            Arc::clone(node),
            sync_tx.clone(),
            send_guard,
            completion_tx.clone(),
            peer_id,
            block_hash,
        );
    }
}

async fn handle_native_block_announce(
    node: &Arc<NativeNode>,
    peer_id: PeerId,
    meta: NativeBlockMeta,
) -> NativeSyncImportCompletion {
    let unchanged = NativeSyncImportCompletion::Announce {
        peer_id,
        advanced: false,
    };
    let announced_tip = NativeForkChoiceTip {
        height: meta.height,
        hash: meta.hash,
        cumulative_work: meta.cumulative_work,
    };
    let announced_height = announced_tip.height;
    info!(
        peer = %hex32(&peer_id),
        height = announced_height,
        hash = %hex32(&announced_tip.hash),
        "received complete native sync announce"
    );
    let permit = match Arc::clone(&node.block_import_semaphore)
        .acquire_owned()
        .await
    {
        Ok(permit) => permit,
        Err(_) => {
            warn!("native block import semaphore closed");
            return unchanged;
        }
    };
    let import_node = Arc::clone(node);
    let imported = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let result = import_node.import_announced_block(&meta);
        (result, meta)
    })
    .await;
    let imported = match imported {
        Ok(imported) => imported,
        Err(err) => {
            warn!(
                peer = %hex32(&peer_id),
                height = announced_height,
                hash = %hex32(&announced_tip.hash),
                error = %err,
                "native block announce import worker failed"
            );
            return unchanged;
        }
    };
    let (imported, meta) = imported;
    if imported
        .as_ref()
        .is_err_and(native_asert_resolution_deferred)
    {
        debug!(peer = %hex32(&peer_id), height = announced_height,
            "deferring native announce for bounded local ASERT ancestry work");
        return NativeSyncImportCompletion::Deferred {
            work: NativeSyncImportWork::Announce { peer_id, meta },
        };
    }
    match imported {
        Ok(true) => {
            node.observe_verified_sync_peer_tip(
                Some(peer_id),
                announced_height,
                Some(announced_tip.hash),
            );
            info!(
                height = announced_height,
                hash = %hex32(&announced_tip.hash),
                "imported native block announce"
            );
            return NativeSyncImportCompletion::Announce {
                peer_id,
                advanced: true,
            };
        }
        Ok(false) => {
            let known_verified = match node.has_verified_header_hash(&announced_tip.hash) {
                Ok(known_verified) => known_verified,
                Err(err) => {
                    warn!(
                        height = announced_height,
                        hash = %hex32(&announced_tip.hash),
                        error = %err,
                        "failed to check known native block announce for sync evidence"
                    );
                    false
                }
            };
            let local_best = node.best_fork_choice_tip();
            if !native_fork_choice_tip_better_than(announced_tip, local_best) {
                if known_verified {
                    let local_height = local_best.height;
                    node.clear_hash_anchored_sync_target_to_local_tip(
                        announced_height,
                        announced_tip.hash,
                        "non-winning native sync announce",
                    );
                    node.observe_verified_sync_peer_height(local_height);
                    debug!(
                        peer = %hex32(&peer_id),
                        height = announced_height,
                        hash = %hex32(&announced_tip.hash),
                        local_height,
                        "ignored verified non-winning native sync announce"
                    );
                } else {
                    debug!(
                        peer = %hex32(&peer_id),
                        height = announced_height,
                        hash = %hex32(&announced_tip.hash),
                        local_height = local_best.height,
                        "ignored unverified non-winning native sync announce"
                    );
                }
                return unchanged;
            }
            if let Some(observed_height) =
                native_mining_sync_observed_peer_height(NativeMiningSyncEvidenceInput {
                    verified_new_progress: false,
                    verified_known_at_or_below_local_best: known_verified,
                    local_best_height: local_best.height,
                    peer_best_height: announced_height,
                    stopped_on_error: false,
                })
            {
                node.observe_verified_sync_peer_tip(
                    Some(peer_id),
                    observed_height,
                    (observed_height == announced_height).then_some(announced_tip.hash),
                );
            }
            // The worker still owns the import slot. Observing a newer
            // unverified tip here would mistake this very announcement for
            // an in-progress recovery and leave an overtaken target stuck.
            // Schedule only after releasing both owners in the event loop.
            return NativeSyncImportCompletion::MissingAncestry {
                peer_id,
                height: announced_height,
                hash: announced_tip.hash,
                unverified: !known_verified,
            };
        }
        Err(err) => {
            handle_native_sync_terminal_target_failure(
                node.as_ref(),
                peer_id,
                Some((announced_height, announced_tip.hash)),
                "invalid native block announce",
            );
            warn!(
                height = announced_height,
                hash = %hex32(&announced_tip.hash),
                error = %err,
                "failed to import native block announce"
            );
        }
    }
    unchanged
}

pub(crate) fn admit_known_native_block_locator(
    node: &Arc<NativeNode>,
    peer_id: PeerId,
    known: &NativeBlockMeta,
) -> bool {
    admit_known_native_block_locator_tip(
        node,
        peer_id,
        NativeForkChoiceTip {
            height: known.height,
            hash: known.hash,
            cumulative_work: known.cumulative_work,
        },
    )
}

fn admit_known_native_block_locator_tip(
    node: &Arc<NativeNode>,
    peer_id: PeerId,
    known: NativeForkChoiceTip,
) -> bool {
    let local_best = node.best_fork_choice_tip();
    if !native_fork_choice_tip_better_than(known, local_best) {
        node.clear_hash_anchored_sync_target_to_local_tip(
            known.height,
            known.hash,
            "known non-winning native block locator",
        );
        node.refresh_mining_sync_gate();
        debug!(
            peer = %hex32(&peer_id),
            height = known.height,
            hash = %hex32(&known.hash),
            local_height = local_best.height,
            "ignored known non-winning native block locator"
        );
        return false;
    }
    true
}

/// Rebuild the locator from the exact persisted metadata before a known block
/// can receive fork-choice credit. This deliberately does not consult the
/// outbound send cache: the block hash alone must not make a different
/// canonical body acceptable under the same cache key.
pub(crate) fn validate_known_native_block_body_locator(
    known: &NativeBlockMeta,
    received: &NativeBlockBodyLocator,
) -> Result<()> {
    let (_, expected) = native_block_body_bytes_and_locator(known)
        .context("encode exact stored native block body for known locator")?;
    if expected != *received {
        return Err(anyhow!(
            "known native block locator conflicts with exact stored canonical body"
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativePeerPendingProofAdmissionRejection {
    Cooldown,
    RateLimited,
    PerPeerOutstanding,
    QueueFull,
    QueueBytes,
    PeerStateFull,
}

impl NativePeerPendingProofAdmissionRejection {
    fn label(self) -> &'static str {
        match self {
            Self::Cooldown => "invalid_proof_cooldown",
            Self::RateLimited => "proof_rate_limited",
            Self::PerPeerOutstanding => "per_peer_proof_outstanding",
            Self::QueueFull => "proof_queue_full",
            Self::QueueBytes => "proof_queue_bytes",
            Self::PeerStateFull => "proof_peer_state_full",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct NativePeerPendingProofState {
    window_started_at: Instant,
    window_count: u32,
    cooldown_until: Option<Instant>,
    outstanding: usize,
    last_seen: Instant,
}

struct NativeQueuedPendingProof {
    peer_id: PeerId,
    pending: PendingAction,
    semantic_id: ActionSemanticId48,
    admission_guard: NativePendingProofAdmissionGuard,
    encoded_bytes: usize,
}

#[derive(Default)]
pub(crate) struct NativePeerPendingProofQueue {
    per_peer: BTreeMap<PeerId, VecDeque<NativeQueuedPendingProof>>,
    ready_peers: VecDeque<PeerId>,
    ready_set: BTreeSet<PeerId>,
    peer_state: BTreeMap<PeerId, NativePeerPendingProofState>,
    queued: usize,
    queued_bytes: usize,
    active: bool,
}

impl NativePeerPendingProofQueue {
    fn purge_peer_state(&mut self, now: Instant) {
        self.peer_state.retain(|_, state| {
            state.outstanding != 0
                || now.saturating_duration_since(state.last_seen)
                    < NATIVE_PEER_PENDING_PROOF_STATE_TTL
        });
    }

    fn admit(
        &mut self,
        peer_id: PeerId,
        pending: PendingAction,
        admission_guard: NativePendingProofAdmissionGuard,
        now: Instant,
    ) -> std::result::Result<(), NativePeerPendingProofAdmissionRejection> {
        self.purge_peer_state(now);
        if !self.peer_state.contains_key(&peer_id)
            && self.peer_state.len() >= MAX_NATIVE_PEER_PENDING_PROOF_RATE_PEERS
        {
            let evict = self
                .peer_state
                .iter()
                .filter(|(_, state)| state.outstanding == 0)
                .min_by_key(|(_, state)| state.last_seen)
                .map(|(peer, _)| *peer);
            let Some(evict) = evict else {
                return Err(NativePeerPendingProofAdmissionRejection::PeerStateFull);
            };
            self.peer_state.remove(&evict);
        }
        let state = self
            .peer_state
            .entry(peer_id)
            .or_insert(NativePeerPendingProofState {
                window_started_at: now,
                window_count: 0,
                cooldown_until: None,
                outstanding: 0,
                last_seen: now,
            });
        state.last_seen = now;
        if state.cooldown_until.is_some_and(|until| until > now) {
            return Err(NativePeerPendingProofAdmissionRejection::Cooldown);
        }
        state.cooldown_until = None;
        if now.saturating_duration_since(state.window_started_at)
            >= NATIVE_PEER_PENDING_PROOF_RATE_WINDOW
        {
            state.window_started_at = now;
            state.window_count = 0;
        }
        if state.window_count >= MAX_NATIVE_PEER_PENDING_PROOFS_PER_WINDOW {
            return Err(NativePeerPendingProofAdmissionRejection::RateLimited);
        }
        if state.outstanding >= MAX_NATIVE_PEER_PENDING_PROOF_OUTSTANDING_PER_PEER {
            return Err(NativePeerPendingProofAdmissionRejection::PerPeerOutstanding);
        }
        if self.queued >= MAX_NATIVE_PEER_PENDING_PROOF_QUEUE {
            return Err(NativePeerPendingProofAdmissionRejection::QueueFull);
        }
        let encoded_bytes = pending.encoded_size();
        let Some(next_bytes) = self.queued_bytes.checked_add(encoded_bytes) else {
            return Err(NativePeerPendingProofAdmissionRejection::QueueBytes);
        };
        if next_bytes > MAX_NATIVE_PEER_PENDING_PROOF_QUEUE_BYTES {
            return Err(NativePeerPendingProofAdmissionRejection::QueueBytes);
        }
        state.window_count = state.window_count.saturating_add(1);
        state.outstanding = state.outstanding.saturating_add(1);
        self.queued = self.queued.saturating_add(1);
        self.queued_bytes = next_bytes;
        self.per_peer
            .entry(peer_id)
            .or_default()
            .push_back(NativeQueuedPendingProof {
                peer_id,
                pending,
                semantic_id: admission_guard.semantic_id(),
                admission_guard,
                encoded_bytes,
            });
        if self.ready_set.insert(peer_id) {
            self.ready_peers.push_back(peer_id);
        }
        Ok(())
    }

    fn pop_next(&mut self) -> Option<NativeQueuedPendingProof> {
        if self.active {
            return None;
        }
        let peer_id = self.ready_peers.pop_front()?;
        self.ready_set.remove(&peer_id);
        let queue = self.per_peer.get_mut(&peer_id)?;
        let job = queue.pop_front()?;
        self.queued = self.queued.saturating_sub(1);
        self.queued_bytes = self.queued_bytes.saturating_sub(job.encoded_bytes);
        self.active = true;
        if queue.is_empty() {
            self.per_peer.remove(&peer_id);
        } else if self.ready_set.insert(peer_id) {
            self.ready_peers.push_back(peer_id);
        }
        Some(job)
    }

    fn finish(&mut self, peer_id: PeerId, deterministic_invalid: bool, now: Instant) {
        self.active = false;
        if let Some(state) = self.peer_state.get_mut(&peer_id) {
            state.outstanding = state.outstanding.saturating_sub(1);
            state.last_seen = now;
            if deterministic_invalid {
                state.cooldown_until = now.checked_add(NATIVE_PEER_INVALID_PROOF_COOLDOWN);
            }
        }
        self.purge_peer_state(now);
    }

    #[cfg(test)]
    pub(crate) fn reserved_items(&self) -> usize {
        self.queued.saturating_add(usize::from(self.active))
    }

    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.queued_bytes
    }
}

#[derive(Clone, Copy, Debug)]
struct NativePeerPendingProofCompletion {
    peer_id: PeerId,
    deterministic_invalid: bool,
}

fn spawn_next_peer_pending_proof(
    queue: &mut NativePeerPendingProofQueue,
    node: &Arc<NativeNode>,
    completion_tx: &tokio::sync::mpsc::Sender<NativePeerPendingProofCompletion>,
) {
    let Some(job) = queue.pop_next() else {
        return;
    };
    let admission_node = Arc::clone(node);
    let completion_tx = completion_tx.clone();
    tokio::spawn(async move {
        let NativeQueuedPendingProof {
            peer_id,
            pending,
            semantic_id,
            admission_guard: _admission_guard,
            encoded_bytes: _,
        } = job;
        let tx_hash = pending.tx_hash;
        let peer_permit = Arc::clone(&admission_node.peer_pending_proof_admission_semaphore)
            .acquire_owned()
            .await;
        let permit = Arc::clone(&admission_node.pending_proof_admission_semaphore)
            .acquire_owned()
            .await;
        let mut deterministic_invalid = false;
        match (peer_permit, permit) {
            (Ok(_peer_permit), Ok(_permit)) => {
                let worker_node = Arc::clone(&admission_node);
                let worker_pending = pending.clone();
                match tokio::task::spawn_blocking(move || {
                    worker_node
                        .stage_relayed_pending_action_with_identity(worker_pending, semantic_id)
                })
                .await
                {
                    Ok(Ok(Some(staged))) => {
                        #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
                        poseidon2_v8_verifier::retained_carrier_event(
                            "peer_pending_action_staged",
                            Some(peer_id),
                            None,
                            None,
                            Some(&staged.encode()),
                        );
                        info!(
                            peer = %hex32(&peer_id),
                            tx_hash = %hex48(tx_hash.as_bytes()),
                            "staged native pending action from peer relay"
                        );
                        admission_node.broadcast_pending_action(&staged);
                    }
                    Ok(Ok(None)) => {
                        debug!(
                            peer = %hex32(&peer_id),
                            tx_hash = %hex48(tx_hash.as_bytes()),
                            "ignored duplicate native pending action relay"
                        );
                    }
                    Ok(Err(err)) => {
                        let parent_hash = admission_node.best_tip().1;
                        deterministic_invalid = admission_node
                            .rejected_pending_action_is_cached(&parent_hash, &semantic_id);
                        warn!(
                            peer = %hex32(&peer_id),
                            tx_hash = %hex48(tx_hash.as_bytes()),
                            deterministic_invalid,
                            error = %err,
                            "rejecting invalid native pending proof relay"
                        );
                    }
                    Err(err) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            tx_hash = %hex48(tx_hash.as_bytes()),
                            error = %err,
                            "native pending proof admission worker failed"
                        );
                    }
                }
            }
            _ => warn!("native pending proof admission semaphore closed"),
        }
        let _ = completion_tx
            .send(NativePeerPendingProofCompletion {
                peer_id,
                deterministic_invalid,
            })
            .await;
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativePeerNonProofAdmissionRejection {
    PerPeerOutstanding,
    QueueFull,
    QueueBytes,
}

impl NativePeerNonProofAdmissionRejection {
    fn label(self) -> &'static str {
        match self {
            Self::PerPeerOutstanding => "per_peer_non_proof_outstanding",
            Self::QueueFull => "non_proof_queue_full",
            Self::QueueBytes => "non_proof_queue_bytes",
        }
    }
}

struct NativeQueuedNonProofPendingAction {
    peer_id: PeerId,
    pending: PendingAction,
    encoded_bytes: usize,
}

#[derive(Default)]
pub(crate) struct NativePeerNonProofQueue {
    per_peer: BTreeMap<PeerId, VecDeque<NativeQueuedNonProofPendingAction>>,
    ready_peers: VecDeque<PeerId>,
    ready_set: BTreeSet<PeerId>,
    active_peers: BTreeSet<PeerId>,
    outstanding_per_peer: BTreeMap<PeerId, usize>,
    reserved_items: usize,
    reserved_bytes: usize,
    active: usize,
}

impl NativePeerNonProofQueue {
    pub(crate) fn admit(
        &mut self,
        peer_id: PeerId,
        pending: PendingAction,
    ) -> std::result::Result<(), NativePeerNonProofAdmissionRejection> {
        let encoded_bytes = pending.encoded_size();
        self.admit_with_encoded_bytes(peer_id, pending, encoded_bytes)
    }

    fn admit_with_encoded_bytes(
        &mut self,
        peer_id: PeerId,
        pending: PendingAction,
        encoded_bytes: usize,
    ) -> std::result::Result<(), NativePeerNonProofAdmissionRejection> {
        let peer_outstanding = self
            .outstanding_per_peer
            .get(&peer_id)
            .copied()
            .unwrap_or(0);
        if peer_outstanding >= MAX_NATIVE_PEER_NON_PROOF_OUTSTANDING_PER_PEER {
            return Err(NativePeerNonProofAdmissionRejection::PerPeerOutstanding);
        }
        if self.reserved_items >= MAX_NATIVE_PEER_NON_PROOF_QUEUE {
            return Err(NativePeerNonProofAdmissionRejection::QueueFull);
        }
        let Some(next_bytes) = self.reserved_bytes.checked_add(encoded_bytes) else {
            return Err(NativePeerNonProofAdmissionRejection::QueueBytes);
        };
        if next_bytes > MAX_NATIVE_PEER_NON_PROOF_QUEUE_BYTES {
            return Err(NativePeerNonProofAdmissionRejection::QueueBytes);
        }

        self.reserved_items = self.reserved_items.saturating_add(1);
        self.reserved_bytes = next_bytes;
        self.outstanding_per_peer
            .insert(peer_id, peer_outstanding.saturating_add(1));
        self.per_peer
            .entry(peer_id)
            .or_default()
            .push_back(NativeQueuedNonProofPendingAction {
                peer_id,
                pending,
                encoded_bytes,
            });
        if !self.active_peers.contains(&peer_id) && self.ready_set.insert(peer_id) {
            self.ready_peers.push_back(peer_id);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn admit_charged_for_test(
        &mut self,
        peer_id: PeerId,
        pending: PendingAction,
        encoded_bytes: usize,
    ) -> std::result::Result<(), NativePeerNonProofAdmissionRejection> {
        self.admit_with_encoded_bytes(peer_id, pending, encoded_bytes)
    }

    fn pop_next(&mut self) -> Option<NativeQueuedNonProofPendingAction> {
        if self.active >= MAX_NATIVE_PEER_NON_PROOF_ADMISSIONS_IN_FLIGHT {
            return None;
        }
        while let Some(peer_id) = self.ready_peers.pop_front() {
            self.ready_set.remove(&peer_id);
            if self.active_peers.contains(&peer_id) {
                continue;
            }
            let Some(queue) = self.per_peer.get_mut(&peer_id) else {
                continue;
            };
            let Some(job) = queue.pop_front() else {
                self.per_peer.remove(&peer_id);
                continue;
            };
            if queue.is_empty() {
                self.per_peer.remove(&peer_id);
            }
            self.active = self.active.saturating_add(1);
            self.active_peers.insert(peer_id);
            return Some(job);
        }
        None
    }

    pub(crate) fn finish(&mut self, peer_id: PeerId, encoded_bytes: usize) {
        if !self.active_peers.remove(&peer_id) {
            return;
        }
        self.active = self.active.saturating_sub(1);
        self.reserved_items = self.reserved_items.saturating_sub(1);
        self.reserved_bytes = self.reserved_bytes.saturating_sub(encoded_bytes);
        if let Some(outstanding) = self.outstanding_per_peer.get_mut(&peer_id) {
            *outstanding = outstanding.saturating_sub(1);
            if *outstanding == 0 {
                self.outstanding_per_peer.remove(&peer_id);
            }
        }
        if self.per_peer.contains_key(&peer_id) && self.ready_set.insert(peer_id) {
            self.ready_peers.push_back(peer_id);
        }
    }

    #[cfg(test)]
    pub(crate) fn reserved_items(&self) -> usize {
        self.reserved_items
    }

    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    #[cfg(test)]
    pub(crate) fn active(&self) -> usize {
        self.active
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct NativePeerNonProofCompletion {
    pub(crate) peer_id: PeerId,
    pub(crate) encoded_bytes: usize,
}

pub(crate) fn pump_native_peer_non_proof_queue(
    queue: &mut NativePeerNonProofQueue,
    node: &Arc<NativeNode>,
    completion_tx: &tokio::sync::mpsc::Sender<NativePeerNonProofCompletion>,
) {
    while let Some(job) = queue.pop_next() {
        let worker_node = Arc::clone(node);
        let completion_tx = completion_tx.clone();
        tokio::spawn(async move {
            let NativeQueuedNonProofPendingAction {
                peer_id,
                pending,
                encoded_bytes,
            } = job;
            let tx_hash = pending.tx_hash;
            let stage_node = Arc::clone(&worker_node);
            let staged = tokio::task::spawn_blocking(move || {
                stage_node.stage_relayed_pending_action(pending)
            })
            .await;
            match staged {
                Ok(Ok(Some(staged))) => {
                    info!(
                        peer = %hex32(&peer_id),
                        tx_hash = %hex48(tx_hash.as_bytes()),
                        "staged native non-proof pending action from peer relay"
                    );
                    worker_node.broadcast_pending_action(&staged);
                }
                Ok(Ok(None)) => {
                    debug!(
                        peer = %hex32(&peer_id),
                        tx_hash = %hex48(tx_hash.as_bytes()),
                        "ignored duplicate native non-proof pending action relay"
                    );
                }
                Ok(Err(err)) => {
                    warn!(
                        peer = %hex32(&peer_id),
                        tx_hash = %hex48(tx_hash.as_bytes()),
                        error = %err,
                        "rejecting invalid native non-proof pending action relay"
                    );
                }
                Err(err) => {
                    warn!(
                        peer = %hex32(&peer_id),
                        tx_hash = %hex48(tx_hash.as_bytes()),
                        error = %err,
                        "native non-proof pending action admission worker failed"
                    );
                }
            }
            let _ = completion_tx
                .send(NativePeerNonProofCompletion {
                    peer_id,
                    encoded_bytes,
                })
                .await;
        });
    }
}

/// Perform every cheap, deterministic peer-action check before acquiring a
/// single-flight guard or reserving either fairness queue.  Keeping this as one
/// production preflight prevents inactive decode-only routes and forged
/// embedded action ids from consuming proof, worker, item, or byte budgets.
pub(crate) fn preflight_native_peer_pending_action(
    pending: &PendingAction,
    best_height: u64,
) -> Result<(ActionId48, bool)> {
    ensure_native_v3_active_action_route(pending, false)?;
    validate_native_action_authoring_version_policy(
        best_height,
        pending.binding,
        pending.family_id,
        pending.action_id,
    )?;
    let (tx_hash, _) = validate_pending_action_identity(pending)?;
    Ok((tx_hash, is_shielded_transfer_action(pending)))
}

/// Production peer preflight obtains authority from the receiving node's
/// immutable network and actual genesis before reserving any proof work.
pub(crate) fn preflight_native_peer_pending_action_for_node(
    node: &NativeNode,
    pending: &PendingAction,
    best_height: u64,
) -> Result<(ActionId48, bool)> {
    ensure_native_v3_active_action_route(pending, false)?;
    node.validate_network_action_authoring_version_policy(
        best_height,
        pending.binding,
        pending.family_id,
        pending.action_id,
    )?;
    let (tx_hash, _) = validate_pending_action_identity(pending)?;
    Ok((tx_hash, is_shielded_transfer_action(pending)))
}

pub(crate) const NATIVE_PENDING_ACTION_V3_FAMILY_ID_OFFSET: usize = 52;
pub(crate) const NATIVE_PENDING_ACTION_V3_ACTION_ID_OFFSET: usize = 54;
pub(crate) const NATIVE_PENDING_ACTION_V3_FIXED_PREFIX_BYTES: usize = 56;
pub(crate) const NATIVE_PENDING_ACTION_V3_CIRCUIT_OFFSET: usize = 48;
pub(crate) const NATIVE_PENDING_ACTION_V3_CRYPTO_OFFSET: usize = 50;

#[cfg(test)]
std::thread_local! {
    pub(crate) static NATIVE_PENDING_ACTION_PEER_FULL_DECODE_INVOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Read only the fixed SCALE prefix (ActionId48, version binding, family, and
/// action ids) before the decoder can allocate any of PendingAction's vectors.
/// The discriminator admits the canonical inline transfer route and rejects
/// decode-only sidecar, candidate, and bridge routes before full decoding.
pub(crate) fn prefilter_native_peer_pending_action_route(
    action: &[u8],
    action_height: u64,
) -> Result<()> {
    let (binding, family_id, action_id) = native_peer_pending_action_route_prefix(action)?;
    validate_native_action_version_at_height(action_height, binding, family_id, action_id)
}

pub(crate) fn prefilter_native_peer_pending_action_route_for_node(
    node: &NativeNode,
    action: &[u8],
    action_height: u64,
) -> Result<()> {
    let (binding, family_id, action_id) = native_peer_pending_action_route_prefix(action)?;
    node.validate_network_action_version_at_height(action_height, binding, family_id, action_id)
}

/// Parse only the fixed prefix; vector decoding must follow the authority gate.
fn native_peer_pending_action_route_prefix(
    action: &[u8],
) -> Result<(KernelVersionBinding, u16, u16)> {
    if action.len() < NATIVE_PENDING_ACTION_V3_FIXED_PREFIX_BYTES {
        return Err(anyhow!(
            "native V3 pending action is truncated before its fixed route prefix: {} < {}",
            action.len(),
            NATIVE_PENDING_ACTION_V3_FIXED_PREFIX_BYTES
        ));
    }
    let family_id = u16::from_le_bytes([
        action[NATIVE_PENDING_ACTION_V3_FAMILY_ID_OFFSET],
        action[NATIVE_PENDING_ACTION_V3_FAMILY_ID_OFFSET + 1],
    ]);
    let action_id = u16::from_le_bytes([
        action[NATIVE_PENDING_ACTION_V3_ACTION_ID_OFFSET],
        action[NATIVE_PENDING_ACTION_V3_ACTION_ID_OFFSET + 1],
    ]);
    ensure_native_v3_active_action_route_ids(family_id, action_id, false)?;
    let binding = KernelVersionBinding {
        circuit: u16::from_le_bytes([
            action[NATIVE_PENDING_ACTION_V3_CIRCUIT_OFFSET],
            action[NATIVE_PENDING_ACTION_V3_CIRCUIT_OFFSET + 1],
        ]),
        crypto: u16::from_le_bytes([
            action[NATIVE_PENDING_ACTION_V3_CRYPTO_OFFSET],
            action[NATIVE_PENDING_ACTION_V3_CRYPTO_OFFSET + 1],
        ]),
    };
    Ok((binding, family_id, action_id))
}

pub(crate) fn decode_native_peer_pending_action_v3(
    action: &[u8],
    action_height: u64,
) -> Result<PendingAction> {
    prefilter_native_peer_pending_action_route(action, action_height)?;
    #[cfg(test)]
    NATIVE_PENDING_ACTION_PEER_FULL_DECODE_INVOCATIONS.with(|count| count.set(count.get() + 1));
    decode_pending_action_v3_exact(action, "native pending action relay")
}

pub(crate) fn decode_native_peer_pending_action_v3_for_node(
    node: &NativeNode,
    action: &[u8],
    action_height: u64,
) -> Result<PendingAction> {
    prefilter_native_peer_pending_action_route_for_node(node, action, action_height)?;
    #[cfg(test)]
    NATIVE_PENDING_ACTION_PEER_FULL_DECODE_INVOCATIONS.with(|count| count.set(count.get() + 1));
    decode_pending_action_v3_exact(action, "native pending action relay")
}

#[cfg(test)]
mod launch_peer_source_tests {
    use super::*;

    #[test]
    fn empty_launch_registry_rejects_peer_routes_before_payload_decode() {
        let directory = tempfile::tempdir().unwrap();
        let node = NativeNode::open(NativeConfig {
            network: NativeNetworkIdentity::development(),
            dev: true,
            tmp: false,
            base_path: directory.path().to_owned(),
            db_path: directory.path().join("native-chain.sled"),
            rpc_addr: "127.0.0.1:0".parse().unwrap(),
            p2p_listen_addr: "127.0.0.1:0".into(),
            node_name: "launch-peer-source-test".into(),
            rpc_methods: "safe".into(),
            rpc_external: false,
            rpc_cors: None,
            public_rpc_limits: Default::default(),
            seeds: Vec::new(),
            max_peers: 0,
            mine: false,
            mine_threads: 1,
            bootstrap_mining_authoring: true,
            miner_address: None,
            solo_payout_schedule: None,
            pow_bits: NATIVE_DEV_POW_BITS,
        })
        .unwrap();
        for (binding, action_id) in [
            (
                protocol_versioning::launch_candidate::RP06_VERSION_BINDING,
                RP06_ACTION_ID,
            ),
            (
                protocol_versioning::launch_candidate::HTLC_VERSION_BINDING,
                HTLC_ACTION_ID,
            ),
            (
                protocol_versioning::launch_candidate::PRIVATE_SPEND_VERSION_BINDING,
                PRIVATE_SPEND_ACTION_ID,
            ),
        ] {
            let mut prefix = vec![0; NATIVE_PENDING_ACTION_V3_FIXED_PREFIX_BYTES];
            prefix[NATIVE_PENDING_ACTION_V3_CIRCUIT_OFFSET..NATIVE_PENDING_ACTION_V3_CRYPTO_OFFSET]
                .copy_from_slice(&binding.circuit.to_le_bytes());
            prefix
                [NATIVE_PENDING_ACTION_V3_CRYPTO_OFFSET..NATIVE_PENDING_ACTION_V3_FAMILY_ID_OFFSET]
                .copy_from_slice(&binding.crypto.to_le_bytes());
            prefix[NATIVE_PENDING_ACTION_V3_FAMILY_ID_OFFSET
                ..NATIVE_PENDING_ACTION_V3_ACTION_ID_OFFSET]
                .copy_from_slice(&FAMILY_SHIELDED_POOL.to_le_bytes());
            prefix[NATIVE_PENDING_ACTION_V3_ACTION_ID_OFFSET
                ..NATIVE_PENDING_ACTION_V3_FIXED_PREFIX_BYTES]
                .copy_from_slice(&action_id.to_le_bytes());
            NATIVE_PENDING_ACTION_PEER_FULL_DECODE_INVOCATIONS.with(|count| count.set(0));
            let error = decode_native_peer_pending_action_v3_for_node(node.as_ref(), &prefix, 1)
                .unwrap_err();
            assert!(error
                .to_string()
                .contains("no active source-owned proof capability"));
            NATIVE_PENDING_ACTION_PEER_FULL_DECODE_INVOCATIONS
                .with(|count| assert_eq!(count.get(), 0));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeSyncRangeLoadAdmissionRejection {
    PeerOutstanding,
    QueueFull,
}

impl NativeSyncRangeLoadAdmissionRejection {
    fn label(self) -> &'static str {
        match self {
            Self::PeerOutstanding => "peer_range_load_outstanding",
            Self::QueueFull => "range_load_queue_full",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct NativeQueuedSyncRangeLoad {
    peer_id: PeerId,
    range: NativeSyncRange,
}

#[derive(Default)]
pub(crate) struct NativeSyncRangeLoadQueue {
    waiting: VecDeque<NativeQueuedSyncRangeLoad>,
    outstanding_peers: BTreeSet<PeerId>,
    active_peers: BTreeMap<PeerId, NativeSyncRange>,
    active: usize,
    reserved_bytes: usize,
}

impl NativeSyncRangeLoadQueue {
    pub(crate) fn admit(
        &mut self,
        peer_id: PeerId,
        range: NativeSyncRange,
    ) -> std::result::Result<(), NativeSyncRangeLoadAdmissionRejection> {
        if self.outstanding_peers.contains(&peer_id) {
            return Err(NativeSyncRangeLoadAdmissionRejection::PeerOutstanding);
        }
        if self.outstanding_peers.len() >= MAX_NATIVE_SYNC_RANGE_LOAD_QUEUE {
            return Err(NativeSyncRangeLoadAdmissionRejection::QueueFull);
        }
        self.outstanding_peers.insert(peer_id);
        self.waiting
            .push_back(NativeQueuedSyncRangeLoad { peer_id, range });
        Ok(())
    }

    fn pop_next(&mut self) -> Option<NativeQueuedSyncRangeLoad> {
        if self.active >= MAX_NATIVE_SYNC_RANGE_LOADS_IN_FLIGHT {
            return None;
        }
        let next_reserved = self
            .reserved_bytes
            .checked_add(NATIVE_SYNC_RANGE_LOAD_RESERVATION_BYTES)?;
        if next_reserved > MAX_NATIVE_SYNC_RANGE_LOAD_RESERVED_BYTES {
            return None;
        }
        let job = self.waiting.pop_front()?;
        if self.active_peers.contains_key(&job.peer_id) {
            self.waiting.push_front(job);
            return None;
        }
        self.active_peers.insert(job.peer_id, job.range);
        self.active = self.active.saturating_add(1);
        self.reserved_bytes = next_reserved;
        Some(job)
    }

    fn release_active(&mut self, peer_id: PeerId, range: NativeSyncRange) -> bool {
        if self.active_peers.get(&peer_id) != Some(&range) {
            return false;
        }
        self.active_peers.remove(&peer_id);
        self.active = self.active.saturating_sub(1);
        self.reserved_bytes = self
            .reserved_bytes
            .saturating_sub(NATIVE_SYNC_RANGE_LOAD_RESERVATION_BYTES);
        true
    }

    fn finish(&mut self, peer_id: PeerId, range: NativeSyncRange) -> bool {
        if !self.release_active(peer_id, range) {
            return false;
        }
        self.outstanding_peers.remove(&peer_id);
        true
    }

    fn finish_and_requeue(&mut self, peer_id: PeerId, range: NativeSyncRange) -> bool {
        if !self.release_active(peer_id, range) {
            return false;
        }
        // The original admission remains owned while this same range waits.
        // Only its active worker and materialized-byte reservation are released.
        self.waiting
            .push_back(NativeQueuedSyncRangeLoad { peer_id, range });
        true
    }

    #[cfg(test)]
    pub(crate) fn pop_next_for_test(&mut self) -> Option<(PeerId, NativeSyncRange)> {
        self.pop_next().map(|job| (job.peer_id, job.range))
    }

    #[cfg(test)]
    pub(crate) fn finish_for_test(&mut self, peer_id: PeerId) {
        if let Some(range) = self.active_peers.get(&peer_id).copied() {
            self.finish(peer_id, range);
        }
    }

    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.waiting.len()
    }

    #[cfg(test)]
    pub(crate) fn active(&self) -> usize {
        self.active
    }

    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    #[cfg(test)]
    pub(crate) fn outstanding(&self) -> usize {
        self.outstanding_peers.len()
    }
}

#[derive(Clone, Copy, Debug)]
struct NativeSyncRangeLoadCompletion {
    peer_id: PeerId,
    range: NativeSyncRange,
    deferred: bool,
}

fn pump_native_sync_range_load_queue(
    queue: &mut NativeSyncRangeLoadQueue,
    node: &Arc<NativeNode>,
    sync_tx: &ProtocolSender,
    completion_tx: &tokio::sync::mpsc::Sender<NativeSyncRangeLoadCompletion>,
) {
    while let Some(job) = queue.pop_next() {
        let response_node = Arc::clone(node);
        let range_node = Arc::clone(node);
        let response_tx = sync_tx.clone();
        let completion_tx = completion_tx.clone();
        tokio::spawn(async move {
            let NativeQueuedSyncRangeLoad { peer_id, range } = job;
            let from_height = range.from_height;
            let to_height = range.to_height;
            let load_task = tokio::spawn(async move {
                let load_started = Instant::now();
                match tokio::task::spawn_blocking(move || {
                    let (best_height, blocks, oversized_first_block) =
                        range_node.sync_response_block_range(from_height, to_height)?;
                    let oversized_locator = match oversized_first_block {
                        Some(offer) => {
                            let encoded = range_node
                                .block_body_send_cache
                                .lock()
                                .load_or_encode(&range_node, offer.block_hash)?;
                            if range_node.hash_by_height(offer.height)? != Some(offer.block_hash) {
                                return Err(anyhow!(
                                    "oversized native sync block changed canonicality during locator preparation"
                                ));
                            }
                            Some(encoded.locator.clone())
                        }
                        None => None,
                    };
                    Ok::<_, anyhow::Error>((best_height, blocks, oversized_locator))
                })
                .await
                {
                    Ok(Ok((best_height, blocks, oversized_locator))) => {
                        info!(
                            from_height,
                            to_height,
                            block_count = blocks.len(),
                            load_elapsed_ms = load_started.elapsed().as_millis(),
                            "loaded admitted native sync block range"
                        );
                        if let Some(locator) = oversized_locator {
                            let message = NativeSyncMessage::ResponseLocators {
                                best_height,
                                blocks: vec![locator],
                            };
                            let payload = match encode_sync_message(&message) {
                                Ok(payload) => payload,
                                Err(err) => {
                                    warn!(error = %err, "failed to encode oversized native sync locator response");
                                    return false;
                                }
                            };
                            if let Err(err) = response_tx
                                .send(DirectedProtocolMessage {
                                    target: Some(peer_id),
                                    message: ProtocolMessage {
                                        protocol: NATIVE_SYNC_PROTOCOL_ID,
                                        payload,
                                    },
                                })
                                .await
                            {
                                warn!(error = %err, "failed to queue oversized native sync locator response");
                            }
                        } else {
                            send_sync_response_with_sender(
                                &response_node,
                                &response_tx,
                                peer_id,
                                best_height,
                                blocks,
                            )
                            .await;
                        }
                    }
                    Ok(Err(err)) if native_asert_resolution_deferred(&err) => {
                        debug!(peer = %hex32(&peer_id), from_height, to_height,
                            "deferring outbound range for local ASERT ancestry work");
                        return true;
                    }
                    Ok(Err(err)) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            from_height,
                            to_height,
                            error = %err,
                            "failed to load admitted native sync block range"
                        );
                    }
                    Err(err) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            from_height,
                            to_height,
                            error = %err,
                            "native sync block range worker failed"
                        );
                    }
                }
                false
            })
            .await;
            let deferred = match load_task {
                Ok(deferred) => deferred,
                Err(err) => {
                    warn!(
                        peer = %hex32(&peer_id),
                        from_height,
                        to_height,
                        error = %err,
                        "native sync range task panicked; releasing its bounded loader reservation"
                    );
                    false
                }
            };
            let _ = completion_tx
                .send(NativeSyncRangeLoadCompletion {
                    peer_id,
                    range,
                    deferred,
                })
                .await;
        });
    }
}

fn spawn_native_block_announce_import(
    node: Arc<NativeNode>,
    completion_tx: tokio::sync::mpsc::Sender<NativeSyncImportCompletion>,
    peer_id: PeerId,
    meta: NativeBlockMeta,
) {
    tokio::spawn(async move {
        let completion = handle_native_block_announce(&node, peer_id, meta).await;
        node.end_sync_import();
        node.refresh_mining_sync_gate();
        let _ = completion_tx.send(completion).await;
    });
}

fn spawn_completed_native_block_announce_import(
    node: Arc<NativeNode>,
    completion_tx: tokio::sync::mpsc::Sender<NativeSyncImportCompletion>,
    peer_id: PeerId,
    completed: NativeCompletedBlockBody,
) {
    tokio::spawn(async move {
        let decoded =
            tokio::task::spawn_blocking(move || decode_completed_native_block_body(completed))
                .await;
        let completion = match decoded {
            Ok(Ok(meta)) => handle_native_block_announce(&node, peer_id, meta).await,
            Ok(Err(err)) => {
                warn!(
                    peer = %hex32(&peer_id),
                    error = %err,
                    "rejecting invalid reassembled native block body"
                );
                NativeSyncImportCompletion::Announce {
                    peer_id,
                    advanced: false,
                }
            }
            Err(err) => {
                warn!(
                    peer = %hex32(&peer_id),
                    error = %err,
                    "native block body decode worker failed"
                );
                NativeSyncImportCompletion::Announce {
                    peer_id,
                    advanced: false,
                }
            }
        };
        node.end_sync_import();
        node.refresh_mining_sync_gate();
        let _ = completion_tx.send(completion).await;
    });
}

fn spawn_known_native_block_locator_import(
    node: Arc<NativeNode>,
    completion_tx: tokio::sync::mpsc::Sender<NativeSyncImportCompletion>,
    peer_id: PeerId,
    locator: NativeBlockBodyLocator,
) {
    tokio::spawn(async move {
        let known_height = locator.height;
        let known_hash = locator.block_hash;
        let mut deferred_locator = None;
        let mut advanced = false;
        match Arc::clone(&node.block_import_semaphore)
            .acquire_owned()
            .await
        {
            Ok(permit) => {
                let import_node = Arc::clone(&node);
                let promoted = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let result = (|| {
                        let known = import_node.header_by_hash(&known_hash)?.ok_or_else(|| {
                            anyhow!("known native block body disappeared before import")
                        })?;
                        validate_known_native_block_body_locator(&known, &locator)?;
                        import_node.promote_stored_block_if_better(known_hash)
                    })();
                    (result, locator)
                })
                .await;
                let promoted = promoted.map(|(result, locator)| {
                    if result.as_ref().is_err_and(native_asert_resolution_deferred) {
                        deferred_locator = Some(locator);
                    }
                    result
                });
                match promoted {
                    Ok(Ok(true)) => {
                        advanced = true;
                        let (best_height, best_hash) = node.best_tip();
                        node.observe_verified_sync_peer_height(best_height);
                        info!(
                            peer = %hex32(&peer_id),
                            height = best_height,
                            hash = %hex32(&best_hash),
                            "promoted known winning native block locator branch"
                        );
                    }
                    Ok(Ok(false)) => {
                        node.clear_hash_anchored_sync_target_to_local_tip(
                            known_height,
                            known_hash,
                            "known locator lost fork choice before import",
                        );
                        debug!(
                            peer = %hex32(&peer_id),
                            height = known_height,
                            hash = %hex32(&known_hash),
                            "known native block locator no longer wins fork choice"
                        );
                    }
                    Ok(Err(err)) if native_asert_resolution_deferred(&err) => {
                        debug!(peer = %hex32(&peer_id), height = known_height,
                            "deferring known native locator for local ASERT ancestry work");
                    }
                    Ok(Err(err)) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            height = known_height,
                            hash = %hex32(&known_hash),
                            error = %err,
                            "failed to promote known winning native block locator branch"
                        );
                    }
                    Err(err) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            height = known_height,
                            hash = %hex32(&known_hash),
                            error = %err,
                            "known native block locator import worker failed"
                        );
                    }
                }
            }
            Err(_) => warn!("native block import semaphore closed"),
        }
        node.end_sync_import();
        node.refresh_mining_sync_gate();
        let _ = completion_tx
            .send(match deferred_locator {
                Some(locator) => NativeSyncImportCompletion::Deferred {
                    work: NativeSyncImportWork::KnownLocator { peer_id, locator },
                },
                None => NativeSyncImportCompletion::Announce { peer_id, advanced },
            })
            .await;
    });
}

pub(crate) enum NativeSyncImportWork {
    Announce {
        peer_id: PeerId,
        meta: NativeBlockMeta,
    },
    KnownLocator {
        peer_id: PeerId,
        locator: NativeBlockBodyLocator,
    },
    CompletedAnnounce {
        peer_id: PeerId,
        completed: NativeCompletedBlockBody,
    },
    Response {
        peer_id: PeerId,
        best_height: u64,
        response_tip_height: u64,
        response_range: Option<NativeSyncRange>,
        response_tip_hash: Option<[u8; 32]>,
        response_contains_completed_target: bool,
        completed_request: NativeCompletedSyncRequest,
        blocks: Vec<NativeBlockMeta>,
    },
    ChunkRange {
        peer_id: PeerId,
        best_height: u64,
        response_range: NativeSyncRange,
        final_pending_body: bool,
        response_tip_hash: Option<[u8; 32]>,
        response_contains_completed_target: bool,
        completed_request: NativeCompletedSyncRequest,
        completed: NativeCompletedBlockBody,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativeSyncImportRetryIdentity {
    Announce { height: u64, hash: [u8; 32] },
    KnownLocator { height: u64, hash: [u8; 32] },
}

impl NativeSyncImportWork {
    fn retry_identity(&self) -> Option<NativeSyncImportRetryIdentity> {
        match self {
            Self::Announce { meta, .. } => Some(NativeSyncImportRetryIdentity::Announce {
                height: meta.height,
                hash: meta.hash,
            }),
            Self::CompletedAnnounce { completed, .. } => {
                Some(NativeSyncImportRetryIdentity::Announce {
                    height: completed.locator.height,
                    hash: completed.locator.block_hash,
                })
            }
            Self::KnownLocator { locator, .. } => {
                Some(NativeSyncImportRetryIdentity::KnownLocator {
                    height: locator.height,
                    hash: locator.block_hash,
                })
            }
            // Range reports use their existing requester retry path.
            Self::Response { .. } | Self::ChunkRange { .. } => None,
        }
    }

    pub(crate) fn peer_id(&self) -> PeerId {
        match self {
            Self::Announce { peer_id, .. }
            | Self::KnownLocator { peer_id, .. }
            | Self::CompletedAnnounce { peer_id, .. }
            | Self::Response { peer_id, .. }
            | Self::ChunkRange { peer_id, .. } => *peer_id,
        }
    }

    fn reserved_bytes(&self) -> Result<usize> {
        match self {
            Self::Announce { meta, .. } => native_block_meta_materialized_budget_bytes(meta),
            Self::KnownLocator { locator, .. } => usize::try_from(locator.total_len)
                .context("known locator body length does not fit import queue accounting"),
            Self::CompletedAnnounce { completed, .. } | Self::ChunkRange { completed, .. } => {
                Ok(completed.received_bytes)
            }
            Self::Response { blocks, .. } => blocks.iter().try_fold(0usize, |total, block| {
                total
                    .checked_add(native_block_meta_materialized_budget_bytes(block)?)
                    .ok_or_else(|| anyhow!("native sync import queue byte total overflow"))
            }),
        }
    }
}

// Bind the complete encoded body, not just the header hash claimed by a
// peer. Never let an unverified locator stand in for an actual body.
#[derive(PartialEq, Eq)]
enum QueuedNativeAnnouncement {
    Inline(NativeBlockBodyLocator),
    KnownLocator(NativeBlockBodyLocator),
}

#[derive(Default)]
pub(crate) struct NativeSyncImportQueue {
    waiting: VecDeque<(usize, NativeSyncImportWork)>,
    peers: BTreeMap<PeerId, Option<QueuedNativeAnnouncement>>,
    active: Option<(PeerId, usize, Option<NativeSyncImportRetryIdentity>)>,
    reserved_bytes: usize,
}

impl NativeSyncImportQueue {
    pub(crate) fn enqueue(&mut self, work: NativeSyncImportWork) -> Result<()> {
        let peer_id = work.peer_id();
        if self.peers.contains_key(&peer_id) {
            return Err(anyhow!(
                "native peer already has an import queued or active"
            ));
        }
        let announcement = match &work {
            NativeSyncImportWork::Announce { meta, .. } => Some(QueuedNativeAnnouncement::Inline(
                native_block_body_bytes_and_locator(meta)?.1,
            )),
            NativeSyncImportWork::KnownLocator { locator, .. } => {
                Some(QueuedNativeAnnouncement::KnownLocator(locator.clone()))
            }
            // Requested responses each own a request token. A reassembled
            // body's locator is still untrusted until the blocking decoder
            // has checked its chunks. Neither can be coalesced by locator.
            NativeSyncImportWork::Response { .. }
            | NativeSyncImportWork::ChunkRange { .. }
            | NativeSyncImportWork::CompletedAnnounce { .. } => None,
        };
        if announcement.is_some() && self.peers.values().any(|key| key == &announcement) {
            debug!(peer = %hex32(&peer_id), "coalesced redundant native block announcement");
            return Ok(());
        }
        if self.waiting.len() + usize::from(self.active.is_some())
            >= MAX_NATIVE_SYNC_IMPORT_QUEUE_ITEMS
        {
            return Err(anyhow!("native sync import queue item limit reached"));
        }
        let bytes = work.reserved_bytes()?;
        let next_reserved = self
            .reserved_bytes
            .checked_add(bytes)
            .ok_or_else(|| anyhow!("native sync import queue reserved-byte overflow"))?;
        if next_reserved > MAX_NATIVE_SYNC_IMPORT_QUEUE_BYTES {
            return Err(anyhow!("native sync import queue byte limit reached"));
        }
        self.waiting.push_back((bytes, work));
        self.peers.insert(peer_id, announcement);
        self.reserved_bytes = next_reserved;
        Ok(())
    }

    fn has_peer_work(&self, peer_id: PeerId) -> bool {
        self.peers.contains_key(&peer_id)
    }

    fn requeue_deferred(&mut self, work: NativeSyncImportWork) -> Result<()> {
        let peer_id = work.peer_id();
        let Some((active_peer, old_bytes, active_identity)) = self.active else {
            return Err(anyhow!("deferred native import has no active owner"));
        };
        let identity = work.retry_identity();
        if active_peer != peer_id || identity.is_none() || identity != active_identity {
            return Err(anyhow!(
                "deferred native import does not match its active owner"
            ));
        }
        let accounting = (|| {
            let bytes = work.reserved_bytes()?;
            let next_reserved = self
                .reserved_bytes
                .checked_sub(old_bytes)
                .and_then(|total| total.checked_add(bytes))
                .ok_or_else(|| anyhow!("deferred native import reserved-byte overflow"))?;
            if next_reserved > MAX_NATIVE_SYNC_IMPORT_QUEUE_BYTES {
                return Err(anyhow!("deferred native import queue byte limit reached"));
            }
            Ok((bytes, next_reserved))
        })();
        let (bytes, next_reserved) = match accounting {
            Ok(accounting) => accounting,
            Err(error) => {
                // Drop only this matching job if its decoded representation grew
                // beyond the cap. Other admitted peers retain their reservations.
                self.finish(peer_id);
                return Err(error);
            }
        };
        self.active = None;
        self.reserved_bytes = next_reserved;
        // Retain the original peer and item admission while moving its owned
        // work behind waiting peers. This is not fresh network admission.
        self.waiting.push_back((bytes, work));
        Ok(())
    }

    pub(crate) fn pop_front(&mut self) -> Option<NativeSyncImportWork> {
        if self.active.is_some() {
            return None;
        }
        let (bytes, work) = self.waiting.pop_front()?;
        self.active = Some((work.peer_id(), bytes, work.retry_identity()));
        Some(work)
    }

    fn has_ready(&self) -> bool {
        self.active.is_none() && !self.waiting.is_empty()
    }

    pub(crate) fn remove_waiting_peer(&mut self, peer_id: PeerId) -> bool {
        if self
            .active
            .is_some_and(|(active_peer, _, _)| active_peer == peer_id)
        {
            return false;
        }
        let Some(position) = self
            .waiting
            .iter()
            .position(|(_, work)| work.peer_id() == peer_id)
        else {
            return false;
        };
        let Some((bytes, _)) = self.waiting.remove(position) else {
            return false;
        };
        self.peers.remove(&peer_id);
        self.reserved_bytes = self.reserved_bytes.saturating_sub(bytes);
        true
    }

    pub(crate) fn finish(&mut self, peer_id: PeerId) {
        let Some((active_peer, bytes, identity)) = self.active.take() else {
            return;
        };
        if active_peer != peer_id {
            self.active = Some((active_peer, bytes, identity));
            return;
        }
        self.peers.remove(&peer_id);
        self.reserved_bytes = self.reserved_bytes.saturating_sub(bytes);
    }

    #[cfg(test)]
    pub(crate) fn waiting_len(&self) -> usize {
        self.waiting.len()
    }

    #[cfg(test)]
    pub(crate) fn active_peer(&self) -> Option<PeerId> {
        self.active.map(|(peer_id, _, _)| peer_id)
    }

    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }
}

pub(super) fn native_sync_peer_has_pending_body_or_import(
    peer_id: PeerId,
    block_body_transport: &NativeBlockBodyTransport,
    sync_import_queue: &NativeSyncImportQueue,
) -> bool {
    block_body_transport.has_pending_peer_work(peer_id) || sync_import_queue.has_peer_work(peer_id)
}

pub(super) fn native_sync_peer_announce_admission_blocked(
    node: &NativeNode,
    peer_id: PeerId,
    block_body_transport: &NativeBlockBodyTransport,
    sync_import_queue: &NativeSyncImportQueue,
) -> bool {
    native_sync_peer_has_pending_body_or_import(peer_id, block_body_transport, sync_import_queue)
        || node.has_live_outbound_sync_request_for_peer(peer_id)
}

pub(super) enum NativeSyncImportCompletion {
    MissingAncestry {
        peer_id: PeerId,
        height: u64,
        hash: [u8; 32],
        unverified: bool,
    },
    Deferred {
        work: NativeSyncImportWork,
    },
    Announce {
        peer_id: PeerId,
        advanced: bool,
    },
    Response {
        peer_id: PeerId,
        best_height: u64,
        response_tip_height: u64,
        response_range: Option<NativeSyncRange>,
        response_tip_hash: Option<[u8; 32]>,
        response_contains_completed_target: bool,
        completed_request: NativeCompletedSyncRequest,
        result: Result<NativeSyncImportReport, String>,
    },
    ChunkRange {
        peer_id: PeerId,
        best_height: u64,
        response_range: NativeSyncRange,
        final_pending_body: bool,
        response_tip_hash: Option<[u8; 32]>,
        response_contains_completed_target: bool,
        completed_request: NativeCompletedSyncRequest,
        result: Result<Option<NativeSyncImportReport>, String>,
    },
}

impl NativeSyncImportCompletion {
    fn advanced_tip(&self) -> bool {
        match self {
            Self::Announce { advanced, .. } => *advanced,
            Self::Response {
                result: Ok(report), ..
            }
            | Self::ChunkRange {
                result: Ok(Some(report)),
                ..
            } => report.failure.is_none() && report.progress.imported_blocks > 0,
            _ => false,
        }
    }

    fn peer_id(&self) -> PeerId {
        match self {
            Self::Deferred { work } => work.peer_id(),
            Self::MissingAncestry { peer_id, .. }
            | Self::Announce { peer_id, .. }
            | Self::Response { peer_id, .. }
            | Self::ChunkRange { peer_id, .. } => *peer_id,
        }
    }
}

/// Release the completed async import owner before its completion handler can
/// schedule the peer's next sync request and receive the next body.
pub(super) fn finish_native_sync_import_owner(
    queue: &mut NativeSyncImportQueue,
    completion: &NativeSyncImportCompletion,
) {
    queue.finish(completion.peer_id());
}

fn spawn_native_sync_response_import(
    node: Arc<NativeNode>,
    completion_tx: tokio::sync::mpsc::Sender<NativeSyncImportCompletion>,
    peer_id: PeerId,
    best_height: u64,
    response_tip_height: u64,
    response_range: Option<NativeSyncRange>,
    response_tip_hash: Option<[u8; 32]>,
    response_contains_completed_target: bool,
    completed_request: NativeCompletedSyncRequest,
    blocks: Vec<NativeBlockMeta>,
) {
    tokio::spawn(async move {
        let result = match Arc::clone(&node.block_import_semaphore)
            .acquire_owned()
            .await
        {
            Ok(permit) => {
                let import_node = Arc::clone(&node);
                let progress = NativeSyncResponseImportProgress::new(blocks.len());
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    import_native_sync_response_blocks(
                        &import_node,
                        blocks,
                        response_tip_height,
                        progress,
                        completed_request.context.recovery_page,
                    )
                })
                .await
                .map_err(|err| format!("native sync import worker failed: {err}"))
            }
            Err(_) => Err("native block import semaphore closed".to_string()),
        };
        node.end_sync_import();
        node.refresh_mining_sync_gate();
        let _ = completion_tx
            .send(NativeSyncImportCompletion::Response {
                peer_id,
                best_height,
                response_tip_height,
                response_range,
                response_tip_hash,
                response_contains_completed_target,
                completed_request,
                result,
            })
            .await;
    });
}

fn spawn_native_chunk_range_import(
    node: Arc<NativeNode>,
    completion_tx: tokio::sync::mpsc::Sender<NativeSyncImportCompletion>,
    peer_id: PeerId,
    best_height: u64,
    response_range: NativeSyncRange,
    final_pending_body: bool,
    response_tip_hash: Option<[u8; 32]>,
    response_contains_completed_target: bool,
    completed_request: NativeCompletedSyncRequest,
    completed: NativeCompletedBlockBody,
) {
    tokio::spawn(async move {
        #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
        let retained_chunk_block = (completed.locator.height, completed.locator.block_hash);
        let result = match Arc::clone(&node.block_import_semaphore)
            .acquire_owned()
            .await
        {
            Ok(permit) => {
                let import_node = Arc::clone(&node);
                tokio::task::spawn_blocking(
                    move || -> Result<Option<NativeSyncImportReport>, String> {
                        let _permit = permit;
                        let meta =
                            decode_completed_native_block_body(completed).map_err(|err| {
                                format!("invalid reassembled native block body: {err}")
                            })?;
                        #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
                        poseidon2_v8_verifier::retained_carrier_event(
                            "block_body_reassembled",
                            Some(peer_id),
                            Some(meta.height),
                            Some(meta.hash),
                            None,
                        );
                        if native_sync_response_pre_import_disposition(
                            &import_node,
                            best_height,
                            std::slice::from_ref(&meta),
                            completed_request.context.recovery_page,
                        ) == NativeSyncResponsePreImportDisposition::Stale
                        {
                            return Ok(None);
                        }
                        Ok(Some(import_native_sync_response_blocks(
                            &import_node,
                            vec![meta],
                            response_range.to_height,
                            NativeSyncResponseImportProgress::new(1),
                            completed_request.context.recovery_page,
                        )))
                    },
                )
                .await
                .map_err(|err| format!("native chunked sync import worker failed: {err}"))
                .and_then(|result| result)
            }
            Err(_) => Err("native block import semaphore closed".to_string()),
        };
        #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
        if matches!(
            &result,
            Ok(Some(report))
                if report.failure.is_none()
                    && !report.progress.stopped_on_error
                    && report.progress.imported_blocks == 1
        ) {
            poseidon2_v8_verifier::retained_carrier_event(
                "chunk_range_block_imported",
                Some(peer_id),
                Some(retained_chunk_block.0),
                Some(retained_chunk_block.1),
                None,
            );
        }
        node.end_sync_import();
        node.refresh_mining_sync_gate();
        let _ = completion_tx
            .send(NativeSyncImportCompletion::ChunkRange {
                peer_id,
                best_height,
                response_range,
                final_pending_body,
                response_tip_hash,
                response_contains_completed_target,
                completed_request,
                result,
            })
            .await;
    });
}

pub(super) fn pump_native_sync_import_queue(
    queue: &mut NativeSyncImportQueue,
    node: &Arc<NativeNode>,
    sync_tx: &ProtocolSender,
    completion_tx: &tokio::sync::mpsc::Sender<NativeSyncImportCompletion>,
) {
    if !queue.has_ready() || !node.begin_sync_import() {
        return;
    }
    let Some(work) = queue.pop_front() else {
        node.end_sync_import();
        return;
    };
    match work {
        NativeSyncImportWork::Announce { peer_id, meta } => {
            spawn_native_block_announce_import(
                Arc::clone(node),
                completion_tx.clone(),
                peer_id,
                meta,
            );
        }
        NativeSyncImportWork::KnownLocator { peer_id, locator } => {
            spawn_known_native_block_locator_import(
                Arc::clone(node),
                completion_tx.clone(),
                peer_id,
                locator,
            );
        }
        NativeSyncImportWork::CompletedAnnounce { peer_id, completed } => {
            spawn_completed_native_block_announce_import(
                Arc::clone(node),
                completion_tx.clone(),
                peer_id,
                completed,
            );
        }
        NativeSyncImportWork::Response {
            peer_id,
            best_height,
            response_tip_height,
            response_range,
            response_tip_hash,
            response_contains_completed_target,
            completed_request,
            blocks,
        } => {
            spawn_native_sync_response_import(
                Arc::clone(node),
                completion_tx.clone(),
                peer_id,
                best_height,
                response_tip_height,
                response_range,
                response_tip_hash,
                response_contains_completed_target,
                completed_request,
                blocks,
            );
        }
        NativeSyncImportWork::ChunkRange {
            peer_id,
            best_height,
            response_range,
            final_pending_body,
            response_tip_hash,
            response_contains_completed_target,
            completed_request,
            completed,
        } => {
            spawn_native_chunk_range_import(
                Arc::clone(node),
                completion_tx.clone(),
                peer_id,
                best_height,
                response_range,
                final_pending_body,
                response_tip_hash,
                response_contains_completed_target,
                completed_request,
                completed,
            );
        }
    }
}

pub(super) async fn handle_native_sync_import_completion(
    node: &Arc<NativeNode>,
    handle: &ProtocolHandle,
    sync_tx: &ProtocolSender,
    block_body_transport: &mut NativeBlockBodyTransport,
    sync_import_queue: &NativeSyncImportQueue,
    completion: NativeSyncImportCompletion,
) {
    match completion {
        NativeSyncImportCompletion::Announce { .. }
        | NativeSyncImportCompletion::Deferred { .. } => {}
        NativeSyncImportCompletion::MissingAncestry {
            peer_id,
            height,
            hash,
            unverified,
        } => {
            if unverified
                && native_sync_announcement_work_pending(
                    node,
                    peer_id,
                    block_body_transport,
                    sync_import_queue,
                )
            {
                debug!(
                    peer = %hex32(&peer_id),
                    height,
                    "deferring inline native sync scheduling while peer or exact target work is pending"
                );
                return;
            }
            request_missing_blocks(node, sync_tx, peer_id, height, Some(hash), unverified).await;
        }
        NativeSyncImportCompletion::Response {
            peer_id,
            best_height,
            response_tip_height: _,
            response_range,
            response_tip_hash,
            response_contains_completed_target,
            completed_request,
            result,
        } => {
            let report = match result {
                Ok(report) => report,
                Err(err) => {
                    let evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "native sync import worker failure",
                    );
                    if !evicted {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    warn!(peer = %hex32(&peer_id), error = %err, "native sync import worker failed");
                    return;
                }
            };
            if report
                .failure
                .as_ref()
                .is_some_and(|failure| failure.local_deferred)
            {
                node.defer_outbound_sync_request_retry(
                    completed_request.request_target,
                    completed_request.range,
                );
                node.refresh_mining_sync_gate();
                debug!(peer = %hex32(&peer_id), "deferring native sync response for local ASERT ancestry work");
                return;
            }
            let progress = report.progress;
            if let Some(failure) = report.failure {
                warn!(
                    height = failure.height,
                    hash = %hex32(&failure.hash),
                    error = %failure.error,
                    "failed to import native sync block"
                );
            }
            let local_best_height = node.best_height();
            if let Some(observed_height) = native_sync_verified_response_observed_height(
                progress,
                response_range,
                local_best_height,
                completed_request.context.recovery_page,
            ) {
                let verified_peer_best_hash = native_sync_verified_response_tip_hash(
                    best_height,
                    response_range,
                    response_tip_hash,
                );
                node.observe_verified_sync_peer_tip(
                    Some(peer_id),
                    observed_height,
                    (observed_height == best_height)
                        .then_some(verified_peer_best_hash)
                        .flatten(),
                );
            }
            if progress.stopped_on_error {
                let evicted = handle_native_sync_terminal_target_failure(
                    node.as_ref(),
                    peer_id,
                    completed_request.context.target_tip,
                    "invalid native sync response block",
                );
                if !evicted {
                    node.defer_outbound_sync_request_retry(
                        completed_request.request_target,
                        completed_request.range,
                    );
                }
                node.refresh_mining_sync_gate();
                return;
            }
            if response_contains_completed_target
                && !progress.stopped_on_missing_parent
                && progress.attempted_blocks == progress.response_block_count
            {
                if let Some(expected_target) = completed_request.context.target_tip {
                    match node.clear_stored_nonwinning_sync_target_to_local_tip(
                        best_height,
                        expected_target,
                    ) {
                        Ok(true) => {
                            node.reset_sync_reorg_backfill();
                            node.refresh_mining_sync_gate();
                            info!(
                                peer = %hex32(&peer_id),
                                target_height = expected_target.0,
                                target_hash = %hex32(&expected_target.1),
                                local_height = local_best_height,
                                "resolved native sync target from durable non-winning evidence"
                            );
                            return;
                        }
                        Ok(false) => {}
                        Err(err) => {
                            warn!(
                                peer = %hex32(&peer_id),
                                target_height = expected_target.0,
                                target_hash = %hex32(&expected_target.1),
                                error = %err,
                                "failed to resolve processed native sync target from durable storage"
                            );
                        }
                    }
                }
            }
            let (trusted_peer_best_height, _, _) = node.sync_target_tip_snapshot();
            let recovery_required = native_sync_response_should_escalate_reorg_backfill(
                progress,
                local_best_height,
                trusted_peer_best_height,
            );
            if progress.imported_blocks > 0
                && progress.attempted_blocks == progress.response_block_count
                && !progress.stopped_on_error
                && !progress.stopped_on_missing_parent
            {
                reset_sync_reorg_backfill_preserving_partial_prefix(
                    node.as_ref(),
                    peer_id,
                    completed_request,
                    response_range,
                    response_tip_hash,
                    progress,
                );
                info!(
                    imported = progress.imported_blocks,
                    best_height = local_best_height,
                    peer_best_height = best_height,
                    "imported native sync response"
                );
            } else if recovery_required {
                let backfill_blocks = node.escalate_sync_reorg_backfill();
                info!(
                    best_height = local_best_height,
                    peer_best_height = best_height,
                    backfill_blocks,
                    "expanded native sync reorg backfill after unproductive response"
                );
            } else if !progress.had_blocks && best_height > local_best_height {
                debug!(
                    peer = %hex32(&peer_id),
                    best_height,
                    local_best_height,
                    "matched empty native sync response supplied no verified target evidence"
                );
            }
            preserve_native_sync_partial_prefix_progress(
                node.as_ref(),
                peer_id,
                completed_request,
                response_range,
                response_tip_hash,
                progress,
            );
            if progress.should_request_more(local_best_height, trusted_peer_best_height) {
                request_missing_blocks(
                    node,
                    sync_tx,
                    peer_id,
                    trusted_peer_best_height,
                    None,
                    false,
                )
                .await;
            } else if recovery_required {
                queue_missing_blocks_from_sync_target_avoiding(
                    node,
                    sync_tx,
                    Some(completed_request.range),
                    response_range,
                    progress.stopped_on_missing_parent,
                    Some(peer_id),
                    completed_request.request_target,
                    response_tip_hash,
                )
                .await;
            } else {
                queue_missing_blocks_from_sync_target(node, sync_tx).await;
                node.refresh_mining_sync_gate();
            }
        }
        NativeSyncImportCompletion::ChunkRange {
            peer_id,
            best_height,
            response_range,
            final_pending_body,
            response_tip_hash,
            response_contains_completed_target,
            completed_request,
            result,
        } => {
            debug!(peer = %hex32(&peer_id), recovery_page = completed_request.context.recovery_page,
                request_from = completed_request.range.from_height, request_to = completed_request.range.to_height,
                response_from = response_range.from_height, response_to = response_range.to_height,
                completed_target = ?completed_request.context.target_tip, current_target = ?node.sync_target_tip_snapshot(),
                result_class = match &result { Ok(Some(_)) => "verified_report", Ok(None) => "stale", Err(_) => "worker_error" },
                "completed native chunk range result");
            let report = match result {
                Ok(Some(report)) => report,
                Ok(None) => {
                    block_body_transport.abort_peer(peer_id);
                    let evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "stale chunked native sync response",
                    );
                    if !evicted {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    node.refresh_mining_sync_gate();
                    return;
                }
                Err(err) => {
                    block_body_transport.abort_peer(peer_id);
                    let evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "native chunked sync import worker failure",
                    );
                    if !evicted {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    warn!(
                        peer = %hex32(&peer_id),
                        error = %err,
                        "native chunked sync import worker failed"
                    );
                    return;
                }
            };
            if report
                .failure
                .as_ref()
                .is_some_and(|failure| failure.local_deferred)
            {
                let origins = block_body_transport.abort_peer(peer_id);
                complete_native_block_body_range_origins(node.as_ref(), peer_id, &origins);
                node.defer_outbound_sync_request_retry(
                    completed_request.request_target,
                    completed_request.range,
                );
                node.refresh_mining_sync_gate();
                debug!(peer = %hex32(&peer_id), "deferring chunked sync response for local ASERT ancestry work");
                return;
            }
            let progress = report.progress;
            debug!(peer = %hex32(&peer_id), attempted = progress.attempted_blocks,
                response_blocks = progress.response_block_count, imported = progress.imported_blocks,
                stored_noncanonical = progress.stored_noncanonical_blocks,
                missing_parent = progress.stopped_on_missing_parent, stopped_on_error = progress.stopped_on_error,
                recovery_page = completed_request.context.recovery_page,
                "classified native chunk range progress");
            if let Some(failure) = report.failure {
                block_body_transport.abort_peer(peer_id);
                let evicted = handle_native_sync_terminal_target_failure(
                    node.as_ref(),
                    peer_id,
                    completed_request.context.target_tip,
                    "invalid chunked native sync block",
                );
                if !evicted {
                    node.defer_outbound_sync_request_retry(
                        completed_request.request_target,
                        completed_request.range,
                    );
                }
                warn!(
                    peer = %hex32(&peer_id),
                    height = failure.height,
                    hash = %hex32(&failure.hash),
                    error = %failure.error,
                    "failed to import chunked native sync block"
                );
                return;
            }
            if final_pending_body {
                let local_height = node.best_height();
                if let Some(observed_height) = native_sync_verified_response_observed_height(
                    progress,
                    Some(response_range),
                    local_height,
                    completed_request.context.recovery_page,
                ) {
                    let verified_peer_best_hash = native_sync_verified_response_tip_hash(
                        best_height,
                        Some(response_range),
                        response_tip_hash,
                    );
                    node.observe_verified_sync_peer_tip(
                        Some(peer_id),
                        observed_height,
                        (observed_height == best_height)
                            .then_some(verified_peer_best_hash)
                            .flatten(),
                    );
                }
                if progress.stopped_on_error {
                    block_body_transport.abort_peer(peer_id);
                    let evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "invalid chunked native sync block",
                    );
                    if !evicted {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    node.refresh_mining_sync_gate();
                    return;
                }
                if response_contains_completed_target
                    && !progress.stopped_on_missing_parent
                    && progress.attempted_blocks == progress.response_block_count
                {
                    if let Some(expected_target) = completed_request.context.target_tip {
                        match node.clear_stored_nonwinning_sync_target_to_local_tip(
                            best_height,
                            expected_target,
                        ) {
                            Ok(true) => {
                                node.reset_sync_reorg_backfill();
                                node.refresh_mining_sync_gate();
                                info!(
                                    peer = %hex32(&peer_id),
                                    target_height = expected_target.0,
                                    target_hash = %hex32(&expected_target.1),
                                    local_height,
                                    "resolved chunked native sync target from durable non-winning evidence"
                                );
                                return;
                            }
                            Ok(false) => {}
                            Err(err) => {
                                warn!(
                                    peer = %hex32(&peer_id),
                                    target_height = expected_target.0,
                                    target_hash = %hex32(&expected_target.1),
                                    error = %err,
                                    "failed to resolve chunked native sync target from durable storage"
                                );
                            }
                        }
                    }
                }
                let (trusted_peer_best_height, _, _) = node.sync_target_tip_snapshot();
                let recovery_required = native_sync_response_should_escalate_reorg_backfill(
                    progress,
                    local_height,
                    trusted_peer_best_height,
                );
                if progress.imported_blocks > 0
                    && progress.attempted_blocks == progress.response_block_count
                    && !progress.stopped_on_error
                    && !progress.stopped_on_missing_parent
                {
                    reset_sync_reorg_backfill_preserving_partial_prefix(
                        node.as_ref(),
                        peer_id,
                        completed_request,
                        Some(response_range),
                        response_tip_hash,
                        progress,
                    );
                } else if recovery_required {
                    node.escalate_sync_reorg_backfill();
                }
                preserve_native_sync_partial_prefix_progress(
                    node.as_ref(),
                    peer_id,
                    completed_request,
                    Some(response_range),
                    response_tip_hash,
                    progress,
                );
                if progress.should_request_more(local_height, trusted_peer_best_height) {
                    request_missing_blocks(
                        node,
                        sync_tx,
                        peer_id,
                        trusted_peer_best_height,
                        None,
                        false,
                    )
                    .await;
                } else if recovery_required {
                    queue_missing_blocks_from_sync_target_avoiding(
                        node,
                        sync_tx,
                        Some(completed_request.range),
                        Some(response_range),
                        progress.stopped_on_missing_parent,
                        Some(peer_id),
                        completed_request.request_target,
                        response_tip_hash,
                    )
                    .await;
                } else {
                    queue_missing_blocks_from_sync_target(node, sync_tx).await;
                    node.refresh_mining_sync_gate();
                }
            }
            match block_body_transport.start_next(peer_id, Instant::now()) {
                Ok(Some(locator)) => {
                    send_native_block_body_request(block_body_transport, handle, peer_id, &locator)
                        .await;
                }
                Ok(None) => {}
                Err(err) => {
                    debug!(
                        peer = %hex32(&peer_id),
                        error = %err,
                        "deferred next native block body request under global backpressure"
                    );
                }
            }
        }
    }
}

pub(crate) async fn native_sync_loop(node: Arc<NativeNode>, mut handle: ProtocolHandle) {
    let sync_tx = handle.sender();
    let mut block_body_transport = NativeBlockBodyTransport::for_chain(node.config.chain_id());
    let block_body_send_limiter = Arc::new(NativeBlockBodySendLimiter::default());
    let mut block_body_send_queue = NativeBlockBodySendQueue::default();
    let (block_body_send_completion_tx, mut block_body_send_completion_rx) =
        tokio::sync::mpsc::channel(MAX_NATIVE_BLOCK_BODY_SEND_QUEUE_GLOBAL);
    let (sync_import_completion_tx, mut sync_import_completion_rx) =
        tokio::sync::mpsc::channel(MAX_NATIVE_BLOCK_IMPORTS_IN_FLIGHT + 1);
    let mut sync_import_queue = NativeSyncImportQueue::default();
    let mut block_body_request_limiter = NativeBlockBodyRequestLimiter::default();
    let mut best_announce_cache = NativeBestAnnounceCache::default();
    let mut best_announce_preparation = None;
    let immediate_forward = env_bool("HEGEMON_IMMEDIATE_FORWARD");
    let mut forward = NativeImmediateForward::default();
    if immediate_forward {
        info!("immediate forwarding of verified peer tips enabled");
    }
    let mut best_announce = interval(NATIVE_SYNC_BEST_ANNOUNCE_INTERVAL);
    best_announce.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut pending_rebroadcast = interval(NATIVE_SYNC_PENDING_ACTION_REBROADCAST_INTERVAL);
    pending_rebroadcast.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut peer_pending_proof_queue = NativePeerPendingProofQueue::default();
    let (peer_pending_proof_completion_tx, mut peer_pending_proof_completion_rx) =
        tokio::sync::mpsc::channel(MAX_NATIVE_PEER_PENDING_PROOF_QUEUE);
    let mut peer_non_proof_queue = NativePeerNonProofQueue::default();
    let (peer_non_proof_completion_tx, mut peer_non_proof_completion_rx) =
        tokio::sync::mpsc::channel(MAX_NATIVE_PEER_NON_PROOF_QUEUE);
    let mut sync_range_load_queue = NativeSyncRangeLoadQueue::default();
    let (sync_range_load_completion_tx, mut sync_range_load_completion_rx) =
        tokio::sync::mpsc::channel::<NativeSyncRangeLoadCompletion>(
            MAX_NATIVE_SYNC_RANGE_LOAD_QUEUE,
        );

    loop {
        let Some((peer_id, msg)) = (tokio::select! {
            maybe_msg = handle.recv() => maybe_msg,
            _ = best_announce.tick() => {
                if pump_native_best_announce_preparation(
                    &mut best_announce_preparation,
                    &mut best_announce_cache,
                    &node,
                ) {
                    forward.preparing = false;
                }
                pump_native_sync_import_queue(
                    &mut sync_import_queue,
                    &node,
                    &sync_tx,
                    &sync_import_completion_tx,
                );
                pump_native_block_body_send_queue(
                    &mut block_body_send_queue,
                    &node,
                    &sync_tx,
                    &block_body_send_limiter,
                    &block_body_send_completion_tx,
                );
                pump_native_peer_non_proof_queue(
                    &mut peer_non_proof_queue,
                    &node,
                    &peer_non_proof_completion_tx,
                );
                retry_native_sync_target(&node, &sync_tx, &block_body_transport, &sync_import_queue).await;
                let retry_batch = block_body_transport.expire_and_retry(Instant::now());
                for (aborted_peer, origins) in retry_batch.aborted {
                    complete_native_block_body_range_origins(&node, aborted_peer, &origins);
                }
                for (request_peer, locator) in retry_batch.requests {
                    send_native_block_body_request(&mut block_body_transport, &handle, request_peer, &locator).await;
                }
                continue;
            }
            completed = async {
                best_announce_preparation.as_mut().expect("guarded announce preparation").await
            }, if best_announce_preparation.is_some() => {
                best_announce_preparation = None;
                match completed {
                    Ok((cache, prepared)) => {
                        best_announce_cache = cache;
                        match prepared {
                            Ok(Some(prepared)) => {
                                if immediate_forward {
                                    forward.publish(&node, &sync_tx, &best_announce_cache, prepared);
                                } else {
                                    queue_prepared_native_best_sync_announce(&node, &sync_tx, prepared);
                                }
                            }
                            Ok(None) => {}
                            Err(err) => debug!(error = %err, "failed to prepare native best sync announce"),
                        }
                    }
                    Err(err) => {
                        // No writer/import owner belongs to this read-only
                        // worker. Its actual completion releases this slot.
                        best_announce_cache = NativeBestAnnounceCache::default();
                        warn!(error = %err, "native best announce preparation worker failed");
                    }
                }
                continue;
            }
            _ = std::future::ready(()), if forward.pending && best_announce_preparation.is_none() => {
                forward.pending = false;
                forward.preparing = true;
                pump_native_best_announce_preparation(
                    &mut best_announce_preparation, &mut best_announce_cache, &node,
                );
                continue;
            }
            _ = pending_rebroadcast.tick() => {
                node.rebroadcast_peer_relayable_pending_actions();
                spawn_next_peer_pending_proof(
                    &mut peer_pending_proof_queue,
                    &node,
                    &peer_pending_proof_completion_tx,
                );
                continue;
            }
            completed = peer_pending_proof_completion_rx.recv() => {
                let Some(completed) = completed else {
                    warn!("native peer pending proof completion channel closed");
                    continue;
                };
                peer_pending_proof_queue.finish(
                    completed.peer_id,
                    completed.deterministic_invalid,
                    Instant::now(),
                );
                spawn_next_peer_pending_proof(
                    &mut peer_pending_proof_queue,
                    &node,
                    &peer_pending_proof_completion_tx,
                );
                continue;
            }
            completed = peer_non_proof_completion_rx.recv() => {
                let Some(completed) = completed else {
                    warn!("native peer non-proof completion channel closed");
                    continue;
                };
                peer_non_proof_queue.finish(completed.peer_id, completed.encoded_bytes);
                pump_native_peer_non_proof_queue(
                    &mut peer_non_proof_queue,
                    &node,
                    &peer_non_proof_completion_tx,
                );
                continue;
            }
            completed = sync_range_load_completion_rx.recv() => {
                let Some(completed) = completed else {
                    warn!("native sync range load completion channel closed");
                    continue;
                };
                // Release this loader's materialized-byte reservation before
                // retrying at the tail. Keep the node's peer/range owner while
                // queued, so duplicate requests cannot acquire a second owner.
                if completed.deferred {
                    sync_range_load_queue.finish_and_requeue(completed.peer_id, completed.range);
                } else if sync_range_load_queue.finish(completed.peer_id, completed.range) {
                    node.end_sync_response_for_peer(completed.peer_id, completed.range);
                }
                pump_native_sync_range_load_queue(
                    &mut sync_range_load_queue,
                    &node,
                    &sync_tx,
                    &sync_range_load_completion_tx,
                );
                continue;
            }
            import_completion = sync_import_completion_rx.recv() => {
                let Some(import_completion) = import_completion else {
                    warn!("native sync import completion channel closed");
                    continue;
                };
                if let NativeSyncImportCompletion::Deferred { work } = import_completion {
                    let peer_id = work.peer_id();
                    if let Err(error) = sync_import_queue.requeue_deferred(work) {
                        debug!(peer = %hex32(&peer_id), error = %error,
                            "could not retain deferred ASERT import");
                    }
                    pump_native_sync_import_queue(
                        &mut sync_import_queue, &node, &sync_tx, &sync_import_completion_tx,
                    );
                    continue;
                }
                if immediate_forward && import_completion.advanced_tip() {
                    forward.pending = true;
                }
                finish_native_sync_import_owner(&mut sync_import_queue, &import_completion);
                handle_native_sync_import_completion(
                    &node,
                    &handle,
                    &sync_tx,
                    &mut block_body_transport,
                    &sync_import_queue,
                    import_completion,
                ).await;
                pump_native_sync_import_queue(
                    &mut sync_import_queue,
                    &node,
                    &sync_tx,
                    &sync_import_completion_tx,
                );
                continue;
            }
            completed_peer = block_body_send_completion_rx.recv() => {
                if completed_peer.is_none() {
                    warn!("native block body send completion channel closed");
                    continue;
                }
                pump_native_block_body_send_queue(
                    &mut block_body_send_queue,
                    &node,
                    &sync_tx,
                    &block_body_send_limiter,
                    &block_body_send_completion_tx,
                );
                continue;
            }
        }) else {
            break;
        };
        if msg.protocol != NATIVE_SYNC_PROTOCOL_ID {
            continue;
        }
        let sync_msg = match decode_sync_message(&msg.payload) {
            Ok(sync_msg) => sync_msg,
            Err(err) => {
                warn!(error = %err, "failed to decode native sync message");
                continue;
            }
        };

        match sync_msg {
            NativeSyncMessage::Announce(meta) => {
                let meta = *meta;
                let inline_len = match bincode::serialized_size(&meta) {
                    Ok(len) => len,
                    Err(err) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            error = %err,
                            "rejecting unencodable inline native block announce"
                        );
                        continue;
                    }
                };
                if inline_len > MAX_NATIVE_INLINE_BLOCK_ANNOUNCE_BYTES as u64 {
                    warn!(
                        peer = %hex32(&peer_id),
                        inline_len,
                        max_inline_len = MAX_NATIVE_INLINE_BLOCK_ANNOUNCE_BYTES,
                        "rejecting oversized inline native block announce; locator transport required"
                    );
                    continue;
                }
                node.record_sync_block_announcement(peer_id, &meta);
                if native_sync_peer_announce_admission_blocked(
                    node.as_ref(),
                    peer_id,
                    &block_body_transport,
                    &sync_import_queue,
                ) {
                    debug!(
                        peer = %hex32(&peer_id),
                        height = meta.height,
                        "deferring inline native announce while peer sync work is pending"
                    );
                    continue;
                }
                if let Err(err) =
                    sync_import_queue.enqueue(NativeSyncImportWork::Announce { peer_id, meta })
                {
                    warn!(
                        peer = %hex32(&peer_id),
                        error = %err,
                        "rejecting native block announce under bounded fair import queue policy"
                    );
                    continue;
                }
                pump_native_sync_import_queue(
                    &mut sync_import_queue,
                    &node,
                    &sync_tx,
                    &sync_import_completion_tx,
                );
            }
            NativeSyncMessage::Request {
                from_height,
                to_height,
            } => {
                info!(
                    peer = %hex32(&peer_id),
                    from_height,
                    to_height,
                    "received native sync request"
                );
                if to_height < from_height {
                    continue;
                }
                let requested_range = NativeSyncRange {
                    from_height,
                    to_height,
                };
                let local_best_height = node.best_height();
                if let Some((best_height, target_height)) = node.catching_up_to_sync_target() {
                    debug!(
                        from_height,
                        to_height,
                        best_height,
                        target_height,
                        peer = %hex32(&peer_id),
                        "ignoring native sync request while catching up"
                    );
                    continue;
                }
                if from_height > local_best_height.saturating_add(1) {
                    debug!(
                        from_height,
                        to_height,
                        local_best_height,
                        peer = %hex32(&peer_id),
                        "ignoring native sync request above local tip"
                    );
                    continue;
                }
                match node.begin_sync_response_for_peer(peer_id, requested_range) {
                    NativeSyncResponseStart::Started => {}
                    NativeSyncResponseStart::DuplicateRange => {
                        debug!(
                            from_height,
                            to_height,
                            peer = %hex32(&peer_id),
                            "ignoring duplicate native sync response range already in flight"
                        );
                        continue;
                    }
                    NativeSyncResponseStart::AtCapacity => {
                        debug!(
                            from_height,
                            to_height,
                            peer = %hex32(&peer_id),
                            max_workers = MAX_NATIVE_SYNC_RESPONSE_WORKERS,
                            "ignoring native sync request while response workers are saturated"
                        );
                        continue;
                    }
                }
                if let Err(rejection) = admit_native_sync_request_from_peer(node.as_ref(), peer_id)
                {
                    node.end_sync_response_for_peer(peer_id, requested_range);
                    warn!(
                        from_height,
                        to_height,
                        peer = %hex32(&peer_id),
                        rejection = rejection.label(),
                        "rejecting rate-limited native sync request"
                    );
                    continue;
                }
                if let Err(rejection) = sync_range_load_queue.admit(peer_id, requested_range) {
                    node.end_sync_response_for_peer(peer_id, requested_range);
                    warn!(
                        from_height,
                        to_height,
                        peer = %hex32(&peer_id),
                        rejection = rejection.label(),
                        "rejecting native sync request before range materialization"
                    );
                    continue;
                }
                pump_native_sync_range_load_queue(
                    &mut sync_range_load_queue,
                    &node,
                    &sync_tx,
                    &sync_range_load_completion_tx,
                );
            }
            NativeSyncMessage::Response {
                best_height,
                mut blocks,
            } => {
                let received_from_height = blocks.first().map(|block| block.height);
                let received_to_height = blocks.last().map(|block| block.height);
                info!(
                    peer = %hex32(&peer_id),
                    best_height,
                    block_count = blocks.len(),
                    from_height = ?received_from_height,
                    to_height = ?received_to_height,
                    "received native sync response"
                );
                if let Err(rejection) = admit_and_sort_native_sync_response_blocks(
                    &mut blocks,
                    MAX_NATIVE_SYNC_RESPONSE_BLOCKS_USIZE,
                ) {
                    handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        node.outbound_sync_request_target_tip(peer_id),
                        "oversized native sync response",
                    );
                    warn!(
                        block_count = blocks.len(),
                        max_blocks = MAX_NATIVE_SYNC_RESPONSE_BLOCKS_USIZE,
                        rejection = rejection.label(),
                        "rejecting oversized native sync response"
                    );
                    continue;
                }
                let response_range = match (blocks.first(), blocks.last()) {
                    (Some(first), Some(last)) => Some(NativeSyncRange {
                        from_height: first.height,
                        to_height: last.height,
                    }),
                    _ => None,
                };
                let response_tip_height = response_range
                    .map(|range| range.to_height)
                    .unwrap_or_else(|| node.best_height());
                let Some(completed_request) =
                    node.complete_outbound_sync_response(peer_id, response_range)
                else {
                    handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        node.outbound_sync_request_target_tip(peer_id),
                        "malformed native sync response range",
                    );
                    warn!(
                        peer = %hex32(&peer_id),
                        best_height,
                        block_count = blocks.len(),
                        "rejecting native sync response that does not match an in-flight request"
                    );
                    continue;
                };
                if blocks.is_empty() {
                    let target_evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "empty native sync response",
                    );
                    if !target_evicted
                        && !node.clear_unanchored_sync_target_to_local_tip(
                            best_height,
                            "empty sync response from advertised target",
                        )
                    {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    node.refresh_mining_sync_gate();
                    continue;
                }
                if !native_sync_response_is_contiguous_request_prefix(
                    completed_request.range,
                    &blocks,
                ) || !native_sync_response_matches_recovery_context(
                    completed_request.context.expected_parent_hash,
                    completed_request.context.target_tip,
                    &blocks,
                ) {
                    let evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "invalid native sync response context",
                    );
                    if !evicted {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    warn!(
                        peer = %hex32(&peer_id),
                        best_height,
                        "rejecting native sync response outside its authorized request context"
                    );
                    continue;
                }
                if native_sync_response_pre_import_disposition(
                    &node,
                    best_height,
                    &blocks,
                    completed_request.context.recovery_page,
                ) == NativeSyncResponsePreImportDisposition::Stale
                {
                    let target_evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "stale native sync response",
                    );
                    if !target_evicted {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    debug!(
                        peer = %hex32(&peer_id),
                        best_height,
                        block_count = blocks.len(),
                        local_height = node.best_height(),
                        "dropping stale native sync response"
                    );
                    continue;
                }
                let response_tip_hash = blocks.last().map(|block| block.hash);
                let response_contains_completed_target = native_sync_response_contains_target(
                    &blocks,
                    completed_request.context.target_tip,
                );
                if let Err(err) = sync_import_queue.enqueue(NativeSyncImportWork::Response {
                    peer_id,
                    best_height,
                    response_tip_height,
                    response_range,
                    response_tip_hash,
                    response_contains_completed_target,
                    completed_request,
                    blocks,
                }) {
                    node.defer_outbound_sync_request_retry(
                        completed_request.request_target,
                        completed_request.range,
                    );
                    warn!(
                        peer = %hex32(&peer_id),
                        best_height,
                        error = %err,
                        "retaining native sync request after fair import queue rejected response"
                    );
                    continue;
                }
                pump_native_sync_import_queue(
                    &mut sync_import_queue,
                    &node,
                    &sync_tx,
                    &sync_import_completion_tx,
                );
            }
            NativeSyncMessage::AnnounceLocator { locator } => {
                if let Err(err) =
                    validate_native_block_body_locator_for_chain(&locator, node.config.chain_id())
                {
                    warn!(
                        peer = %hex32(&peer_id),
                        error = %err,
                        "rejecting malformed native block body locator announce"
                    );
                    continue;
                }
                node.record_sync_announcement(peer_id, locator.height, locator.block_hash);
                if native_sync_peer_announce_admission_blocked(
                    node.as_ref(),
                    peer_id,
                    &block_body_transport,
                    &sync_import_queue,
                ) {
                    debug!(
                        peer = %hex32(&peer_id),
                        height = locator.height,
                        block_hash = %hex32(&locator.block_hash),
                        "deferring native locator announce while peer sync work is pending"
                    );
                    continue;
                }
                let known = match node.has_verified_header_hash(&locator.block_hash) {
                    Ok(is_known) => is_known,
                    Err(err) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            block_hash = %hex32(&locator.block_hash),
                            error = %err,
                            "failed to check proof-authoritative stored native block ancestry"
                        );
                        continue;
                    }
                };
                if known {
                    if let Err(err) = sync_import_queue
                        .enqueue(NativeSyncImportWork::KnownLocator { peer_id, locator })
                    {
                        warn!(
                            peer = %hex32(&peer_id),
                            error = %err,
                            "rejecting known winning locator under bounded fair import queue policy"
                        );
                        continue;
                    }
                    pump_native_sync_import_queue(
                        &mut sync_import_queue,
                        &node,
                        &sync_tx,
                        &sync_import_completion_tx,
                    );
                    continue;
                }
                match block_body_transport.enqueue_announce(peer_id, locator) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(err) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            error = %err,
                            "rejecting native block body locator announce under bounded queue policy"
                        );
                        continue;
                    }
                }
                match block_body_transport.start_next(peer_id, Instant::now()) {
                    Ok(Some(locator)) => {
                        send_native_block_body_request(
                            &mut block_body_transport,
                            &handle,
                            peer_id,
                            &locator,
                        )
                        .await;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        debug!(
                            peer = %hex32(&peer_id),
                            error = %err,
                            "deferred native block body request under global reassembly backpressure"
                        );
                    }
                }
            }
            NativeSyncMessage::ResponseLocators {
                best_height,
                blocks,
            } => {
                let response_range = match (blocks.first(), blocks.last()) {
                    (Some(first), Some(last)) => Some(NativeSyncRange {
                        from_height: first.height,
                        to_height: last.height,
                    }),
                    _ => None,
                };
                if blocks.is_empty() {
                    let Some(completed_request) =
                        node.complete_outbound_sync_response(peer_id, None)
                    else {
                        warn!(
                            peer = %hex32(&peer_id),
                            best_height,
                            "rejecting unsolicited empty native block locator response"
                        );
                        continue;
                    };
                    let target_evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "empty native block locator response",
                    );
                    if !target_evicted
                        && !node.clear_unanchored_sync_target_to_local_tip(
                            best_height,
                            "empty locator response from advertised target",
                        )
                    {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    node.refresh_mining_sync_gate();
                    continue;
                }
                let Some(response_range) = response_range else {
                    continue;
                };
                let Some(completed_request) =
                    node.complete_outbound_sync_response(peer_id, Some(response_range))
                else {
                    handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        node.outbound_sync_request_target_tip(peer_id),
                        "malformed native block locator response range",
                    );
                    warn!(
                        peer = %hex32(&peer_id),
                        from_height = response_range.from_height,
                        to_height = response_range.to_height,
                        "rejecting unsolicited native block locator response"
                    );
                    continue;
                };
                // The active exact oversized-body carrier deliberately admits
                // one canonical block per completed request. This keeps target
                // evidence and import completion tied to the same body instead
                // of silently treating only the final body of a multi-locator
                // response as the result for the whole range.
                if blocks.len() != 1 {
                    let evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "multi-locator native sync response",
                    );
                    if !evicted {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    warn!(
                        peer = %hex32(&peer_id),
                        locator_count = blocks.len(),
                        "rejecting multi-locator response on the single-body exact carrier"
                    );
                    continue;
                }
                let locator = blocks
                    .first()
                    .expect("non-empty single-locator response checked above");
                let request_context_matches = locator.height == completed_request.range.from_height
                    && locator.height <= completed_request.range.to_height
                    && completed_request
                        .context
                        .expected_parent_hash
                        .is_none_or(|expected| locator.parent_hash == expected)
                    && completed_request.context.target_tip.is_none_or(
                        |(target_height, target_hash)| {
                            locator.height != target_height || locator.block_hash == target_hash
                        },
                    );
                if !request_context_matches {
                    let evicted = handle_native_sync_terminal_target_failure(
                        node.as_ref(),
                        peer_id,
                        completed_request.context.target_tip,
                        "invalid native block locator response context",
                    );
                    if !evicted {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                    }
                    warn!(
                        peer = %hex32(&peer_id),
                        height = locator.height,
                        hash = %hex32(&locator.block_hash),
                        "rejecting native block locator outside its authorized request context"
                    );
                    continue;
                }
                #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
                let retained_locator = (locator.height, locator.block_hash);
                match block_body_transport.enqueue_range(
                    peer_id,
                    best_height,
                    blocks,
                    completed_request,
                ) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        node.defer_outbound_sync_request_retry(
                            completed_request.request_target,
                            completed_request.range,
                        );
                        debug!(
                            peer = %hex32(&peer_id),
                            "deferring valid native block locator response under local body backpressure"
                        );
                        continue;
                    }
                    Err(err) => {
                        let evicted = handle_native_sync_terminal_target_failure(
                            node.as_ref(),
                            peer_id,
                            completed_request.context.target_tip,
                            "malformed native block locator response",
                        );
                        if !evicted {
                            node.defer_outbound_sync_request_retry(
                                completed_request.request_target,
                                completed_request.range,
                            );
                        }
                        warn!(
                            peer = %hex32(&peer_id),
                            error = %err,
                            "rejecting malformed native block locator response"
                        );
                        continue;
                    }
                }
                #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
                poseidon2_v8_verifier::retained_carrier_event(
                    "response_locator_admitted",
                    Some(peer_id),
                    Some(retained_locator.0),
                    Some(retained_locator.1),
                    None,
                );
                match block_body_transport.start_next(peer_id, Instant::now()) {
                    Ok(Some(locator)) => {
                        send_native_block_body_request(
                            &mut block_body_transport,
                            &handle,
                            peer_id,
                            &locator,
                        )
                        .await;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        debug!(
                            peer = %hex32(&peer_id),
                            error = %err,
                            "deferred native sync range body request under global backpressure"
                        );
                    }
                }
            }
            NativeSyncMessage::BlockBodyRequest { block_hash } => {
                let now = Instant::now();
                if !block_body_request_limiter.admit(peer_id, now) {
                    warn!(
                        peer = %hex32(&peer_id),
                        block_hash = %hex32(&block_hash),
                        "rejecting rate-limited native block body request"
                    );
                    continue;
                }
                if block_body_send_limiter.peer_active(peer_id) {
                    warn!(
                        peer = %hex32(&peer_id),
                        block_hash = %hex32(&block_hash),
                        "rejecting duplicate native block body request already in flight"
                    );
                    continue;
                }
                if let Err(err) = block_body_send_queue.enqueue(peer_id, block_hash) {
                    warn!(
                        peer = %hex32(&peer_id),
                        block_hash = %hex32(&block_hash),
                        error = %err,
                        "rejecting native block body request under bounded fair queue policy"
                    );
                    continue;
                }
                #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
                poseidon2_v8_verifier::retained_carrier_event(
                    "block_body_request_admitted",
                    Some(peer_id),
                    None,
                    Some(block_hash),
                    None,
                );
                pump_native_block_body_send_queue(
                    &mut block_body_send_queue,
                    &node,
                    &sync_tx,
                    &block_body_send_limiter,
                    &block_body_send_completion_tx,
                );
            }
            NativeSyncMessage::BlockBodyChunk { chunk } => {
                let completed =
                    match block_body_transport.push_chunk(peer_id, chunk, Instant::now()) {
                        Ok(completed) => completed,
                        Err(err) => {
                            if block_body_transport.active_reassembly_missing(peer_id) {
                                let origins = block_body_transport.abort_peer(peer_id);
                                complete_native_block_body_range_origins(&node, peer_id, &origins);
                            }
                            warn!(
                                peer = %hex32(&peer_id),
                                error = %err,
                                "rejecting native block body chunk"
                            );
                            continue;
                        }
                    };
                let Some((completed, origin)) = completed else {
                    continue;
                };
                match origin {
                    NativeQueuedBlockBodyOrigin::Announce => {
                        if let Err(err) = sync_import_queue
                            .enqueue(NativeSyncImportWork::CompletedAnnounce { peer_id, completed })
                        {
                            warn!(
                                peer = %hex32(&peer_id),
                                error = %err,
                                "rejecting completed native block announce under bounded fair import queue policy"
                            );
                            continue;
                        }
                        pump_native_sync_import_queue(
                            &mut sync_import_queue,
                            &node,
                            &sync_tx,
                            &sync_import_completion_tx,
                        );
                    }
                    NativeQueuedBlockBodyOrigin::Range {
                        best_height,
                        response_range,
                        final_pending_body,
                        response_tip_hash,
                        completed_request,
                    } => {
                        let response_contains_completed_target = completed_request
                            .context
                            .target_tip
                            .is_some_and(|(target_height, target_hash)| {
                                completed.locator.height == target_height
                                    && completed.locator.block_hash == target_hash
                            });
                        if let Err(err) =
                            sync_import_queue.enqueue(NativeSyncImportWork::ChunkRange {
                                peer_id,
                                best_height,
                                response_range,
                                final_pending_body,
                                response_tip_hash,
                                response_contains_completed_target,
                                completed_request,
                                completed,
                            })
                        {
                            block_body_transport.abort_peer(peer_id);
                            node.defer_outbound_sync_request_retry(
                                completed_request.request_target,
                                completed_request.range,
                            );
                            warn!(
                                peer = %hex32(&peer_id),
                                error = %err,
                                "aborting chunked sync range rejected by bounded fair import queue"
                            );
                            continue;
                        }
                        pump_native_sync_import_queue(
                            &mut sync_import_queue,
                            &node,
                            &sync_tx,
                            &sync_import_completion_tx,
                        );
                    }
                }
            }
            NativeSyncMessage::RequestBlockChunk(_) | NativeSyncMessage::BlockChunk(_) => {
                warn!(
                    peer = %hex32(&peer_id),
                    "rejecting inactive metadata-record chunk fallback before V3 decoding/import"
                );
                continue;
            }
            NativeSyncMessage::AnnounceTip(tip) => {
                node.record_sync_announcement(peer_id, tip.best_height, tip.best_hash);
                if let Err(rejection) = process_native_sync_tip_announcement_with_pending_work(
                    node.as_ref(),
                    &handle,
                    peer_id,
                    tip,
                    &block_body_transport,
                    &sync_import_queue,
                )
                .await
                {
                    debug!(
                        peer = %hex32(&peer_id),
                        height = tip.best_height,
                        rejection = rejection.label(),
                        "ignored native compact tip announcement"
                    );
                }
            }
            NativeSyncMessage::PendingAction { action } => {
                // Keep the historical relay ceiling for every legacy grammar.
                // Only a bounded, exact recovery PendingAction may use the
                // additive allowance. Shape alone is not authority: the source,
                // CURRENT state and proof checks below still run before staging.
                if action.len() > MAX_NATIVE_SYNC_PENDING_ACTION_BYTES
                    && !native_action_payload_within_route_cap(&action)
                {
                    warn!(
                        peer = %hex32(&peer_id),
                        action_bytes = action.len(),
                        max_bytes = MAX_NATIVE_SYNC_PENDING_ACTION_BYTES,
                        recovery_max_bytes = MAX_NATIVE_RECOVERY_PENDING_ACTION_BYTES,
                        "rejecting oversized native pending action relay"
                    );
                    continue;
                }
                let Some(action_height) = node.best_height().checked_add(1) else {
                    warn!(
                        peer = %hex32(&peer_id),
                        "rejecting native pending action relay at exhausted chain height"
                    );
                    continue;
                };
                let pending = match decode_native_peer_pending_action_v3_for_node(
                    node.as_ref(),
                    &action,
                    action_height,
                ) {
                    Ok(pending) => pending,
                    Err(err) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            error = %err,
                            "rejecting malformed native pending action relay"
                        );
                        continue;
                    }
                };
                let (tx_hash, requires_proof) = match preflight_native_peer_pending_action_for_node(
                    node.as_ref(),
                    &pending,
                    action_height.saturating_sub(1),
                ) {
                    Ok(preflight) => preflight,
                    Err(err) => {
                        warn!(
                            peer = %hex32(&peer_id),
                            error = %err,
                            "rejecting inactive or forged native V3 pending action relay before queue admission"
                        );
                        continue;
                    }
                };
                if requires_proof {
                    let admission_key = match node.begin_pending_proof_admission(&pending) {
                        Ok(Some(admission_key)) => admission_key,
                        Ok(None) => {
                            debug!(
                                peer = %hex32(&peer_id),
                                tx_hash = %hex48(tx_hash.as_bytes()),
                                "ignored duplicate in-flight native pending proof relay"
                            );
                            continue;
                        }
                        Err(err) => {
                            warn!(
                                peer = %hex32(&peer_id),
                                tx_hash = %hex48(tx_hash.as_bytes()),
                                error = %err,
                                "rejecting cached or unbound native pending proof relay"
                            );
                            continue;
                        }
                    };
                    let admission_guard = node.pending_proof_admission_guard(admission_key);
                    if let Err(rejection) = peer_pending_proof_queue.admit(
                        peer_id,
                        pending,
                        admission_guard,
                        Instant::now(),
                    ) {
                        warn!(
                            peer = %hex32(&peer_id),
                            tx_hash = %hex48(tx_hash.as_bytes()),
                            rejection = rejection.label(),
                            "rejecting native pending proof relay under fair admission limits"
                        );
                        continue;
                    }
                    spawn_next_peer_pending_proof(
                        &mut peer_pending_proof_queue,
                        &node,
                        &peer_pending_proof_completion_tx,
                    );
                    continue;
                }
                if let Err(rejection) = peer_non_proof_queue.admit(peer_id, pending) {
                    warn!(
                        peer = %hex32(&peer_id),
                        tx_hash = %hex48(tx_hash.as_bytes()),
                        rejection = rejection.label(),
                        "rejecting native non-proof relay under fair admission limits"
                    );
                    continue;
                }
                pump_native_peer_non_proof_queue(
                    &mut peer_non_proof_queue,
                    &node,
                    &peer_non_proof_completion_tx,
                );
            }
        }
    }
}

fn native_asert_resolution_deferred(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<NativeAsertResolutionDeferred>()
            || matches!(cause.downcast_ref::<NativeChainLoadError>(),
                    Some(NativeChainLoadError::Corrupt(inner))
                        if native_asert_resolution_deferred(inner))
    })
}

pub(crate) struct NativeSyncImportFailure {
    pub(crate) local_deferred: bool,
    pub(crate) height: u64,
    pub(crate) hash: [u8; 32],
    pub(crate) error: String,
}

impl NativeSyncImportFailure {
    fn new(height: u64, hash: [u8; 32], error: impl Into<anyhow::Error>) -> Self {
        let error = error.into();
        Self {
            height,
            hash,
            local_deferred: native_asert_resolution_deferred(&error),
            error: error.to_string(),
        }
    }
}

pub(crate) struct NativeSyncImportReport {
    pub(crate) progress: NativeSyncResponseImportProgress,
    pub(crate) failure: Option<NativeSyncImportFailure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeSyncResponsePreImportDisposition {
    Continue,
    Stale,
}

/// Bind a response hash only when the validated response actually reaches the
/// advertised height. A truncated prefix cannot authenticate the separately
/// advertised target hash.
pub(crate) fn native_sync_verified_response_tip_hash(
    advertised_height: u64,
    response_range: Option<NativeSyncRange>,
    response_tip_hash: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    response_range
        .is_some_and(|range| range.to_height == advertised_height)
        .then_some(response_tip_hash)
        .flatten()
}

/// Derive peer-height evidence only from the verified imported prefix or from
/// already-known canonical rows. Recovery pages cannot resolve a target merely
/// because their side-branch rows were already present.
pub(crate) fn native_sync_verified_response_observed_height(
    progress: NativeSyncResponseImportProgress,
    response_range: Option<NativeSyncRange>,
    local_best_height: u64,
    recovery_page: bool,
) -> Option<u64> {
    if progress.stopped_on_error || progress.stopped_on_missing_parent {
        return None;
    }
    let response_tip_height = response_range?.to_height;
    if progress.imported_blocks > 0 {
        return Some(response_tip_height.min(local_best_height));
    }
    if !recovery_page
        && progress.completed_with_only_known_blocks()
        && response_tip_height <= local_best_height
    {
        return Some(local_best_height);
    }
    None
}

/// Derive the follow-up cursor when a successful response imported only a
/// prefix of the requested range before the peer's target.
pub(super) fn native_sync_partial_prefix_recovery_cursor(
    peer_id: PeerId,
    completed_request: NativeCompletedSyncRequest,
    response_range: Option<NativeSyncRange>,
    response_tip_hash: Option<[u8; 32]>,
    progress: NativeSyncResponseImportProgress,
    current_target: (u64, Option<PeerId>, Option<[u8; 32]>),
    max_blocks: u64,
) -> Option<NativeSyncRecoveryCursor> {
    let (target_height, target_hash) = completed_request.context.target_tip?;
    let request_peer = completed_request.request_target.unwrap_or(peer_id);
    if request_peer != peer_id
        || current_target.0 != target_height
        || current_target.1.is_none()
        || current_target.2 != Some(target_hash)
        || progress.response_block_count == 0
        || progress.attempted_blocks != progress.response_block_count
        || (progress.imported_blocks == 0
            && progress.stored_noncanonical_blocks == 0
            && !completed_request.context.recovery_page)
        || progress.stopped_on_error
        || progress.stopped_on_missing_parent
    {
        return None;
    }
    let response_range = response_range?;
    if response_range.from_height != completed_request.range.from_height
        || response_range.from_height > response_range.to_height
        || response_range.to_height >= completed_request.range.to_height.min(target_height)
    {
        return None;
    }
    let response_block_count = response_range
        .to_height
        .checked_sub(response_range.from_height)?
        .checked_add(1)?;
    if usize::try_from(response_block_count).ok()? != progress.response_block_count {
        return None;
    }
    let response_tip_hash = response_tip_hash?;
    let next_range = native_sync_follow_response_request_range(
        response_range,
        completed_request.range.to_height.min(target_height),
        max_blocks,
    )?;
    Some(NativeSyncRecoveryCursor {
        // Completed work remains authorized by its original peer/request. Only
        // its validated forward cursor follows the same exact target's owner.
        peer_id: current_target.1,
        target_height,
        target_hash: Some(target_hash),
        range: next_range,
        expected_parent_hash: Some(response_tip_hash),
    })
}

pub(super) fn preserve_native_sync_partial_prefix_progress(
    node: &NativeNode,
    peer_id: PeerId,
    completed_request: NativeCompletedSyncRequest,
    response_range: Option<NativeSyncRange>,
    response_tip_hash: Option<[u8; 32]>,
    progress: NativeSyncResponseImportProgress,
) {
    let current_target = node.sync_target_tip_snapshot();
    let Some(cursor) = native_sync_partial_prefix_recovery_cursor(
        peer_id,
        completed_request,
        response_range,
        response_tip_hash,
        progress,
        current_target,
        native_sync_request_max_blocks(node.sync_reorg_backfill_blocks()),
    ) else {
        return;
    };
    if node
        .sync_recovery_cursor_for_target(cursor.peer_id, cursor.target_height, cursor.target_hash)
        .is_some_and(|current| current.range.from_height > cursor.range.from_height)
    {
        return; // A late earlier completion must not rewind verified traversal.
    }
    node.set_sync_recovery_cursor(
        cursor.peer_id,
        cursor.target_height,
        cursor.target_hash,
        cursor.range,
        cursor.expected_parent_hash,
    );
}

pub(super) fn reset_sync_reorg_backfill_preserving_partial_prefix(
    node: &NativeNode,
    peer_id: PeerId,
    completed_request: NativeCompletedSyncRequest,
    response_range: Option<NativeSyncRange>,
    response_tip_hash: Option<[u8; 32]>,
    progress: NativeSyncResponseImportProgress,
) {
    let target = node.sync_target_tip_snapshot();
    let partial = native_sync_partial_prefix_recovery_cursor(
        peer_id,
        completed_request,
        response_range,
        response_tip_hash,
        progress,
        target,
        native_sync_request_max_blocks(node.sync_reorg_backfill_blocks()),
    )
    .is_some();
    let previous = partial
        .then(|| node.sync_recovery_cursor_for_target(target.1, target.0, target.2))
        .flatten();
    node.reset_sync_reorg_backfill();
    if let Some(cursor) = previous {
        node.set_sync_recovery_cursor(
            cursor.peer_id,
            cursor.target_height,
            cursor.target_hash,
            cursor.range,
            cursor.expected_parent_hash,
        );
    }
    preserve_native_sync_partial_prefix_progress(
        node,
        peer_id,
        completed_request,
        response_range,
        response_tip_hash,
        progress,
    );
}

/// Drop a stale ordinary response before import, while allowing an exact
/// target row and an authorized recovery page to reach verification.
pub(crate) fn native_sync_response_pre_import_disposition(
    node: &NativeNode,
    peer_best_height: u64,
    blocks: &[NativeBlockMeta],
    recovery_page: bool,
) -> NativeSyncResponsePreImportDisposition {
    let (target_height, _, target_hash) = node.sync_target_tip_snapshot();
    let response_contains_current_target =
        native_sync_response_contains_target(blocks, target_hash.map(|hash| (target_height, hash)));
    if !recovery_page
        && !response_contains_current_target
        && native_sync_response_stale_for_local_tip(node, peer_best_height, blocks)
    {
        NativeSyncResponsePreImportDisposition::Stale
    } else {
        NativeSyncResponsePreImportDisposition::Continue
    }
}

pub(crate) fn native_sync_response_contains_target(
    blocks: &[NativeBlockMeta],
    target: Option<(u64, [u8; 32])>,
) -> bool {
    target.is_some_and(|(target_height, target_hash)| {
        blocks
            .iter()
            .any(|meta| meta.height == target_height && meta.hash == target_hash)
    })
}

pub(crate) fn import_native_sync_response_blocks(
    node: &NativeNode,
    blocks: Vec<NativeBlockMeta>,
    peer_best_height: u64,
    mut progress: NativeSyncResponseImportProgress,
    recovery_page: bool,
) -> NativeSyncImportReport {
    if let Some(report) = import_native_sync_response_winning_branch(
        node,
        &blocks,
        peer_best_height,
        &mut progress,
        recovery_page,
    ) {
        return report;
    }

    let mut failure = None;
    for meta in blocks {
        if !recovery_page {
            match skip_stale_nonwinning_sync_block(node, &meta, peer_best_height) {
                Ok(true) => {
                    progress.record(NativeSyncResponseImportOutcome::AlreadyKnown);
                    continue;
                }
                Ok(false) => {}
                Err(err) => {
                    progress.record_terminal_error();
                    failure = Some(NativeSyncImportFailure::new(meta.height, meta.hash, err));
                    break;
                }
            }
        }
        let height = meta.height;
        let hash = meta.hash;
        let result = node.import_announced_block_with_outcome(meta);
        let previous_imported = progress.imported_blocks;
        failure = record_sync_row_result(&mut progress, height, hash, result);
        if previous_imported == 0 && progress.imported_blocks == 1 {
            node.observe_verified_sync_peer_height(height);
        }
        if failure.is_some() || progress.stopped_on_missing_parent {
            break;
        }
    }
    NativeSyncImportReport { progress, failure }
}

fn record_sync_row_result(
    progress: &mut NativeSyncResponseImportProgress,
    height: u64,
    hash: [u8; 32],
    result: Result<NativeAnnouncedBlockImportOutcome>,
) -> Option<NativeSyncImportFailure> {
    match result {
        Ok(NativeAnnouncedBlockImportOutcome::CanonicalAdvanced) => {
            progress.record(NativeSyncResponseImportOutcome::Imported);
        }
        Ok(NativeAnnouncedBlockImportOutcome::StoredNoncanonical) => {
            progress.record(NativeSyncResponseImportOutcome::StoredNoncanonical);
        }
        Ok(NativeAnnouncedBlockImportOutcome::AlreadyKnown) => {
            progress.record(NativeSyncResponseImportOutcome::AlreadyKnown);
        }
        Ok(NativeAnnouncedBlockImportOutcome::MissingParent) => {
            progress.record(NativeSyncResponseImportOutcome::MissingParent);
        }
        Err(err) => {
            progress.record_terminal_error();
            return Some(NativeSyncImportFailure::new(height, hash, err));
        }
    }
    None
}

/// This is only a dispatch hint. The announcement importer takes its own
/// canonical snapshot, validates the exact parent checkpoint and child, and
/// rechecks the snapshot generation at publication. Never retry a failed
/// validation through a different importer.
fn has_verified_sync_sibling_parent(node: &NativeNode, candidate: &NativeBlockMeta) -> bool {
    let sibling = {
        let state = node.state.read();
        candidate.height > 0
            && candidate.height == state.best.height
            && candidate.parent_hash == state.best.parent_hash
            && native_meta_better_than(candidate, &state.best)
    };
    sibling
        && (candidate.height == 1
            || node
                .in_process_canonical_checkpoints
                .lock()
                .entries
                .contains_key(&candidate.parent_hash))
}

pub(crate) fn import_native_sync_response_winning_branch(
    node: &NativeNode,
    blocks: &[NativeBlockMeta],
    peer_best_height: u64,
    progress: &mut NativeSyncResponseImportProgress,
    recovery_page: bool,
) -> Option<NativeSyncImportReport> {
    let response_tip = blocks.last()?;
    let local_best = node.best_fork_choice_tip();
    let response_tip_wins = native_meta_better_than_tip(response_tip, local_best);
    // Height is only a sync-pacing hint. Fork choice is work-first, so a
    // shorter or equal-height response that wins on cumulative work must stay
    // on the whole-response validation and atomic publication path below.
    if !response_tip_wins
        && (peer_best_height < local_best.height
            || (peer_best_height == local_best.height && !recovery_page))
    {
        return None;
    }

    let mut record_statuses = Vec::with_capacity(blocks.len());
    for (index, meta) in blocks.iter().enumerate() {
        match node.classify_supplied_block_record(meta) {
            Ok(status) => {
                record_statuses.push(status);
                if index == 0 && status == NativeSuppliedBlockRecordStatus::Missing {
                    match node.has_verified_header_hash(&meta.parent_hash) {
                        Ok(false) => {
                            progress.attempted_blocks = 1;
                            progress.stopped_on_missing_parent = true;
                            return Some(NativeSyncImportReport {
                                progress: *progress,
                                failure: None,
                            });
                        }
                        Ok(true) => {}
                        Err(err) => {
                            progress.attempted_blocks = 1;
                            progress.stopped_on_error = true;
                            return Some(NativeSyncImportReport {
                                progress: *progress,
                                failure: Some(NativeSyncImportFailure::new(
                                    meta.height,
                                    meta.hash,
                                    err,
                                )),
                            });
                        }
                    }
                }
            }
            Err(err) => {
                progress.attempted_blocks = index.saturating_add(1).min(blocks.len());
                progress.stopped_on_error = true;
                return Some(NativeSyncImportReport {
                    progress: *progress,
                    failure: Some(NativeSyncImportFailure::new(meta.height, meta.hash, err)),
                });
            }
        }
    }
    let first_unknown = record_statuses
        .iter()
        .position(|status| *status == NativeSuppliedBlockRecordStatus::Missing)
        .unwrap_or(blocks.len());
    let known_after_first_unknown =
        record_statuses[first_unknown..].contains(&NativeSuppliedBlockRecordStatus::KnownExact);

    // The entire admitted response is a single missing sibling. Preserve
    // classification, request binding and fork choice, but avoid reconstructing
    // the common prefix twice. Known rows, multi-row responses, deeper forks
    // and missing in-process checkpoints use the normal branch paths below.
    if blocks.len() == 1
        && first_unknown == 0
        && has_verified_sync_sibling_parent(node, response_tip)
    {
        let started = Instant::now();
        let result = node.import_announced_block_with_outcome_ref(response_tip);
        // A concurrent replay can evict the checkpoint between the hint and
        // the first lookup. Only that absence may fall through to full replay.
        let cache_miss = result.as_ref().is_err_and(|error| {
            error.is::<node_impl::NativeCanonicalCheckpointMissing>()
                && node.ensure_native_storage_healthy().is_ok()
        });
        if !cache_miss {
            // Winning branches leave peer evidence to response completion,
            // which checks the hash before resolving an anchored target.
            let failure =
                record_sync_row_result(progress, response_tip.height, response_tip.hash, result);
            info!(
                height = response_tip.height,
                hash = %hex32(&response_tip.hash),
                import_elapsed_ms = started.elapsed().as_millis(),
                imported = progress.imported_blocks,
                failed = failure.is_some(),
                "processed single native sync sibling through announcement importer"
            );
            return Some(NativeSyncImportReport {
                progress: *progress,
                failure,
            });
        }
    }

    // The fast tip-extension path is safe only for a known prefix followed by
    // a wholly missing suffix. A known row after a missing connector requires
    // whole-response replay and selective prestorage before adoption.
    if !known_after_first_unknown {
        if let Some(report) = import_native_sync_response_tip_extension(
            node,
            blocks,
            first_unknown,
            peer_best_height,
            progress,
        ) {
            return Some(report);
        }
    }

    if let Some(report) =
        import_native_sync_response_nonwinning_branch_batch(node, blocks, first_unknown, progress)
    {
        return Some(report);
    }

    let response_tip_wins = {
        let state = node.state.read();
        native_meta_better_than(response_tip, &state.best)
    };
    if !response_tip_wins {
        return None;
    }

    let persistence = if first_unknown == blocks.len() {
        NativeNoncanonicalSyncBatchPersistence {
            newly_stored: 0,
            already_known: blocks.len(),
        }
    } else {
        let anchor_hash = if first_unknown == 0 {
            blocks[first_unknown].parent_hash
        } else {
            blocks[first_unknown - 1].hash
        };
        match node.validate_and_persist_mixed_noncanonical_sync_batch(
            anchor_hash,
            &blocks[first_unknown..],
        ) {
            Ok(persistence) => persistence,
            Err(NativeChainLoadError::MissingAncestor { .. }) => {
                progress.attempted_blocks = first_unknown.saturating_add(1).min(blocks.len());
                progress.stopped_on_missing_parent = true;
                return Some(NativeSyncImportReport {
                    progress: *progress,
                    failure: None,
                });
            }
            Err(err) => {
                progress.attempted_blocks = progress.response_block_count;
                progress.stopped_on_error = true;
                return Some(NativeSyncImportReport {
                    progress: *progress,
                    failure: Some(NativeSyncImportFailure::new(
                        response_tip.height,
                        response_tip.hash,
                        err,
                    )),
                });
            }
        }
    };

    let previous_height = node.best_height();
    match node.reorganize_stored_chain_to_best(response_tip.hash, persistence.newly_stored) {
        Ok(Some(canonical_persistence)) => {
            let imported = canonical_persistence.prestored_block_records.max(1);
            progress.attempted_blocks = progress.response_block_count;
            progress.imported_blocks = progress
                .imported_blocks
                .saturating_add(u64::try_from(imported).unwrap_or(u64::MAX));
            info!(
                imported,
                previous_height,
                best_height = response_tip.height,
                peer_best_height,
                prestored_block_records = canonical_persistence.prestored_block_records,
                canonical_transaction_block_record_writes =
                    canonical_persistence.canonical_transaction_block_record_writes,
                "imported native sync response through proof-authoritative stored ancestry"
            );
            Some(NativeSyncImportReport {
                progress: *progress,
                failure: None,
            })
        }
        Ok(None) => {
            progress.attempted_blocks = progress.response_block_count;
            progress.stored_noncanonical_blocks = progress
                .stored_noncanonical_blocks
                .saturating_add(u64::try_from(persistence.newly_stored).unwrap_or(u64::MAX));
            Some(NativeSyncImportReport {
                progress: *progress,
                failure: None,
            })
        }
        Err(NativeChainLoadError::MissingAncestor { .. }) if first_unknown == blocks.len() => {
            progress.attempted_blocks = progress.response_block_count;
            if !progress.record_missing_parent_after_classification() {
                progress.stopped_on_missing_parent = true;
            }
            Some(NativeSyncImportReport {
                progress: *progress,
                failure: None,
            })
        }
        Err(err) => {
            progress.attempted_blocks = progress.response_block_count;
            progress.stopped_on_error = true;
            Some(NativeSyncImportReport {
                progress: *progress,
                failure: Some(NativeSyncImportFailure::new(
                    response_tip.height,
                    response_tip.hash,
                    err,
                )),
            })
        }
    }
}

pub(crate) fn import_native_sync_response_nonwinning_branch_batch(
    node: &NativeNode,
    blocks: &[NativeBlockMeta],
    first_unknown: usize,
    progress: &mut NativeSyncResponseImportProgress,
) -> Option<NativeSyncImportReport> {
    if first_unknown >= blocks.len() {
        return None;
    }
    let response_tip = blocks.last()?;
    let response_tip_wins = {
        let state = node.state.read();
        native_meta_better_than(response_tip, &state.best)
    };
    if response_tip_wins {
        return None;
    }
    let anchor_hash = if first_unknown == 0 {
        blocks[first_unknown].parent_hash
    } else {
        blocks[first_unknown - 1].hash
    };
    match node
        .validate_and_persist_mixed_noncanonical_sync_batch(anchor_hash, &blocks[first_unknown..])
    {
        Ok(persistence) => {
            progress.attempted_blocks = progress.response_block_count;
            progress.stored_noncanonical_blocks = progress
                .stored_noncanonical_blocks
                .saturating_add(u64::try_from(persistence.newly_stored).unwrap_or(u64::MAX));
            Some(NativeSyncImportReport {
                progress: *progress,
                failure: None,
            })
        }
        Err(NativeChainLoadError::MissingAncestor { .. }) => {
            progress.attempted_blocks = first_unknown.saturating_add(1).min(blocks.len());
            progress.stopped_on_missing_parent = true;
            Some(NativeSyncImportReport {
                progress: *progress,
                failure: None,
            })
        }
        Err(err) => {
            progress.attempted_blocks = progress.response_block_count;
            progress.stopped_on_error = true;
            Some(NativeSyncImportReport {
                progress: *progress,
                failure: Some(NativeSyncImportFailure::new(
                    response_tip.height,
                    response_tip.hash,
                    err,
                )),
            })
        }
    }
}

pub(crate) fn import_native_sync_response_tip_extension(
    node: &NativeNode,
    blocks: &[NativeBlockMeta],
    first_unknown: usize,
    peer_best_height: u64,
    progress: &mut NativeSyncResponseImportProgress,
) -> Option<NativeSyncImportReport> {
    if first_unknown >= blocks.len() {
        return None;
    }
    let (local_best_height, local_best_hash) = node.best_tip();
    let anchor_hash = if first_unknown == 0 {
        blocks[first_unknown].parent_hash
    } else {
        blocks[first_unknown - 1].hash
    };
    if anchor_hash != local_best_hash {
        return None;
    }

    let mut expected_parent = anchor_hash;
    for meta in &blocks[first_unknown..] {
        if meta.parent_hash != expected_parent {
            return None;
        }
        expected_parent = meta.hash;
    }

    let mut offset = first_unknown;
    let mut imported_total = 0usize;
    let mut last_imported_height = local_best_height;
    while offset < blocks.len() {
        let expected_anchor = if offset == first_unknown {
            anchor_hash
        } else {
            blocks[offset - 1].hash
        };
        let end = offset
            .saturating_add(MAX_NATIVE_SYNC_IMPORT_BATCH_BLOCKS)
            .min(blocks.len());
        let batch = &blocks[offset..end];
        let batch_tip = batch.last().expect("non-empty sync tip extension batch");
        if node.best_tip().1 != expected_anchor {
            if imported_total == 0 {
                return None;
            }
            progress.attempted_blocks = offset.min(progress.response_block_count);
            progress.imported_blocks = progress
                .imported_blocks
                .saturating_add(u64::try_from(imported_total).unwrap_or(u64::MAX));
            progress.stopped_on_missing_parent = true;
            return Some(NativeSyncImportReport {
                progress: *progress,
                failure: None,
            });
        }
        let imported = match node.commit_sync_tip_extension_batch(batch) {
            Ok(imported) => imported,
            Err(_) if node.best_tip().1 != expected_anchor => {
                if imported_total == 0 {
                    return None;
                }
                // A competing canonical publication won after our precheck.
                // Preserve completed batches, but mark the response incomplete
                // so its advertised tip hash cannot become verified evidence.
                progress.attempted_blocks = offset.min(progress.response_block_count);
                progress.imported_blocks = progress
                    .imported_blocks
                    .saturating_add(u64::try_from(imported_total).unwrap_or(u64::MAX));
                progress.stopped_on_missing_parent = true;
                return Some(NativeSyncImportReport {
                    progress: *progress,
                    failure: None,
                });
            }
            Err(err) => {
                // The bounded commit is atomic, but it intentionally does not
                // reveal which row failed proof replay. Report the current
                // batch boundary and never claim later response rows ran.
                progress.attempted_blocks = end.min(progress.response_block_count);
                progress.imported_blocks = progress
                    .imported_blocks
                    .saturating_add(u64::try_from(imported_total).unwrap_or(u64::MAX));
                progress.stopped_on_error = true;
                return Some(NativeSyncImportReport {
                    progress: *progress,
                    failure: Some(NativeSyncImportFailure::new(
                        batch_tip.height,
                        batch_tip.hash,
                        err,
                    )),
                });
            }
        };
        imported_total = imported_total.saturating_add(imported);
        last_imported_height = batch_tip.height;
        offset = end;
    }

    if imported_total == 0 {
        return None;
    }
    progress.attempted_blocks = progress.response_block_count;
    progress.imported_blocks = progress
        .imported_blocks
        .saturating_add(u64::try_from(imported_total).unwrap_or(u64::MAX));
    node.observe_verified_sync_peer_height(last_imported_height);
    info!(
        imported = imported_total,
        best_height = last_imported_height,
        response_tip_height = peer_best_height,
        "imported native sync response by chunked tip-extension batches"
    );
    Some(NativeSyncImportReport {
        progress: *progress,
        failure: None,
    })
}

pub(crate) fn skip_stale_nonwinning_sync_block(
    node: &NativeNode,
    meta: &NativeBlockMeta,
    peer_best_height: u64,
) -> Result<bool> {
    let (target_height, _, target_hash) = node.sync_target_tip_snapshot();
    if target_height == meta.height && target_hash == Some(meta.hash) {
        // The exact target row must pass ordinary validation and durable
        // storage. Supplied work fields cannot authorize stale skipping or
        // target resolution.
        return Ok(false);
    }
    let local_best = node.best_fork_choice_tip();
    if peer_best_height > local_best.height {
        return Ok(false);
    }
    if meta.height > local_best.height {
        return Ok(false);
    }
    if node.has_verified_header_hash(&meta.hash)? {
        return Ok(false);
    }
    Ok(!native_meta_better_than_tip(meta, local_best))
}

pub(crate) fn native_sync_response_stale_for_local_tip(
    node: &NativeNode,
    peer_best_height: u64,
    blocks: &[NativeBlockMeta],
) -> bool {
    let local_best = node.best_fork_choice_tip();
    let Some(response_tip) = blocks.last() else {
        // An envelope height is not verified progress. Empty responses are
        // stale regardless of what the peer advertises outside the body.
        return true;
    };
    if peer_best_height > local_best.height {
        return false;
    }
    if response_tip.height > local_best.height {
        return false;
    }
    if response_tip.hash == local_best.hash {
        return true;
    }
    if native_meta_better_than_tip(response_tip, local_best) {
        return false;
    }
    match node.has_verified_header_hash(&response_tip.hash) {
        Ok(true) => true,
        Ok(false) | Err(_) => !native_meta_better_than_tip(response_tip, local_best),
    }
}

fn native_best_announce_payload_blocking(
    node: &Arc<NativeNode>,
    cache: &mut NativeBestAnnounceCache,
) -> Result<(u64, [u8; 32], Vec<u8>)> {
    #[cfg(all(test, feature = "poseidon2-v8-retained-test-support"))]
    if poseidon2_v8_verifier::retained_carrier_force_locators() {
        // Bypass the cached inline announcement as well as its encoder so
        // future periodic announcements cannot reuse a full-body payload
        // cached before the retained child's transport selection changed.
        let (height, block_hash) = node.best_tip();
        let payload =
            encode_sync_message(&NativeSyncMessage::AnnounceTip(NativeSyncTipAnnouncement {
                best_height: height,
                best_hash: block_hash,
            }))?;
        return Ok((height, block_hash, payload));
    }
    let block_hash = {
        let state = node.state.read();
        state.best.hash
    };
    if cache.block_hash == Some(block_hash) {
        return Ok((cache.height, block_hash, cache.payload.clone()));
    }
    let (encoded_height, encoded_hash, payload, locator) = {
        let meta = node
            .header_by_hash(&block_hash)?
            .ok_or_else(|| anyhow!("canonical best native block body is missing"))?;
        // Warm the exact body cache for a subsequent locator/range request,
        // while keeping the periodic broadcast itself inside one bounded
        // transport frame. Immediate mined-block broadcasts still use the
        // exact locator carrier for oversized bodies.
        let encoded = node.block_body_send_cache.lock().encode_meta(&meta)?;
        let (payload, compact) = encode_native_sync_announce_or_tip(&meta)?;
        (
            meta.height,
            meta.hash,
            payload,
            compact.then(|| encoded.locator.clone()),
        )
    };
    let current_hash = node.state.read().best.hash;
    if encoded_hash != current_hash {
        return Err(anyhow!(
            "native best block changed while building cached announce"
        ));
    }
    cache.block_hash = Some(encoded_hash);
    cache.height = encoded_height;
    cache.large_block_locator = locator;
    cache.payload = payload.clone();
    Ok((encoded_height, encoded_hash, payload))
}

type NativeBestAnnouncePayload = (u64, [u8; 32], Vec<u8>);
type NativeBestAnnouncePreparation = (
    NativeBestAnnounceCache,
    Result<Option<NativeBestAnnouncePayload>>,
);

fn pump_native_best_announce_preparation(
    active: &mut Option<tokio::task::JoinHandle<NativeBestAnnouncePreparation>>,
    cache: &mut NativeBestAnnounceCache,
    node: &Arc<NativeNode>,
) -> bool {
    if active.is_some() {
        return false;
    }
    *active = Some(spawn_native_best_announce_preparation(
        Arc::clone(node),
        std::mem::take(cache),
    ));
    true
}

fn spawn_native_best_announce_preparation(
    node: Arc<NativeNode>,
    mut cache: NativeBestAnnounceCache,
) -> tokio::task::JoinHandle<NativeBestAnnouncePreparation> {
    // One cache and one task remain owned by the receive loop until this
    // actual blocking worker completes. No timer aborts or replaces it.
    tokio::task::spawn_blocking(move || {
        let prepared = if let Some((best_height, target_height)) = node.catching_up_to_sync_target()
        {
            debug!(
                best_height,
                target_height, "skipping native sync announce while catching up"
            );
            Ok(None)
        } else {
            native_best_announce_payload_blocking(&node, &mut cache).map(Some)
        };
        (cache, prepared)
    })
}

fn queue_prepared_native_best_sync_announce(
    node: &NativeNode,
    sync_tx: &ProtocolSender,
    (height, block_hash, payload): NativeBestAnnouncePayload,
) -> bool {
    // Preparation can outlive its tip or target. Never block the receive
    // loop waiting for a committing writer merely to publish a rebroadcast.
    let Some(state) = node.state.try_read() else {
        return false;
    };
    if state.best.hash != block_hash
        || native_sync_catch_up_target(
            state.best.height,
            node.sync_target_observed.load(Ordering::SeqCst),
            node.sync_target_height.load(Ordering::Relaxed),
        )
        .is_some()
    {
        return false;
    }
    let message = DirectedProtocolMessage {
        target: None,
        message: ProtocolMessage {
            protocol: NATIVE_SYNC_PROTOCOL_ID,
            payload,
        },
    };
    match sync_tx.try_send(message) {
        Err(err) => {
            debug!(height, error = %err, "failed to queue native best sync announce");
            false
        }
        Ok(()) => {
            debug!(height, hash = %hex32(&block_hash), "queued native best sync announce");
            true
        }
    }
}

pub(crate) async fn native_best_announce_payload(
    node: &Arc<NativeNode>,
    cache: &mut NativeBestAnnounceCache,
) -> Result<NativeBestAnnouncePayload> {
    let node = Arc::clone(node);
    let mut owned_cache = std::mem::take(cache);
    let (returned_cache, result) = tokio::task::spawn_blocking(move || {
        let result = native_best_announce_payload_blocking(&node, &mut owned_cache);
        (owned_cache, result)
    })
    .await
    .context("native best announce encoding worker failed")?;
    *cache = returned_cache;
    result
}

pub(super) async fn retry_native_sync_target(
    node: &NativeNode,
    sync_tx: &ProtocolSender,
    bodies: &NativeBlockBodyTransport,
    imports: &NativeSyncImportQueue,
) {
    let target = node.sync_target_evidence_snapshot();
    // A worker can have finished without the loop consuming its completion yet.
    if imports.active.is_some()
        || target
            .peer_id
            .is_some_and(|peer| native_sync_peer_has_pending_body_or_import(peer, bodies, imports))
    {
        return;
    }
    if !node.expire_unanswered_sync_request(target) {
        queue_missing_blocks_from_sync_target(node, sync_tx).await;
    }
}

pub(crate) async fn queue_missing_blocks_from_sync_target(
    node: &NativeNode,
    sync_tx: &ProtocolSender,
) {
    queue_missing_blocks_from_sync_target_avoiding(
        node, sync_tx, None, None, false, None, None, None,
    )
    .await;
}

pub(crate) async fn queue_missing_blocks_from_sync_target_avoiding(
    node: &NativeNode,
    sync_tx: &ProtocolSender,
    current_request: Option<NativeSyncRange>,
    response_range: Option<NativeSyncRange>,
    stopped_on_missing_parent: bool,
    response_peer: Option<PeerId>,
    completed_request_target: Option<PeerId>,
    response_tip_hash: Option<[u8; 32]>,
) {
    if node.sync_import_in_flight() {
        return;
    }
    let (target, target_peer, target_hash) = node.sync_target_tip_snapshot();
    let response_matches_target_peer = response_peer
        .zip(target_peer)
        .is_none_or(|(response_peer, target_peer)| response_peer == target_peer);
    let current_request = response_matches_target_peer
        .then_some(current_request)
        .flatten();
    let response_range = response_matches_target_peer
        .then_some(response_range)
        .flatten();
    let response_tip_hash = response_matches_target_peer
        .then_some(response_tip_hash)
        .flatten();
    let (best_height, best_hash) = node.best_tip();
    let backfill_blocks = node.sync_reorg_backfill_blocks();
    let canonical_candidate = native_sync_observed_tip_request_range(
        best_height,
        best_hash,
        target,
        target_hash,
        native_sync_request_max_blocks(backfill_blocks),
        backfill_blocks,
    );
    let persisted_recovery_cursor = current_request
        .is_none()
        .then(|| node.sync_recovery_cursor_for_target(target_peer, target, target_hash))
        .flatten();
    let persisted_recovery_range = persisted_recovery_cursor.map(|cursor| cursor.range);
    let candidate_range =
        native_sync_preferred_target_request_range(persisted_recovery_range, canonical_candidate);
    let changed_canonical_candidate =
        native_sync_request_range_avoiding(current_request, candidate_range);
    let range = match current_request {
        Some(current_request) => native_sync_recovery_request_range(
            current_request,
            response_range,
            changed_canonical_candidate,
            target,
            native_sync_request_max_blocks(backfill_blocks),
            stopped_on_missing_parent,
        ),
        None => changed_canonical_candidate,
    };
    let Some(range) = range else {
        if let Some(current_range) = current_request {
            node.defer_outbound_sync_request_retry(completed_request_target, current_range);
            debug!(
                best_height,
                target,
                from_height = current_range.from_height,
                to_height = current_range.to_height,
                "deferring unchanged native sync recovery request"
            );
        }
        return;
    };
    // An equal-height fork starts with an ancestor window. Its first bounded
    // prefix may be entirely known and end before the target; it still needs
    // recovery admission so verification can establish the next page cursor.
    let initial_equal_height_recovery = target == best_height
        && target_hash.is_some_and(|hash| hash != best_hash)
        && range.from_height <= best_height;
    let recovery_page = current_request.is_some()
        || persisted_recovery_cursor.is_some()
        || initial_equal_height_recovery;
    let request_peer = target_peer
        .or_else(|| persisted_recovery_cursor.and_then(|cursor| cursor.peer_id))
        .or(response_peer);
    let expected_parent_hash = if current_request.is_some() {
        (!stopped_on_missing_parent)
            .then_some(response_tip_hash)
            .flatten()
    } else {
        persisted_recovery_cursor.and_then(|cursor| cursor.expected_parent_hash)
    };
    if recovery_page {
        node.set_sync_recovery_cursor(
            request_peer,
            target,
            target_hash,
            range,
            expected_parent_hash,
        );
    }
    let request_context = NativeOutboundSyncRequestContext {
        recovery_page,
        expected_parent_hash,
        target_tip: target_hash.map(|hash| (target, hash)),
    };
    let Some(request_token) =
        node.begin_outbound_sync_request_with_context_token(request_peer, range, request_context)
    else {
        if node.outbound_sync_request_is_paced(request_peer, range) {
            debug!(
                best_height,
                target,
                from_height = range.from_height,
                to_height = range.to_height,
                "deferring rate-paced native sync target request"
            );
        } else {
            debug!(
                best_height,
                target,
                from_height = range.from_height,
                to_height = range.to_height,
                "skipping duplicate in-flight native sync target request"
            );
        }
        return;
    };
    let request = NativeSyncMessage::Request {
        from_height: range.from_height,
        to_height: range.to_height,
    };
    let payload = match encode_sync_message(&request) {
        Ok(payload) => payload,
        Err(err) => {
            node.defer_outbound_sync_request_local_capacity_exact(request_peer, request_token);
            warn!(error = %err, "failed to encode native sync target request");
            return;
        }
    };
    let message = DirectedProtocolMessage {
        target: request_peer,
        message: ProtocolMessage {
            protocol: NATIVE_SYNC_PROTOCOL_ID,
            payload,
        },
    };
    // Queue capacity is local backpressure, not peer misbehavior. Never wait
    // here: this caller also drives imports, completions, and body retries.
    if let Err(err) = sync_tx.try_send(message) {
        node.defer_outbound_sync_request_local_capacity_exact(request_peer, request_token);
        debug!(error = %err, "failed to queue native sync target request");
    } else {
        let target_peer_label = request_peer
            .map(|peer| hex32(&peer))
            .unwrap_or_else(|| "broadcast".to_string());
        debug!(
            best_height,
            target,
            from_height = range.from_height,
            to_height = range.to_height,
            target_peer = target_peer_label,
            "queued native sync target request"
        );
    }
}

pub(crate) async fn request_missing_blocks(
    node: &NativeNode,
    sync_tx: &ProtocolSender,
    peer_id: PeerId,
    announced_height: u64,
    announced_hash: Option<[u8; 32]>,
    unverified_peer_hint: bool,
) {
    if unverified_peer_hint {
        if let Some(announced_hash) = announced_hash {
            // An identical hint can arrive after expiry but before the next
            // timer tick. Do not let that hint restart the unanswered lease.
            // The eviction checks the current peer, height, hash and provenance.
            if node.expire_unanswered_sync_request(NativeSyncTargetSnapshot {
                height: announced_height,
                peer_id: Some(peer_id),
                hash: Some(announced_hash),
                unverified_peer_hint: true,
            }) {
                return;
            }
            match node.ignore_stored_nonwinning_sync_hint((announced_height, announced_hash)) {
                Ok(true) => return,
                Ok(false) => {}
                Err(err) => {
                    // A failed durable lookup supplies no validity authority.
                    // Retain the existing unverified, fail-closed admission.
                    warn!(
                        peer = %hex32(&peer_id),
                        announced_height,
                        announced_hash = %hex32(&announced_hash),
                        error = %err,
                        "failed known native sync hint preflight; retaining unverified admission"
                    );
                }
            }
        }
    }
    let target_observed = if unverified_peer_hint {
        node.observe_pending_sync_peer_tip(Some(peer_id), announced_height, announced_hash)
    } else {
        node.observe_scheduled_sync_peer_tip(Some(peer_id), announced_height, announced_hash)
    };
    if !target_observed {
        debug!(
            peer = %hex32(&peer_id),
            announced_height,
            unverified_peer_hint,
            "ignored native sync target observation"
        );
        return;
    }
    if let Some(announced_hash) = announced_hash {
        // A compact hint supplies no validity evidence. The exact block may,
        // however, already have been validated and stored locally. Resolve
        // only that durable non-winning row and only its still-current target.
        match node.clear_stored_nonwinning_sync_target_to_local_tip(
            announced_height,
            (announced_height, announced_hash),
        ) {
            Ok(true) => {
                node.reset_sync_reorg_backfill();
                return;
            }
            Ok(false) => {}
            Err(err) => {
                warn!(
                    peer = %hex32(&peer_id),
                    target_height = announced_height,
                    target_hash = %hex32(&announced_hash),
                    error = %err,
                    "failed to resolve announced native sync target from durable storage"
                );
                return;
            }
        }
    }
    if node.sync_import_in_flight() {
        if unverified_peer_hint {
            if let Some(announced_hash) = announced_hash {
                node.defer_unverified_sync_target_during_import(
                    peer_id,
                    announced_height,
                    announced_hash,
                );
            }
        }
        debug!(
            peer = %hex32(&peer_id),
            announced_height,
            "deferring missing native sync request while import is active"
        );
        return;
    }
    let (target_height, target_peer, target_hash) = node.sync_target_tip_snapshot();
    let anchored_target_hash = announced_hash.or_else(|| {
        (target_height == announced_height)
            .then_some(target_hash)
            .flatten()
    });
    // A repeated tip must preserve the admitted recovery page, including its
    // parent binding. Do not run the mutating cursor lookup for a stale or
    // foreign target observation: an incompatible lookup clears the cursor.
    let persisted_recovery_cursor = (target_height == announced_height
        && target_peer == Some(peer_id)
        && target_hash == anchored_target_hash)
        .then(|| node.sync_recovery_cursor_for_target(Some(peer_id), target_height, target_hash))
        .flatten();
    let (best_height, best_hash) = node.best_tip();
    let backfill_blocks = node.sync_reorg_backfill_blocks();
    let missing_request_input = NativeSyncMissingRequestInput {
        best_height,
        announced_height,
        max_blocks: native_sync_request_max_blocks(backfill_blocks),
    };
    let admitted_missing_range = native_sync_missing_request_range(missing_request_input);
    let canonical_candidate = native_sync_observed_tip_request_range_from_admitted_missing(
        missing_request_input,
        best_hash,
        announced_hash,
        backfill_blocks,
        admitted_missing_range,
    );
    let Some(range) = native_sync_preferred_target_request_range(
        persisted_recovery_cursor.map(|cursor| cursor.range),
        canonical_candidate,
    ) else {
        return;
    };
    let initial_equal_height_recovery = announced_height == best_height
        && anchored_target_hash.is_some_and(|hash| hash != best_hash)
        && range.from_height <= best_height;
    let request_context = NativeOutboundSyncRequestContext {
        recovery_page: persisted_recovery_cursor.is_some() || initial_equal_height_recovery,
        expected_parent_hash: persisted_recovery_cursor
            .and_then(|cursor| cursor.expected_parent_hash),
        target_tip: anchored_target_hash.map(|hash| (announced_height, hash)),
    };
    let Some(request_token) =
        node.begin_outbound_sync_request_with_context_token(Some(peer_id), range, request_context)
    else {
        if node.outbound_sync_request_is_paced(Some(peer_id), range) {
            debug!(
                peer = %hex32(&peer_id),
                best_height,
                announced_height,
                from_height = range.from_height,
                to_height = range.to_height,
                "deferring rate-paced native sync request"
            );
        } else {
            debug!(
                peer = %hex32(&peer_id),
                best_height,
                announced_height,
                from_height = range.from_height,
                to_height = range.to_height,
                "skipping duplicate in-flight native sync request"
            );
        }
        return;
    };
    debug!(
        best_height,
        announced_height,
        from_height = range.from_height,
        to_height = range.to_height,
        "requesting missing native sync blocks"
    );
    let message = NativeSyncMessage::Request {
        from_height: range.from_height,
        to_height: range.to_height,
    };
    let queued = match encode_sync_message(&message) {
        Ok(payload) => sync_tx
            .try_send(DirectedProtocolMessage {
                target: Some(peer_id),
                message: ProtocolMessage {
                    protocol: NATIVE_SYNC_PROTOCOL_ID,
                    payload,
                },
            })
            .is_ok(),
        Err(err) => {
            warn!(error = %err, "failed to encode native sync request");
            false
        }
    };
    if !queued {
        // A failed local admission must neither authorize a response nor
        // evict the peer's unresolved target. Compare the entire admission
        // token so a newer request keeps its range, context, and timestamp.
        node.defer_outbound_sync_request_local_capacity_exact(Some(peer_id), request_token);
    }
}

/// Compact and inline hints share the same ownership rules. A response
/// consumes its request before it reaches the import worker, so an empty
/// outbound map alone cannot establish that the exact target is idle.
fn native_sync_announcement_work_pending(
    node: &NativeNode,
    peer_id: PeerId,
    block_body_transport: &NativeBlockBodyTransport,
    sync_import_queue: &NativeSyncImportQueue,
) -> bool {
    let target = node.sync_target_evidence_snapshot();
    let target_owner_pending = sync_import_queue.active.is_some()
        || (target.hash.is_some()
            && target.peer_id.is_some_and(|target_peer| {
                native_sync_peer_has_pending_body_or_import(
                    target_peer,
                    block_body_transport,
                    sync_import_queue,
                )
            }));
    native_sync_peer_has_pending_body_or_import(peer_id, block_body_transport, sync_import_queue)
        || target_owner_pending
}

/// Admit a compact tip only as unverified scheduling evidence. It carries no
/// block-validity authority and can only trigger the ordinary bounded request
/// path, whose response must still pass exact carrier and import verification.
/// The queue retains import ownership until its completion is consumed, even
/// after the worker has cleared the node's in-flight flag or resolved its
/// target. Keep any active import owner and the anchored target's pending
/// body/import owner, rather than only the announcing peer, in this check.
pub(super) async fn process_native_sync_tip_announcement_with_pending_work(
    node: &NativeNode,
    handle: &ProtocolHandle,
    peer_id: PeerId,
    tip: NativeSyncTipAnnouncement,
    block_body_transport: &NativeBlockBodyTransport,
    sync_import_queue: &NativeSyncImportQueue,
) -> Result<(), NativeSyncTipAnnouncementAdmissionRejection> {
    if native_sync_announcement_work_pending(node, peer_id, block_body_transport, sync_import_queue)
    {
        debug!(
            peer = %hex32(&peer_id),
            height = tip.best_height,
            "deferring native sync tip scheduling while peer or exact target work is pending"
        );
        return Ok(());
    }
    let admission = process_native_sync_tip_announcement(node, handle, peer_id, tip).await;
    if matches!(
        admission,
        Err(NativeSyncTipAnnouncementAdmissionRejection::NotAhead)
    ) && sync_import_queue.peers.is_empty()
        && block_body_transport.peers.is_empty()
    {
        match node.observe_reopened_canonical_head(peer_id, tip) {
            Ok(true) => {
                info!(
                    height = tip.best_height,
                    hash = %hex32(&tip.best_hash),
                    "verified persisted canonical head on seeded restart"
                );
                return Ok(());
            }
            Ok(false) => {}
            Err(err) => warn!(error = %err, "failed seeded restart canonical head check"),
        }
    }
    admission
}

pub(crate) async fn process_native_sync_tip_announcement(
    node: &NativeNode,
    handle: &ProtocolHandle,
    peer_id: PeerId,
    tip: NativeSyncTipAnnouncement,
) -> Result<(), NativeSyncTipAnnouncementAdmissionRejection> {
    let (local_height, local_hash) = node.best_height_and_hash();
    evaluate_native_sync_tip_announcement_admission(NativeSyncTipAnnouncementAdmissionInput {
        local_height,
        announced_height: tip.best_height,
        announced_hash_is_zero: tip.best_hash == [0u8; 32],
        announced_hash_matches_local: tip.best_hash == local_hash,
    })?;
    let sync_tx = handle.sender();
    request_missing_blocks(
        node,
        &sync_tx,
        peer_id,
        tip.best_height,
        Some(tip.best_hash),
        true,
    )
    .await;
    Ok(())
}

pub(crate) fn handle_native_sync_terminal_target_failure(
    node: &NativeNode,
    peer_id: PeerId,
    expected_target: Option<(u64, [u8; 32])>,
    reason: &'static str,
) -> bool {
    expected_target.is_some_and(|expected_target| {
        node.evict_unverified_sync_target_after_terminal_failure(peer_id, expected_target, reason)
    })
}

/// Direct authorized-response executor retained for deterministic tests. The
/// live receive loop applies the same pure admission and finalization rules
/// through its bounded fair import queue; calling this helper there would
/// bypass queue byte reservations and peer fairness.
#[cfg(test)]
pub(crate) async fn process_authorized_native_sync_response(
    node: &Arc<NativeNode>,
    _handle: &ProtocolHandle,
    sync_tx: &ProtocolSender,
    peer_id: PeerId,
    best_height: u64,
    blocks: Vec<NativeBlockMeta>,
    completed_request: NativeCompletedSyncRequest,
) {
    let response_range = match (blocks.first(), blocks.last()) {
        (Some(first), Some(last)) => Some(NativeSyncRange {
            from_height: first.height,
            to_height: last.height,
        }),
        _ => None,
    };
    let completed_request_target = completed_request.request_target;
    let completed_request_range = completed_request.range;
    let completed_request_target_tip = completed_request.context.target_tip;
    let response_contains_completed_target =
        native_sync_response_contains_target(&blocks, completed_request_target_tip);

    if !native_sync_response_is_contiguous_request_prefix(completed_request_range, &blocks)
        || !native_sync_response_matches_recovery_context(
            completed_request.context.expected_parent_hash,
            completed_request.context.target_tip,
            &blocks,
        )
    {
        let target_evicted = handle_native_sync_terminal_target_failure(
            node.as_ref(),
            peer_id,
            completed_request_target_tip,
            "invalid native sync response context",
        );
        if !target_evicted {
            node.defer_outbound_sync_request_retry(
                completed_request_target,
                completed_request_range,
            );
        }
        warn!(
            peer = %hex32(&peer_id),
            requested_from_height = completed_request_range.from_height,
            requested_to_height = completed_request_range.to_height,
            response_from_height = response_range.map(|range| range.from_height),
            response_to_height = response_range.map(|range| range.to_height),
            "rejecting native sync response outside its authorized request context"
        );
        return;
    }

    let response_tip_hash = blocks.last().map(|meta| meta.hash);
    let response_tip_height = response_range
        .map(|range| range.to_height)
        .unwrap_or_else(|| node.best_height());
    let verified_peer_best_hash =
        native_sync_verified_response_tip_hash(best_height, response_range, response_tip_hash);
    if native_sync_response_pre_import_disposition(
        node,
        best_height,
        &blocks,
        completed_request.context.recovery_page,
    ) == NativeSyncResponsePreImportDisposition::Stale
    {
        let target_evicted = handle_native_sync_terminal_target_failure(
            node.as_ref(),
            peer_id,
            completed_request_target_tip,
            "stale native sync response",
        );
        if !target_evicted {
            node.defer_outbound_sync_request_retry(
                completed_request_target,
                completed_request_range,
            );
        }
        debug!(
            peer = %hex32(&peer_id),
            best_height,
            block_count = blocks.len(),
            local_height = node.best_height(),
            "dropping stale native sync response"
        );
        return;
    }

    if !node.begin_sync_import() {
        node.defer_outbound_sync_request_retry(completed_request_target, completed_request_range);
        debug!(
            peer = %hex32(&peer_id),
            best_height,
            block_count = blocks.len(),
            "deferring native sync response while another import is active"
        );
        return;
    }
    let progress = NativeSyncResponseImportProgress::new(blocks.len());
    let recovery_page = completed_request.context.recovery_page;
    let import_node = Arc::clone(node);
    let bridge_test_authority =
        outbound_bridge_test_authority_allows(FAMILY_BRIDGE, ACTION_BRIDGE_OUTBOUND);
    let report = match tokio::task::spawn_blocking(move || {
        let _bridge_authority = bridge_test_authority.then(install_outbound_bridge_test_authority);
        import_native_sync_response_blocks(
            &import_node,
            blocks,
            response_tip_height,
            progress,
            recovery_page,
        )
    })
    .await
    {
        Ok(report) => {
            node.end_sync_import();
            report
        }
        Err(err) => {
            node.end_sync_import();
            let target_evicted = handle_native_sync_terminal_target_failure(
                node.as_ref(),
                peer_id,
                completed_request_target_tip,
                "native sync import worker failure",
            );
            if !target_evicted {
                node.defer_outbound_sync_request_retry(
                    completed_request_target,
                    completed_request_range,
                );
            }
            warn!(peer = %hex32(&peer_id), error = %err, "native sync import worker failed");
            return;
        }
    };

    let progress = report.progress;
    node.refresh_mining_sync_gate();
    if let Some(failure) = report.failure {
        warn!(
            height = failure.height,
            hash = %hex32(&failure.hash),
            error = %failure.error,
            "failed to import native sync block"
        );
    }
    let local_best_height = node.best_height();
    if let Some(observed_height) = native_sync_verified_response_observed_height(
        progress,
        response_range,
        local_best_height,
        recovery_page,
    ) {
        node.observe_verified_sync_peer_tip(
            Some(peer_id),
            observed_height,
            (observed_height == best_height)
                .then_some(verified_peer_best_hash)
                .flatten(),
        );
    }
    if progress.stopped_on_error {
        let target_evicted = handle_native_sync_terminal_target_failure(
            node.as_ref(),
            peer_id,
            completed_request_target_tip,
            "invalid native sync response block",
        );
        if !target_evicted {
            node.defer_outbound_sync_request_retry(
                completed_request_target,
                completed_request_range,
            );
        }
        node.refresh_mining_sync_gate();
        return;
    }

    if response_contains_completed_target
        && !progress.stopped_on_missing_parent
        && progress.attempted_blocks == progress.response_block_count
    {
        if let Some(expected_target) = completed_request_target_tip {
            match node
                .clear_stored_nonwinning_sync_target_to_local_tip(best_height, expected_target)
            {
                Ok(true) => {
                    node.reset_sync_reorg_backfill();
                    node.refresh_mining_sync_gate();
                    info!(
                        peer = %hex32(&peer_id),
                        target_height = expected_target.0,
                        target_hash = %hex32(&expected_target.1),
                        local_height = local_best_height,
                        "resolved native sync target from durable non-winning evidence"
                    );
                    return;
                }
                Ok(false) => {}
                Err(err) => {
                    warn!(
                        peer = %hex32(&peer_id),
                        target_height = expected_target.0,
                        target_hash = %hex32(&expected_target.1),
                        error = %err,
                        "failed to resolve processed native sync target from durable storage"
                    );
                }
            }
        }
    }

    let (trusted_peer_best_height, _, _) = node.sync_target_tip_snapshot();
    let recovery_required = native_sync_response_should_escalate_reorg_backfill(
        progress,
        local_best_height,
        trusted_peer_best_height,
    );
    if progress.imported_blocks > 0 {
        node.reset_sync_reorg_backfill();
        info!(
            imported = progress.imported_blocks,
            best_height = local_best_height,
            peer_best_height = best_height,
            "imported native sync response"
        );
    } else if recovery_required {
        let backfill_blocks = node.escalate_sync_reorg_backfill();
        info!(
            best_height = local_best_height,
            peer_best_height = best_height,
            backfill_blocks,
            "expanded native sync reorg backfill after unproductive response"
        );
    }

    if progress.should_request_more(local_best_height, trusted_peer_best_height) {
        request_missing_blocks(
            node,
            sync_tx,
            peer_id,
            trusted_peer_best_height,
            None,
            false,
        )
        .await;
    } else if recovery_required {
        queue_missing_blocks_from_sync_target_avoiding(
            node,
            sync_tx,
            Some(completed_request_range),
            response_range,
            progress.stopped_on_missing_parent,
            Some(peer_id),
            completed_request_target,
            response_tip_hash,
        )
        .await;
    } else {
        queue_missing_blocks_from_sync_target(node, sync_tx).await;
        node.refresh_mining_sync_gate();
    }
}

pub(crate) async fn send_sync_message(
    handle: &ProtocolHandle,
    peer_id: PeerId,
    message: NativeSyncMessage,
) -> bool {
    let label = native_sync_message_label(&message);
    let (from_height, to_height) = match &message {
        NativeSyncMessage::Request {
            from_height,
            to_height,
        } => (Some(*from_height), Some(*to_height)),
        _ => (None, None),
    };
    let payload = match encode_sync_message(&message) {
        Ok(payload) => payload,
        Err(err) => {
            warn!(error = %err, "failed to encode native sync message");
            return false;
        }
    };
    if let Err(err) = handle.send_to(peer_id, payload).await {
        warn!(error = %err, "failed to send native sync message");
        false
    } else {
        info!(
            peer = %hex32(&peer_id),
            message = label,
            from_height = ?from_height,
            to_height = ?to_height,
            "queued native sync message"
        );
        true
    }
}

pub(crate) async fn send_sync_response_with_sender(
    node: &Arc<NativeNode>,
    sync_tx: &ProtocolSender,
    peer_id: PeerId,
    best_height: u64,
    blocks: Vec<NativeBlockMeta>,
) {
    let encode_node = Arc::clone(node);
    let (payload, response_kind, block_count, from_height, to_height) =
        match tokio::task::spawn_blocking(move || {
            let encoded = {
                let mut cache = encode_node.block_body_send_cache.lock();
                blocks
                    .iter()
                    .map(|block| {
                        let encoded = cache.encode_meta(block)?;
                        Ok((encoded.bytes.len(), encoded.locator.clone()))
                    })
                    .collect::<Result<Vec<_>>>()?
            };
            let response = native_sync_response_message_from_encoded(best_height, blocks, encoded)?;
            // The transport may retain only a small inline prefix or one locator.
            // Report that actual message rather than the pre-truncation input.
            let (block_count, from_height, to_height) = match &response {
                NativeSyncMessage::Response { blocks, .. } => (
                    blocks.len(),
                    blocks.first().map(|block| block.height),
                    blocks.last().map(|block| block.height),
                ),
                NativeSyncMessage::ResponseLocators { blocks, .. } => (
                    blocks.len(),
                    blocks.first().map(|block| block.height),
                    blocks.last().map(|block| block.height),
                ),
                _ => return Err(anyhow!("unexpected native sync response transport kind")),
            };
            Ok((
                encode_sync_message(&response)?,
                native_sync_message_label(&response),
                block_count,
                from_height,
                to_height,
            ))
        })
        .await
        {
            Ok(Ok(payload)) => payload,
            Ok(Err(err)) => {
                warn!(
                    max_bytes = MAX_NATIVE_BLOCK_META_BYTES,
                    error = %err,
                    "failed to build admitted native sync response transport"
                );
                return;
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "native sync response transport worker failed"
                );
                return;
            }
        };
    let message = DirectedProtocolMessage {
        target: Some(peer_id),
        message: ProtocolMessage {
            protocol: NATIVE_SYNC_PROTOCOL_ID,
            payload,
        },
    };
    if let Err(err) = sync_tx.send(message).await {
        warn!(
            error = %err,
            "failed to queue native sync response"
        );
    } else {
        info!(
            peer = %hex32(&peer_id),
            best_height,
            response_kind,
            block_count,
            from_height = ?from_height,
            to_height = ?to_height,
            "queued native sync response"
        );
    }
}

pub(crate) fn native_sync_message_label(message: &NativeSyncMessage) -> &'static str {
    match message {
        NativeSyncMessage::Announce(_) => "announce",
        NativeSyncMessage::Request { .. } => "request",
        NativeSyncMessage::Response { .. } => "response",
        NativeSyncMessage::PendingAction { .. } => "pending_action",
        NativeSyncMessage::AnnounceLocator { .. } => "announce_locator",
        NativeSyncMessage::ResponseLocators { .. } => "response_locators",
        NativeSyncMessage::BlockBodyRequest { .. } => "block_body_request",
        NativeSyncMessage::BlockBodyChunk { .. } => "block_body_chunk",
        NativeSyncMessage::RequestBlockChunk(_) => "request_block_chunk_fail_closed",
        NativeSyncMessage::BlockChunk(_) => "block_chunk_fail_closed",
        NativeSyncMessage::AnnounceTip(_) => "announce_tip",
    }
}

pub(crate) fn encode_sync_message(message: &NativeSyncMessage) -> Result<Vec<u8>> {
    wire::encode(message, MAX_NATIVE_SYNC_MESSAGE_BYTES).context("encode native sync message")
}

/// Inspect the fixed marker and one-byte postcard variant tag before serde can
/// visit any length-bearing field. The exact locator/action-body carrier at
/// tags 4..=7 is active. The incompatible stored-record fallback at tags
/// 8..=9 remains fail-closed and is never parsed or adapted into that carrier.
/// Tag 10 is the bounded compact-tip hint and carries no validity authority.
pub(crate) fn prefilter_native_sync_wire_tag(payload: &[u8]) -> Result<u8> {
    if payload.len() > MAX_NATIVE_SYNC_MESSAGE_BYTES {
        return Err(anyhow!(
            "native sync frame exceeds limit before tag admission: {} > {}",
            payload.len(),
            MAX_NATIVE_SYNC_MESSAGE_BYTES
        ));
    }
    if !payload.starts_with(wire::NETWORK_WIRE_MAGIC) {
        return Err(anyhow!(
            "native sync frame is missing the wire marker before tag admission"
        ));
    }
    let tag = *payload
        .get(wire::NETWORK_WIRE_MAGIC.len())
        .ok_or_else(|| anyhow!("native sync frame is missing its postcard variant tag"))?;
    let exact_locator_body = NATIVE_SYNC_EXACT_LOCATOR_BODY_TAGS.contains(&tag);
    let record_fallback = NATIVE_SYNC_RECORD_FALLBACK_TAGS.contains(&tag);
    if tag > NATIVE_SYNC_ANNOUNCE_TIP_TAG {
        return Err(anyhow!("unsupported native sync wire tag: {tag}"));
    }
    if record_fallback {
        return Err(anyhow!(
            "native stored-record fallback wire tag {tag} is incompatible with the exact locator/action-body carrier and was rejected before postcard allocation"
        ));
    }
    if tag >= *NATIVE_SYNC_EXACT_LOCATOR_BODY_TAGS.start()
        && !exact_locator_body
        && tag != NATIVE_SYNC_ANNOUNCE_TIP_TAG
    {
        return Err(anyhow!(
            "unsupported native sync wire tag in the carrier extension range: {tag}"
        ));
    }
    Ok(tag)
}

pub(crate) fn decode_sync_message(payload: &[u8]) -> Result<NativeSyncMessage> {
    prefilter_native_sync_wire_tag(payload)?;
    wire::decode(payload, MAX_NATIVE_SYNC_MESSAGE_BYTES).context("decode native sync message")
}

/// Actual compiler-derived common relation geometry. This read-only query
/// supplies no source capability and never creates a proof or a witness.
pub(crate) fn private_spend_parameters() -> Result<Value> {
    static PARAMETERS: std::sync::OnceLock<std::result::Result<Value, String>> =
        std::sync::OnceLock::new();
    PARAMETERS.get_or_init(|| {
        use transaction_circuit::private_spend::{self, PrivateSpendAdapter, PrivateSpendPublic};
        let public = PrivateSpendPublic {
            chain_id: [1; 32], reference_parent_hash: [2; 32], reference_parent_height: 0,
            merkle_root: [0; 7], fee: 0, nullifiers: [[1; 7], [2; 7]],
            commitments: [[0; 7]; 2], ciphertext_commitments: [[0; 48]; 2],
            secret_release: 0, released_secret: [0; 32],
        };
        let adapter = PrivateSpendAdapter::from_public(&public).map_err(|e| e.to_string())?;
        let geometry = adapter.geometry();
        Ok(json!({
            "relation_id": private_spend::RELATION_ID,
            "relation_digest": hex::encode(private_spend::relation_digest()),
            "production_authorized": private_spend::PRODUCTION_AUTHORIZED,
            "action_id": PRIVATE_SPEND_ACTION_ID,
            "public_words": private_spend::PUBLIC_WORDS,
            "ciphertext_bytes": private_spend::CIPHERTEXT_BYTES,
            "input_slots": 2, "output_slots": 2,
            "reference_inclusion_offsets": [1, 13],
            "max_proof_bytes": private_spend::MAX_CANDIDATE_PROOF_BYTES,
            "max_carrier_bytes": protocol_shielded_pool::private_spend_transport::MAX_CARRIER_BYTES,
            "geometry": {
                "canonical_wires": geometry.canonical_wires, "rows": geometry.rows,
                "nonlinear_batches": geometry.nonlinear_batches,
                "linear_equations": geometry.linear_equations,
                "private_inputs": geometry.private_inputs,
                "packing": geometry.packing, "degree": geometry.degree,
            }
        }))
    }).clone().map_err(|e| anyhow!(e))
}

#[cfg(test)]
mod native_sync_inline_prefix_tests {
    use super::super::node_impl::load_native_sync_response_prefix_with;
    use super::*;

    // These are transport-selection fixtures, not proof-verified blocks.
    fn block_with_body_bytes(height: u64, body_bytes: usize) -> NativeBlockMeta {
        let mut block = genesis_meta(NATIVE_DEV_POW_BITS).unwrap();
        block.height = height;
        block.hash = [height as u8; 32];
        block.work_hash = block.hash;
        block.parent_hash = [height.saturating_sub(1) as u8; 32];
        block.action_bytes = vec![Vec::new()];
        block.tx_count = 1;
        let overhead = bincode::serialized_size(&block).unwrap() as usize;
        assert!(body_bytes >= overhead);
        block.action_bytes[0].resize(body_bytes - overhead, 0x5a);
        assert_eq!(
            bincode::serialized_size(&block).unwrap() as usize,
            body_bytes
        );
        block
    }

    fn inline_blocks(message: NativeSyncMessage) -> (u64, Vec<NativeBlockMeta>) {
        match message {
            NativeSyncMessage::Response {
                best_height,
                blocks,
            } => (best_height, blocks),
            _ => panic!("expected an inline response prefix"),
        }
    }

    #[test]
    fn historical_sync_mixed_spends_share_a_requested_page() {
        // Public action lengths from pre-mainnet. Keep the real count and size
        // distribution without retaining any transaction or peer identifiers.
        for (first, spends) in [
            (10_748, &[2, 0, 1, 2][..]),
            (
                10_911,
                &[
                    3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 2, 1,
                ][..],
            ),
        ] {
            let blocks: Vec<_> = spends
                .iter()
                .enumerate()
                .map(|(i, &n)| {
                    let mut block = block_with_body_bytes(first + i as u64, 4096);
                    block.action_bytes = vec![vec![0x52; 177_290]; n];
                    block.action_bytes.push(vec![0x32; 4_922]);
                    block.tx_count = block.action_bytes.len() as u32;
                    block
                })
                .collect();
            let range = NativeSyncRange {
                from_height: first,
                to_height: first + blocks.len() as u64 - 1,
            };
            let (page, anchored, offer) = load_native_sync_response_prefix_with(
                64_408,
                range,
                Some(blocks[0].parent_hash),
                |height| Ok(blocks[(height - first) as usize].clone()),
            )
            .unwrap();
            assert!(anchored && offer.is_none());
            let message = native_sync_response_message(64_408, page).unwrap();
            let wire = encode_sync_message(&message).unwrap();
            assert!(
                native_sync_protocol_frame_bytes(&wire).unwrap()
                    <= MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES
            );
            let (height, decoded) = inline_blocks(decode_sync_message(&wire).unwrap());
            assert_eq!(height, 64_408);
            assert!(native_sync_response_is_contiguous_request_prefix(
                range, &decoded
            ));
            assert_eq!(decoded.len(), blocks.len());
            assert_eq!(decoded, blocks);
        }
    }

    #[test]
    fn mixed_range_preserves_small_prefix_before_large_body() {
        let blocks = vec![
            block_with_body_bytes(65, 4096),
            block_with_body_bytes(66, 8192),
            block_with_body_bytes(67, MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES + 1),
            block_with_body_bytes(68, 4096),
        ];
        let (best_height, prefix) =
            inline_blocks(native_sync_response_message(162, blocks.clone()).unwrap());
        assert_eq!(best_height, 162);
        assert_eq!(prefix, blocks[..2]);
        assert!(native_sync_response_is_contiguous_request_prefix(
            NativeSyncRange {
                from_height: 65,
                to_height: 128,
            },
            &prefix,
        ));
        let payload = encode_sync_message(&NativeSyncMessage::Response {
            best_height,
            blocks: prefix.clone(),
        })
        .unwrap();
        assert!(
            native_sync_protocol_frame_bytes(&payload).unwrap()
                <= MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES
        );
        assert_eq!(
            inline_blocks(decode_sync_message(&payload).unwrap()).1,
            prefix
        );
    }

    #[test]
    fn oversized_first_body_keeps_exact_single_locator() {
        let blocks = vec![
            block_with_body_bytes(67, MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES + 1),
            block_with_body_bytes(68, 4096),
        ];
        let (_, first_locator) = native_block_body_bytes_and_locator(&blocks[0]).unwrap();
        match native_sync_response_message(162, blocks).unwrap() {
            NativeSyncMessage::ResponseLocators {
                best_height,
                blocks,
            } => {
                assert_eq!(best_height, 162);
                assert_eq!(blocks, vec![first_locator]);
            }
            _ => panic!("oversized first body must keep the single-body exact carrier"),
        }
    }

    #[test]
    fn historical_sync_requested_page_can_cross_the_announcement_threshold() {
        let blocks = vec![
            block_with_body_bytes(1, MAX_NATIVE_INLINE_BLOCK_ANNOUNCE_BYTES),
            block_with_body_bytes(2, MAX_NATIVE_INLINE_BLOCK_ANNOUNCE_BYTES + 1),
        ];
        let (_, prefix) = inline_blocks(native_sync_response_message(2, blocks.clone()).unwrap());
        assert_eq!(prefix, blocks);
    }

    #[test]
    fn inline_prefix_stops_at_existing_body_and_encrypted_frame_caps() {
        let full_count =
            MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES / MAX_NATIVE_INLINE_BLOCK_ANNOUNCE_BYTES;
        let blocks = (1..=full_count + 1)
            .map(|height| {
                block_with_body_bytes(height as u64, MAX_NATIVE_INLINE_BLOCK_ANNOUNCE_BYTES)
            })
            .collect::<Vec<_>>();
        let (best_height, prefix) = inline_blocks(
            native_sync_response_message(blocks.len() as u64, blocks.clone()).unwrap(),
        );
        assert_eq!(prefix, blocks[..full_count]);
        assert_eq!(
            prefix
                .iter()
                .map(|block| bincode::serialized_size(block).unwrap() as usize)
                .sum::<usize>(),
            MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES,
        );
        let payload = encode_sync_message(&NativeSyncMessage::Response {
            best_height,
            blocks: prefix.clone(),
        })
        .unwrap();
        assert!(
            native_sync_protocol_frame_bytes(&payload).unwrap()
                <= MAX_NATIVE_SYNC_RESPONSE_TARGET_BYTES
        );
        assert!(native_sync_response_is_contiguous_request_prefix(
            NativeSyncRange {
                from_height: 1,
                to_height: blocks.len() as u64,
            },
            &prefix,
        ));
    }

    #[test]
    fn empty_response_and_mismatched_encoding_count_keep_existing_contract() {
        let (best_height, blocks) =
            inline_blocks(native_sync_response_message(162, Vec::new()).unwrap());
        assert_eq!(best_height, 162);
        assert!(blocks.is_empty());
        assert!(native_sync_response_message_from_encoded(
            162,
            vec![block_with_body_bytes(65, 4096)],
            Vec::new(),
        )
        .is_err());
    }
}

#[cfg(test)]
mod locator_local_backpressure_tests {
    use super::*;

    fn locator(seed: u8) -> NativeBlockBodyLocator {
        NativeBlockBodyLocator {
            schema_version: NATIVE_BLOCK_BODY_SCHEMA_VERSION,
            chain_id: HEGEMON_CHAIN_ID_V1,
            rules_hash: consensus_light_client::native_rules_hash(
                &HEGEMON_CHAIN_ID_V1,
                u64::from(seed),
            ),
            height: u64::from(seed),
            block_hash: [seed; 32],
            parent_hash: [seed.wrapping_sub(1); 32],
            cumulative_work: [0; 48],
            total_len: 1,
            body_hash: native_block_body_hash(&[seed]),
            chunk_count: 1,
        }
    }

    fn request(peer: PeerId, next: &NativeBlockBodyLocator) -> NativeCompletedSyncRequest {
        NativeCompletedSyncRequest {
            request_target: Some(peer),
            range: NativeSyncRange {
                from_height: next.height,
                to_height: next.height,
            },
            context: NativeOutboundSyncRequestContext::default(),
        }
    }

    #[cfg(feature = "asert-rehearsal")]
    #[test]
    fn body_locator_rejects_early_and_late_rules_at_asert_activation() {
        let old_rules = HEGEMON_LIGHT_CLIENT_RULES_HASH_ACTIVE;
        let asert_rules = consensus_light_client::native_rules_hash(&HEGEMON_CHAIN_ID_V1, 20);
        assert_ne!(
            old_rules, asert_rules,
            "rehearsal activates ASERT at height 20"
        );

        for (height, expected, forbidden) in [
            (19, old_rules, asert_rules),
            (20, asert_rules, old_rules),
            (21, asert_rules, old_rules),
        ] {
            let mut entry = locator(height);
            entry.rules_hash = expected;
            assert_eq!(validate_native_block_body_locator(&entry).unwrap(), 1);
            entry.rules_hash = forbidden;
            let error = validate_native_block_body_locator(&entry).unwrap_err();
            assert!(error.to_string().contains("rules hash mismatch"));
            entry.rules_hash = [0xff; 32];
            assert!(validate_native_block_body_locator(&entry).is_err());
        }
    }

    #[test]
    fn valid_locator_deferred_during_body_transfer_can_retry_after_completion() {
        let peer = [0x41; 32];
        let now = Instant::now();
        let first = locator(19);
        let next = locator(20);
        let completed = request(peer, &next);
        let mut transport = NativeBlockBodyTransport::default();
        transport.enqueue_announce(peer, first.clone()).unwrap();
        // Both a queued body and an active reassembly are local pressure.
        assert!(transport
            .enqueue_range(peer, 21, vec![next.clone()], completed)
            .unwrap()
            .is_none());
        assert_eq!(transport.queued_bodies_for_test(), 1);
        assert_eq!(
            transport.start_next(peer, now).unwrap(),
            Some(first.clone())
        );
        let before = transport.reassembler.reserved_bytes();
        assert!(transport
            .enqueue_range(peer, 21, vec![next.clone()], completed)
            .unwrap()
            .is_none());
        assert_eq!(transport.queued_bodies_for_test(), 1);
        assert_eq!(transport.reassembler.reserved_bytes(), before);
        let chunk = native_block_body_chunk(&first, &[19], 0).unwrap();
        assert!(transport
            .push_chunk_for_test(peer, chunk, now)
            .unwrap()
            .is_some());
        assert_eq!(transport.queued_bodies_for_test(), 0);
        assert!(transport
            .enqueue_range(peer, 21, vec![next.clone()], completed)
            .unwrap()
            .is_some());
        assert_eq!(transport.start_next(peer, now).unwrap(), Some(next));
    }

    #[test]
    fn busy_peer_still_rejects_malformed_locators_without_changing_existing_body() {
        let peer = [0x42; 32];
        let next = locator(20);
        let completed = request(peer, &next);
        let mut transport = NativeBlockBodyTransport::default();
        transport.enqueue_announce(peer, locator(19)).unwrap();
        let mut malformed = Vec::new();
        let mut wrong_chain = next.clone();
        wrong_chain.chain_id[0] ^= 1;
        malformed.push(wrong_chain);
        let mut wrong_rules = next.clone();
        wrong_rules.rules_hash[0] ^= 1;
        malformed.push(wrong_rules);
        let mut wrong_schema = next.clone();
        wrong_schema.schema_version += 1;
        malformed.push(wrong_schema);
        let mut wrong_chunks = next.clone();
        wrong_chunks.chunk_count += 1;
        malformed.push(wrong_chunks);
        let mut empty_body = next.clone();
        empty_body.total_len = 0;
        malformed.push(empty_body);
        for bad in malformed {
            assert!(transport
                .enqueue_range(peer, 21, vec![bad], completed)
                .is_err());
            assert_eq!(transport.queued_bodies_for_test(), 1);
        }
        assert!(transport
            .enqueue_range(peer, 19, vec![next.clone()], completed)
            .is_err());
        assert!(transport
            .enqueue_range(peer, 21, vec![next.clone(), next.clone()], completed)
            .is_err());
        let mut discontinuous = locator(21);
        discontinuous.parent_hash = [0xff; 32];
        assert!(transport
            .enqueue_range(peer, 21, vec![next.clone(), discontinuous], completed)
            .is_err());
        assert!(transport
            .enqueue_range(
                peer,
                21,
                vec![next; MAX_NATIVE_SYNC_RESPONSE_BLOCKS_USIZE + 1],
                completed
            )
            .is_err());
        assert_eq!(transport.queued_bodies_for_test(), 1);
    }

    #[test]
    fn full_local_body_queue_defers_valid_response_and_preserves_capacity() {
        let mut transport = NativeBlockBodyTransport::default();
        for index in 0..MAX_NATIVE_BLOCK_BODY_QUEUE_GLOBAL {
            let mut peer = [0; 32];
            peer[..8].copy_from_slice(&(index as u64).to_le_bytes());
            transport.enqueue_announce(peer, locator(19)).unwrap();
        }
        let peer = [0xff; 32];
        let next = locator(20);
        let completed = request(peer, &next);
        assert!(transport
            .enqueue_range(peer, 21, vec![next.clone()], completed)
            .unwrap()
            .is_none());
        assert_eq!(
            transport.queued_bodies_for_test(),
            MAX_NATIVE_BLOCK_BODY_QUEUE_GLOBAL
        );
        // Local pressure still cannot conceal invalid chain identity.
        let mut wrong = next.clone();
        wrong.chain_id[0] ^= 1;
        assert!(transport
            .enqueue_range(peer, 21, vec![wrong], completed)
            .is_err());
        transport.abort_peer([0; 32]);
        assert!(transport
            .enqueue_range(peer, 21, vec![next], completed)
            .unwrap()
            .is_some());
        assert_eq!(
            transport.queued_bodies_for_test(),
            MAX_NATIVE_BLOCK_BODY_QUEUE_GLOBAL
        );
    }
}

#[cfg(test)]
mod asert_deferral_tests {
    use super::*;

    fn locator(peer: u8, bytes: usize) -> NativeSyncImportWork {
        NativeSyncImportWork::KnownLocator {
            peer_id: [peer; 32],
            locator: NativeBlockBodyLocator {
                schema_version: NATIVE_BLOCK_BODY_SCHEMA_VERSION,
                chain_id: HEGEMON_CHAIN_ID_V1,
                rules_hash: HEGEMON_LIGHT_CLIENT_RULES_HASH_ACTIVE,
                height: 1,
                block_hash: [peer; 32],
                parent_hash: [0; 32],
                cumulative_work: [0; 48],
                total_len: bytes as u64,
                body_hash: [0; 32],
                chunk_count: 1,
            },
        }
    }

    #[test]
    fn asert_deferral_requeues_after_waiting_peer_with_same_reservations() {
        let mut queue = NativeSyncImportQueue::default();
        queue.enqueue(locator(1, 100)).unwrap();
        queue.enqueue(locator(2, 200)).unwrap();
        let work = queue.pop_front().unwrap();
        assert_eq!(work.peer_id(), [1; 32]);
        queue.requeue_deferred(work).unwrap();
        assert_eq!(queue.active_peer(), None);
        assert_eq!(queue.reserved_bytes(), 300);
        assert_eq!(queue.waiting_len(), 2);
        assert!(queue.enqueue(locator(1, 100)).is_err());
        assert_eq!(queue.pop_front().unwrap().peer_id(), [2; 32]);
        queue.finish([2; 32]);
        assert_eq!(queue.pop_front().unwrap().peer_id(), [1; 32]);
        queue.finish([1; 32]);
        assert_eq!(queue.reserved_bytes(), 0);
        assert!(!queue.has_peer_work([1; 32]));
        assert!(!queue.has_peer_work([2; 32]));
    }

    #[test]
    fn asert_deferred_work_still_obeys_import_byte_limit() {
        let mut queue = NativeSyncImportQueue::default();
        queue
            .enqueue(locator(1, MAX_NATIVE_SYNC_IMPORT_QUEUE_BYTES))
            .unwrap();
        let work = queue.pop_front().unwrap();
        assert!(queue.enqueue(locator(2, 1)).is_err());
        queue.requeue_deferred(work).unwrap();
        assert_eq!(queue.reserved_bytes(), MAX_NATIVE_SYNC_IMPORT_QUEUE_BYTES);
        assert!(queue.enqueue(locator(2, 1)).is_err());
    }

    #[test]
    fn asert_deferred_import_preserves_owner_on_identity_mismatch() {
        let mut queue = NativeSyncImportQueue::default();
        queue.enqueue(locator(1, 100)).unwrap();
        let work = queue.pop_front().unwrap();
        assert!(queue.requeue_deferred(locator(2, 100)).is_err());
        let mut wrong_hash = locator(1, 100);
        let NativeSyncImportWork::KnownLocator {
            locator: wrong_locator,
            ..
        } = &mut wrong_hash
        else {
            unreachable!()
        };
        wrong_locator.block_hash = [3; 32];
        assert!(queue.requeue_deferred(wrong_hash).is_err());
        let NativeSyncImportWork::KnownLocator {
            locator: same_block,
            ..
        } = locator(1, 100)
        else {
            unreachable!()
        };
        assert!(queue
            .requeue_deferred(NativeSyncImportWork::CompletedAnnounce {
                peer_id: [1; 32],
                completed: NativeCompletedBlockBody::for_import_queue_budget_test(same_block, 100),
            })
            .is_err());
        assert_eq!(queue.active_peer(), Some([1; 32]));
        assert_eq!(queue.reserved_bytes(), 100);
        assert_eq!(queue.waiting_len(), 0);
        queue.requeue_deferred(work).unwrap();
        assert!(queue.requeue_deferred(locator(1, 100)).is_err());
        assert_eq!(queue.waiting_len(), 1);
        assert_eq!(queue.reserved_bytes(), 100);
        assert!(queue.has_peer_work([1; 32]));
    }

    #[test]
    fn asert_deferred_import_reaccounts_growth_and_drops_only_own_overflow() {
        let mut queue = NativeSyncImportQueue::default();
        queue.enqueue(locator(1, 100)).unwrap();
        queue.enqueue(locator(2, 200)).unwrap();
        queue.pop_front().unwrap();
        queue.requeue_deferred(locator(1, 150)).unwrap();
        assert_eq!(queue.reserved_bytes(), 350);
        assert_eq!(queue.pop_front().unwrap().peer_id(), [2; 32]);
        queue.finish([2; 32]);
        queue.enqueue(locator(2, 200)).unwrap();
        assert_eq!(queue.pop_front().unwrap().peer_id(), [1; 32]);
        assert!(queue
            .requeue_deferred(locator(1, MAX_NATIVE_SYNC_IMPORT_QUEUE_BYTES))
            .is_err());
        assert_eq!(queue.active_peer(), None);
        assert_eq!(queue.reserved_bytes(), 200);
        assert_eq!(queue.waiting_len(), 1);
        assert!(!queue.has_peer_work([1; 32]));
        assert!(queue.has_peer_work([2; 32]));
    }

    #[test]
    fn asert_deferred_error_survives_context_and_sync_report_conversion() {
        let error = anyhow!(NativeAsertResolutionDeferred {
            parent_hash: [7; 32],
            resume_height: 123,
        })
        .context("bounded parent resolution");
        assert!(native_asert_resolution_deferred(&error));
        let wrapped = NativeChainLoadError::Corrupt(error);
        let failure = NativeSyncImportFailure::new(124, [8; 32], wrapped);
        assert!(failure.local_deferred);
        assert_eq!(failure.height, 124);
        assert!(
            !NativeSyncImportFailure::new(124, [8; 32], anyhow!("invalid proof")).local_deferred
        );
    }
    #[test]
    fn asert_bare_chain_error_wrapper_preserves_local_deferral() {
        let bare = anyhow!(NativeAsertResolutionDeferred {
            parent_hash: [3; 32],
            resume_height: 500,
        });
        let failure =
            NativeSyncImportFailure::new(501, [4; 32], NativeChainLoadError::Corrupt(bare));
        assert!(failure.local_deferred);
    }

    #[test]
    fn asert_range_deferral_releases_loader_and_requeues_at_tail() {
        let mut queue = NativeSyncRangeLoadQueue::default();
        let range = NativeSyncRange {
            from_height: 500,
            to_height: 501,
        };
        queue.admit([1; 32], range).unwrap();
        queue.admit([2; 32], range).unwrap();
        let first = queue.pop_next().unwrap();
        assert_eq!(first.peer_id, [1; 32]);
        assert_eq!(
            queue.reserved_bytes(),
            NATIVE_SYNC_RANGE_LOAD_RESERVATION_BYTES
        );
        assert!(queue.finish_and_requeue(first.peer_id, first.range));
        assert_eq!(queue.reserved_bytes(), 0);
        assert_eq!(queue.outstanding(), 2);
        assert!(queue.admit(first.peer_id, first.range).is_err());
        assert_eq!(queue.pop_next().unwrap().peer_id, [2; 32]);
        assert_eq!(queue.pop_next().unwrap().peer_id, [1; 32]);
        assert_eq!(queue.active(), 2);
        assert_eq!(
            queue.reserved_bytes(),
            NATIVE_SYNC_RANGE_LOAD_RESERVATION_BYTES * 2
        );
        assert!(queue.finish([1; 32], range));
        assert!(queue.finish([2; 32], range));
        assert_eq!(queue.outstanding(), 0);
        assert_eq!(queue.reserved_bytes(), 0);
    }

    #[test]
    fn asert_range_deferral_ignores_wrong_range_and_duplicate_completion() {
        let mut queue = NativeSyncRangeLoadQueue::default();
        let peer = [1; 32];
        let range = NativeSyncRange {
            from_height: 500,
            to_height: 501,
        };
        let later = NativeSyncRange {
            from_height: 502,
            to_height: 503,
        };
        queue.admit(peer, range).unwrap();
        queue.pop_next().unwrap();
        assert!(!queue.finish_and_requeue(peer, later));
        assert!(!queue.finish(peer, later));
        assert_eq!(queue.active(), 1);
        assert_eq!(
            queue.reserved_bytes(),
            NATIVE_SYNC_RANGE_LOAD_RESERVATION_BYTES
        );
        assert!(queue.finish_and_requeue(peer, range));
        assert!(!queue.finish_and_requeue(peer, range));
        assert!(!queue.finish(peer, range));
        assert_eq!(queue.waiting(), 1);
        assert_eq!(queue.active(), 0);
        assert_eq!(queue.outstanding(), 1);
        assert_eq!(queue.reserved_bytes(), 0);
        assert!(queue.admit(peer, later).is_err());
        queue.pop_next().unwrap();
        assert!(queue.finish(peer, range));
        queue.admit(peer, later).unwrap();
        queue.pop_next().unwrap();
        assert!(!queue.finish_and_requeue(peer, range));
        assert!(!queue.finish(peer, range));
        assert_eq!(queue.active(), 1);
        assert_eq!(queue.outstanding(), 1);
        assert_eq!(
            queue.reserved_bytes(),
            NATIVE_SYNC_RANGE_LOAD_RESERVATION_BYTES
        );
        assert!(queue.finish(peer, later));
        assert_eq!(queue.outstanding(), 0);
        assert_eq!(queue.reserved_bytes(), 0);
    }
}
