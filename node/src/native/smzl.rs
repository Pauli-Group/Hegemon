//! Explicit v0.12 SMZL selection. Public files describe expectations, never authority.
use super::{
    genesis_meta_for_network, launch_v8_verifier::LaunchStartup, service, NativeConfig,
    NativeNetworkIdentity, NativeNetworkManifest, NativeNetworkProfile, PublicRpcLimits,
};
use anyhow::{ensure, Context, Result};
use protocol_shielded_pool::private_spend_transport as wire;
use protocol_versioning::{launch_candidate as registry, ProofAuthorityClass, RELEASE_VERSION};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, net::Ipv4Addr, path::Path};

const RELEASE_MANIFEST_SHA256: &str =
    "e5981d97b0e1cbde0bdf399e68f36b0fc6ea7bcf94ba069ea95d13f5a445e788";

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Retired CPU selector. Always rejected by this build.
    Provisional,
    /// Exact v0.12 mainnet identity. Explicit isolated launch or offline pin check.
    Release,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins {
    schema: String,
    mode: Mode,
    network: String,
    proof: String,
    version: String,
    manifest_sha256: String,
    chain_id: String,
    genesis_hash: String,
    manifest_digest: String,
    funding_sha256: String,
    relation_digest: String,
    genesis_message_sha256: String,
}

/// Only this module can construct a selection. Service startup consumes this
/// same validated identity, without rereading either caller-controlled file.
pub struct Selection {
    pins: Pins,
    network: NativeNetworkIdentity,
}

fn sha(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn select(mode: Mode, raw: &[u8], expectations: &[u8]) -> Result<Selection> {
    ensure!(
        mode == Mode::Release,
        "CPU rehearsal identity is not enabled"
    );
    let expected = RELEASE_MANIFEST_SHA256;
    let pins: Pins = serde_json::from_slice(expectations).context("decode v0.12 SMZL pins")?;
    ensure!(
        pins.schema == "hegemon.smzl-pins.v1",
        "unsupported SMZL pins schema"
    );
    ensure!(pins.mode == mode, "SMZL mode mismatch");
    ensure!(pins.network == "mainnet", "SMZL requires mainnet pins");
    ensure!(
        pins.proof == "SMZL" && wire::INNER_PROOF_MAGIC == *b"SMZL",
        "SMZL proof profile mismatch"
    );
    ensure!(
        pins.version == RELEASE_VERSION && RELEASE_VERSION.starts_with("0.12."),
        "v0.12 product version mismatch"
    );
    ensure!(
        (mode == Mode::Provisional) == RELEASE_VERSION.ends_with("-PROVISIONAL"),
        "product version incompatible with SMZL mode"
    );
    ensure!(
        pins.manifest_sha256 == expected,
        "manifest_sha256 differs from compiled SMZL pin"
    );
    ensure!(
        raw.len() <= 16 * 1024 && sha(raw) == expected,
        "SMZL network manifest SHA-256 mismatch"
    );
    let manifest: NativeNetworkManifest =
        serde_json::from_slice(raw).context("decode SMZL manifest")?;
    let network = NativeNetworkIdentity::from_manifest(manifest)?;
    let m = network.manifest().context("SMZL manifest required")?;
    let chain = network.chain_id();
    ensure!(
        network.profile() == NativeNetworkProfile::Mainnet
            && m.rules_hash == super::hex32(&consensus_light_client::MAINNET_LAUNCH_RULES_HASH)
            && consensus_light_client::is_fresh_mainnet_launch(&chain),
        "manifest is not a source-selected fresh mainnet"
    );
    ensure!(
        consensus_light_client::is_provisional_smzl(&chain) == (mode == Mode::Provisional),
        "CPU and release identities must be distinct"
    );
    ensure!(pins.chain_id == hex::encode(chain), "chain_id mismatch");
    let digest = network
        .manifest_digest()
        .context("missing canonical manifest digest")?;
    ensure!(
        pins.manifest_digest == hex::encode(digest),
        "manifest_digest mismatch"
    );
    let funding = network
        .funding_address()
        .context("missing treasury recipient")?;
    ensure!(
        pins.funding_sha256 == sha(funding.as_bytes()),
        "funding_sha256 mismatch"
    );
    ensure!(
        m.genesis_message_sha256.as_deref() == Some(pins.genesis_message_sha256.as_str())
            && pins.genesis_message_sha256 == sha("Au nom de la liberté".as_bytes()),
        "genesis_message_sha256 mismatch"
    );
    let genesis = genesis_meta_for_network(m.pow_bits, &network)?.hash;
    ensure!(
        pins.genesis_hash == hex::encode(genesis),
        "genesis_hash mismatch"
    );
    ensure!(
        pins.relation_digest == hex::encode(transaction_circuit::private_spend::relation_digest()),
        "relation_digest mismatch"
    );

    // Native startup also validates the empty note root. Require the common
    // spend and reward routes at H1, never the historical split-route fallback.
    let startup = LaunchStartup::from_source(&network, genesis)
        .map_err(anyhow::Error::msg)?
        .context("no source-owned SMZL proof capability")?;
    ensure!(
        startup.has_ongoing_hgn_authority()
            && startup.activation_height() == 1
            && startup.max_proof_actions_per_block() == 8
            && startup.max_proof_bytes() == wire::MAX_CARRIER_BYTES
            && startup.stablecoin_genesis_root().limbs() == [0; 7],
        "SMZL capability profile mismatch"
    );
    startup
        .require_route_authority(
            1,
            registry::ALLOCATED_REWARD_ACTION_ID,
            ProofAuthorityClass::MintSource,
            0,
        )
        .map_err(anyhow::Error::msg)?;
    startup
        .require_route_authority(
            1,
            registry::PRIVATE_SPEND_ACTION_ID,
            ProofAuthorityClass::Transaction,
            wire::MAX_CARRIER_BYTES,
        )
        .map_err(anyhow::Error::msg)?;
    Ok(Selection { pins, network })
}

impl Selection {
    pub fn receipt(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": "hegemon.smzl-selection.v1",
            "pins": self.pins,
            "isolated": true,
            "production_authorized": false,
        })
    }

    /// A fresh test store under a private parent. Never use a caller's existing
    /// database, Legacy default path, operator payout file or discovery options.
    pub async fn launch_isolated(self, root: &Path, rpc_port: u16, port: u16) -> Result<()> {
        ensure!(
            self.pins.mode == Mode::Release
                && self.network.chain_id() == consensus_light_client::SMZL_CHAIN_ID,
            "expected exact SMZL release identity"
        );
        ensure!(
            rpc_port != 0 && port != 0 && port != rpc_port,
            "require distinct nonzero RPC and P2P ports"
        );
        for key in [
            "HEGEMON_SEEDS",
            "HEGEMON_MINER_ADDRESS",
            "HEGEMON_SOLO_PAYOUT_SCHEDULE",
            "HEGEMON_MINE",
            "HEGEMON_BOOTSTRAP_AUTHORING",
        ] {
            if let Some(value) = std::env::var_os(key) {
                let disabled =
                    matches!(key, "HEGEMON_MINE" | "HEGEMON_BOOTSTRAP_AUTHORING") && value == "0";
                ensure!(
                    value.is_empty() || disabled,
                    "{key} conflicts with isolated SMZL startup"
                );
            }
        }
        ensure!(
            fs::symlink_metadata(root)
                .context("inspect --data-root")?
                .is_dir(),
            "--data-root must be a private directory, not a link"
        );
        let root = fs::canonicalize(root)?;
        ensure!(
            fs::read_dir(&root)?.next().is_none(),
            "--data-root must be empty; refusing existing state"
        );
        let base_path = root.join(format!("smzl-v012-{}", self.pins.chain_id));
        let pow_bits = self
            .network
            .manifest()
            .context("missing mainnet manifest")?
            .pow_bits;
        let config = NativeConfig {
            network: self.network,
            dev: false,
            tmp: false,
            db_path: base_path.join("native-chain.sled"),
            base_path,
            rpc_addr: (Ipv4Addr::LOCALHOST, rpc_port).into(),
            p2p_listen_addr: format!("{}:{port}", Ipv4Addr::LOCALHOST),
            node_name: "SMZL-v0.12-isolated".into(),
            rpc_methods: "safe".into(),
            rpc_external: false,
            rpc_cors: None,
            public_rpc_limits: PublicRpcLimits::default(),
            seeds: Vec::new(),
            max_peers: 1,
            mine: false,
            mine_threads: 1,
            bootstrap_mining_authoring: false,
            miner_address: None,
            solo_payout_schedule: None,
            pow_bits,
        };
        fs::create_dir(&config.base_path).context("reserve fresh SMZL store")?;
        service::run_with_config(config).await
    }
}
