use super::*;
use consensus_light_client::nipopow::{self, Error, Genesis, Mode, Parameters, ProofBlock};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExportRequest {
    subject_height: u64,
    m: u16,
    k: u16,
    tip_hash: Option<String>,
    #[serde(default)]
    exact: bool,
}

pub(super) fn export(node: &NativeNode, params: Value) -> Result<Value> {
    let [request]: [ExportRequest; 1] = serde_json::from_value(params)
        .context("hegemon_exportNiPoPoW expects one object with subjectHeight, m and k")?;
    // Proof export reads retained block records. Bound disk decoding and keep
    // concurrent requests out of the mining/import worker budgets.
    let _slot = node
        .nipopow_export_lock
        .try_lock()
        .ok_or_else(|| anyhow!("NiPoPoW exporter busy"))?;
    let mut remaining_bytes = 128usize * 1024 * 1024;
    let mut load = |hash: &Hash32| -> Result<NativeBlockMeta> {
        let bytes = node
            .block_tree
            .get(hash)?
            .ok_or_else(|| anyhow!("unknown NiPoPoW block {}", hex32(hash)))?;
        remaining_bytes = remaining_bytes
            .checked_sub(bytes.len())
            .ok_or_else(|| anyhow!("NiPoPoW export storage read budget exceeded"))?;
        decode_block_meta_by_hash(&bytes, hash)
    };
    let chain = node.config.chain_id();
    let genesis_hash = node.hash_by_height(0)?.context("missing native genesis")?;
    let genesis = Genesis::new(chain, genesis_hash).map_err(|e| anyhow!("NiPoPoW network: {e}"))?;
    // Pin one hash before following immutable branch pointers. A concurrent
    // tip change cannot splice rows from different forks into this response.
    let tip = if let Some(raw) = &request.tip_hash {
        let hash = parse_hash32(raw).ok_or_else(|| anyhow!("invalid NiPoPoW tip hash"))?;
        let meta = load(&hash)?;
        (meta.height, hash)
    } else {
        node.best_tip()
    };
    let params = Parameters {
        m: request.m,
        k: request.k,
    };
    let mode = if request.exact {
        Mode::Exact
    } else {
        Mode::Succinct
    };
    let mut storage_error = None;
    let proof = nipopow::prove(
        &genesis,
        tip,
        request.subject_height,
        params,
        mode,
        |(_, hash)| {
            let meta = load(&hash).map_err(|e| {
                storage_error = Some(e);
                Error::MissingBlock
            })?;
            Ok(ProofBlock {
                header: pow_header_from_meta(&meta),
                raw_mmr: meta.header_mmr_root,
                links: meta.interlinks,
            })
        },
    )
    .map_err(|e| storage_error.unwrap_or_else(|| anyhow!("NiPoPoW export: {e}")))?;
    let checked = nipopow::verify(&genesis, params, current_time_ms(), &proof)
        .map_err(|e| anyhow!("stored NiPoPoW failed verification: {e}"))?;
    Ok(json!({
        "chainId": hex32(&chain),
        "genesisHash": hex32(&genesis_hash),
        "tipHeight": tip.0,
        "tipHash": hex32(&tip.1),
        "subjectHeight": checked.subject().0,
        "subjectHash": hex32(&checked.subject().1),
        "blockCount": proof.block_count(),
        "proof": format!("0x{}", hex::encode(proof.to_bytes())),
    }))
}
