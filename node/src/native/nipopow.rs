use super::*;
use consensus_light_client::flyclient::{
    history::{Frontier, Network, Point, Summary},
    proof::{Membership, Request, PEER_PROTOCOL, UNAVAILABLE},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExportRequest {
    subject_height: u64,
    tip_hash: Option<String>,
}

fn frontier(meta: &NativeBlockMeta) -> Result<Frontier> {
    let height = meta
        .height
        .checked_sub(1)
        .context("genesis has no preceding FlyClient history")?;
    Frontier::from_bytes(&Network::DEVELOPMENT, height, &meta.flyclient_peaks)
        .map_err(|e| anyhow!("invalid stored FlyClient frontier: {e:?}"))
}

// All children of the trees completed by block B can be recovered by replaying
// one append into B's own peaks. Looking up B by hash works on retained forks.
fn stored_children(meta: &NativeBlockMeta, tree: &Summary) -> Result<(Summary, Summary)> {
    let header = pow_header_from_meta(meta);
    let second = consensus_light_client::bitcoin80_validate_timestamp_for_rules(
        &header.rules_hash,
        header.timestamp_ms,
    )
    .map_err(|e| anyhow!("invalid stored header time: {e:?}"))?;
    let block = Point {
        height: meta.height,
        second,
        hash: meta.hash,
    };
    let mut result = None;
    frontier(meta)?
        .append(
            &Network::DEVELOPMENT,
            block,
            meta.parent_hash,
            meta.pow_bits,
            |parent, left, right| {
                if parent == tree {
                    result = Some((*left, *right));
                }
            },
        )
        .map_err(|e| anyhow!("invalid stored FlyClient append: {e:?}"))?;
    result.context("missing FlyClient subtree in stored branch")
}

pub(super) fn export(node: &NativeNode, params: Value) -> Result<Value> {
    let [request]: [ExportRequest; 1] = serde_json::from_value(params)
        .context("hegemon_exportNiPoPoW expects subjectHeight and optional tipHash")?;
    let tip_hash = match request.tip_hash {
        Some(raw) => parse_hash32(&raw).context("invalid tipHash")?,
        None => node.best_tip().1,
    };
    let proof = prove(
        node,
        Request {
            tip: tip_hash,
            height: request.subject_height,
        },
    )?;
    let bytes = proof
        .encode()
        .map_err(|e| anyhow!("FlyClient proof encoding: {e:?}"))?;
    Ok(
        json!({"chainId":hex32(&proof.tip.chain_id), "genesisHash":hex32(&Network::DEVELOPMENT.genesis_hash),
        "tipHeight":proof.tip.height, "tipHash":hex32(&tip_hash), "subjectHeight":proof.subject.height,
        "subjectHash":hex32(&proof.subject.pow_hash()), "proof":format!("0x{}",hex::encode(bytes))}),
    )
}

fn prove(node: &NativeNode, request: Request) -> Result<Membership> {
    let tip_hash = request.tip;
    let network = Network::DEVELOPMENT;
    if node.config.chain_id() != network.chain_id
        || node.hash_by_height(0)? != Some(network.genesis_hash)
    {
        return Err(anyhow!("FlyClient is unavailable on this network"));
    }
    let _slot = node
        .nipopow_export_lock
        .try_lock()
        .ok_or_else(|| anyhow!("FlyClient exporter busy"))?;
    let mut remaining = 128usize * 1024 * 1024;
    let mut load = |hash: &Hash32| -> Result<NativeBlockMeta> {
        let bytes = node
            .block_tree
            .get(hash)?
            .context("unknown FlyClient block")?;
        remaining = remaining
            .checked_sub(bytes.len())
            .context("FlyClient storage read budget exceeded")?;
        decode_block_meta_by_hash(&bytes, hash)
    };
    let tip = load(&tip_hash)?;
    let peaks = frontier(&tip)?;
    let mut read_error = None;
    let opened = peaks.open(request.height, |tree| {
        match load(&tree.last.hash).and_then(|end| stored_children(&end, tree)) {
            Ok(children) => Some(children),
            Err(e) => {
                read_error = Some(e);
                None
            }
        }
    });
    if let Some(e) = read_error {
        return Err(e);
    }
    let (leaf, siblings) =
        opened.map_err(|e| anyhow!("cannot open requested height in pinned tip: {e:?}"))?;
    let subject = load(&leaf.last.hash)?;
    let proof = Membership {
        tip: pow_header_from_meta(&tip),
        subject: pow_header_from_meta(&subject),
        previous: leaf.before,
        frontier: peaks,
        siblings,
    };
    proof
        .verify(
            &network,
            tip_hash,
            request.height,
            subject.hash,
            1,
            native_admission_time_ms(),
        )
        .map_err(|e| anyhow!("stored FlyClient opening failed verification: {e:?}"))?;
    Ok(proof)
}

/// Process at most one peer lookup at a time. RPC and peer export share a work
/// slot. Existing peer quotas and the bounded outbound queue apply at ingress
/// and egress. Unsolicited responses never initiate work or mutate node state.
pub(super) async fn serve(node: Arc<NativeNode>, mut stream: ProtocolHandle) {
    let sender = stream.sender();
    while let Some((peer, message)) = stream.recv().await {
        let Some(request) = Request::decode(&message.payload) else {
            continue;
        };
        if node.admit_sync_request_from_peer(peer).is_err() {
            continue;
        }
        let source = Arc::clone(&node);
        let result =
            tokio::task::spawn_blocking(move || prove(&source, request).ok()?.encode().ok()).await;
        let payload = result
            .ok()
            .flatten()
            .unwrap_or_else(|| UNAVAILABLE.to_vec());
        let _ = sender.try_send(DirectedProtocolMessage {
            target: Some(peer),
            message: ProtocolMessage {
                protocol: PEER_PROTOCOL,
                payload,
            },
        });
    }
}
