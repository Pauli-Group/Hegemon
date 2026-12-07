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

pub(super) fn index_key(hash: &Hash32) -> Vec<u8> {
    [b"flyclient-header-v1\0".as_slice(), hash].concat()
}

/// The compact by-hash row is committed alongside the validated block record.
/// It can be rebuilt from that record. It has no fork-choice authority.
pub(super) fn index_header<E>(
    index: &sled::transaction::TransactionalTree,
    meta: &NativeBlockMeta,
) -> sled::transaction::ConflictableTransactionResult<(), E> {
    if consensus_light_client::flyclient_active(&meta.chain_id, meta.height) {
        let mut record = pow_header_from_meta(meta).encode();
        record.extend_from_slice(&meta.flyclient_peaks);
        index.insert(index_key(&meta.hash), record)?;
    }
    Ok(())
}

struct IndexedHeader {
    header: PowHeaderV2,
    peaks: Frontier,
}

fn decode_index(header: PowHeaderV2, bytes: &[u8], expected: &Hash32) -> Result<IndexedHeader> {
    let network = &Network::DEVELOPMENT;
    let height = header
        .height
        .checked_sub(1)
        .context("genesis has no preceding FlyClient history")?;
    let peaks = Frontier::from_bytes(network, height, bytes)
        .map_err(|e| anyhow!("invalid stored FlyClient frontier: {e:?}"))?;
    if header.chain_id != network.chain_id
        || header.pow_hash() != *expected
        || peaks.root(network) != header.header_mmr_root
    {
        return Err(anyhow!(
            "FlyClient index differs from the hash-pinned header"
        ));
    }
    Ok(IndexedHeader { header, peaks })
}

// All children of the trees completed by block B can be recovered by replaying
// one append into B's own peaks. Looking up B by hash works on retained forks.
fn stored_children(row: &IndexedHeader, tree: &Summary) -> Result<(Summary, Summary)> {
    let header = &row.header;
    let second = consensus_light_client::bitcoin80_validate_timestamp_for_rules(
        &header.rules_hash,
        header.timestamp_ms,
    )
    .map_err(|e| anyhow!("invalid stored header time: {e:?}"))?;
    let block = Point {
        height: header.height,
        second,
        hash: tree.last.hash,
    };
    let mut result = None;
    row.peaks
        .append(
            &Network::DEVELOPMENT,
            block,
            header.parent_hash,
            header.pow_bits,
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
    let mut load = |hash: &Hash32| -> Result<IndexedHeader> {
        if let Some(bytes) = node.meta_tree.get(index_key(hash))? {
            // A V2 SCALE header has fixed scalar and array fields.
            if bytes.len() > 1024 + consensus_light_client::flyclient::history::MAX_PEAK_BYTES {
                return Err(anyhow!("oversized FlyClient index row"));
            }
            let mut rest = bytes.as_ref();
            let header = PowHeaderV2::decode(&mut rest)
                .map_err(|_| anyhow!("invalid FlyClient header index"))?;
            return decode_index(header, rest, hash);
        }
        // Databases written before the compact index still contain the same
        // validated header and peaks in the immutable by-hash block record.
        let bytes = node
            .block_tree
            .get(hash)?
            .context("unknown FlyClient block")?;
        remaining = remaining
            .checked_sub(bytes.len())
            .context("FlyClient storage read budget exceeded")?;
        let meta = decode_block_meta_by_hash(&bytes, hash)?;
        decode_index(pow_header_from_meta(&meta), &meta.flyclient_peaks, hash)
    };
    let IndexedHeader { header: tip, peaks } = load(&tip_hash)?;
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
    let subject = load(&leaf.last.hash)?.header;
    let proof = Membership {
        tip,
        subject,
        previous: leaf.before,
        frontier: peaks,
        siblings,
    };
    proof
        .verify(
            &network,
            tip_hash,
            request.height,
            leaf.last.hash,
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
