//! Read-only RPC retries and short, complete pages of canonical block bodies.
//! Chain selection remains the responsibility of the trusted full node.
use super::{
    decode_and_bind_canonical_action_body, hex_to_array, validate_canonical_action_body_chunk,
    CanonicalActionBodyChunkResponse, NodeRpcClient, Poseidon2V8CanonicalBlock, RpcError,
    RpcTransport, WalletError, MAX_NATIVE_ACTION_BODY_CHUNK_BYTES,
};
use jsonrpsee_core::{params::ArrayParams, rpc_params};
use jsonrpsee_http_client::transport::Error as HttpError;
use rand::Rng;
use serde::de::{DeserializeOwned, Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

const RANGE: &str = "chain_getBlockActionsRange";
const CHUNK: &str = "chain_getBlockActionsChunk";
const MAX_BLOCKS: u32 = 32;

#[derive(Default)]
struct ReadRetries {
    deferrals: usize,
    waited_for_quota: bool,
}

impl ReadRetries {
    fn delay(&mut self, method: &str, error: &RpcError) -> Option<Duration> {
        // Admission deferrals carry no data. Reissue the exact read without
        // changing the block hash, chunk index or range across attempts.
        if matches!(method, CHUNK | RANGE)
            && matches!(error, RpcError::Call(e) if matches!(e.code(), -32057 | -32058))
        {
            let millis = *[100u64, 200, 400, 800, 1600, 2000, 2000, 2000].get(self.deferrals)?;
            self.deferrals += 1;
            return Some(Duration::from_millis(
                millis + rand::thread_rng().gen_range(0..=millis / 4),
            ));
        }

        // Public admission uses a one-minute window. jsonrpsee discards the
        // JSON body on HTTP 429, so inspect the typed transport status too.
        let rate_limited = match error {
            RpcError::Call(e) => e.code() == -32075,
            RpcError::Transport(e) => matches!(
                e.downcast_ref::<HttpError>(),
                Some(HttpError::Rejected { status_code: 429 })
            ),
            _ => false,
        };
        if rate_limited && !self.waited_for_quota {
            self.waited_for_quota = true;
            return Some(Duration::from_millis(
                60_000 + rand::thread_rng().gen_range(0..=500),
            ));
        }
        None
    }
}

impl RpcTransport {
    /// Only idempotent wallet sync reads use this path. In particular,
    /// submission and sidecar writes still call request exactly once.
    pub(super) async fn sync_read<R: DeserializeOwned>(
        &self,
        method: &'static str,
        params: ArrayParams,
    ) -> Result<R, RpcError> {
        let mut retries = ReadRetries::default();
        loop {
            match self.request(method, params.clone()).await {
                Ok(result) => return Ok(result),
                Err(error) => {
                    let Some(delay) = retries.delay(method, &error) else {
                        return Err(error);
                    };
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

fn range_method_missing(error: &RpcError) -> bool {
    // v0.12.0–2 used -32602 for both missing methods and invalid data.
    matches!(error, RpcError::Call(e) if e.code() == -32601
        || (e.code() == -32602 && e.message() == "method not found: chain_getBlockActionsRange"))
}

struct BlockPage(Vec<CanonicalActionBodyChunkResponse>);

impl<'de> Deserialize<'de> for BlockPage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PageVisitor;
        impl<'de> Visitor<'de> for PageVisitor {
            type Value = BlockPage;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bounded array of complete block action bodies")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<BlockPage, A::Error> {
                let mut rows = Vec::new();
                let mut remaining = MAX_NATIVE_ACTION_BODY_CHUNK_BYTES;
                while let Some(row) = seq.next_element::<CanonicalActionBodyChunkResponse>()? {
                    if rows.len() >= MAX_BLOCKS as usize || row.chunk_count != 1 {
                        return Err(A::Error::custom("invalid range block or chunk count"));
                    }
                    // Bound the actual hex strings as well as the claimed
                    // lengths before retaining the page or decoding any body.
                    let len = usize::try_from(row.action_body_len).map_err(A::Error::custom)?;
                    if len == 0 || len > remaining || row.chunk.len() != 2 + 2 * len {
                        return Err(A::Error::custom("invalid range body size"));
                    }
                    remaining -= len;
                    rows.push(row);
                }
                Ok(BlockPage(rows))
            }
        }
        deserializer.deserialize_seq(PageVisitor)
    }
}

impl BlockPage {
    fn validate(
        self,
        start: u64,
        count: u32,
        first_hash: [u8; 32],
    ) -> Result<Vec<Poseidon2V8CanonicalBlock>, WalletError> {
        if self.0.len() > count as usize {
            return Err(WalletError::InvalidState(
                "range exceeded requested block count",
            ));
        }
        let mut blocks = Vec::with_capacity(self.0.len());
        let mut seen = HashSet::new();
        let mut previous = None;
        for (offset, row) in self.0.into_iter().enumerate() {
            let height = start
                .checked_add(offset as u64)
                .ok_or(WalletError::InvalidState("range height overflow"))?;
            let hash = if offset == 0 {
                first_hash
            } else {
                hex_to_array(&row.block_hash)?
            };
            let (binding, bytes) =
                validate_canonical_action_body_chunk(row, hash, height, 0, None)?;
            if offset == 0 {
                seen.insert(binding.parent_hash);
            }
            if !seen.insert(hash) || previous.is_some_and(|parent| parent != binding.parent_hash) {
                return Err(WalletError::InvalidState(
                    "discontinuous canonical block range",
                ));
            }
            blocks.push(Poseidon2V8CanonicalBlock {
                height,
                hash,
                parent_hash: binding.parent_hash,
                action_bytes: decode_and_bind_canonical_action_body(&bytes, binding)?,
            });
            previous = Some(hash);
        }
        Ok(blocks)
    }
}

impl NodeRpcClient {
    /// Fetch a nonempty prefix of start..=end, clamped to 32 complete blocks
    /// and 1 MiB of action bodies. A larger first block uses the existing
    /// hash-addressed chunk path, as does a server without the range method.
    /// Pin the first hash, check every parent link and recheck the last
    /// canonical hash before returning any bytes for normal wallet replay.
    pub async fn canonical_block_range(
        &self,
        start: u64,
        end: u64,
    ) -> Result<Vec<Poseidon2V8CanonicalBlock>, WalletError> {
        if start == 0 || end < start {
            return Err(WalletError::InvalidState("invalid canonical block range"));
        }
        let count = (end - start + 1).min(u64::from(MAX_BLOCKS)) as u32;
        let hash = self
            .block_hash(start)
            .await?
            .ok_or(WalletError::InvalidState(
                "canonical range start block missing",
            ))?;
        if count > 1 && !self.range_unavailable.load(Ordering::Relaxed) {
            self.ensure_connected().await?;
            let result = self
                .client
                .read()
                .await
                .sync_read::<BlockPage>(RANGE, rpc_params![start, count])
                .await;
            match result {
                Ok(page) => {
                    let blocks = page.validate(start, count, hash)?;
                    if let Some(last) = blocks.last() {
                        if self.block_hash(last.height).await? != Some(last.hash) {
                            return Err(WalletError::InvalidState(
                                "canonical range changed during wallet fetch",
                            ));
                        }
                        return Ok(blocks);
                    }
                    // Empty is the explicit oversized-first-body marker.
                }
                Err(error) if range_method_missing(&error) => {
                    self.range_unavailable.store(true, Ordering::Relaxed);
                }
                Err(error) => {
                    return Err(WalletError::Rpc(format!(
                        "{RANGE}({start}, {count}) failed: {error}"
                    )))
                }
            }
        }
        Ok(vec![self.canonical_block_by_hash(start, hash).await?])
    }
}

#[cfg(test)]
#[path = "block_sync_tests.rs"]
mod tests;
