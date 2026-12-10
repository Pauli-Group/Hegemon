//! Local ASERT work-coordinate proofs over ordinary body-admitted native blocks.
use super::*;
use anyhow::ensure;
use codec::Encode;
use consensus_light_client as light;
use network_profile::{NIPOPOW_BITS, NIPOPOW_HALF_LIFE, NIPOPOW_SPACING};
use sha2::{Digest, Sha256};

const MAX_HEIGHT: u64 = 4095;
const CAP: u64 = 6;
const LAMBDA: u16 = 8;
const GRINDING_BITS: u16 = 16;
// Least m satisfying 2^(lambda+grinding_bits) * 16^m <= 17^m.
const DRAWS: u32 = 275;

pub(super) fn next_bits(height: u64, timestamp: u64) -> Result<u32> {
    if height == 0 {
        return Ok(NIPOPOW_BITS);
    }
    light::asert_next_bits(
        light::AsertAnchor {
            height: 1,
            parent_timestamp_ms: NATIVE_GENESIS_TIMESTAMP_MS,
            pow_bits: NIPOPOW_BITS,
        },
        height,
        timestamp,
        NIPOPOW_SPACING,
        NIPOPOW_HALF_LIFE,
    )
    .map_err(|e| anyhow!("local ASERT target: {e:?}"))
}

/// Miner-side clock only. All admissibility checks use the ordinary native rules.
pub(super) fn mining_timestamp(height: u64, parent: u64) -> Result<u64> {
    let lead: u64 = std::env::var("HEGEMON_NIPOPOW_EARLY_MS")
        .unwrap_or_else(|_| "0".into())
        .parse()?;
    ensure!(
        lead <= 30_000,
        "local mining lead must be 0..=30000 ms per block"
    );
    let elapsed = height
        .checked_mul(NIPOPOW_SPACING)
        .context("mining clock height")?
        - (height - 1).min(60) * lead;
    let planned = NATIVE_GENESIS_TIMESTAMP_MS
        .checked_add(elapsed)
        .context("mining clock time")?;
    let candidate = planned.max(parent.checked_add(1).context("parent timestamp")?);
    ensure!(
        candidate <= current_time_ms().saturating_add(consensus::reward::MAX_FUTURE_SKEW_MS),
        "local mining clock has reached its future-skew bound"
    );
    Ok(candidate)
}

fn work64(work: &[u8; 48]) -> Result<u64> {
    ensure!(work[..40] == [0; 40], "work exceeds local prototype range");
    Ok(u64::from_be_bytes(work[40..].try_into()?))
}

fn work48(n: u64) -> [u8; 48] {
    let mut out = [0; 48];
    out[40..].copy_from_slice(&n.to_be_bytes());
    out
}

fn threshold(total: u64) -> u64 {
    let ceil_log = u64::BITS - (total / 2 + 1).leading_zeros();
    24 * CAP * (u64::from(LAMBDA) + 1 + 2 * u64::from(ceil_log))
}

fn queries(
    genesis: Hash32,
    tip: Hash32,
    n: u64,
    total: u64,
    base: u64,
    epoch: u64,
) -> BTreeSet<u64> {
    let mut seed = Sha256::new();
    seed.update(b"hegemon.native.relative.windows.v1");
    seed.update(genesis);
    seed.update(genesis);
    seed.update(tip);
    for word in [epoch, 0, n] {
        seed.update(word.to_le_bytes());
    }
    for word in [0, total, CAP] {
        seed.update(work48(word));
    }
    seed.update(LAMBDA.to_le_bytes());
    seed.update(GRINDING_BITS.to_le_bytes());
    let mut requested = BTreeSet::new();
    let mut width = threshold(total);
    loop {
        for index in 0..DRAWS {
            let mut prefix = seed.clone();
            prefix.update(work48(width));
            prefix.update(index.to_le_bytes());
            let mut offset = 0u128;
            for tag in [0, 1] {
                let mut hash = prefix.clone();
                hash.update([tag]);
                for byte in hash.finalize() {
                    offset = (offset * 256 + u128::from(byte)) % u128::from(width);
                }
            }
            let point = total - width + offset as u64;
            if point < base {
                requested.insert(point);
            }
        }
        if width == total {
            break;
        }
        width = width.saturating_mul(2).min(total);
    }
    requested
}

fn raw(row: &PowHeaderV2) -> String {
    format!("0x{}", hex::encode(row.encode()))
}
fn hashes(values: &[Hash32]) -> Vec<String> {
    values.iter().map(hex32).collect()
}

/// Read one snapshot backwards by immutable ID. A concurrent reorg cannot splice branches.
fn history(node: &NativeNode, tip: Hash32) -> Result<(NativeBlockMeta, Vec<PowHeaderV2>)> {
    let mut id = tip;
    let mut rows = Vec::new();
    loop {
        let meta = node
            .header_by_hash(&id)?
            .context("missing stored native block")?;
        ensure!(
            meta.height <= MAX_HEIGHT && meta.hash == id && rows.len() <= MAX_HEIGHT as usize,
            "invalid or oversized local proof history"
        );
        if meta.height == 0 {
            ensure!(node.hash_by_height(0)? == Some(id), "foreign genesis");
            rows.reverse();
            return Ok((meta, rows));
        }
        rows.push(pow_header_from_meta(&meta));
        id = meta.parent_hash;
    }
}

fn replay(
    genesis: &NativeBlockMeta,
    rows: &[PowHeaderV2],
    epoch: u64,
) -> Result<NativeForkChoiceTip> {
    let mut parent = checkpoint_from_meta(genesis);
    let mut peaks = vec![genesis.hash];
    for row in rows {
        let bits = next_bits(parent.height, parent.timestamp_ms)?;
        ensure!(
            row.timestamp_ms <= epoch.saturating_add(consensus::reward::MAX_FUTURE_SKEW_MS)
                && row.header_mmr_root == light::header_mmr_root_from_peaks(row.height, &peaks),
            "native replay rejected epoch or history"
        );
        let id = light::verify_pow_header_v2_with_expected_bits(&parent, row, bits)
            .map_err(|e| anyhow!("full native header replay: {e:?}"))?;
        peaks = light::header_mmr_append_peaks(row.height, &peaks, id)
            .map_err(|e| anyhow!("replay MMR: {e:?}"))?;
        parent = row.checkpoint();
    }
    Ok(NativeForkChoiceTip {
        hash: parent.header_hash,
        height: parent.height,
        cumulative_work: parent.cumulative_work,
    })
}

fn proof(genesis: &NativeBlockMeta, rows: &[PowHeaderV2], epoch: u64) -> Result<Value> {
    let tip = rows.last().context("genesis has no proof packet")?;
    ensure!(
        tip.timestamp_ms <= epoch.saturating_add(consensus::reward::MAX_FUTURE_SKEW_MS),
        "tip exceeds evaluation epoch"
    );
    let id = tip.pow_hash();
    let total = work64(&tip.cumulative_work)?;
    let width = threshold(total);
    let works = rows
        .iter()
        .map(|row| work64(&row.cumulative_work))
        .collect::<Result<Vec<_>>>()?;
    // Full replay also handles valid histories which exceed the local sparse-work cap.
    let mut previous = 0;
    let bounded = works.iter().all(|&w| {
        let in_band = w
            .checked_sub(previous)
            .is_some_and(|credit| (1..=CAP).contains(&credit));
        previous = w;
        in_band
    });
    let base = if total > width && bounded {
        works.partition_point(|w| *w <= total - width)
    } else {
        0
    };
    let mut peaks = Vec::new();
    let mut base_peaks = Vec::new();
    let mut genesis_path = Vec::new();
    let mut samples = Vec::new();
    if base > 0 {
        let mut ids = vec![genesis.hash];
        ids.extend(rows[..rows.len() - 1].iter().map(PowHeaderV2::pow_hash));
        peaks = light::header_mmr_peaks_from_hashes(&ids);
        base_peaks = light::header_mmr_peaks_from_hashes(&ids[..base]);
        let path = |index| {
            light::header_mmr_opening_from_hashes(&ids, index)
                .map(|p| hashes(&p.sibling_hashes))
                .map_err(|e| anyhow!("MMR opening: {e:?}"))
        };
        genesis_path = path(0)?;
        let selected = queries(genesis.hash, id, tip.height, total, works[base - 1], epoch)
            .into_iter()
            .map(|q| works.partition_point(|w| *w <= q))
            .collect::<BTreeSet<_>>();
        for i in selected {
            ensure!(i < base, "coordinate outside prefix");
            samples.push(json!({"row": raw(&rows[i]), "siblings": path(rows[i].height)?}));
        }
    }
    Ok(json!({
        "tip": hex32(&id), "height": tip.height, "work": total.to_string(), "tipRow": raw(tip),
        "base": if base == 0 { "0x".into() } else { raw(&rows[base-1]) },
        "baseHeight": base, "basePeaks": hashes(&base_peaks), "tipPeaks": hashes(&peaks),
        "genesisPath": genesis_path, "samples": samples, "suffix": rows[base..].iter().map(raw).collect::<Vec<_>>()
    }))
}

pub(super) fn rpc(node: &NativeNode, method: &str, params: Value) -> Result<Value> {
    ensure!(
        network_profile::is_nipopow_network(&node.config.chain_id())
            && node.config.rpc_addr.ip().is_loopback(),
        "local ASERT Development listener required"
    );
    let args = params.as_array().context("expected [tip_id, epoch_ms]")?;
    ensure!(
        args.len() == 2 || (method == "hegemon_nipopowReplay" && args.len() == 3),
        "incorrect argument count"
    );
    let id = args[0]
        .as_str()
        .and_then(parse_hash32)
        .context("expected tip ID")?;
    let epoch = args[1]
        .as_u64()
        .filter(|v| *v >= NATIVE_GENESIS_TIMESTAMP_MS)
        .context("invalid epoch")?;
    let (genesis, rows) = history(node, id)?;
    if method == "hegemon_nipopowProof" {
        return proof(&genesis, &rows, epoch);
    }
    let score = replay(&genesis, &rows, epoch)?;
    ensure!(score.hash == id, "native replay tip mismatch");
    let mut best = score.hash;
    if let Some(other) = args.get(2) {
        // The comparison harness obtains the other score by independent full replay.
        let competitor = NativeForkChoiceTip {
            height: other["height"].as_u64().context("other height")?,
            hash: other["tip"]
                .as_str()
                .and_then(parse_hash32)
                .context("other tip")?,
            cumulative_work: work48(other["work"].as_str().context("other work")?.parse()?),
        };
        if native_fork_choice_tip_better_than(competitor, score) {
            best = competitor.hash;
        }
    }
    Ok(
        json!({"tip": hex32(&id), "height": score.height, "work": work64(&score.cumulative_work)?.to_string(),
        "best": hex32(&best), "genesis": hex32(&genesis.hash), "chainId": hex32(&genesis.chain_id),
        "rules": hex32(&genesis.rules_hash)}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nipopow_transcript_matches_published_relative_sampler() {
        // SHA-256 of the sorted newline-terminated coordinates produced by
        // independent/relative.py at paper commit 6b5c8b3 for this local genesis.
        let genesis =
            parse_hash32("0xdf664b4fff6c1e4e0e9e7c0bb79bdf60bb57e744562825a184c6afb62d8a8c89")
                .unwrap();
        let tip =
            parse_hash32("0x21b78213d2c72cfe0c853795ef7df6ad6ff3f505fc0588be7273db27f881a785")
                .unwrap();
        let total = 6960;
        assert_eq!(threshold(total), 4752);
        let points = queries(
            genesis,
            tip,
            1400,
            total,
            total - threshold(total),
            NATIVE_GENESIS_TIMESTAMP_MS + 4095 * 60_000,
        );
        let mut digest = Sha256::new();
        for point in &points {
            digest.update(format!("{point}\n"));
        }
        assert_eq!(points.len(), 79);
        assert_eq!(
            hex::encode(digest.finalize()),
            "c554d1e2f421018fd8a40bb72d5ac1aef2d50d3685264cee354c8f3833cfe0ef"
        );
        let acceptable = |m| {
            (num_bigint::BigUint::from(16u8).pow(m) << usize::from(LAMBDA + GRINDING_BITS))
                <= num_bigint::BigUint::from(17u8).pow(m)
        };
        assert!(acceptable(DRAWS));
        assert!(!acceptable(DRAWS - 1));
    }

    #[test]
    fn nipopow_manifest_is_distinct_and_its_anchor_is_fixed() {
        let local =
            NativeNetworkIdentity::from_manifest(network_profile::nipopow_manifest()).unwrap();
        assert!(network_profile::is_nipopow_network(&local.chain_id()));
        assert!(!network_profile::is_nipopow_network(
            &NativeNetworkIdentity::development().chain_id()
        ));
        let mut changed = network_profile::nipopow_manifest();
        changed.genesis_timestamp_ms += 1;
        assert!(NativeNetworkIdentity::from_manifest(changed).is_err());
        assert_eq!(
            next_bits(0, NATIVE_GENESIS_TIMESTAMP_MS).unwrap(),
            NIPOPOW_BITS
        );
        assert_eq!(
            next_bits(1, NATIVE_GENESIS_TIMESTAMP_MS + 60_000).unwrap(),
            NIPOPOW_BITS
        );
        assert!(next_bits(2, NATIVE_GENESIS_TIMESTAMP_MS + 90_000).unwrap() < NIPOPOW_BITS);
    }
}
