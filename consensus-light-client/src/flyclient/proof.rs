//! A buried header opening under an independently authenticated tip.
//! Verification returns the complete native header, including application roots.
use super::history::{
    verify_opening, Frontier, HistoryError, Network, Point, Position, Summary, MAX_PEAK_BYTES,
};
use crate::{
    bitcoin80_validate_compact, bitcoin80_validate_timestamp_for_rules, flyclient_active,
    native_rules_hash, Hash32, PowHeaderV2,
};
use alloc::vec::Vec;
use codec::{Decode, Encode};

/// Separate protocol ID on Hegemon's native encrypted peer transport.
pub const PEER_PROTOCOL: u32 = u32::from_be_bytes(*b"HGFC");
pub const UNAVAILABLE: &[u8] = b"HGFLYN01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub tip: Hash32,
    pub height: u64,
}

impl Request {
    pub fn encode(self) -> [u8; 48] {
        let mut bytes = [0; 48];
        bytes[..8].copy_from_slice(b"HGFLYR01");
        bytes[8..40].copy_from_slice(&self.tip);
        bytes[40..].copy_from_slice(&self.height.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let payload: &[u8; 40] = bytes.strip_prefix(b"HGFLYR01")?.try_into().ok()?;
        let height = u64::from_le_bytes(payload[32..].try_into().ok()?);
        (height > 0).then_some(Self {
            tip: payload[..32].try_into().ok()?,
            height,
        })
    }
}

const MAGIC: &[u8; 8] = b"HGFLYC01";
pub const MAX_PROOF_BYTES: usize = 2 * MAX_PEAK_BYTES + 2 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Identity,
    Header,
    Depth,
    History(HistoryError),
}
impl From<HistoryError> for Error {
    fn from(value: HistoryError) -> Self {
        Self::History(value)
    }
}

#[derive(Clone, Debug)]
pub struct Membership {
    pub tip: PowHeaderV2,
    pub subject: PowHeaderV2,
    pub previous: Point,
    pub frontier: Frontier,
    pub siblings: Vec<Summary>,
}

impl Membership {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.siblings.len() >= 64 {
            return Err(Error::Encoding);
        }
        let mut bytes = MAGIC.to_vec();
        self.tip.encode_to(&mut bytes);
        self.subject.encode_to(&mut bytes);
        self.previous.encode_to(&mut bytes);
        bytes.extend_from_slice(&self.frontier.to_bytes());
        bytes.push(self.siblings.len() as u8);
        for sibling in &self.siblings {
            sibling.encode_to(&mut bytes);
        }
        Ok(bytes)
    }

    pub fn decode(network: &Network, raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_PROOF_BYTES {
            return Err(Error::Encoding);
        }
        let mut input = raw.strip_prefix(MAGIC).ok_or(Error::Encoding)?;
        let tip = PowHeaderV2::decode(&mut input).map_err(|_| Error::Encoding)?;
        let subject = PowHeaderV2::decode(&mut input).map_err(|_| Error::Encoding)?;
        let previous = Point::decode(&mut input).map_err(|_| Error::Encoding)?;
        let prefix_height = tip.height.checked_sub(1).ok_or(Error::Depth)?;
        let byte_count = prefix_height.count_ones() as usize * super::history::SUMMARY_BYTES;
        let (peaks, rest) = input.split_at_checked(byte_count).ok_or(Error::Encoding)?;
        let frontier = Frontier::from_bytes(network, prefix_height, peaks)?;
        let (&count, mut input) = rest.split_first().ok_or(Error::Encoding)?;
        if count >= 64 || input.len() != usize::from(count) * super::history::SUMMARY_BYTES {
            return Err(Error::Encoding);
        }
        let mut siblings = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            siblings.push(Summary::decode(&mut input).map_err(|_| Error::Encoding)?);
        }
        if !input.is_empty() {
            return Err(Error::Encoding);
        }
        Ok(Self {
            tip,
            subject,
            previous,
            frontier,
            siblings,
        })
    }

    /// The expected tip and subject, local clock and required burial depth
    /// are verifier inputs. An opening cannot assert that the tip is best.
    pub fn verify(
        &self,
        network: &Network,
        trusted_tip: Hash32,
        height: u64,
        expected_subject: Hash32,
        depth: u64,
        now_ms: u64,
    ) -> Result<&PowHeaderV2, Error> {
        if self.tip.pow_hash() != trusted_tip || self.subject.pow_hash() != expected_subject {
            return Err(Error::Identity);
        }
        if depth == 0
            || height == 0
            || self.subject.height != height
            || self
                .tip
                .height
                .checked_sub(height)
                .is_none_or(|d| d < depth)
        {
            return Err(Error::Depth);
        }
        self.position(network, now_ms)?;
        Ok(&self.subject)
    }

    /// Check that this opening covers a verifier-chosen coordinate in the
    /// mined candidate's prefix. Tip selection is a separate protocol.
    pub fn verify_coordinate(
        &self,
        network: &Network,
        candidate: Hash32,
        coordinate: &crate::Work48,
        now_ms: u64,
    ) -> Result<(), Error> {
        if self.tip.pow_hash() != candidate {
            return Err(Error::Identity);
        }
        if !self.position(network, now_ms)?.contains(coordinate) {
            return Err(HistoryError::Opening.into());
        }
        Ok(())
    }

    fn position(&self, network: &Network, now_ms: u64) -> Result<Position, Error> {
        if *network != Network::DEVELOPMENT {
            return Err(Error::Identity);
        }
        let parent = self.frontier.tip(network);
        let tip = checked_leaf(network, parent, &self.tip, now_ms)?;
        if self.frontier.root(network) != self.tip.header_mmr_root
            || crate::add_work(&self.frontier.total_work()?, &tip.work)
                .map_err(|_| Error::Header)?
                != self.tip.cumulative_work
        {
            return Err(Error::Header);
        }
        let subject = checked_leaf(network, self.previous, &self.subject, now_ms)?;
        let position = verify_opening(
            network,
            self.tip.header_mmr_root,
            &self.frontier,
            &subject,
            self.subject.header_mmr_root,
            &self.siblings,
        )?;
        if position.end != self.subject.cumulative_work {
            return Err(Error::Header);
        }
        Ok(position)
    }
}

fn checked_leaf(
    network: &Network,
    parent: Point,
    header: &PowHeaderV2,
    now_ms: u64,
) -> Result<Summary, Error> {
    if header.chain_id != network.chain_id
        || !flyclient_active(&network.chain_id, header.height)
        || header.rules_hash != native_rules_hash(&network.chain_id, header.height)
        || header.header_mmr_len != header.height
        || header.parent_hash != parent.hash
        || header.timestamp_ms > now_ms.saturating_add(crate::BITCOIN80_MAX_FUTURE_SKEW_MS)
    {
        return Err(Error::Header);
    }
    let second = bitcoin80_validate_timestamp_for_rules(&header.rules_hash, header.timestamp_ms)
        .map_err(|_| Error::Header)?;
    header.mining_version().map_err(|_| Error::Header)?;
    let hash = header.pow_hash();
    if hash > bitcoin80_validate_compact(header.pow_bits).map_err(|_| Error::Header)? {
        return Err(Error::Header);
    }
    Ok(Summary::leaf(
        network,
        parent,
        Point {
            height: header.height,
            second,
            hash,
        },
        header.pow_bits,
    )?)
}
