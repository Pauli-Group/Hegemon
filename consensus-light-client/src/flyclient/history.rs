//! A weighted header MMR. Openings verify against a caller-supplied history
//! root. A commitment supplied by a proof server gives no fork-choice authority.
use super::{target_at, Boundary};
use crate::{
    add_work, bitcoin80_validate_compact, block_work_from_target, AsertAnchor, Hash32, Work48,
};
use alloc::vec::Vec;
use codec::{Decode, Encode};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Point {
    pub height: u64,
    pub second: u32,
    pub hash: Hash32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub chain_id: Hash32,
    pub genesis_hash: Hash32,
    pub genesis_second: u32,
    pub initial_bits: u32,
}

impl Network {
    pub const DEVELOPMENT: Self = Self {
        chain_id: crate::FLYCLIENT_DEV_CHAIN_ID,
        genesis_hash: crate::FLYCLIENT_DEV_GENESIS,
        genesis_second: 1_796_601_600,
        initial_bits: crate::BITCOIN80_POW_LIMIT_BITS,
    };

    pub fn genesis(&self) -> Point {
        Point {
            height: 0,
            second: self.genesis_second,
            hash: self.genesis_hash,
        }
    }

    pub(crate) fn expected_bits(&self, parent: Point) -> Result<u32, HistoryError> {
        if parent.height == 0 {
            if parent != self.genesis() {
                return Err(HistoryError::Chain);
            }
            return Ok(self.initial_bits);
        }
        let anchor = AsertAnchor {
            height: 1,
            parent_timestamp_ms: u64::from(self.genesis_second) * 1000,
            pow_bits: self.initial_bits,
        };
        target_at(
            anchor,
            Boundary {
                height: parent.height,
                second: parent.second,
            },
        )
        .map_err(|_| HistoryError::Target)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryError {
    Chain,
    Shape,
    Target,
    Work,
    Opening,
    Root,
}

/// A complete subtree contains the successors of `before` through `last`.
/// Child commitments include the complete summary of each child. This also
/// binds the annotations of unopened siblings and of single-leaf peaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Summary {
    pub before: Point,
    pub last: Point,
    pub first_second: u32,
    pub first_bits: u32,
    pub last_bits: u32,
    pub work: Work48,
    pub digest: Hash32,
}

fn hash(domain: &[u8], encode: impl FnOnce(&mut blake3::Hasher)) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    encode(&mut hasher);
    *hasher.finalize().as_bytes()
}

impl Summary {
    pub fn leaf(
        network: &Network,
        before: Point,
        last: Point,
        bits: u32,
    ) -> Result<Self, HistoryError> {
        if before.height.checked_add(1) != Some(last.height) || before.second >= last.second {
            return Err(HistoryError::Chain);
        }
        if network.expected_bits(before)? != bits {
            return Err(HistoryError::Target);
        }
        let target = bitcoin80_validate_compact(bits).map_err(|_| HistoryError::Target)?;
        let work = block_work_from_target(&target);
        let digest = hash(b"hegemon.flyclient.leaf.v1\0", |h| {
            h.update(&before.encode());
            h.update(&last.encode());
            h.update(&bits.to_le_bytes());
        });
        Ok(Self {
            before,
            last,
            first_second: last.second,
            first_bits: bits,
            last_bits: bits,
            work,
            digest,
        })
    }

    fn width(&self) -> Result<u64, HistoryError> {
        let n = self
            .last
            .height
            .checked_sub(self.before.height)
            .ok_or(HistoryError::Shape)?;
        if !n.is_power_of_two()
            || self.before.height % n != 0
            || self.work == [0; 48]
            || self.before.second >= self.first_second
            || self.first_second > self.last.second
            || u64::from(self.last.second - self.before.second) < n
        {
            return Err(HistoryError::Shape);
        }
        Ok(n)
    }

    pub fn join(left: &Self, right: &Self) -> Result<Self, HistoryError> {
        let width = left.width()?;
        if left.last != right.before
            || width != right.width()?
            || (left.before.height / width) % 2 != 0
        {
            return Err(HistoryError::Shape);
        }
        let work = add_work(&left.work, &right.work).map_err(|_| HistoryError::Work)?;
        let digest = hash(b"hegemon.flyclient.node.v1\0", |h| {
            h.update(&left.encode());
            h.update(&right.encode());
        });
        Ok(Self {
            before: left.before,
            last: right.last,
            first_second: left.first_second,
            first_bits: left.first_bits,
            last_bits: right.last_bits,
            work,
            digest,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frontier(Vec<Summary>);

pub const SUMMARY_BYTES: usize = 2 * (8 + 4 + 32) + 3 * 4 + 48 + 32;
pub const MAX_PEAK_BYTES: usize = u64::BITS as usize * SUMMARY_BYTES;

/// Hash the exact native trailer. Shape, arithmetic and parent-derived peaks
/// are checked independently during block validation.
pub fn raw_root(network: &Network, bytes: &[u8]) -> Hash32 {
    hash(b"hegemon.flyclient.root.v1\0", |h| {
        h.update(&network.chain_id);
        h.update(&network.genesis_hash);
        h.update(&network.genesis_second.to_le_bytes());
        h.update(&network.initial_bits.to_le_bytes());
        h.update(&((bytes.len() / SUMMARY_BYTES) as u8).to_le_bytes());
        h.update(bytes);
    })
}

impl Frontier {
    pub fn peaks(&self) -> &[Summary] {
        &self.0
    }

    /// Validate the unique descending power-of-two decomposition and continuity
    /// with the pinned genesis. The bound is independent of chain age.
    pub fn from_peaks(network: &Network, peaks: Vec<Summary>) -> Result<Self, HistoryError> {
        if peaks.len() > u64::BITS as usize {
            return Err(HistoryError::Shape);
        }
        let mut parent = network.genesis();
        let mut maximum = u64::MAX;
        let mut work = [0; 48];
        for peak in &peaks {
            let width = peak.width()?;
            if width >= maximum || peak.before != parent {
                return Err(HistoryError::Shape);
            }
            if network.expected_bits(peak.before)? != peak.first_bits {
                return Err(HistoryError::Target);
            }
            work = add_work(&work, &peak.work).map_err(|_| HistoryError::Work)?;
            parent = peak.last;
            maximum = width;
        }
        Ok(Self(peaks))
    }

    pub fn root(&self, network: &Network) -> Hash32 {
        raw_root(network, &self.to_bytes())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.0.len() * SUMMARY_BYTES);
        for peak in &self.0 {
            peak.encode_to(&mut bytes);
        }
        bytes
    }

    pub fn from_bytes(network: &Network, height: u64, bytes: &[u8]) -> Result<Self, HistoryError> {
        let count = height.count_ones() as usize;
        if bytes.len() != count * SUMMARY_BYTES {
            return Err(HistoryError::Shape);
        }
        let mut input = bytes;
        let mut peaks = Vec::with_capacity(count);
        for _ in 0..count {
            peaks.push(Summary::decode(&mut input).map_err(|_| HistoryError::Shape)?);
        }
        let frontier = Self::from_peaks(network, peaks)?;
        if !input.is_empty() || frontier.tip(network).height != height {
            return Err(HistoryError::Shape);
        }
        Ok(frontier)
    }

    pub fn tip(&self, network: &Network) -> Point {
        self.0.last().map_or_else(|| network.genesis(), |p| p.last)
    }

    pub fn total_work(&self) -> Result<Work48, HistoryError> {
        self.0.iter().try_fold([0; 48], |acc, p| {
            add_work(&acc, &p.work).map_err(|_| HistoryError::Work)
        })
    }

    /// Append one already PoW-validated header. A node can persist each
    /// completed subtree by digest for historical and side-branch openings.
    pub fn append(
        &self,
        network: &Network,
        header: Point,
        parent_hash: Hash32,
        bits: u32,
        mut record: impl FnMut(&Summary, &Summary, &Summary),
    ) -> Result<Self, HistoryError> {
        let parent = self.tip(network);
        if parent_hash != parent.hash {
            return Err(HistoryError::Chain);
        }
        let mut node = Summary::leaf(network, parent, header, bits)?;
        let mut peaks = self.0.clone();
        while let Some(left) = peaks.last() {
            if left.width()? != node.width()? {
                break;
            }
            let merged = Summary::join(left, &node)?;
            record(&merged, left, &node);
            peaks.pop();
            node = merged;
        }
        peaks.push(node);
        Self::from_peaks(network, peaks)
    }

    fn peak_at(&self, height: u64) -> Result<usize, HistoryError> {
        self.0
            .iter()
            .position(|p| p.before.height < height && height <= p.last.height)
            .ok_or(HistoryError::Opening)
    }

    pub fn height_at_work(
        &self,
        query: &Work48,
        mut children: impl FnMut(&Summary) -> Option<(Summary, Summary)>,
    ) -> Result<u64, HistoryError> {
        let mut start = [0; 48];
        for peak in &self.0 {
            let end = add_work(&start, &peak.work).map_err(|_| HistoryError::Work)?;
            if *query < end {
                let mut node = *peak;
                while node.width()? > 1 {
                    let (left, right) = children(&node).ok_or(HistoryError::Opening)?;
                    if Summary::join(&left, &right)? != node {
                        return Err(HistoryError::Opening);
                    }
                    let mid = add_work(&start, &left.work).map_err(|_| HistoryError::Work)?;
                    if *query < mid {
                        node = left;
                    } else {
                        start = mid;
                        node = right;
                    }
                }
                return Ok(node.last.height);
            }
            start = end;
        }
        Err(HistoryError::Opening)
    }

    pub fn open(
        &self,
        height: u64,
        mut children: impl FnMut(&Summary) -> Option<(Summary, Summary)>,
    ) -> Result<(Summary, Vec<Summary>), HistoryError> {
        let mut node = self.0[self.peak_at(height)?];
        let mut siblings = Vec::new();
        while node.width()? > 1 {
            let (left, right) = children(&node).ok_or(HistoryError::Opening)?;
            if Summary::join(&left, &right)? != node {
                return Err(HistoryError::Opening);
            }
            if height <= left.last.height {
                siblings.push(right);
                node = left;
            } else {
                siblings.push(left);
                node = right;
            }
        }
        siblings.reverse();
        Ok((node, siblings))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    pub start: Work48,
    pub end: Work48,
}

impl Position {
    pub fn contains(&self, query: &Work48) -> bool {
        self.start <= *query && *query < self.end
    }
}

/// Verify the selected block's own prefix commitment and its placement in
/// the supplied tip root. The caller derives the header hash and checks PoW.
pub fn verify_opening(
    network: &Network,
    tip_root: Hash32,
    frontier: &Frontier,
    leaf: &Summary,
    header_prefix_root: Hash32,
    siblings: &[Summary],
) -> Result<Position, HistoryError> {
    if frontier.root(network) != tip_root {
        return Err(HistoryError::Root);
    }
    if Summary::leaf(network, leaf.before, leaf.last, leaf.first_bits)? != *leaf {
        return Err(HistoryError::Opening);
    }
    let index = frontier.peak_at(leaf.last.height)?;
    let peak = frontier.0[index];
    let width = peak.width()?;
    if siblings.len() != width.trailing_zeros() as usize {
        return Err(HistoryError::Opening);
    }
    let mut node = *leaf;
    let mut left_siblings = Vec::new();
    for sibling in siblings {
        if sibling.last.height == node.before.height {
            node = Summary::join(sibling, &node)?;
            left_siblings.push(*sibling);
        } else {
            node = Summary::join(&node, sibling)?;
        }
    }
    if node != peak {
        return Err(HistoryError::Opening);
    }
    let mut prefix = frontier.0[..index].to_vec();
    prefix.extend(left_siblings.into_iter().rev());
    let prefix = Frontier::from_peaks(network, prefix)?;
    if prefix.tip(network) != leaf.before || prefix.root(network) != header_prefix_root {
        return Err(HistoryError::Root);
    }
    let start = prefix.total_work()?;
    let end = add_work(&start, &leaf.work).map_err(|_| HistoryError::Work)?;
    Ok(Position { start, end })
}
