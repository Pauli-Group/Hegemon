//! Native superblock interlinks and non-interactive proofs. The verifier owns
//! its network, genesis, proof parameters, clock and (for membership) tip.
use crate::*;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use codec::{Compact, Decode, Encode};

/// A final explicit genesis entry anchors every level above the highest observed superblock.
pub type Link = (u64, Hash32);
pub const MAX_LEVELS: usize = 256;
pub const MAX_LINKS: usize = MAX_LEVELS + 1;
pub const MAX_BLOCKS: usize = 4096;
pub const MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;
const MAX_VISITS: usize = 65536;
const MAGIC: &[u8; 8] = b"HGNIPOW1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Network,
    Parameters,
    Limit,
    Encoding,
    MissingBlock,
    WrongBlock,
    InvalidLinks,
    InvalidHistory,
    InvalidPath,
    MissingParent,
    InsufficientDepth,
    FutureTimestamp,
    DifferentStatement,
    ExactWorkRequired,
    WrongTip,
    WrongSubject,
    Header(LightClientError),
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::Network => "network has no native NiPoPoW rules",
            Self::Parameters => "proof parameters differ from local policy or exceed 1..=256",
            Self::Limit => "proof exceeds a protocol resource limit",
            Self::Encoding => "invalid or noncanonical NiPoPoW encoding",
            Self::MissingBlock => "required superblock is missing",
            Self::WrongBlock => "block identity, rules or fixed-target work mismatch",
            Self::InvalidLinks => "superblock interlinks disagree with the branch",
            Self::InvalidHistory => "header history commitment mismatch",
            Self::InvalidPath => "proof contains an invalid or unused ancestry path",
            Self::MissingParent => "difficulty witness for the selected block is missing",
            Self::InsufficientDepth => "subject has fewer than k successor blocks",
            Self::FutureTimestamp => "header timestamp exceeds the fresh admission window",
            Self::DifferentStatement => "proofs use different network anchors or parameters",
            Self::ExactWorkRequired => {
                "ASERT fork comparison needs two exact histories (fetch --exact)"
            }
            Self::WrongTip => "proof tip differs from the trusted tip",
            Self::WrongSubject => "proof subject differs from the requested height or hash",
            Self::Header(error) => {
                return write!(f, "invalid native proof-of-work header: {error:?}")
            }
        };
        f.write_str(message)
    }
}
#[cfg(feature = "std")]
impl std::error::Error for Error {}
impl From<LightClientError> for Error {
    fn from(error: LightClientError) -> Self {
        Self::Header(error)
    }
}

/// Largest μ such that hash <= floor(target / 2^μ), using unsigned big-endian values.
pub fn superblock_level(hash: &Hash32, bits: u32) -> Result<u8, Error> {
    let mut target = bitcoin80_validate_compact(bits)?;
    if hash > &target {
        return Err(Error::Header(LightClientError::InsufficientWork));
    }
    let mut level = 0;
    while level < u8::MAX {
        let mut carry = 0;
        for byte in &mut target {
            let next = *byte << 7;
            *byte = (*byte >> 1) | carry;
            carry = next;
        }
        if hash > &target {
            break;
        }
        level += 1;
    }
    Ok(level)
}

/// The child inherits the most recent qualifying ancestor at every level.
pub fn child_links(parent: Link, bits: u32, previous: &[Link]) -> Result<Vec<Link>, Error> {
    if previous.len() > MAX_LINKS {
        return Err(Error::Limit);
    }
    if parent.0 == 0 {
        return if previous.is_empty() {
            Ok(alloc::vec![parent])
        } else {
            Err(Error::InvalidLinks)
        };
    }
    let count = usize::from(superblock_level(&parent.1, bits)?) + 1;
    let (genesis, recent) = previous.split_last().ok_or(Error::InvalidLinks)?;
    if genesis.0 != 0 {
        return Err(Error::InvalidLinks);
    }
    let mut result = recent.to_vec();
    result.resize(result.len().max(count), parent);
    result[..count].fill(parent);
    result.push(*genesis);
    Ok(result)
}

pub fn history_root(raw_mmr: &Hash32, links: &[Link]) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hegemon.nipopow.history.v1\0");
    hasher.update(raw_mmr);
    hasher.update(&(links.len() as u16).to_le_bytes());
    for (height, hash) in links {
        hasher.update(&height.to_le_bytes());
        hasher.update(hash);
    }
    *hasher.finalize().as_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Parameters {
    pub m: u16,
    pub k: u16,
}
impl Parameters {
    fn check(self) -> Result<(), Error> {
        if (1..=256).contains(&self.m) && (1..=256).contains(&self.k) {
            Ok(())
        } else {
            Err(Error::Parameters)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Mode {
    Succinct,
    Exact,
}

/// Local trust root. The synthetic genesis hash comes from the caller's chain specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Genesis(TrustedCheckpointV2);
impl Genesis {
    pub fn new(chain_id: Hash32, hash: Hash32) -> Result<Self, Error> {
        let timestamp_ms = if chain_id == NIPOPOW_FIXED_CHAIN_ID {
            1_796_515_201_000
        } else if chain_id == NIPOPOW_ASERT_CHAIN_ID {
            1_796_515_200_000
        } else {
            return Err(Error::Network);
        };
        Ok(Self(TrustedCheckpointV2 {
            chain_id,
            rules_hash: HEGEMON_LIGHT_CLIENT_RULES_HASH_ACTIVE,
            header_hash: hash,
            height: 0,
            timestamp_ms,
            pow_bits: BITCOIN80_POW_LIMIT_BITS,
            cumulative_work: [0; 48],
            header_mmr_root: empty_header_mmr_root(),
            header_mmr_len: 0,
        }))
    }
    fn link(&self) -> Link {
        (0, self.0.header_hash)
    }
    fn expected_bits(&self, parent: &TrustedCheckpointV2) -> Result<u32, Error> {
        if self.0.chain_id == NIPOPOW_FIXED_CHAIN_ID || parent.height == 0 {
            return Ok(self.0.pow_bits);
        }
        // H1 inherits the pinned genesis bits. Its parent's timestamp is genesis time.
        Ok(asert_next_bits(
            AsertAnchor {
                height: 1,
                pow_bits: self.0.pow_bits,
                parent_timestamp_ms: self.0.timestamp_ms,
            },
            parent.height,
            parent.timestamp_ms,
            ASERT_TARGET_SPACING_MS,
            ASERT_HALF_LIFE_MS,
        )?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub struct ProofBlock {
    pub header: PowHeaderV2,
    pub raw_mmr: Hash32,
    pub links: Vec<Link>,
}
impl ProofBlock {
    fn parent(&self) -> Link {
        (self.header.height - 1, self.header.parent_hash)
    }
    fn at(&self, level: usize, genesis: &Genesis) -> Link {
        self.links
            .get(level)
            .copied()
            .unwrap_or_else(|| genesis.link())
    }
    fn check(&self, genesis: &Genesis, id: Link) -> Result<u8, Error> {
        let h = &self.header;
        if h.height == 0
            || h.height != id.0
            || h.chain_id != genesis.0.chain_id
            || h.rules_hash != native_rules_hash(&h.chain_id, h.height)
            || h.header_mmr_len != h.height
            || h.version_commitment != [0; 48]
            || h.pow_hash() != id.1
        {
            return Err(Error::WrongBlock);
        }
        if h.rules_hash == NIPOPOW_FIXED_RULES
            && (h.pow_bits != genesis.0.pow_bits
                || h.cumulative_work
                    != expected_cumulative_work_at_height_v2(&genesis.0, h.height)?)
        {
            return Err(Error::WrongBlock);
        }
        let (anchor, ancestors) = self.links.split_last().ok_or(Error::InvalidLinks)?;
        if *anchor != genesis.link()
            || self.links.len() > MAX_LINKS
            || ancestors.iter().any(|p| p.0 == 0 || p.0 >= h.height)
            || self
                .links
                .windows(2)
                .any(|p| p[0].0 < p[1].0 || (p[0].0 == p[1].0 && p[0].1 != p[1].1))
            || self.at(0, genesis) != self.parent()
        {
            return Err(Error::InvalidLinks);
        }
        if history_root(&self.raw_mmr, &self.links) != h.header_mmr_root {
            return Err(Error::InvalidHistory);
        }
        superblock_level(&id.1, h.pow_bits)
    }
}

/// The additional parent witnesses authenticate the timestamp used by ASERT at sparse edges.
#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub struct Proof {
    magic: [u8; 8],
    params: Parameters,
    mode: Mode,
    subject: Link,
    blocks: Vec<ProofBlock>,
    parents: Vec<PowHeaderV2>,
}
fn count(bytes: &mut &[u8], limit: usize) -> Result<usize, Error> {
    let n = Compact::<u32>::decode(bytes)
        .map_err(|_| Error::Encoding)?
        .0 as usize;
    if n > limit {
        Err(Error::Limit)
    } else {
        Ok(n)
    }
}
fn read<T: Decode>(bytes: &mut &[u8]) -> Result<T, Error> {
    T::decode(bytes).map_err(|_| Error::Encoding)
}
impl Proof {
    pub fn from_bytes(mut bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_PROOF_BYTES {
            return Err(Error::Limit);
        }
        let magic = read(&mut bytes)?;
        if &magic != MAGIC {
            return Err(Error::Encoding);
        }
        let params: Parameters = read(&mut bytes)?;
        params.check()?;
        let mode = read(&mut bytes)?;
        let subject = read(&mut bytes)?;
        let mut blocks = Vec::new();
        for _ in 0..count(&mut bytes, MAX_BLOCKS)? {
            let header = read(&mut bytes)?;
            let raw_mmr = read(&mut bytes)?;
            let mut links = Vec::new();
            for _ in 0..count(&mut bytes, MAX_LINKS)? {
                links.push(read(&mut bytes)?);
            }
            blocks.push(ProofBlock {
                header,
                raw_mmr,
                links,
            });
        }
        let mut parents = Vec::new();
        for _ in 0..count(&mut bytes, blocks.len())? {
            parents.push(read(&mut bytes)?);
        }
        if !bytes.is_empty() {
            return Err(Error::Encoding);
        }
        Ok(Self {
            magic,
            params,
            mode,
            subject,
            blocks,
            parents,
        })
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }
}

struct Selection {
    argument: BTreeSet<Link>,
    subject: Link,
}

/// KMZ level descent. At each level keep the superchain beginning at the
/// previous level's m-th block from the end. Ordinary suffix links and the
/// independent path to the requested subject use the same authenticated table.
fn select(
    genesis: &Genesis,
    tip: Link,
    subject_height: u64,
    params: Parameters,
    mode: Mode,
    mut get: impl FnMut(Link) -> Result<(ProofBlock, u8), Error>,
) -> Result<Selection, Error> {
    params.check()?;
    let stable_height = tip
        .0
        .checked_sub(u64::from(params.k))
        .ok_or(Error::InsufficientDepth)?;
    if subject_height > stable_height {
        return Err(Error::InsufficientDepth);
    }
    let mut visits = 0usize;
    let mut lookup = |id| {
        visits += 1;
        if visits > MAX_VISITS {
            Err(Error::Limit)
        } else {
            get(id)
        }
    };
    let mut argument = BTreeSet::new();
    let mut cursor = tip;
    // The oldest suffix block opens links into the stable prefix.
    let boundary = loop {
        let (block, _) = lookup(cursor)?;
        argument.insert(cursor);
        if cursor.0 == stable_height + 1 {
            break block;
        }
        cursor = block.parent();
    };
    let mut pivot = genesis.link();
    for level in (0..boundary.links.len() - 1).rev() {
        cursor = boundary.at(level, genesis);
        let mut recent = Vec::new();
        while cursor != pivot {
            if cursor.0 <= pivot.0 {
                return Err(Error::InvalidPath);
            }
            let (block, actual_level) = lookup(cursor)?;
            if usize::from(actual_level) < level {
                return Err(Error::InvalidPath);
            }
            argument.insert(cursor);
            recent.push(cursor);
            cursor = block.at(level, genesis);
        }
        if recent.len() >= usize::from(params.m) {
            pivot = recent[usize::from(params.m) - 1];
        }
    }
    // A separate greedy path binds an arbitrary buried subject. Its blocks do
    // not contribute additional samples to a proof's best-argument score.
    cursor = boundary.at(0, genesis);
    if subject_height == 0 {
        cursor = genesis.link();
    }
    let mut required_level = 0;
    while cursor.0 > 0 {
        let (block, actual_level) = lookup(cursor)?;
        if usize::from(actual_level) < required_level {
            return Err(Error::InvalidPath);
        }
        if cursor.0 == subject_height {
            break;
        }
        let (level, &next) = block
            .links
            .iter()
            .enumerate()
            .rev()
            .find(|(_, p)| p.0 >= subject_height)
            .ok_or(Error::InvalidPath)?;
        required_level = level;
        cursor = next;
    }
    if cursor.0 != subject_height {
        return Err(Error::InvalidPath);
    }
    if mode == Mode::Exact {
        if tip.0 > MAX_BLOCKS as u64 {
            return Err(Error::Limit);
        }
        let mut next = tip;
        while next.0 > 0 {
            next = lookup(next)?.0.parent();
        }
        if next != genesis.link() {
            return Err(Error::InvalidPath);
        }
    }
    Ok(Selection {
        argument,
        subject: cursor,
    })
}

/// Load records by their immutable branch-specific (height, block hash) keys.
pub fn prove(
    genesis: &Genesis,
    tip: Link,
    subject_height: u64,
    params: Parameters,
    mode: Mode,
    mut load: impl FnMut(Link) -> Result<ProofBlock, Error>,
) -> Result<Proof, Error> {
    let mut records = BTreeMap::new();
    let mut size = 64usize;
    let selected = select(genesis, tip, subject_height, params, mode, |id| {
        if let Some((hash, b, level)) = records.get(&id.0) {
            if hash != &id.1 {
                return Err(Error::InvalidPath);
            }
            return Ok((ProofBlock::clone(b), *level));
        }
        if records.len() == MAX_BLOCKS {
            return Err(Error::Limit);
        }
        let block = load(id)?;
        let level = block.check(genesis, id)?;
        size += block.encoded_size();
        if size > MAX_PROOF_BYTES {
            return Err(Error::Limit);
        }
        records.insert(id.0, (id.1, block.clone(), level));
        Ok((block, level))
    })?;
    let mut parents = Vec::new();
    for (_, block, _) in records.values() {
        let id = block.parent();
        if id.0 > 0 && !records.contains_key(&id.0) {
            let p = load(id)?;
            p.check(genesis, id)?;
            size += p.header.encoded_size();
            if size > MAX_PROOF_BYTES {
                return Err(Error::Limit);
            }
            parents.push(p.header);
        }
    }
    Ok(Proof {
        magic: *MAGIC,
        params,
        mode,
        subject: selected.subject,
        blocks: records.into_values().map(|(_, b, _)| b).collect(),
        parents,
    })
}

/// A validated candidate. Call verify_membership with a locally authenticated
/// tip or compare independently obtained candidates before relying on a subject.
pub struct Candidate {
    genesis: Genesis,
    params: Parameters,
    tip: TrustedCheckpointV2,
    subject: Link,
    subject_header: Option<PowHeaderV2>,
    exact: bool,
    // Includes the ordinary suffix for finding a common block, never extra subject witnesses.
    argument: BTreeMap<u64, (Hash32, u8)>,
}
impl Candidate {
    pub fn tip(&self) -> Link {
        (self.tip.height, self.tip.header_hash)
    }
    pub fn subject(&self) -> Link {
        self.subject
    }
    /// Return the authenticated header for further state or message inclusion
    /// checks. Synthetic genesis has an ID but no mined header.
    pub fn verify_membership(
        &self,
        trusted_tip: Hash32,
        expected_subject: Link,
    ) -> Result<Option<&PowHeaderV2>, Error> {
        if self.tip.header_hash != trusted_tip {
            return Err(Error::WrongTip);
        }
        if self.subject != expected_subject {
            return Err(Error::WrongSubject);
        }
        Ok(self.subject_header.as_ref())
    }
}

/// Verify the locally chosen m/k and each header's PoW, rules and timestamp.
/// An exact proof additionally replays the cumulative work, MMR and interlinks
/// from the trusted genesis for every block.
pub fn verify(
    genesis: &Genesis,
    params: Parameters,
    now_ms: u64,
    proof: &Proof,
) -> Result<Candidate, Error> {
    params.check()?;
    if proof.params != params {
        return Err(Error::Parameters);
    }
    let mut records = BTreeMap::new();
    let mut witnesses = BTreeMap::new();
    let mut prev_height = 0;
    let mut prev_time = genesis.0.timestamp_ms;
    for b in &proof.blocks {
        let h = &b.header;
        if h.height <= prev_height || h.timestamp_ms <= prev_time {
            return Err(Error::InvalidPath);
        }
        if h.timestamp_ms > now_ms.saturating_add(90_000) {
            return Err(Error::FutureTimestamp);
        }
        let hash = h.pow_hash();
        let level = b.check(genesis, (h.height, hash))?;
        records.insert(h.height, (hash, b, level));
        prev_height = h.height;
        prev_time = h.timestamp_ms;
    }
    prev_height = 0;
    for h in &proof.parents {
        if h.height <= prev_height
            || records.contains_key(&h.height)
            || h.chain_id != genesis.0.chain_id
            || h.rules_hash != native_rules_hash(&h.chain_id, h.height)
            || h.version_commitment != [0; 48]
            || h.header_mmr_len != h.height
            || h.timestamp_ms <= genesis.0.timestamp_ms
            || (h.rules_hash == NIPOPOW_FIXED_RULES && h.pow_bits != genesis.0.pow_bits)
        {
            return Err(Error::InvalidPath);
        }
        let hash = h.pow_hash();
        superblock_level(&hash, h.pow_bits)?;
        witnesses.insert(h.height, (hash, h));
        prev_height = h.height;
    }
    let (_, &(tip_hash, last, _)) = records.last_key_value().ok_or(Error::MissingBlock)?;
    let tip = (last.header.height, tip_hash);
    let mut used = BTreeSet::new();
    let selection = select(genesis, tip, proof.subject.0, params, proof.mode, |id| {
        let &(hash, block, level) = records.get(&id.0).ok_or(Error::MissingBlock)?;
        if id.1 != hash {
            return Err(Error::WrongBlock);
        }
        used.insert(id);
        Ok((block.clone(), level))
    })?;
    if used.len() != records.len() || selection.subject != proof.subject {
        return Err(Error::InvalidPath);
    }
    let mut peaks = header_mmr_peaks_from_hashes(&[genesis.0.header_hash]);
    for &(hash, b, _) in records.values() {
        let parent_id = b.parent();
        let parent = if parent_id.0 == 0 {
            if b.links.as_slice() != [genesis.link()] {
                return Err(Error::InvalidLinks);
            }
            if b.raw_mmr != header_mmr_root_from_peaks(1, &peaks) {
                return Err(Error::InvalidHistory);
            }
            genesis.0.clone()
        } else if let Some(&(p_hash, p, _)) = records.get(&parent_id.0) {
            if b.links != child_links((p.header.height, p_hash), p.header.pow_bits, &p.links)? {
                return Err(Error::InvalidLinks);
            }
            p.header.checkpoint()
        } else {
            let (p_hash, p) = witnesses.remove(&parent_id.0).ok_or(Error::MissingParent)?;
            if p_hash != parent_id.1 {
                return Err(Error::WrongBlock);
            }
            p.checkpoint()
        };
        verify_pow_header_v2_with_expected_bits(
            &parent,
            &b.header,
            genesis.expected_bits(&parent)?,
        )?;
        if proof.mode == Mode::Exact {
            if b.raw_mmr != header_mmr_root_from_peaks(b.header.height, &peaks) {
                return Err(Error::InvalidHistory);
            }
            peaks = header_mmr_append_peaks(b.header.height, &peaks, hash)?;
        }
    }
    if !witnesses.is_empty() {
        return Err(Error::InvalidPath);
    }
    let argument = selection
        .argument
        .into_iter()
        .map(|(height, hash)| (height, (hash, records[&height].2)))
        .collect();
    Ok(Candidate {
        genesis: genesis.clone(),
        params,
        tip: last.header.checkpoint(),
        subject: selection.subject,
        subject_header: records
            .get(&selection.subject.0)
            .map(|(_, b, _)| b.header.clone()),
        exact: proof.mode == Mode::Exact,
        argument,
    })
}

/// Positive ordering favors the left proof. Exact histories follow native work,
/// height and hash tie breaks. Sparse fixed-target proofs use the KMZ best
/// argument after their last common block. Equal scores leave a tie.
pub fn compare(left: &Candidate, right: &Candidate) -> Result<Ordering, Error> {
    if left.genesis != right.genesis || left.params != right.params {
        return Err(Error::DifferentStatement);
    }
    if left.tip() == right.tip() {
        return Ok(Ordering::Equal);
    }
    if left.exact && right.exact {
        return Ok(
            compare_work(&left.tip.cumulative_work, &right.tip.cumulative_work)
                .then(left.tip.height.cmp(&right.tip.height))
                .then(right.tip.header_hash.cmp(&left.tip.header_hash)),
        );
    }
    if left.genesis.0.chain_id != NIPOPOW_FIXED_CHAIN_ID {
        return Err(Error::ExactWorkRequired);
    }
    let common = left
        .argument
        .iter()
        .rev()
        .find(|(h, entry)| right.argument.get(h) == Some(*entry))
        .map_or(0, |(height, _)| *height);
    // When the fork tails are fully present, every fixed-target block has the same work.
    let dense_tail = |p: &Candidate| {
        p.argument
            .range((
                core::ops::Bound::Excluded(common),
                core::ops::Bound::Unbounded,
            ))
            .count() as u64
            == p.tip.height - common
    };
    if dense_tail(left) && dense_tail(right) {
        return Ok(left
            .tip
            .height
            .cmp(&right.tip.height)
            .then(right.tip.header_hash.cmp(&left.tip.header_hash)));
    }
    let stable_height = left.tip.height.min(right.tip.height) - u64::from(left.params.k);
    let prefix_common = left
        .argument
        .range(..=stable_height)
        .rev()
        .find(|(h, entry)| right.argument.get(h) == Some(*entry))
        .map_or(0, |(h, _)| *h);
    Ok(best_argument(left, prefix_common).cmp(&best_argument(right, prefix_common)))
}
fn best_argument(proof: &Candidate, common: u64) -> Work48 {
    let stable = proof.tip.height - u64::from(proof.params.k);
    let mut counts = [0u32; MAX_LEVELS];
    for (&height, &(_, level)) in &proof.argument {
        if height >= common && height <= stable {
            counts[usize::from(level)] += 1;
        }
    }
    let mut count = 0u32;
    let mut best = [0; 48];
    for level in (0..MAX_LEVELS).rev() {
        count += counts[level];
        if level != 0 && count < u32::from(proof.params.m) {
            continue;
        }
        let mut score = [0; 48];
        for bit in 0..32 {
            if count & (1 << bit) != 0 {
                let pos = level + bit;
                score[47 - pos / 8] |= 1 << (pos % 8);
            }
        }
        best = best.max(score);
    }
    best
}

#[cfg(test)]
mod tests;
