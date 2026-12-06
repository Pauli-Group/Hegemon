use super::*;

fn extend(genesis: &Genesis, chain: &mut Vec<ProofBlock>, to: usize, branch: u8, spacing: u64) {
    let mut hashes = vec![genesis.0.header_hash];
    hashes.extend(chain.iter().map(|b| b.header.pow_hash()));
    let mut peaks = header_mmr_peaks_from_hashes(&hashes);
    while chain.len() < to {
        let p = chain.last();
        let parent = p
            .map(|b| b.header.checkpoint())
            .unwrap_or_else(|| genesis.0.clone());
        let height = parent.height + 1;
        let links = child_links(
            (parent.height, parent.header_hash),
            parent.pow_bits,
            p.map_or(&[], |b| &b.links[..]),
        )
        .unwrap();
        let raw_mmr = header_mmr_root_from_peaks(height, &peaks);
        let bits = genesis.expected_bits(&parent).unwrap();
        let mut header = PowHeaderV2 {
            chain_id: parent.chain_id,
            rules_hash: native_rules_hash(&parent.chain_id, height),
            height,
            timestamp_ms: parent.timestamp_ms + spacing,
            parent_hash: parent.header_hash,
            state_root: [branch; 48],
            kernel_root: [0; 48],
            nullifier_root: [0; 48],
            proof_commitment: [0; 48],
            da_root: [0; 48],
            action_root: [0; 32],
            tx_statements_commitment: [0; 48],
            version_commitment: [0; 48],
            fee_commitment: [0; 48],
            supply_digest: 0,
            tx_count: 0,
            message_root: [0; 48],
            message_count: 0,
            header_mmr_root: history_root(&raw_mmr, &links),
            header_mmr_len: height,
            pow_bits: bits,
            nonce: [0; 32],
            cumulative_work: cumulative_work_after(&parent.cumulative_work, bits).unwrap(),
        };
        for nonce in 0u32.. {
            header.nonce[..4].copy_from_slice(&nonce.to_le_bytes());
            if superblock_level(&header.pow_hash(), bits).is_ok() {
                break;
            }
        }
        peaks = header_mmr_append_peaks(height, &peaks, header.pow_hash()).unwrap();
        chain.push(ProofBlock {
            header,
            raw_mmr,
            links,
        });
    }
}
const PARAMS: Parameters = Parameters { m: 6, k: 8 };
fn proof(g: &Genesis, chain: &[ProofBlock], mode: Mode, subject: u64) -> Proof {
    let h = &chain.last().unwrap().header;
    prove(
        g,
        (h.height, h.pow_hash()),
        subject,
        PARAMS,
        mode,
        |(height, _)| {
            chain
                .get(height as usize - 1)
                .cloned()
                .ok_or(Error::MissingBlock)
        },
    )
    .unwrap()
}
#[test]
fn level_uses_inclusive_big_endian_target_and_bounded_zero() {
    let t = bitcoin80_validate_compact(BITCOIN80_POW_LIMIT_BITS).unwrap();
    assert_eq!(superblock_level(&t, BITCOIN80_POW_LIMIT_BITS), Ok(0));
    assert_eq!(
        superblock_level(&[0; 32], BITCOIN80_POW_LIMIT_BITS),
        Ok(255)
    );
    let mut v = t;
    v[0] += 1;
    assert!(superblock_level(&v, BITCOIN80_POW_LIMIT_BITS).is_err());
    let mut half = [0; 32];
    let mut carry = 0;
    for (byte, out) in t.into_iter().zip(&mut half) {
        *out = (byte >> 1) | carry;
        carry = byte << 7;
    }
    assert_eq!(superblock_level(&half, BITCOIN80_POW_LIMIT_BITS), Ok(1));
    half[31] += 1;
    assert_eq!(superblock_level(&half, BITCOIN80_POW_LIMIT_BITS), Ok(0));
    assert_eq!(
        crate::hash32(NIPOPOW_FIXED_RULES_PREIMAGE),
        NIPOPOW_FIXED_RULES
    );
    assert_eq!(
        crate::hash32(NIPOPOW_ASERT_RULES_PREIMAGE),
        NIPOPOW_ASERT_RULES
    );
}
#[test]
fn succinct_membership_is_smaller_and_bound_to_parameters_tip_and_subject() {
    for id in [NIPOPOW_FIXED_CHAIN_ID, NIPOPOW_ASERT_CHAIN_ID] {
        let g = Genesis::new(id, [0x47; 32]).unwrap();
        let mut chain = Vec::new();
        extend(&g, &mut chain, 512, 1, 60_000);
        let p = proof(&g, &chain, Mode::Succinct, 101);
        let bytes = p.to_bytes();
        assert_eq!(Proof::from_bytes(&bytes).unwrap(), p);
        assert!(p.blocks.len() + p.parents.len() < chain.len() / 2);
        assert!(bytes.len() < 512 * chain[0].header.encoded_size() / 2);
        let c = verify(&g, PARAMS, u64::MAX, &p).unwrap();
        let pinned = chain[511].header.pow_hash();
        let subject = (101, chain[100].header.pow_hash());
        assert_eq!(
            c.verify_membership(pinned, subject),
            Ok(Some(&chain[100].header))
        );
        assert_eq!(c.verify_membership([0; 32], subject), Err(Error::WrongTip));
        assert_eq!(
            c.verify_membership(pinned, (102, subject.1)),
            Err(Error::WrongSubject)
        );
        assert!(matches!(
            verify(&g, Parameters { m: 1, ..PARAMS }, u64::MAX, &p),
            Err(Error::Parameters)
        ));
        assert!(matches!(
            verify(&g, PARAMS, 0, &p),
            Err(Error::FutureTimestamp)
        ));
        let wrong = Genesis::new(id, [0xff; 32]).unwrap();
        assert!(verify(&wrong, PARAMS, u64::MAX, &p).is_err());
    }
}
#[test]
fn competing_proofs_use_validated_work_and_treat_subject_paths_as_evidence_only() {
    for id in [NIPOPOW_FIXED_CHAIN_ID, NIPOPOW_ASERT_CHAIN_ID] {
        let g = Genesis::new(id, [1; 32]).unwrap();
        let mut a = Vec::new();
        extend(&g, &mut a, 16, 1, 60000);
        let mut b = a.clone();
        extend(&g, &mut a, 160, 2, 30000);
        extend(&g, &mut b, 100, 3, 60000);
        let check = |p: &Proof| verify(&g, PARAMS, u64::MAX, p).unwrap();
        let sparse_a = check(&proof(&g, &a, Mode::Succinct, 8));
        let sparse_b = check(&proof(&g, &b, Mode::Succinct, 9));
        let exact_a = check(&proof(&g, &a, Mode::Exact, 0));
        let exact_b = check(&proof(&g, &b, Mode::Exact, 0));
        assert_eq!(compare(&exact_a, &exact_b), Ok(Ordering::Greater));
        if id == NIPOPOW_ASERT_CHAIN_ID {
            assert_eq!(compare(&sparse_a, &sparse_b), Err(Error::ExactWorkRequired));
            assert_ne!(a.last().unwrap().header.pow_bits, g.0.pow_bits);
            // More work can win at a lower height under ASERT.
            let mut slow = b.clone();
            extend(&g, &mut slow, 180, 3, 60000);
            assert_eq!(
                compare(&exact_a, &check(&proof(&g, &slow, Mode::Exact, 0))),
                Ok(Ordering::Greater)
            );
        } else {
            assert_eq!(compare(&sparse_a, &sparse_b), Ok(Ordering::Greater));
            let different_subject = check(&proof(&g, &a, Mode::Succinct, 130));
            assert_eq!(sparse_a.argument, different_subject.argument);
            assert_eq!(compare(&sparse_b, &sparse_a), Ok(Ordering::Less));
        }
    }
}
#[test]
fn rejects_malformed_noncanonical_and_incomplete_proofs() {
    let g = Genesis::new(NIPOPOW_ASERT_CHAIN_ID, [3; 32]).unwrap();
    let mut chain = Vec::new();
    extend(&g, &mut chain, 256, 4, 60000);
    let p = proof(&g, &chain, Mode::Succinct, 9);
    let check = |p: &Proof| verify(&g, PARAMS, u64::MAX, p).is_err();
    let mut bad = p.clone();
    bad.blocks[0].raw_mmr[0] ^= 1;
    assert!(check(&bad));
    let mut bad = p.clone();
    bad.blocks.last_mut().unwrap().links.pop();
    assert!(check(&bad));
    let mut bad = p.clone();
    bad.blocks.remove(bad.blocks.len() / 2);
    assert!(check(&bad));
    let mut bad = p.clone();
    bad.parents.pop().unwrap();
    assert!(check(&bad));
    let mut bad = p.clone();
    bad.parents[0].timestamp_ms += 1000;
    assert!(check(&bad));
    let mut bad = p.clone();
    bad.blocks.swap(0, 1);
    assert!(check(&bad));
    let mut bad = p.clone();
    bad.subject.1[0] ^= 1;
    assert!(check(&bad));
    let mut bad = p.clone();
    bad.blocks[0].header.cumulative_work = [0xff; 48];
    assert!(check(&bad));
    let mut bad = p.clone();
    bad.blocks[0].header.pow_bits = 0x20800000;
    assert!(check(&bad));
    let mut bytes = p.to_bytes();
    assert!(Proof::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    bytes.push(0);
    assert_eq!(Proof::from_bytes(&bytes), Err(Error::Encoding));
    let mut bytes = p.to_bytes();
    bytes[0] ^= 1;
    assert_eq!(Proof::from_bytes(&bytes), Err(Error::Encoding));
    assert_eq!(
        Proof::from_bytes(&vec![0; MAX_PROOF_BYTES + 1]),
        Err(Error::Limit)
    );
    let mut oversize = (*MAGIC, PARAMS, Mode::Succinct, (1u64, [0u8; 32])).encode();
    Compact(MAX_BLOCKS as u32 + 1).encode_to(&mut oversize);
    assert_eq!(Proof::from_bytes(&oversize), Err(Error::Limit));
}

#[test]
fn interlinks_and_prefix_match_an_independent_forward_scan() {
    use num_bigint::BigUint;
    let g = Genesis::new(NIPOPOW_FIXED_CHAIN_ID, [11; 32]).unwrap();
    let mut chain = Vec::new();
    extend(&g, &mut chain, 256, 11, 60_000);
    let target = BigUint::from_bytes_be(&bitcoin80_validate_compact(g.0.pow_bits).unwrap());
    let mut levels = Vec::new();
    let mut reference: Vec<Link> = Vec::new();
    for block in &chain {
        let mut expected = reference.clone();
        expected.push(g.link());
        assert_eq!(block.links, expected);
        let id = (block.header.height, block.header.pow_hash());
        let hash = BigUint::from_bytes_be(&id.1);
        let level = (0..MAX_LEVELS)
            .take_while(|mu| (&hash << *mu) <= target)
            .count()
            - 1;
        levels.push((id, level));
        if reference.len() <= level {
            reference.resize(level + 1, id);
        }
        for entry in &mut reference[..=level] {
            *entry = id;
        }
    }
    let mut expected = BTreeSet::new();
    let stable = &levels[..levels.len() - usize::from(PARAMS.k)];
    let mut pivot = 0;
    for level in (0..MAX_LEVELS).rev() {
        let layer: Vec<_> = stable
            .iter()
            .filter(|(id, mu)| id.0 >= pivot && *mu >= level)
            .map(|&(id, _)| id)
            .collect();
        expected.extend(layer.iter().copied());
        if layer.len() + usize::from(pivot == 0) > usize::from(PARAMS.m) {
            pivot = layer[layer.len() - usize::from(PARAMS.m)].0;
        }
    }
    expected.extend(levels[stable.len()..].iter().map(|p| p.0));
    let p = proof(&g, &chain, Mode::Succinct, 37);
    let c = verify(&g, PARAMS, u64::MAX, &p).unwrap();
    assert_eq!(
        c.argument
            .iter()
            .map(|(&height, &(hash, _))| (height, hash))
            .collect::<BTreeSet<_>>(),
        expected
    );
}

#[test]
fn rejects_a_remined_asert_header_with_a_self_selected_target() {
    let g = Genesis::new(NIPOPOW_ASERT_CHAIN_ID, [15; 32]).unwrap();
    let mut chain = Vec::new();
    extend(&g, &mut chain, 128, 8, 30_000);
    let mut p = proof(&g, &chain, Mode::Succinct, 0);
    let parent = p.blocks[p.blocks.len() - 2].header.checkpoint();
    let last = &mut p.blocks.last_mut().unwrap().header;
    assert_ne!(last.pow_bits, g.0.pow_bits);
    last.pow_bits = g.0.pow_bits;
    last.cumulative_work = cumulative_work_after(&parent.cumulative_work, last.pow_bits).unwrap();
    for nonce in 0u32.. {
        last.nonce[..4].copy_from_slice(&nonce.to_le_bytes());
        if superblock_level(&last.pow_hash(), last.pow_bits).is_ok() {
            break;
        }
    }
    assert!(matches!(
        verify(&g, PARAMS, u64::MAX, &p),
        Err(Error::Header(LightClientError::PowBitsMismatch))
    ));
}
