use super::*;

const ANCHOR: AsertAnchor = AsertAnchor {
    height: 1,
    parent_timestamp_ms: 0,
    pow_bits: 0x1e10c6f7,
};

fn interval(height: u64, times: &[u32], end: u32) -> Interval {
    let mut work = [0; 48];
    let bits: Vec<_> = times
        .iter()
        .enumerate()
        .map(|(i, second)| {
            let parent = Boundary {
                height: height + i as u64,
                second: *second,
            };
            let bits = target_at(ANCHOR, parent).unwrap();
            work = crate::cumulative_work_after(&work, bits).unwrap();
            bits
        })
        .collect();
    Interval {
        before: Boundary {
            height,
            second: times[0],
        },
        after: Boundary {
            height: height + times.len() as u64,
            second: end,
        },
        first_second: times.get(1).copied().unwrap_or(end),
        first_bits: bits[0],
        last_bits: *bits.last().unwrap(),
        work,
    }
}

#[test]
fn canonical_targets_exclude_work_between_attainable_endpoint_totals() {
    let right = [180, 240, 242, 243];
    let left = [180, 240, 241, 243];
    let high = interval(3, &left, 244);
    let low = interval(3, &right, 244);
    assert_eq!(high.first_bits, 0x1e10c6f7);
    assert_eq!(high.last_bits, 0x1e10678b);
    assert_eq!(
        low,
        Interval {
            work: low.work,
            ..high
        }
    );
    assert_eq!(&high.work[44..], &4034119u32.to_be_bytes());
    assert_eq!(&low.work[44..], &4033916u32.to_be_bytes());
    let mut phantom = high;
    phantom.work[44..].copy_from_slice(&4034118u32.to_be_bytes());
    for s5 in 241..244 {
        for s6 in s5 + 1..244 {
            let witness = interval_witness(&[180, 240, s5, s6]).unwrap();
            assert!(verify_interval(ANCHOR, &phantom, &witness).is_err());
        }
    }
    verify_interval(ANCHOR, &low, &interval_witness(&right).unwrap()).unwrap();
    verify_interval(ANCHOR, &high, &interval_witness(&left).unwrap()).unwrap();
}

#[test]
fn witness_retains_anchored_work_across_regrouping_and_sparse_clock_gaps() {
    let mut times = vec![1_800_000_000];
    let mut seed = 3122u32;
    for i in 1..96 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let gap = if i == 48 { 7_200 } else { 1 + seed % 118 };
        times.push(times[i - 1] + gap);
    }
    let mut anchor = ANCHOR;
    anchor.parent_timestamp_ms = (u64::from(times[0]) - 60) * 1000;
    for count in 1..=times.len() {
        let mut work = [0; 48];
        let mut bits = Vec::new();
        for (i, &second) in times[..count].iter().enumerate() {
            let b = target_at(
                anchor,
                Boundary {
                    height: 1 + i as u64,
                    second,
                },
            )
            .unwrap();
            work = crate::cumulative_work_after(&work, b).unwrap();
            bits.push(b);
        }
        let span = Interval {
            before: Boundary {
                height: 1,
                second: times[0],
            },
            after: Boundary {
                height: 1 + count as u64,
                second: times[count - 1] + 61,
            },
            first_second: if count == 1 { times[0] + 61 } else { times[1] },
            first_bits: bits[0],
            last_bits: bits[count - 1],
            work,
        };
        let runs = interval_witness(&times[..count]).unwrap();
        verify_interval(anchor, &span, &runs).unwrap();
    }
}

#[test]
fn oscillating_timestamps_have_a_short_exact_witness() {
    let times: Vec<_> = (0..8192).map(|i| 180 + i * 60 + i % 2).collect();
    let span = interval(3, &times, times[times.len() - 1] + 60);
    let runs = interval_witness(&times).unwrap();
    assert!(runs.len() <= 5);
    verify_interval(ANCHOR, &span, &runs).unwrap();
    let mut invalid = runs.clone();
    invalid[0].blocks = 0;
    assert_eq!(
        verify_interval(ANCHOR, &span, &invalid),
        Err(IntervalError::Boundary)
    );
    assert!(verify_interval(ANCHOR, &span, &runs[..1]).is_err());
    assert!(interval_witness(&[u32::MAX, 0]).is_err());
}

#[test]
fn work_coordinates_and_prefixes_match_every_boundary_on_two_branches() {
    use history::{verify_opening, Frontier, HistoryError, Network, Point, Summary};
    let network = Network {
        chain_id: [7; 32],
        genesis_hash: [1; 32],
        genesis_second: 0,
        initial_bits: ANCHOR.pow_bits,
    };
    let mut nodes = BTreeMap::new();
    let mut frontier = Frontier::default();
    let mut leaves = Vec::new();
    for h in 1..=37u32 {
        let parent = frontier.tip(&network);
        let bits = if h == 1 {
            network.initial_bits
        } else {
            target_at(
                ANCHOR,
                Boundary {
                    height: parent.height,
                    second: parent.second,
                },
            )
            .unwrap()
        };
        let point = Point {
            height: u64::from(h),
            second: h * 61,
            hash: *blake3::hash(&h.to_le_bytes()).as_bytes(),
        };
        let leaf = Summary::leaf(&network, parent, point, bits).unwrap();
        leaves.push((
            leaf,
            frontier.root(&network),
            frontier.total_work().unwrap(),
        ));
        frontier = frontier
            .append(&network, point, parent.hash, bits, |joined, left, right| {
                nodes.insert(joined.digest, (*left, *right));
            })
            .unwrap();
    }
    let root = frontier.root(&network);
    for (leaf, prefix, start) in leaves {
        let (opened, siblings) = frontier
            .open(leaf.last.height, |n| nodes.get(&n.digest).copied())
            .unwrap();
        assert_eq!(opened, leaf);
        let position = verify_opening(&network, root, &frontier, &leaf, prefix, &siblings).unwrap();
        assert_eq!(position.start, start);
        assert!(position.contains(&start));
        assert!(!position.contains(&position.end));
        assert_eq!(
            frontier.height_at_work(&start, |n| nodes.get(&n.digest).copied()),
            Ok(leaf.last.height)
        );
        assert!(verify_opening(&network, root, &frontier, &leaf, [9; 32], &siblings).is_err());
        if let Some((first, rest)) = siblings.split_first() {
            let mut bad = *first;
            bad.work[47] ^= 1;
            let mut changed = vec![bad];
            changed.extend_from_slice(rest);
            assert!(verify_opening(&network, root, &frontier, &leaf, prefix, &changed).is_err());
        }
    }
    assert_eq!(
        frontier.height_at_work(&frontier.total_work().unwrap(), |n| nodes
            .get(&n.digest)
            .copied()),
        Err(HistoryError::Opening)
    );
    let parent = frontier.tip(&network);
    let bits = target_at(
        ANCHOR,
        Boundary {
            height: parent.height,
            second: parent.second,
        },
    )
    .unwrap();
    let a = frontier
        .append(
            &network,
            Point {
                height: 38,
                second: 2400,
                hash: [5; 32],
            },
            parent.hash,
            bits,
            |_, _, _| {},
        )
        .unwrap();
    let b = frontier
        .append(
            &network,
            Point {
                height: 38,
                second: 2401,
                hash: [6; 32],
            },
            parent.hash,
            bits,
            |_, _, _| {},
        )
        .unwrap();
    assert_ne!(a.root(&network), b.root(&network));
    assert_eq!(frontier.root(&network), root);
}

#[test]
fn attainable_work_with_one_second_drift_can_require_one_run_per_block() {
    let times: Vec<_> = (0..8192).map(|i| 180 + i * 61).collect();
    for count in [4096, 8192] {
        let interval = interval(3, &times[..count], times[count - 1] + 61);
        let runs = interval_witness(&times[..count]).unwrap();
        assert_eq!(runs.len(), count);
        verify_interval(ANCHOR, &interval, &runs).unwrap();
    }
}

#[test]
fn bounded_membership_on_long_mined_asert_histories() {
    use history::{Frontier, Network, Point};
    use proof::Membership;
    use std::time::Instant;

    let network = Network::DEVELOPMENT;
    assert_eq!(
        crate::hash32(crate::FLYCLIENT_DEV_RULES_PREIMAGE),
        crate::FLYCLIENT_DEV_RULES
    );
    let mut frontier = Frontier::default();
    let mut children = BTreeMap::new();
    let mut subject = None;
    let mut distinct_bits = alloc::collections::BTreeSet::new();
    for height in 1..=16385u32 {
        let parent = frontier.tip(&network);
        // The periodic drift crosses the initial target, causing genuine retargets.
        let second = network.genesis_second + height * 60 - height % 41;
        let mut header =
            crate::time_rolling_tests::header(crate::FLYCLIENT_DEV_RULES, u64::from(second) * 1000);
        header.height = u64::from(height);
        header.header_mmr_len = header.height;
        header.chain_id = network.chain_id;
        header.parent_hash = parent.hash;
        header.pow_bits = network.expected_bits(parent).unwrap();
        distinct_bits.insert(header.pow_bits);
        header.header_mmr_root = frontier.root(&network);
        header.cumulative_work =
            crate::cumulative_work_after(&frontier.total_work().unwrap(), header.pow_bits).unwrap();
        crate::time_rolling_tests::solve(&mut header);
        let hash = header.pow_hash();
        if height == 37 {
            subject = Some(header.clone());
        }
        if matches!(height, 4097 | 8193 | 16385) {
            let subject = subject.as_ref().unwrap();
            let mut reads = 0usize;
            let (leaf, siblings) = frontier
                .open(subject.height, |summary| {
                    reads += 1;
                    children.get(&summary.digest).copied()
                })
                .unwrap();
            assert_eq!(reads, (height - 1).trailing_zeros() as usize);
            let membership = Membership {
                tip: header.clone(),
                subject: subject.clone(),
                previous: leaf.before,
                frontier: frontier.clone(),
                siblings,
            };
            let wire = membership.encode().unwrap();
            let start = Instant::now();
            let decoded = Membership::decode(&network, &wire).unwrap();
            decoded
                .verify(
                    &network,
                    hash,
                    subject.height,
                    subject.pow_hash(),
                    u64::from(height) - subject.height,
                    header.timestamp_ms,
                )
                .unwrap();
            let elapsed = start.elapsed();
            // The end is exclusive. Exactly the preceding coordinate is inside.
            let mut last = subject.cumulative_work;
            let mut one = [0u8; 48];
            one[47] = 1;
            crate::subtract_assign(&mut last, &one);
            decoded
                .verify_coordinate(&network, hash, &last, header.timestamp_ms)
                .unwrap();
            assert!(decoded
                .verify_coordinate(
                    &network,
                    hash,
                    &subject.cumulative_work,
                    header.timestamp_ms
                )
                .is_err());
            std::println!(
                "history={} membership_bytes={} subtree_reads={} decode_verify_us={}",
                height - 1,
                wire.len(),
                reads,
                elapsed.as_micros()
            );
        }
        frontier = frontier
            .append(
                &network,
                Point {
                    height: header.height,
                    second,
                    hash,
                },
                parent.hash,
                header.pow_bits,
                |summary, left, right| {
                    children.insert(summary.digest, (*left, *right));
                },
            )
            .unwrap();
    }
    assert!(distinct_bits.len() > 10);
}

#[test]
fn work_sampling_covers_clipped_dyadic_windows_and_binds_each_tip() {
    use history::Network;
    use sampling::{visit_challenges, SamplingError, DRAWS_PER_WINDOW};

    let mut total = [0; 48];
    total[47] = 19;
    let coordinates = |tip: [u8; 32]| {
        let mut result = BTreeMap::<u8, Vec<u8>>::new();
        visit_challenges(&Network::DEVELOPMENT, tip, 8, total, |width, coordinate| {
            assert!(coordinate < &total);
            assert!(coordinate[..47].iter().all(|&b| b == 0));
            assert!(coordinate[47] >= total[47] - width[47]);
            result.entry(width[47]).or_default().push(coordinate[47]);
            Ok::<(), SamplingError>(())
        })
        .unwrap();
        result
    };
    let first = coordinates([1; 32]);
    assert_eq!(first, coordinates([1; 32]));
    assert_ne!(first, coordinates([2; 32]));
    assert_eq!(
        first.keys().copied().collect::<Vec<_>>(),
        [1, 2, 4, 8, 16, 19]
    );
    for (width, samples) in first {
        assert_eq!(samples.len(), DRAWS_PER_WINDOW);
        assert_eq!(
            samples
                .into_iter()
                .collect::<alloc::collections::BTreeSet<_>>()
                .len(),
            width as usize
        );
    }
    let empty: Result<(), SamplingError> =
        visit_challenges(&Network::DEVELOPMENT, [0; 32], 1, [0; 48], |_, _| Ok(()));
    assert_eq!(empty, Err(SamplingError::EmptyHistory));
}

#[test]
fn lean_interval_vectors_match_compressed_native_work() {
    #[derive(serde::Deserialize)]
    struct Case {
        bits: u32,
        height: u64,
        times: Vec<u32>,
        after: u32,
        first_bits: u32,
        last_bits: u32,
        work: alloc::string::String,
    }
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../formal/asert/fixtures/flyclient-v1.json"
    ))
    .unwrap();
    for case in cases {
        let anchor = AsertAnchor {
            height: 1,
            parent_timestamp_ms: 0,
            pow_bits: case.bits,
        };
        let value = num_bigint::BigUint::parse_bytes(case.work.as_bytes(), 10)
            .unwrap()
            .to_bytes_be();
        let mut work = [0; 48];
        work[48 - value.len()..].copy_from_slice(&value);
        let span = Interval {
            before: Boundary {
                height: case.height,
                second: case.times[0],
            },
            after: Boundary {
                height: case.height + case.times.len() as u64,
                second: case.after,
            },
            first_second: case.times.get(1).copied().unwrap_or(case.after),
            first_bits: case.first_bits,
            last_bits: case.last_bits,
            work,
        };
        let witness = interval_witness(&case.times).unwrap();
        verify_interval(anchor, &span, &witness).unwrap();
        let mut altered = span;
        altered.work[47] ^= 1;
        assert_eq!(
            verify_interval(anchor, &altered, &witness),
            Err(IntervalError::Work)
        );
    }
}
