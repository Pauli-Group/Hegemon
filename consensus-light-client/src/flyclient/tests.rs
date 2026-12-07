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
        let siblings = frontier
            .open(leaf.last.height, |n| nodes.get(&n.digest).copied())
            .unwrap();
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
