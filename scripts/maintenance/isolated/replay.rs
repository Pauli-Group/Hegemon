// Append to a separate stock solo_payout_rotation_lifecycle.rs test copy.
// Replay public records through fresh Development stores, without any wallets.
const PAID_AT: [u64; 9] = [183, 186, 189, 192, 195, 198, 201, 204, 220];

struct PublicRecords(BTreeMap<String, Vec<u8>>);

fn ordinary_entry(meta: &std::fs::Metadata) {
    assert!(!meta.is_symlink());
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        assert_eq!(
            meta.file_attributes() & 0x400,
            0,
            "unexpected reparse point"
        );
    }
}

impl PublicRecords {
    // The caller provides a private working directory. Read every expected file
    // once, with an exact size bound, and hash the same bytes used for replay.
    fn read() -> Self {
        use std::io::Read;
        let dir = std::fs::symlink_metadata("records").unwrap();
        ordinary_entry(&dir);
        assert!(dir.is_dir());
        let mut sizes = BTreeMap::new();
        for h in 0..=220 {
            let size = match h {
                1..=8 | 60 | 120 | 180 => 3_201,
                h if PAID_AT.contains(&h) => 177_970,
                _ => 672,
            };
            sizes.insert(format!("canonical-{h}.bin"), size);
        }
        sizes.insert("detached-60.bin".into(), 5_602);
        for h in PAID_AT {
            sizes.insert(format!("detached-{}.bin", h - 2), 177_970);
            sizes.insert(format!("action-{h}.bin"), 177_290);
            sizes.insert(format!("carrier-{h}.bin"), 177_065);
            sizes.insert(format!("control-{h}.bin"), 177_065);
            sizes.insert(format!("proof-{h}.bin"), 171_281);
        }
        assert_eq!(sizes.len(), 267);
        let mut files = BTreeMap::new();
        for entry in std::fs::read_dir("records").unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let size: u64 = sizes.remove(&name).expect("unexpected record");
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            ordinary_entry(&meta);
            assert!(meta.is_file() && meta.len() == size);
            let file = std::fs::File::open(&path).unwrap();
            let opened = file.metadata().unwrap();
            ordinary_entry(&opened);
            assert!(opened.is_file() && opened.len() == size);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!((meta.dev(), meta.ino()), (opened.dev(), opened.ino()));
                assert_eq!(opened.nlink(), 1);
            }
            let mut bytes = Vec::with_capacity(size as usize + 1);
            file.take(size + 1).read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes.len() as u64, size);
            assert!(files.insert(name, bytes).is_none());
        }
        assert!(sizes.is_empty(), "missing records");
        Self(files)
    }

    fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut result = Sha256::new();
        // BTreeMap orders the exact ASCII basenames lexicographically.
        for raw in self.0.values() {
            result.update(Sha256::digest(raw));
        }
        hex::encode(result.finalize())
    }

    fn record(&self, group: &str, h: u64) -> &[u8] {
        &self.0[&format!("{group}-{h}.bin")]
    }

    fn block(&self, group: &str, h: u64) -> NativeBlockMeta {
        let raw = self.record(group, h);
        let m = bincode_deserialize_native_block_meta_exact(raw, "captured development metadata")
            .unwrap();
        assert_eq!(m.height, h);
        assert!(bincode::serialize(&m).unwrap() == raw);
        m
    }
}

// Local dispatch exercises admission and durable pending bytes. No RPC server
// is started and no action is sent outside these temporary Development stores.
fn admit_captured(
    node: &Arc<NativeNode>,
    auth: &DevelopmentPrivateSpendAuthority,
    b: &NativeBlockMeta,
) {
    assert_eq!(node.best_height() + 1, b.height);
    let bytes = &b.action_bytes[0];
    let (txid, carrier) = project_private_spend_candidate_action(bytes).unwrap();
    let request = prepare_submit_request_local_candidate(auth, b.height, &carrier).unwrap();
    let r = dispatch_rpc_method(node, "hegemon_submitAction", json!([request])).unwrap();
    assert_eq!(r["success"], true);
    assert_eq!(r["tx_hash"], hex48(&txid));
    assert_eq!(node.pending_extrinsics(), json!([hex48(&txid)]));
    let pending = dispatch_rpc_method(
        node,
        "hegemon_developmentPendingActionChunk",
        json!([hex48(&txid), 0, bytes.len()]),
    )
    .unwrap();
    assert_eq!(pending["tx_hash"], hex48(&txid));
    assert_eq!(pending["total_len"], bytes.len());
    assert_eq!(pending["offset"], 0);
    assert_eq!(pending["chunk_len"], bytes.len());
    assert!(pending["chunk"] == format!("0x{}", hex::encode(bytes)));
}

fn fixture_network() -> NativeNetworkIdentity {
    let published: Value =
        serde_json::from_str(include_str!("../../../config/mainnet/0.12/smzl.json")).unwrap();
    let funding = published["funding_address"].as_str().unwrap();
    let mut manifest =
        network_profile::private_spend_only_development_candidate_manifest(funding).unwrap();
    manifest.pow_bits = TEST_POW_BITS;
    let net = NativeNetworkIdentity::from_manifest(manifest).unwrap();
    assert_eq!(net.profile(), NativeNetworkProfile::Development);
    assert_eq!(
        net.manifest().unwrap().funding_address.as_deref(),
        Some(funding)
    );
    net
}

fn import_captured(node: &NativeNode, blocks: &[NativeBlockMeta]) {
    let last = blocks.last().unwrap();
    let r = import_native_sync_response_blocks(
        node,
        blocks.to_vec(),
        last.height,
        NativeSyncResponseImportProgress::new(blocks.len()),
        false,
    );
    if let Some(f) = r.failure {
        panic!("replay failed at {}: {}", f.height, f.error);
    }
    assert_eq!(r.progress.imported_blocks, blocks.len() as u64);
    assert_eq!(node.best_meta(), *last);
}

fn replay_accounting(node: &Arc<NativeNode>, blocks: &[NativeBlockMeta], records: &PublicRecords) {
    use protocol_shielded_pool::private_spend_transport as wire;
    let mut fees = 0u64;
    let mut gross = 0u128;
    let mut paid = 0;
    for b in blocks {
        let h = b.height;
        assert_eq!(*b, node.load_canonical_sync_block_at_height(h).unwrap());
        assert_eq!(
            b.supply_digest,
            400_000_000u128 * u128::from(h.min(8)) + 6_000_000_000u128 * u128::from(h / 60)
        );
        if h == 0 {
            continue;
        }
        let miner = if h <= 8 { 400_000_000u64 } else { 0 };
        let treasury = if h % 60 == 0 { 6_000_000_000u64 } else { 0 };
        let fee = if PAID_AT.contains(&h) { 1000u64 } else { 0 };
        let actions = decode_block_actions(b).unwrap();
        assert_eq!(actions.len(), usize::from(miner + treasury + fee > 0));
        assert_eq!(checked_transfer_fee_total(&actions), Some(fee));
        if miner + treasury != 0 {
            let ns = notes(b);
            assert_eq!(ns.len(), 1);
            assert_eq!(ns[0].opening.value, miner + treasury);
        }
        let rpc = reward_rpc(node, b);
        assert_eq!(rpc["canonical"], true);
        for (k, n) in [
            ("fees_atoms", fee),
            ("miner_amount_atoms", miner),
            ("treasury_amount_atoms", treasury),
            ("issued_subsidy_atoms", miner + treasury),
            ("treasury_pending_after_atoms", 100_000_000 * (h % 60)),
        ] {
            assert_eq!(rpc[k], n.to_string(), "reward field {k} at {h}");
        }
        gross = gross.checked_add(u128::from(miner + treasury)).unwrap();
        assert_eq!(b.supply_digest, gross);
        if fee != 0 {
            let a = &b.action_bytes[0];
            assert!(*a == records.record("action", h));
            assert_eq!(
                blocks
                    .iter()
                    .flat_map(|x| x.action_bytes.iter())
                    .filter(|x| *x == a)
                    .count(),
                1
            );
            let (_, raw) = project_private_spend_candidate_action(a).unwrap();
            assert!(raw == records.record("carrier", h));
            let ctx = wire::ExpectedContext::new(
                b.chain_id,
                transaction_circuit::private_spend::relation_digest()[..48]
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
            let decoded = wire::decode_exact(ctx, &raw).unwrap();
            assert_eq!(decoded.public.reference_parent_height, h - 3);
            assert_eq!(&raw[104..136], &blocks[h as usize - 3].hash[..]);
            assert_eq!(decoded.public.fee, fee);
            assert_eq!(decoded.proof.len(), 171_281);
            assert!(decoded.proof == records.record("proof", h));
            fees = fees.checked_add(decoded.public.fee).unwrap();
            paid += 1;
        }
    }
    assert_eq!((paid, fees, gross), (9, 9000, 21_200_000_000u128));
    eprintln!(
        "RECONCILED paid={paid} fees_atoms={fees} gross_issued_atoms={gross} pending_atoms={}",
        100_000_000 * (node.best_height() % 60)
    );
}

#[test]
#[ignore = "external disposable Development capture required"]
fn replay_captured_maintenance() {
    let records = PublicRecords::read();
    let net = fixture_network();
    let chain = net.chain_id();
    assert_eq!(net.profile(), NativeNetworkProfile::Development);
    assert_eq!(
        hex::encode(chain),
        "fc26178fcc5017912d2d13fa7763fe79d3adfef410f2d116bd835f9dac48e561"
    );
    treasury::with_treasury_reward_policy_for_test(
        chain,
        TreasuryRewardPolicy::from_genesis(),
        || {
            let d1 = tempfile::tempdir().unwrap();
            let d2 = tempfile::tempdir().unwrap();
            let cfg = super::config(d1.path(), &net, None);
            let main = NativeNode::open(cfg.clone()).unwrap();
            let fork = NativeNode::open(super::config(d2.path(), &net, None)).unwrap();
            let blocks: Vec<_> = (0..=220).map(|h| records.block("canonical", h)).collect();
            assert_eq!(main.best_meta(), blocks[0]);
            assert_eq!(fork.best_meta(), blocks[0]);
            let genesis = blocks[0].hash;
            assert_eq!(
                hex::encode(genesis),
                "e0c21d37eb1bb1a080c7a81bbf23003142339b4cf90d6b9f40647e97c80045d4"
            );
            let auth = DevelopmentPrivateSpendAuthority::from_verified_node(
                &serde_json::to_vec(net.manifest().unwrap()).unwrap(),
                genesis,
                genesis,
                &dispatch_rpc_method(&fork, "hegemon_nodeConfig", json!([])).unwrap(),
                &dispatch_rpc_method(&fork, "hegemon_privateSpendParameters", json!([])).unwrap(),
                0,
            )
            .unwrap();
            // The winning H60 treasury note enters the spendable root at H179.
            let mut matured: Vec<_> = blocks[1..=8]
                .iter()
                .map(|b| notes(b)[0].commitment)
                .collect();
            import_captured(&main, &blocks[1..=178]);
            assert_eq!(
                store(&main).note_tip().unwrap().root().limbs(),
                root_from_notes(&matured)
            );
            assert_eq!(
                reward_rpc(&main, &blocks[60])["height_eligible_for_next_block"],
                false
            );
            import_captured(&main, &blocks[179..=179]);
            matured.push(notes(&blocks[60])[0].commitment);
            assert_eq!(
                store(&main).note_tip().unwrap().root().limbs(),
                root_from_notes(&matured)
            );
            assert_eq!(
                reward_rpc(&main, &blocks[60])["height_eligible_for_next_block"],
                true
            );
            import_captured(&main, &blocks[180..]);
            drop(main);
            let main = NativeNode::reopen_after_sled_release_for_test(cfg).unwrap();
            replay_accounting(&main, &blocks, &records);
            let mut proofs = 0u64;
            for h in std::iter::once(60u64).chain(PAID_AT.map(|n| n - 2)) {
                let begin = fork.best_height() + 1;
                if begin < h {
                    import_captured(&fork, &blocks[begin as usize..h as usize]);
                }
                let lost = records.block("detached", h);
                assert_eq!(lost.parent_hash, fork.best_meta().hash);
                assert!(blocks.iter().all(|b| b.hash != lost.hash));
                assert!(blocks[h as usize + 1].cumulative_work > lost.cumulative_work);
                if h == 60 {
                    assert_eq!(notes(&lost).len(), 2);
                    assert_eq!(notes(&blocks[60]).len(), 1);
                    assert_eq!(notes(&lost)[0].opening.value, 400_000_000);
                    assert_eq!(notes(&lost)[1].opening.value, 6_000_000_000);
                    assert_ne!(notes(&lost)[1].commitment, notes(&blocks[60])[0].commitment);
                    assert_eq!(lost.supply_digest, 9_600_000_000);
                } else {
                    assert!(lost.action_bytes == blocks[h as usize + 2].action_bytes);
                    let mut bad = records.record("carrier", h + 2).to_vec();
                    let idx = bad.len() - 171_281 / 2;
                    bad[idx] ^= 1;
                    assert!(bad == records.record("control", h + 2));
                    let req = prepare_submit_request_local_candidate(&auth, h, &bad).unwrap();
                    let before = fork.best_meta();
                    let r =
                        dispatch_rpc_method(&fork, "hegemon_submitAction", json!([req])).unwrap();
                    assert_eq!(r["success"], false);
                    assert!(r["tx_hash"].is_null());
                    assert!(r["error"].as_str().unwrap().starts_with("native V8 pending proof/state preflight rejected: V8 stablecoin proof rejected: constraint system violated: smallwood "));
                    assert_eq!(before, fork.best_meta());
                    assert_eq!(fork.pending_extrinsics(), json!([]));
                    assert_eq!(store(&fork).proof_lifetime_count().unwrap().get(), proofs);
                    admit_captured(&fork, &auth, &lost);
                    assert_eq!(before, fork.best_meta());
                }
                assert_eq!(store(&fork).proof_lifetime_count().unwrap().get(), proofs);
                import_captured(&fork, &[lost]);
                assert_eq!(fork.pending_extrinsics(), json!([]));
                assert_eq!(
                    store(&fork).proof_lifetime_count().unwrap().get(),
                    proofs + u64::from(h != 60)
                );
                import_captured(&fork, &blocks[h as usize..h as usize + 2]);
                assert_eq!(store(&fork).proof_lifetime_count().unwrap().get(), proofs);
                if h != 60 {
                    import_captured(&fork, &blocks[h as usize + 2..=h as usize + 2]);
                    assert_eq!(fork.pending_extrinsics(), json!([]));
                    proofs += 1;
                    assert_eq!(store(&fork).proof_lifetime_count().unwrap().get(), proofs);
                }
                eprintln!("REPLAY detached_height={h} canonical_proofs={proofs}");
            }
            assert_eq!(main.best_meta(), fork.best_meta());
            assert!(store(&main).exact_rows_equal(&store(&fork)).unwrap());
            for n in [&main, &fork] {
                n.verify_persisted_canonical_head(&blocks[220], "Development replay")
                    .unwrap();
                assert_eq!(store(n).proof_lifetime_count().unwrap().get(), 9);
            }
            replay_accounting(&fork, &blocks, &records);
            eprintln!(
                "CAPTURE_REPLAY height=220 tip={} forks=10 controls=9",
                hex::encode(blocks[220].hash)
            );
            eprintln!("REPLAY_RECORDS sha256={}", records.digest());
        },
    );
}
