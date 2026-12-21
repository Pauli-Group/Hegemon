// test_issuance.sh appends this test only to a temporary copy of native/node_impl.rs.
// Exercise the real selector and admission checks using the public release parameters.
// The block metadata is synthetic. This checks neither chain history nor custody.
#[cfg(test)]
mod public_issuance_supplement {
    use super::*;
    use clap::Parser;
    use sha2::{Digest, Sha256};
    use wallet::poseidon2_v8_coinbase::public_poseidon2_v8_reward_opening;

    #[test]
    fn exact_release_reward_selection_without_authoring() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../config/mainnet/0.12/smzl.json"
        );
        let pins: serde_json::Value =
            serde_json::from_str(include_str!("../../../config/mainnet/0.12/smzl.pins.json"))
                .unwrap();
        let miner_text = include_str!("../../testdata/mainnet-launch-rehearsal/miner.public");
        let miner = ShieldedAddress::decode(miner_text).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(std::fs::read(path).unwrap())),
            pins["manifest_sha256"]
        );
        for claim in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let cli = NativeCli::try_parse_from([
                "hegemon-node",
                "--network",
                "mainnet",
                "--network-manifest",
                path,
                "--base-path",
                tmp.path().to_str().unwrap(),
                "--listen-addr",
                "127.0.0.1:0",
                "--rpc-port",
                "0",
            ])
            .unwrap();
            let mut cfg = NativeConfig::from_cli(cli).unwrap();
            assert!(cfg.seeds.is_empty() && !cfg.mine && cfg.solo_payout_schedule.is_none());
            cfg.miner_address = claim.then(|| miner_text.to_owned());
            let address = cfg.network.funding_address().unwrap();
            assert!(address != miner_text);
            assert_eq!(
                hex::encode(Sha256::digest(address.as_bytes())),
                pins["funding_sha256"]
            );
            let treasury = ShieldedAddress::decode(address).unwrap();
            assert!(treasury.encode().unwrap() == address);
            assert_eq!(hex::encode(cfg.network.chain_id()), pins["chain_id"]);
            assert_eq!(
                cfg.network.chain_id(),
                consensus_light_client::SMZL_CHAIN_ID
            );
            assert_eq!(
                hex::encode(cfg.network.manifest_digest().unwrap()),
                pins["manifest_digest"]
            );
            // Only disposable H0 storage. No service, miner, RPC call, transaction or block import.
            let node = NativeNode::open(cfg).unwrap();
            let genesis = node.best_meta();
            assert_eq!(genesis.height, 0);
            assert_eq!(hex::encode(genesis.hash), pins["genesis_hash"]);
            let policy = node.treasury_reward_policy();
            assert_eq!(policy.activation_height(), Some(1));
            for h in [1u64, 59, 60, 61, 119, 120, 121] {
                let due = h % 60 == 0;
                let paid = if due { 6_000_000_000u64 } else { 0 };
                let miner_atoms = if claim { 400_000_000u64 } else { 0 };
                let entitlement = policy.entitlement(h).unwrap();
                assert_eq!(entitlement.accrued_this_block, 100_000_000);
                assert_eq!(entitlement.payout, paid);
                assert_eq!(entitlement.pending_after, h % 60 * 100_000_000);
                assert_eq!(entitlement.payout_height, Some((h - 1) / 60 * 60 + 60));
                let selected = node.auto_coinbase_action(h, &[]).unwrap();
                assert_eq!(selected.is_some(), claim || due);
                // Exercise the same SCALE decode and observation path as a stored block.
                let mut block = genesis.clone();
                block.height = h;
                block.hash = [h as u8; 32];
                block.tx_count = u32::from(selected.is_some());
                block.action_bytes = selected.iter().map(Encode::encode).collect();
                let actions = decode_block_actions(&block).unwrap();
                node.validate_network_coinbase_accounting(&actions, h)
                    .unwrap();
                assert_eq!(
                    advance_native_supply_digest_with_policy(0, &actions, h, policy).unwrap(),
                    (miner_atoms + paid) as u128
                );
                let observe = |canonical, tip| {
                    reward_observation_with_policy(
                        &block, &actions, canonical, tip, [0x77; 32], policy,
                    )
                    .unwrap()
                };
                let view = observe(true, h);
                assert_eq!(view["miner_amount_atoms"], miner_atoms.to_string());
                assert_eq!(view["treasury_amount_atoms"], paid.to_string());
                assert_eq!(view["treasury_due_atoms"], paid.to_string());
                assert_eq!(
                    view["treasury_pending_after_atoms"],
                    entitlement.pending_after.to_string()
                );
                assert_eq!(
                    view["issued_subsidy_atoms"],
                    (miner_atoms + paid).to_string()
                );
                assert_eq!(view["scheduled_subsidy_atoms"], "500000000");
                assert_eq!(view["fees_atoms"], "0");
                assert_eq!(view["treasury"].is_null(), !due);
                assert_eq!(view["miner"].is_null(), !claim);
                assert_eq!(view["maturity_blocks"], 120);
                if let Some(action) = actions.first() {
                    assert_eq!(action.action_id, 12);
                    assert_eq!(view["maturity_height"], h + 120);
                    assert_eq!(
                        protocol_versioning::coinbase_release_height(h),
                        Some(h + 119)
                    );
                    assert!(!protocol_versioning::coinbase_mature_in_block(h, h + 119));
                    assert!(protocol_versioning::coinbase_mature_in_block(h, h + 120));
                    assert_eq!(
                        observe(true, h + 118)["height_eligible_for_next_block"],
                        false
                    );
                    assert_eq!(
                        observe(true, h + 119)["height_eligible_for_next_block"],
                        true
                    );
                    assert_eq!(
                        observe(false, h + 119)["height_eligible_for_next_block"],
                        false
                    );
                    let args: MintPoseidon2V8RewardsArgs =
                        decode_scale_exact(&action.public_args, "rewards").unwrap();
                    assert_eq!(args.funding_note.is_some(), claim && due);
                    let (m, t) = batched_reward_roles(&args, paid);
                    assert_eq!(m.is_some(), claim);
                    assert_eq!(t.is_some(), due);
                    let cms = admitted_poseidon2_v8_coinbase_commitments(action).unwrap();
                    assert_eq!(
                        cms.iter().flatten().count(),
                        usize::from(claim) + usize::from(due)
                    );
                    for (index, (role, n, target, other, amount)) in [
                        ("miner", m, &miner, &treasury, miner_atoms),
                        ("treasury", t, &treasury, &miner, paid),
                    ]
                    .into_iter()
                    .filter(|row| row.1.is_some())
                    .enumerate()
                    {
                        let note = n.unwrap();
                        let open = public_poseidon2_v8_reward_opening(note, target).unwrap();
                        assert_eq!(open.value, amount);
                        assert!(public_poseidon2_v8_reward_opening(note, other).is_err());
                        assert!(
                            cms[index]
                                == Some(
                                    poseidon2_v8_state::Poseidon2V8Commitment::new(note.commitment)
                                        .unwrap()
                                )
                        );
                        let words = |a: &[u64]| {
                            format!(
                                "0x{}",
                                hex::encode(
                                    a.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>()
                                )
                            )
                        };
                        assert!(view[role]["commitment_hex"] == words(&note.commitment));
                        assert!(view[role]["recipient_key_hex"] == words(&open.recipient_key));
                        assert!(
                            view[role]["authorization_key_hex"] == words(&open.authorization_key)
                        );
                        assert!(
                            view[role]["authorization_extension_hex"]
                                == words(&open.randomness[..3])
                        );
                    }
                    if due {
                        let mut bad_args = args;
                        // A solitary treasury reward occupies the first slot.
                        let altered = if claim {
                            bad_args.funding_note.as_mut().unwrap()
                        } else {
                            &mut bad_args.miner_note
                        };
                        altered.commitment[0] ^= 1;
                        let mut bad = action.clone();
                        bad.public_args = bad_args.encode();
                        bad.tx_hash = pending_action_hash(&bad);
                        assert!(node
                            .validate_network_coinbase_accounting(&[bad], h)
                            .unwrap_err()
                            .to_string()
                            .contains("commitment mismatch"));
                    }
                } else {
                    assert!(view["maturity_height"].is_null());
                    assert_eq!(
                        observe(true, h + 119)["height_eligible_for_next_block"],
                        false
                    );
                }
                assert_eq!(
                    node.validate_network_coinbase_accounting(&[], h).is_err(),
                    due
                );
                if due {
                    let reward = |recipient: &ShieldedAddress, amount| {
                        if claim {
                            node.build_poseidon2_v8_auto_rewards_action(
                                &miner,
                                miner_atoms,
                                recipient,
                                amount,
                            )
                            .unwrap()
                        } else {
                            node.build_poseidon2_v8_auto_rewards_action(
                                recipient, amount, &treasury, 0,
                            )
                            .unwrap()
                        }
                    };
                    for (invalid, reason) in [
                        (reward(&treasury, paid - 1), "allocation mismatch"),
                        (reward(&treasury, paid + 1), "allocation mismatch"),
                        (reward(&miner, paid), "recipient/policy mismatch"),
                    ] {
                        admitted_poseidon2_v8_coinbase_commitments(&invalid).unwrap();
                        assert!(node
                            .validate_network_coinbase_accounting(&[invalid], h)
                            .unwrap_err()
                            .to_string()
                            .contains(reason));
                    }
                    for wrong_h in [h - 1, h + 1] {
                        assert!(node
                            .validate_network_coinbase_accounting(&actions, wrong_h)
                            .is_err());
                    }
                }
                println!(
                    "PUBLIC_REWARD claim={claim} height={h} miner={miner_atoms} treasury={paid} pending={} maturity={} notes={}",
                    entitlement.pending_after,
                    view["maturity_height"],
                    usize::from(claim) + usize::from(due)
                );
            }
            assert_eq!(node.best_meta(), genesis);
        }
    }
}
