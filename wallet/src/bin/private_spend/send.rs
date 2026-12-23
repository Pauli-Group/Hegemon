//! Single-session ordinary payments. The existing journal owns every transition.
use super::*;
use wallet::node_rpc::NodeRpcClient;

#[derive(clap::Args)]
pub(super) struct Payment {
    /// Full canonical recipient address.
    #[arg(long)]
    recipient: String,
    /// Amount in atoms. Use either --amount or --amount-hgn.
    #[arg(
        long,
        required_unless_present = "amount_hgn",
        conflicts_with = "amount_hgn"
    )]
    amount: Option<u64>,
    /// Amount in HGN, with up to eight decimal places.
    #[arg(long, value_parser = parse_hgn)]
    amount_hgn: Option<u64>,
    /// Exact fee in atoms, in addition to the amount.
    #[arg(long)]
    fee: u64,
    /// Keep this wallet open after acknowledgement to check for inclusion (1–600 seconds).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=600))]
    wait_seconds: Option<u64>,
    /// Optional one or two ordinary note positions. Otherwise select automatically.
    #[arg(long, num_args = 1..=2)]
    inputs: Vec<u64>,
}

fn parse_hgn(s: &str) -> Result<u64, &'static str> {
    let (units, digits) = match s.split_once('.') {
        Some((u, d)) if !d.is_empty() && d.len() <= 8 => (u, d),
        None => (s, ""),
        _ => return Err("expected whole HGN or one to eight decimal places"),
    };
    if units.is_empty()
        || !units
            .bytes()
            .chain(digits.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err("expected a decimal HGN amount");
    }
    format!("{units}{digits:0<8}")
        .parse()
        .map_err(|_| "HGN amount is too large")
}

impl Payment {
    fn amounts(&self) -> Result<(u64, u64)> {
        let amount = self.amount.or(self.amount_hgn).context("missing amount")?;
        ensure!(amount > 0, "payment amount must be positive");
        ensure!(
            self.inputs.len() != 2 || self.inputs[0] != self.inputs[1],
            "duplicate input"
        );
        Ok((
            amount,
            amount
                .checked_add(self.fee)
                .context("amount plus fee overflow")?,
        ))
    }

    fn review(&self, amount: u64, debit: u64) {
        // The address was decoded as canonical lowercase Bech32m. Never put
        // payment details on a machine-readable stream or in redirected logs.
        let address = &self.recipient;
        eprintln!(
            "Send {} HGN to {}…{}\nFee {} HGN. Total debit {} HGN.\nUnlocking authorizes one submission. Press Ctrl-C to cancel before unlocking.",
            hgn_amount(amount.into()), &address[..24], &address[address.len()-24..],
            hgn_amount(self.fee.into()), hgn_amount(debit.into()),
        );
    }
}

async fn ready(args: &Args, height: u64, hash: [u8; 32]) -> Result<()> {
    require_submission_method(&rpc(&args.rpc, "rpc_methods", None).await?)?;
    let status = rpc(&args.rpc, "hegemon_consensusStatus", None).await?;
    require_synced_tip(&status, height, hash)
}

pub(super) async fn run(
    args: &Args,
    payment: &Payment,
    failure: &mut app::Failure,
) -> Result<Value> {
    failure.code = "invalid_arguments";
    validate_network_args(args)?;
    let (amount, debit) = payment.amounts()?;
    ShieldedAddress::decode(&payment.recipient)?;

    // No passphrase read (including a pipe), file lock or change address
    // allocation until the node advertises submission on the verified chain.
    failure.code = "connection_failed";
    let node = NodeRpcClient::connect(&args.rpc).await?;
    failure.code = "authority_failed";
    let token = authority(args, &node).await?;
    failure.code = "submission_unavailable";
    let latest = node.latest_block().await?;
    ready(args, latest.height, unhex(&latest.hash)?).await?;
    if !args.passphrase_stdin && std::io::stderr().is_terminal() {
        payment.review(amount, debit);
    }

    let store = {
        let mut passphrases = app::Passphrases::new(args, failure)?;
        failure.code = "unlock_failed";
        let phrase = passphrases.next("Encrypted wallet passphrase: ")?;
        print_wallet_progress("unlock", 0, 0, 0, 0);
        WalletStore::open(&args.wallet, &phrase)?
    };
    // A retry must stop even if this sync discovers that an uncertain
    // handoff was mined. Let the operator see that receipt first.
    failure.code = "sync_failed";
    let pending =
        |a: &&wallet::store::PrivateSpendAttemptView| a.reservation_active && a.mined_in.is_none();
    let before = store.private_spend_attempts()?;
    let store = sync(store, &node, &token).await?;
    let r = reference(&store, &token)?;
    let attempts = store.private_spend_attempts()?;
    if let Some(previous) = attempts.iter().chain(&before).find(pending) {
        failure.code = "pending_attempt";
        failure.attempt_id = Some(previous.id);
        bail!("Review the existing payment with status before sending again.");
    }
    failure.code = "submission_unavailable";
    ready(args, r.parent_height, r.parent_hash).await?;
    failure.code = "preparation_failed";
    let prepared = {
        let positions = store.private_spend_payment_inputs(debit, &payment.inputs)?;
        let keys = store.derived_keys()?.context("watch-only wallet")?;
        let (inputs, total) = ordinary_inputs(&store, &keys, r, &positions)?;
        let change = store.next_private_spend_address()?;
        let outputs = outputs(&payment.recipient, amount, change, total, payment.fee)?;
        build::prepare(r, payment.fee, inputs, outputs, SpendOperation::Ordinary)?
    };
    let (id, action) = reserve_and_prove(&store, &token, &prepared, failure)?;
    drop(prepared);
    // A block may have arrived during proving. Reconcile it while the same
    // writer lock is held. Never rebuild, auto-abandon or retry on failure.
    failure.code = "sync_failed";
    let store = sync(store, &node, &token).await?;
    let mut result = submit(args, &node, &store, id, Some(&action), failure).await?;
    if let Some(seconds) = payment.wait_seconds {
        // The acknowledgement is already durable. A wait failure is never
        // a reason to turn it into a failed send or dispatch a second RPC.
        use tokio::time::{timeout, Duration};
        let waited = timeout(
            Duration::from_secs(seconds),
            wait_for_receipt(&node, store, &token, id),
        )
        .await;
        let (state, receipt) = match waited {
            Ok(Ok((height, hash))) => {
                if !args.json {
                    println!("included height={height} block_hash={}", hex::encode(hash));
                }
                (
                    "included",
                    serde_json::json!({"height":height,"block_hash":hex::encode(hash)}),
                )
            }
            Ok(Err(_)) => ("check_failed", Value::Null),
            Err(_) => ("timeout", Value::Null),
        };
        if args.json {
            result["wait_status"] = state.into();
            result["mined_in"] = receipt;
        } else if receipt.is_null() {
            eprintln!("Submitted. Inclusion unconfirmed ({state}). Check status. Do not resend.");
        }
    }
    Ok(result)
}

async fn wait_for_receipt(
    node: &NodeRpcClient,
    mut store: WalletStore,
    token: &SpendAuthority,
    id: [u8; 32],
) -> Result<(u64, [u8; 32])> {
    loop {
        let tip = store.poseidon2_v8_tip()?;
        let latest = node.latest_block().await?;
        if tip.height != latest.height || tip.block_hash != unhex::<32>(&latest.hash)? {
            store = sync(store, node, token).await?;
            let attempt = store
                .private_spend_attempts()?
                .into_iter()
                .find(|a| a.id == id)
                .context("missing submitted attempt")?;
            if let Some((height, hash)) = attempt.mined_in {
                ensure!(
                    attempt.inputs_consumed
                        && store.poseidon2_v8_canonical_hash(height)? == Some(hash)
                        && node.block_hash(height).await? == Some(hash),
                    "receipt changed"
                );
                return Ok((height, hash));
            }
            ensure!(
                store.poseidon2_v8_tip()?.height
                    < last_possible_inclusion(attempt.reference_parent_height),
                "no receipt by expiry"
            );
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
    }
}

/// Both the manual submit command and send use this single irreversible handoff.
pub(super) async fn submit(
    args: &Args,
    node: &NodeRpcClient,
    store: &WalletStore,
    id: [u8; 32],
    new_action: Option<&[u8]>,
    failure: &mut app::Failure,
) -> Result<Value> {
    failure.attempt_id = Some(id);
    failure.code = "authority_failed";
    let fresh = authority(args, node).await?;
    let r = reference(store, &fresh)?;
    failure.code = if new_action.is_some() {
        "submission_unavailable"
    } else {
        "submit_unavailable"
    };
    let catalog = rpc(&args.rpc, "rpc_methods", None).await?;
    let latest = node.latest_block().await?;
    if new_action.is_some() {
        let status = rpc(&args.rpc, "hegemon_consensusStatus", None).await?;
        require_synced_tip(&status, r.parent_height, r.parent_hash)?;
    }
    let (height, action) = submission_preflight(
        &catalog,
        latest.height,
        &latest.hash,
        r.parent_height,
        r.parent_hash,
        |height| {
            fresh.authorize_current(height)?;
            if let Some(action) = new_action {
                // Retain only after resync and preflight. The journal rechecks
                // the original reference, inputs and proof under the write lock.
                // An expired or orphaned proof stays Prepared and cancellable.
                failure.code = "attempt_reserved";
                fresh.retain(store, id, action)?;
            }
            Ok((height, fresh.submission_bytes(store, id)?))
        },
    )?;
    // Getting the bytes persisted SubmissionUncertain. From here on,
    // callers must reconcile this attempt after any failure.
    failure.code = "submission_uncertain";
    let (expected, carrier) =
        wallet::poseidon2_v8_sync::project_private_spend_candidate_action(&action)?;
    warn_carrier_disclosure(fresh.context(), &carrier)?;
    let request = fresh.request(height, &carrier)?;
    let reply = rpc(&args.rpc, "hegemon_submitAction", Some(request)).await?;
    let ack = acknowledgement(&reply, expected)?;
    store.mark_private_spend_submitted(id, ack)?;
    if args.json {
        return Ok(serde_json::json!({
            "attempt_id": hex::encode(id),
            "status": PrivateSpendAttemptStatus::Submitted,
            "tx_id": hex::encode(ack),
        }));
    }
    println!("submitted {}", hex::encode(ack));
    if new_action.is_some() {
        if std::io::stderr().is_terminal() {
            eprintln!("Private local attempt {}", hex::encode(id));
        }
        eprintln!("Node acknowledged the payment. Inclusion is a separate check.");
    }
    Ok(Value::Null)
}

fn acknowledgement(reply: &Value, expected: [u8; 48]) -> Result<[u8; 48]> {
    ensure!(
        reply["success"] == true && reply["error"].is_null(),
        "submission uncertain, check status"
    );
    let mut found = false;
    for field in ["tx_hash", "tx_id"] {
        if let Some(value) = reply.get(field) {
            let id = value
                .as_str()
                .context("invalid submission acknowledgment")?;
            ensure!(
                unhex::<48>(id)? == expected,
                "submission acknowledgment differs"
            );
            found = true;
        }
    }
    ensure!(found, "submission acknowledgment missing");
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_hgn_conversion_and_amount_overflow() {
        assert_eq!(parse_hgn("2"), Ok(200_000_000));
        assert_eq!(parse_hgn("2.00000001"), Ok(200_000_001));
        assert_eq!(parse_hgn("0.1"), Ok(10_000_000));
        assert_eq!(parse_hgn("184467440737.09551615"), Ok(u64::MAX));
        for s in [
            "",
            ".1",
            "1.",
            "+1",
            "-1",
            "1e-3",
            " 1",
            "1.2.3",
            "1.000000000",
            "184467440737.09551616",
        ] {
            assert!(parse_hgn(s).is_err(), "{s}");
        }
    }

    #[test]
    fn send_requires_one_amount_and_one_unlock() {
        let parse = |extra: &[&str]| {
            Args::try_parse_from(
                [
                    "private-spend",
                    "--wallet",
                    "fixture",
                    "--json",
                    "--passphrase-stdin",
                    "send",
                    "--recipient",
                    "fixture",
                    "--fee",
                    "2000",
                ]
                .into_iter()
                .chain(extra.iter().copied()),
            )
        };
        for bad in [
            &[][..],
            &["--amount", "2", "--amount-hgn", "2"],
            &["--amount-hgn", "2.000000001"],
            &["--amount", "1", "--inputs", "1", "2", "3"],
        ] {
            assert!(parse(bad).is_err());
        }
        for extra in [
            &["--amount", "200000000"][..],
            &["--amount-hgn", "2", "--inputs", "6"],
        ] {
            let args = parse(extra).unwrap();
            assert_eq!(app::prompt_count(&args.command), Some(1));
            let Command::Send(payment) = args.command else {
                panic!()
            };
            assert_eq!(payment.amounts().unwrap(), (200_000_000, 200_002_000));
        }
        for bad in [
            &["--amount", "0"][..],
            &["--amount", "18446744073709551615"],
            &["--amount", "1", "--inputs", "2", "2"],
        ] {
            let Command::Send(payment) = parse(bad).unwrap().command else {
                panic!()
            };
            assert!(payment.amounts().is_err());
        }
    }

    #[test]
    fn only_unambiguous_matching_acknowledgements_succeed() {
        let expected = [9; 48];
        let hash = format!("0x{}", hex::encode(expected));
        for good in [
            json!({"success":true,"tx_hash":hash,"error":null}),
            json!({"success":true,"tx_id":hash}),
        ] {
            assert_eq!(acknowledgement(&good, expected).unwrap(), expected);
        }
        for bad in [
            Value::Null,
            json!({"success":true}),
            json!({"success":false,"tx_hash":hash}),
            json!({"success":true,"tx_hash":hash,"tx_id":hex::encode([2; 48])}),
            json!({"success":true,"tx_hash":hash,"error":"unexpected"}),
            json!({"success":true,"tx_id":"ab"}),
            json!({"success":true,"tx_hash":hex::encode([1; 48])}),
        ] {
            assert!(acknowledgement(&bad, expected).is_err());
        }
    }
}
