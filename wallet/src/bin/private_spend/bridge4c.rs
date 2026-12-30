//! One-shot private operator command for the dedicated 4C test wallet.
//! Scan the read-only validator, then send only a retained action to the author.
use super::*;
use protocol_kernel::bridge::bridge_deposit::{schedule, Payment};
use wallet::private_spend_rpc::deposit_submit_request;

pub(super) const VALIDATOR: &str = "http://127.0.0.1:19442";
const AUTHOR: &str = "http://127.0.0.1:19441";
const FEE: u64 = 2_000;

pub(super) async fn deliver(
    store: &WalletStore,
    token: &SpendAuthority,
    r: SpendReference,
    recipient: [u8; 20],
) -> Result<Value> {
    use wallet::node_rpc::NodeRpcClient;
    let SpendAuthority::Development(t) = token else {
        bail!("dedicated development token required")
    };
    let height = r.parent_height.checked_add(1).context("height overflow")?;
    let route = schedule::dedicated(
        r.chain_id,
        t.context().genesis_hash(),
        schedule::MANIFEST,
        height,
        transaction_circuit::proof::bridge_deposit::relation_id(),
    )
    .context("deposit not active on this network")?;
    let payment = Payment {
        recipient,
        atoms: 100_000_000,
    };
    ensure!(
        recipient != [0; 20] && store.mode()? == WalletMode::Full,
        "need a payee and full wallet"
    );
    // Never open a second lock on this test wallet. After a crash only a
    // preparation that could not have left the wallet may be replaced.
    let attempts = store.private_spend_attempts()?;
    let ids = store.local_deposit_ids(t)?;
    ensure!(
        ids.len() == attempts.len() && attempts.len() <= 1,
        "unexpected wallet history"
    );
    let mut retained = None;
    if let Some(a) = attempts.first() {
        ensure!(ids == [a.id], "unexpected reservation");
        if a.status == PrivateSpendAttemptStatus::Prepared {
            store.cancel_private_spend_preparation(a.id)?;
        } else {
            store.check_bridge_payment(t, a.id, payment)?;
            if let Some((n, hash)) = a.mined_in {
                ensure!(a.inputs_consumed, "unreconciled canonical deposit");
                return Ok(
                    serde_json::json!({"status":"mined","height":n,"block":hex::encode(hash),
                    "tx":hex::encode(a.tx_id.context("missing included transaction")?)}),
                );
            }
            retained = Some(a.id);
        }
    }
    let author = NodeRpcClient::connect(AUTHOR).await?;
    ensure!(
        author.block_hash(0).await? == Some(schedule::GENESIS)
            && author.block_hash(r.parent_height).await? == Some(r.parent_hash),
        "private author disagrees with validator"
    );
    let id = if let Some(id) = retained {
        id
    } else {
        let keys = store.derived_keys()?.context("missing full wallet keys")?;
        let note = store
            .poseidon2_v8_owned_notes()?
            .into_iter()
            .find(|n| n.created_height == 1 && !n.spent)
            .context("missing first mining reward")?;
        let change = note
            .opening
            .value
            .checked_sub(payment.atoms + FEE)
            .context("insufficient reward")?;
        let make_output = |value| -> Result<OutputRequest> {
            Ok(OutputRequest {
                recipient: store.next_private_spend_address()?,
                value,
            })
        };
        let prepared = build::bridge_deposit::prepare_deposit(
            route,
            r,
            [
                SpendInput::from_owned_note(&note, &keys, schedule::SOURCE)?,
                SpendInput::dummy()?,
            ],
            [make_output(change)?, make_output(0)?],
            FEE,
            payment,
        )?;
        let id = prepared.reserve(store, t.context())?;
        prepared.retain(store, t, id)?;
        store.check_bridge_payment(t, id, payment)?;
        id
    };
    // The store durably records exposure before opening this callback.
    // If transport fails, the next invocation syncs before using the same ID.
    let tx = tokio::task::block_in_place(|| {
        store.submit_local_deposit(t, id, |bytes| {
            let request = deposit_submit_request(t, height, bytes)?;
            tokio::runtime::Handle::current()
                .block_on(author.submit_native_asset_request(request))
                .map(Some)
        })
    })?;
    Ok(serde_json::json!({"status":"submitted","tx":hex::encode(tx)}))
}
