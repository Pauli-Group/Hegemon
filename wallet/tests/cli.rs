use std::{fs, io::Write, path::Path};

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::tempdir;

use wallet::{
    keys::RootSecret,
    store::{write_private_file, WalletStore},
    viewing::IncomingViewingKey,
};

#[cfg(unix)]
fn assert_private_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{} should be private", path.display());
}

#[test]
fn generate_and_address_round_trip() {
    let output = cargo_bin_cmd!("wallet")
        .args(["generate", "--count", "2"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let export: Value = serde_json::from_slice(&output).expect("json");
    let root = export["root_secret"]
        .as_str()
        .expect("root hex")
        .to_string();
    let address = export["addresses"][0]["address"].as_str().expect("addr");
    let derived = RootSecret::from_bytes(hex::decode(&root).unwrap().try_into().unwrap()).derive();
    for (i, entry) in export["addresses"].as_array().unwrap().iter().enumerate() {
        let actual = entry["address"].as_str().unwrap();
        assert_eq!(actual.len(), 2672);
        assert_eq!(
            actual,
            derived
                .poseidon2_v8_address(i as u32)
                .unwrap()
                .shielded_address()
                .encode()
                .unwrap()
        );
    }
    cargo_bin_cmd!("wallet")
        .args(["address", "--root", &root, "--index", "0"])
        .assert()
        .success()
        .stdout(predicate::str::contains(address));
}

#[test]
fn retired_payment_proof_commands_fail_closed() {
    cargo_bin_cmd!("wallet")
        .args([
            "payment-proof",
            "create",
            "--store",
            "unused.wallet",
            "--tx",
            &format!("0x{}", "00".repeat(32)),
            "--output",
            "0",
            "--out",
            "unused.json",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "retired disclosure proof backend is not linked",
        ));

    cargo_bin_cmd!("wallet")
        .args(["payment-proof", "verify", "--proof", "unused.json"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "retired disclosure proof backend is not linked",
        ));
}

#[test]
fn tx_craft_and_scan_flow() {
    let temp = tempdir().expect("tempdir");
    let inputs_path = temp.path().join("inputs.json");
    fs::write(&inputs_path, b"[]").expect("write inputs");

    let sender_root = RootSecret::from_bytes([3u8; 32]);
    let sender_hex = hex::encode(sender_root.to_bytes());

    let recipient_root = RootSecret::from_bytes([9u8; 32]);
    let recipient_keys = recipient_root.derive();
    let recipient_address = recipient_keys
        .address(0)
        .expect("addr")
        .shielded_address()
        .encode()
        .expect("encode address");

    let recipients_path = temp.path().join("recipients.json");
    let recipients = vec![RecipientSpec {
        address: recipient_address,
        value: 42,
        asset_id: 7,
        memo: None,
    }];
    fs::File::create(&recipients_path)
        .expect("recipients file")
        .write_all(serde_json::to_string(&recipients).unwrap().as_bytes())
        .expect("write recipients");

    let ivk_path = temp.path().join("ivk.json");
    let ivk = IncomingViewingKey::from_keys(&recipient_keys);
    fs::write(&ivk_path, serde_json::to_vec(&ivk).unwrap()).expect("ivk");

    let witness_out = temp.path().join("witness.json");
    let ledger_out = temp.path().join("ledger.json");

    cargo_bin_cmd!("wallet")
        .args([
            "tx-craft",
            "--root",
            &sender_hex,
            "--inputs",
            inputs_path.to_str().unwrap(),
            "--recipients",
            recipients_path.to_str().unwrap(),
            "--merkle-root",
            "0",
            "--fee",
            "0",
            "--witness-out",
            witness_out.to_str().unwrap(),
            "--ciphertext-out",
            ledger_out.to_str().unwrap(),
            "--rng-seed",
            "1234",
        ])
        .assert()
        .success();

    let witness_json: Value = serde_json::from_slice(&fs::read(&witness_out).unwrap()).unwrap();
    assert!(
        witness_json.get("sk_spend").is_none(),
        "tx-craft witness output must not serialize sk_spend"
    );
    #[cfg(unix)]
    {
        assert_private_file(&witness_out);
        assert_private_file(&ledger_out);
    }

    let report_out = temp.path().join("report.json");
    cargo_bin_cmd!("wallet")
        .args([
            "scan",
            "--ivk",
            ivk_path.to_str().unwrap(),
            "--ledger",
            ledger_out.to_str().unwrap(),
            "--out",
            report_out.to_str().unwrap(),
        ])
        .assert()
        .success();

    let report: Value = serde_json::from_slice(&fs::read(&report_out).unwrap()).unwrap();
    assert_eq!(report["totals"]["7"].as_u64(), Some(42));
    assert_eq!(report["recovered"][0]["diversifier_index"], 0);
    assert!(report["recovered"][0].get("address").is_none());
    #[cfg(unix)]
    assert_private_file(&report_out);
}

#[cfg(unix)]
#[test]
fn secret_export_files_are_private() {
    let temp = tempdir().expect("tempdir");
    let export_out = temp.path().join("root-export.json");

    cargo_bin_cmd!("wallet")
        .args([
            "generate",
            "--count",
            "1",
            "--out",
            export_out.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert_private_file(&export_out);

    let root = RootSecret::from_bytes([5u8; 32]);
    let store_path = temp.path().join("wallet.dat");
    let store =
        WalletStore::create_from_root(&store_path, "passphrase", root).expect("create wallet");
    drop(store);
    assert_private_file(&store_path);

    let viewing_out = temp.path().join("viewing-key.json");
    let store = WalletStore::open(&store_path, "passphrase").expect("open wallet");
    let ivk = store.incoming_key().expect("incoming key");
    let json = serde_json::to_string_pretty(&ivk).expect("viewing key json");
    write_private_file(&viewing_out, json.as_bytes()).expect("write viewing key");
    assert_private_file(&viewing_out);
}

#[derive(Serialize, Deserialize)]
struct RecipientSpec {
    address: String,
    value: u64,
    asset_id: u64,
    memo: Option<String>,
}
