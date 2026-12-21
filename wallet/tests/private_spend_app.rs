//! Exercise the shipped argument parser, pipe framing and encrypted store in
//! disposable directories. No node, interactive terminal or live wallet needed.
#![cfg(feature = "rpc-client")]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::{fs, path::Path, time::Duration};
use tempfile::tempdir;
use wallet::WalletStore;

fn invoke(wallet: &Path, command: &[&str], input: &str, success: bool) -> Value {
    let output = cargo_bin_cmd!("private-spend")
        .arg("--wallet")
        .arg(wallet)
        .args(["--passphrase-stdin", "--json"])
        .args(command)
        .write_stdin(input.as_bytes())
        .timeout(Duration::from_secs(60))
        .output()
        .unwrap();
    for secret in input.lines().filter(|s| !s.is_empty()) {
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    }
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["schema"], "hegemon.private-spend.v1");
    assert_eq!(response["ok"], success, "{response}");
    assert_eq!(output.status.success(), success);
    assert_eq!(response.get("error").is_some(), !success);
    assert_eq!(response.get("result").is_some(), success);
    response
}

#[test]
fn app_pipe_creates_and_recovers_into_a_fresh_file_with_extended_scan_range() {
    let dir = tempdir().unwrap();
    let source = dir.path().join("original.wallet");
    let restored = dir.path().join("fresh.wallet");
    let created = invoke(
        &source,
        &["bootstrap-new"],
        "source fixture phrase\nsource fixture phrase\n",
        true,
    );
    let public = &created["result"];
    assert_eq!(public["schema"], "hegemon.private-spend.bootstrap.v1");
    assert_eq!(public["address_index"], 0);
    assert_eq!(public["address"].as_str().unwrap().len(), 2672);
    let before = fs::read(&source).unwrap();
    let recovered = invoke(
        &restored,
        &["bootstrap-recover", "--source", source.to_str().unwrap()],
        "source fixture phrase\r\nfresh fixture phrase\r\nfresh fixture phrase\r\n",
        true,
    );
    assert_eq!(recovered["result"]["address"], public["address"]);
    assert_eq!(recovered["result"]["requires_network_rescan"], true);
    assert_eq!(
        recovered["result"]["restore_search"],
        serde_json::json!({"start":1,"end":20})
    );
    let extended = invoke(
        &restored,
        &["recovery-range", "--start", "1", "--end", "5"],
        "fresh fixture phrase\n",
        true,
    );
    assert_eq!(extended["result"]["end"], 5);
    assert_eq!(extended["result"]["requires_network_rescan"], true);
    let store = WalletStore::open(&restored, "fresh fixture phrase").unwrap();
    assert_eq!(
        store
            .next_private_spend_address()
            .unwrap()
            .diversifier_index,
        6
    );
    assert_eq!(fs::read(&source).unwrap(), before);
}

#[test]
fn app_invalid_requests_do_not_create_a_wallet_or_echo_input() {
    let dir = tempdir().unwrap();
    let wallet = dir.path().join("must-not-exist.wallet");
    for (command, input, code) in [
        ("bootstrap-new", "test one\n", "invalid_passphrase_input"),
        ("bootstrap-new", "test one\ntest two\n", "bootstrap_failed"),
        (
            "bootstrap-new",
            "test one\ntest one\nextra line\n",
            "invalid_passphrase_input",
        ),
        ("status", "test one\n", "invalid_arguments"),
        ("missing-command", "", "invalid_arguments"),
        ("treasury-finalize", "", "invalid_arguments"),
    ] {
        let response = invoke(&wallet, &[command], input, false);
        assert_eq!(response["error"]["code"], code);
        assert!(response["error"]["attempt_id"].is_null());
    }
    let response = invoke(&wallet, &["cancel", "unused"], "", false);
    assert_eq!(response["error"]["code"], "unsupported_command");
    assert!(!wallet.exists());
}

#[test]
fn solo_recover_frames_preview_and_save_before_any_network_access() {
    let dir = tempdir().unwrap();
    let source = dir.path().join("source.wallet");
    let destination = dir.path().join("new.wallet");
    // A writer lock would reject the ordinary writable open before decryption.
    let _writer = WalletStore::create_full_if_missing(&source, "fixture wallet phrase").unwrap();
    let original = fs::read(&source).unwrap();
    let genesis = "01".repeat(32);
    let preview = [
        "--manifest",
        "unused",
        "--genesis",
        &genesis,
        "solo-recover",
        "--schedule",
        "unused",
        "--height",
        "4096",
        "--from-height",
        "7",
    ];
    let save = |path: &Path, input: &str| {
        let mut command = preview.to_vec();
        command.extend(["--save-to", path.to_str().unwrap()]);
        invoke(&source, &command, input, false)
    };
    let one = "wrong source phrase\n";
    let three = "wrong source phrase\nnew fixture phrase\nnew fixture phrase\n";
    let check = |response: Value, code: &str| {
        assert_eq!(response["error"]["code"], code);
        assert!(response["error"]["attempt_id"].is_null());
    };
    check(
        invoke(&source, &preview, three, false),
        "invalid_passphrase_input",
    );
    check(save(&destination, one), "invalid_passphrase_input");
    check(invoke(&source, &preview, one, false), "decryption_failed");
    check(save(&destination, three), "decryption_failed");
    check(
        invoke(&source, &preview, "fixture wallet phrase\n", false),
        "source_not_synced",
    );
    check(save(&source, three), "invalid_arguments");
    assert!(!destination.exists());
    fs::write(&destination, b"preserve").unwrap();
    check(save(&destination, three), "wallet_exists");
    assert_eq!(fs::read(&destination).unwrap(), b"preserve");
    assert_eq!(fs::read(&source).unwrap(), original);
}

#[test]
fn app_stdin_alone_preserves_the_existing_bootstrap_output() {
    let dir = tempdir().unwrap();
    let wallet = dir.path().join("existing-output.wallet");
    let output = cargo_bin_cmd!("private-spend")
        .arg("--wallet")
        .arg(&wallet)
        .args(["bootstrap-new", "--passphrase-stdin"])
        .write_stdin("fixture phrase\nfixture phrase\n")
        .timeout(Duration::from_secs(60))
        .assert()
        .success();
    let legacy: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(legacy["schema"], "hegemon.private-spend.bootstrap.v1");
    assert!(legacy.get("result").is_none());
    let current = invoke(&wallet, &["bootstrap-address"], "fixture phrase\n", true);
    assert_eq!(current["result"], legacy);
    let before = fs::read(&wallet).unwrap();
    let rejected = invoke(
        &wallet,
        &["bootstrap-new"],
        "different fixture phrase\ndifferent fixture phrase\n",
        false,
    );
    assert_eq!(rejected["error"]["code"], "wallet_exists");
    assert_eq!(fs::read(&wallet).unwrap(), before);
}
