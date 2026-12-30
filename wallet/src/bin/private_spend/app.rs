//! Opt-in local app protocol. The legacy CLI still owns all wallet operations.
use super::{Args, Command};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::io::{self, IsTerminal, Read};
use wallet::{WalletError, WalletStore};
use zeroize::Zeroizing;

const SCHEMA: &str = "hegemon.private-spend.v1";
const MAX_PASSPHRASE_BYTES: usize = 4096;

pub(super) fn success(result: Value) -> Value {
    let mut response = json!({"schema": SCHEMA, "ok": true});
    response["result"] = result;
    response
}

/// Report the phase without copying arbitrary RPC responses, paths, secrets or
/// clap's rendering of the supplied arguments into the app protocol.
pub(super) struct Failure {
    pub code: &'static str,
    pub attempt_id: Option<[u8; 32]>,
}

impl Failure {
    pub fn new(code: &'static str) -> Self {
        Self {
            code,
            attempt_id: None,
        }
    }

    pub fn response(&self, error: &anyhow::Error) -> Value {
        let code = match (self.attempt_id, error.downcast_ref::<WalletError>()) {
            (None, Some(WalletError::StoreBusy)) => "wallet_busy",
            (None, Some(WalletError::StoreAlreadyExists)) => "wallet_exists",
            (None, Some(WalletError::DecryptionFailure)) => "decryption_failed",
            (None, Some(WalletError::WatchOnly)) => "watch_only",
            (None, Some(WalletError::InsufficientFunds { .. })) => "insufficient_funds",
            _ => self.code,
        };
        json!({
            "schema": SCHEMA,
            "ok": false,
            "error": {"code": code, "attempt_id": self.attempt_id.map(hex::encode)}
        })
    }
}

/// The allowed command list also defines the exact framing for piped input.
/// A future command with a second credential must opt in explicitly.
pub(super) fn prompt_count(command: &Command) -> Option<usize> {
    match command {
        #[cfg(feature = "bridge-4c-sepolia")]
        Command::Bridge4c { .. } => Some(1),
        Command::BootstrapNew => Some(2),
        Command::BootstrapRecover { .. } => Some(3),
        Command::SoloRecover(options) => Some(if options.save_to.is_some() { 3 } else { 1 }),
        Command::BootstrapAddress { .. }
        | Command::RecoveryRange { .. }
        | Command::New
        | Command::Sync
        | Command::Status
        | Command::Notes
        | Command::Attempts
        | Command::Address { .. }
        | Command::Send(_)
        | Command::Ordinary { .. }
        | Command::Submit { .. } => Some(1),
        _ => None,
    }
}

type Secret = Zeroizing<String>;

pub(super) struct Passphrases(Option<std::vec::IntoIter<Secret>>);

impl Passphrases {
    pub fn new(args: &Args, failure: &mut Failure) -> Result<Self> {
        if !args.json && !args.passphrase_stdin {
            return Ok(Self(None));
        }
        failure.code = "unsupported_command";
        let count = prompt_count(&args.command).context("command does not support app flags")?;
        if !args.passphrase_stdin {
            return Ok(Self(None));
        }
        failure.code = "invalid_passphrase_input";
        let stdin = io::stdin();
        ensure!(
            !stdin.is_terminal(),
            "--passphrase-stdin refuses terminal input"
        );
        Ok(Self(Some(read_lines(stdin.lock(), count)?.into_iter())))
    }

    pub fn next(&mut self, prompt: &str) -> Result<Secret> {
        match &mut self.0 {
            Some(lines) => lines.next().context("missing passphrase"),
            None => Ok(Zeroizing::new(rpassword::prompt_password(prompt)?)),
        }
    }
}

fn read_lines(input: impl Read, count: usize) -> Result<Vec<Secret>> {
    // Preallocate the whole bounded read so no reallocation leaves a stale copy.
    let limit = count * (MAX_PASSPHRASE_BYTES + 2);
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    input.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "passphrase input too long");
    let text = std::str::from_utf8(&bytes).context("passphrases must be UTF-8")?;
    ensure!(
        text.ends_with('\n'),
        "passphrase input must end with a newline"
    );
    let mut lines = Vec::with_capacity(count);
    for line in text.split_terminator('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        ensure!(
            lines.len() < count
                && !line.is_empty()
                && line.len() <= MAX_PASSPHRASE_BYTES
                && !line.contains(['\r', '\0']),
            "invalid passphrase input"
        );
        lines.push(Zeroizing::new(line.to_owned()));
    }
    ensure!(lines.len() == count, "missing passphrase");
    Ok(lines)
}

pub(super) fn snapshot(store: &WalletStore, command: &Command) -> Result<Value> {
    let tip = store.poseidon2_v8_tip()?;
    let mut data = json!({
        "synced_height": tip.height,
        "synced_hash": hex::encode(tip.block_hash),
    });
    if matches!(command, Command::Status | Command::Notes) {
        data["balance"] = store.private_spend_balance_json()?;
        data["notes"] = store.private_spend_notes_json(false)?;
    }
    if matches!(command, Command::Status | Command::Attempts) {
        data["attempts"] = store.private_spend_attempts_json()?;
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_frames_are_bounded_and_preserve_spaces() {
        let lines = read_lines("  a \r\nβ\n".as_bytes(), 2).unwrap();
        assert_eq!(lines[0].as_str(), "  a ");
        assert_eq!(lines[1].as_str(), "β");
        for bad in ["", "\n", "no terminator", "x\ny\n", "x\0y\n", "x\ry\n"] {
            assert!(read_lines(bad.as_bytes(), 1).is_err());
        }
        assert!(read_lines(&[0xff, b'\n'][..], 1).is_err());
        assert!(read_lines(&b"x\n"[..], 2).is_err());
        let max = "p".repeat(MAX_PASSPHRASE_BYTES);
        assert!(read_lines(format!("{max}\r\n").as_bytes(), 1).is_ok());
        assert!(read_lines(format!("{max}x\n").as_bytes(), 1).is_err());
    }

    #[test]
    fn response_preserves_uncertainty_without_echoing_rpc_data() {
        let failure = Failure {
            code: "submission_uncertain",
            attempt_id: Some([17; 32]),
        };
        let error = anyhow::Error::new(WalletError::Rpc("sensitive detail".into()));
        let response = failure.response(&error);
        assert_eq!(response["error"]["code"], "submission_uncertain");
        assert_eq!(response["error"]["attempt_id"], "11".repeat(32));
        assert!(!response.to_string().contains("sensitive detail"));
    }

    #[test]
    fn status_uses_the_same_pinned_balance_as_walletd() {
        use transaction_circuit::private_spend as relation;
        use wallet::private_spend_rpc::SourcePrivateSpendAuthority;

        let manifest = include_bytes!("../../../../config/mainnet/0.12/smzl.json");
        let pins: Value = serde_json::from_str(include_str!(
            "../../../../config/mainnet/0.12/smzl.pins.json"
        ))
        .unwrap();
        let genesis = super::super::unhex::<32>(pins["genesis_hash"].as_str().unwrap()).unwrap();
        let config = json!({
            "chainId": format!("0x{}", pins["chain_id"].as_str().unwrap()),
            "networkProfile": pins["network"],
            "networkManifest": serde_json::from_slice::<Value>(manifest).unwrap(),
            "networkManifestDigest": format!("0x{}", pins["manifest_digest"].as_str().unwrap()),
        });
        let parameters = json!({
            "relation_digest": hex::encode(relation::relation_digest()),
            "action_id": protocol_versioning::launch_candidate::PRIVATE_SPEND_ACTION_ID,
            "public_words": relation::PUBLIC_WORDS,
            "ciphertext_bytes": relation::CIPHERTEXT_BYTES,
        });
        let token = SourcePrivateSpendAuthority::from_verified_node(
            manifest,
            genesis,
            genesis,
            &config,
            &parameters,
            0,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = WalletStore::create_full_if_missing(dir.path().join("fresh"), "test").unwrap();
        store
            .initialize_private_spend_source_context(&token)
            .unwrap();
        let status = snapshot(&store, &Command::Status).unwrap();
        assert_eq!(status["synced_hash"], pins["genesis_hash"]);
        assert_eq!(
            status["balance"],
            store.private_spend_balance_json().unwrap()
        );
        assert_eq!(status["balance"]["ordinary_available"]["atoms"], "0");
        assert_eq!(status["notes"], json!([]));
        assert_eq!(status["attempts"], json!([]));
        let notes = snapshot(&store, &Command::Notes).unwrap();
        assert!(notes.get("attempts").is_none());
        let attempts = snapshot(&store, &Command::Attempts).unwrap();
        assert!(attempts.get("notes").is_none());
    }
}
