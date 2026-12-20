#[path = "../../examples/launch_wallet_prepare.rs"]
mod launch_wallet_prepare;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use rand::{rngs::StdRng, seq::SliceRandom, SeedableRng};
use serde::{Deserialize, Serialize};
use tokio::runtime::Builder as RuntimeBuilder;
use transaction_circuit::{
    hashing_pq::ciphertext_hash_bytes,
    note::{InputNoteWitness, OutputNoteWitness},
    witness::TransactionWitness,
    StablecoinPolicyBinding,
};
use wallet::{
    address::ShieldedAddress,
    async_sync::AsyncWalletSyncEngine,
    build_stablecoin_burn, build_transaction, build_transaction_with_binding,
    is_ambiguous_submission_error,
    keys::{DerivedKeys, RootSecret},
    node_rpc::NodeRpcClient,
    notes::{MemoPlaintext, NoteCiphertext, NotePlaintext},
    parse_recipients, precheck_nullifiers_with_binding, provisional_pending_tx_id,
    store::{
        write_private_file, PendingStatus, PrivateSpendBalance, TransferRecipient, WalletMode,
        WalletStore,
    },
    transfer_recipients_from_specs,
    tx_builder::Recipient,
    viewing::{IncomingViewingKey, OutgoingViewingKey},
    ActionId48, RecipientSpec, WalletError,
};

#[derive(Parser)]
#[command(
    name = "wallet",
    version = protocol_versioning::RELEASE_VERSION,
    about = "Synthetic currency wallet tooling"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print the compiled production cryptographic profile as JSON.
    #[command(name = "print-crypto-profile")]
    PrintCryptoProfile,
    /// Initialize, sync, and prepare payments for an exactly pinned launch chain.
    #[command(name = "launch", subcommand)]
    Launch(launch_wallet_prepare::LaunchCommands),
    /// Derive v5 addresses offline. Register nonzero indices in the receiving store before use.
    Generate {
        #[arg(long, default_value_t = 1)]
        count: u32,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Derive v5 offline. This does not register the index for wallet scanning.
    Address {
        #[arg(long)]
        root: String,
        #[arg(long)]
        index: u32,
    },
    #[command(name = "tx-craft")]
    TxCraft {
        #[arg(long)]
        root: String,
        #[arg(long)]
        inputs: PathBuf,
        #[arg(long)]
        recipients: PathBuf,
        #[arg(long, default_value = "0")]
        merkle_root: String,
        #[arg(long, default_value_t = 0)]
        fee: u64,
        #[arg(long)]
        witness_out: PathBuf,
        #[arg(long)]
        ciphertext_out: PathBuf,
        #[arg(long)]
        rng_seed: Option<u64>,
    },
    Scan {
        #[arg(long)]
        ivk: PathBuf,
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Init(InitArgs),
    /// Export one public solo mining payout address per block height.
    SoloPayoutSchedule(SoloPayoutArgs),
    /// Sync wallet using native node RPC
    #[command(name = "node-sync")]
    NodeSync(NodeSyncArgs),
    /// Run daemon using native node WebSocket RPC with real-time subscriptions
    #[command(name = "node-daemon")]
    NodeDaemon(NodeDaemonArgs),
    /// Show wallet status (syncs first by default)
    Status(StatusArgs),
    /// Print account ID (hex) for signed extrinsics
    #[command(name = "account-id")]
    AccountId(StoreArgs),
    /// Reset wallet sync state (keeps keys and addresses)
    #[command(name = "reset-sync")]
    ResetSync(StoreArgs),
    /// Send using native node RPC
    #[command(name = "node-send")]
    NodeSend(NodeSendArgs),
    /// Send multiple transactions in a single batched proof
    #[command(name = "node-batch-send")]
    NodeBatchSend(NodeBatchSendArgs),
    /// Mint stablecoin via signed shielded transfer
    #[command(name = "stablecoin-mint")]
    StablecoinMint(StablecoinMintArgs),
    /// Burn stablecoin via signed shielded transfer
    #[command(name = "stablecoin-burn")]
    StablecoinBurn(StablecoinBurnArgs),
    #[command(name = "export-viewing-key")]
    ExportViewingKey(ExportArgs),
    #[command(name = "payment-proof", subcommand)]
    PaymentProof(PaymentProofCommands),
}

#[derive(Parser)]
struct InitArgs {
    #[arg(long)]
    store: PathBuf,
    #[arg(long)]
    root_hex: Option<String>,
    #[arg(long)]
    viewing_key: Option<PathBuf>,
}

#[derive(Parser)]
struct StoreArgs {
    #[arg(long)]
    store: PathBuf,
}

#[derive(Parser)]
struct SoloPayoutArgs {
    #[arg(long)]
    store: PathBuf,
    /// Network chain ID (32-byte hex).
    #[arg(long, value_parser = parse_hex_32)]
    chain_id: [u8; 32],
    /// First block height covered by this schedule, inclusive.
    #[arg(long)]
    first_height: u64,
    /// Number of consecutive block heights to provision (1 through 4096).
    #[arg(long)]
    count: usize,
    /// New schedule file or an existing schedule for the same network.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Parser)]
struct StatusArgs {
    #[arg(long)]
    store: PathBuf,
    /// Hegemon node RPC URL (e.g., http://127.0.0.1:9944 or ws://127.0.0.1:9944)
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    ws_url: String,
    /// Skip sync and show cached status
    #[arg(long, default_value_t = false)]
    no_sync: bool,
}

#[derive(Parser)]
struct ExportArgs {
    #[arg(long)]
    store: PathBuf,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Subcommand)]
enum PaymentProofCommands {
    Create(PaymentProofCreateArgs),
    Verify(PaymentProofVerifyArgs),
    Purge(PaymentProofPurgeArgs),
}

#[derive(Parser)]
struct PaymentProofCreateArgs {
    #[arg(long)]
    store: PathBuf,
    /// Hegemon node RPC URL (e.g., http://127.0.0.1:9944 or ws://127.0.0.1:9944)
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    ws_url: String,
    /// Transaction hash (0x-prefixed hex)
    #[arg(long)]
    tx: String,
    /// Output index within the transaction
    #[arg(long)]
    output: u32,
    /// Output path for disclosure package JSON
    #[arg(long)]
    out: PathBuf,
}

#[derive(Parser)]
struct PaymentProofVerifyArgs {
    /// Disclosure package JSON file
    #[arg(long)]
    proof: PathBuf,
    /// Hegemon node RPC URL (e.g., http://127.0.0.1:9944 or ws://127.0.0.1:9944)
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    ws_url: String,
    /// Optional JSONL ledger file to append verified deposits
    #[arg(long)]
    credit_ledger: Option<PathBuf>,
    /// Optional case identifier to include in ledger record
    #[arg(long)]
    case_id: Option<String>,
}

#[derive(Parser)]
struct PaymentProofPurgeArgs {
    #[arg(long)]
    store: PathBuf,
    /// Transaction hash (0x-prefixed hex)
    #[arg(long)]
    tx: Option<String>,
    /// Output index within the transaction
    #[arg(long)]
    output: Option<u32>,
    /// Purge all stored outgoing disclosure records
    #[arg(long, default_value_t = false)]
    all: bool,
}

/// Arguments for native node one-shot sync
#[derive(Parser)]
struct NodeSyncArgs {
    /// Path to wallet store file
    #[arg(long)]
    store: PathBuf,
    /// Hegemon node RPC URL (e.g., http://127.0.0.1:9944 or ws://127.0.0.1:9944)
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    ws_url: String,
    /// Force rescan: reset wallet sync state if chain has changed.
    /// Use this after wiping chain data to re-sync from scratch.
    #[arg(long)]
    force_rescan: bool,
}

/// Arguments for native node WebSocket daemon
#[derive(Parser)]
struct NodeDaemonArgs {
    /// Path to wallet store file
    #[arg(long)]
    store: PathBuf,
    /// Hegemon node RPC URL (e.g., http://127.0.0.1:9944 or ws://127.0.0.1:9944)
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    ws_url: String,
    /// Use block subscriptions for real-time sync (vs polling)
    #[arg(long, default_value_t = true)]
    subscribe: bool,
    /// Only sync on finalized blocks (more reliable but slower)
    #[arg(long, default_value_t = false)]
    finalized_only: bool,
}

/// Arguments for native node send
#[derive(Parser)]
struct NodeSendArgs {
    /// Path to wallet store file
    #[arg(long)]
    store: PathBuf,
    /// Hegemon node RPC URL (e.g., http://127.0.0.1:9944 or ws://127.0.0.1:9944)
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    ws_url: String,
    /// Path to recipients JSON file
    #[arg(long)]
    recipients: PathBuf,
    /// Transaction fee
    #[arg(long, default_value_t = 0)]
    fee: u64,
    /// Randomize output order for privacy
    #[arg(long, default_value_t = false)]
    randomize_memo_order: bool,
    /// Automatically consolidate notes if too many are needed
    #[arg(long, default_value_t = false)]
    auto_consolidate: bool,
    /// Show what would happen without executing
    #[arg(long, default_value_t = false)]
    dry_run: bool,
    /// Skip the initial sync (advanced/benchmark use only)
    #[arg(long, default_value_t = false)]
    no_sync: bool,
}

/// Arguments for native node batch send (multiple transactions in one proof)
#[derive(Parser)]
struct NodeBatchSendArgs {
    /// Path to wallet store file
    #[arg(long)]
    store: PathBuf,
    /// Hegemon node RPC URL (e.g., http://127.0.0.1:9944 or ws://127.0.0.1:9944)
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    ws_url: String,
    /// Paths to recipient JSON files (one per transaction, 2-16 files required)
    #[arg(long, num_args = 2..=16)]
    recipients: Vec<PathBuf>,
    /// Total transaction fee for entire batch
    #[arg(long, default_value_t = 0)]
    fee: u64,
    /// Automatically consolidate notes if too many are needed for any transaction
    #[arg(long, default_value_t = false)]
    auto_consolidate: bool,
    /// Show what would happen without executing
    #[arg(long, default_value_t = false)]
    dry_run: bool,
}

/// Arguments for stablecoin minting (signed)
#[derive(Parser)]
struct StablecoinMintArgs {
    /// Path to wallet store file
    #[arg(long)]
    store: PathBuf,
    /// Hegemon node RPC URL (e.g., http://127.0.0.1:9944 or ws://127.0.0.1:9944)
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    ws_url: String,
    /// Recipient shielded address
    #[arg(long)]
    recipient: String,
    /// Stablecoin amount to mint
    #[arg(long)]
    amount: u64,
    /// Stablecoin asset id
    #[arg(long)]
    asset_id: u64,
    /// Optional memo for recipient
    #[arg(long)]
    memo: Option<String>,
    /// Transaction fee in native asset
    #[arg(long, default_value_t = 0)]
    fee: u64,
    /// Show what would happen without executing
    #[arg(long, default_value_t = false)]
    dry_run: bool,
}

/// Arguments for stablecoin burning (signed)
#[derive(Parser)]
struct StablecoinBurnArgs {
    /// Path to wallet store file
    #[arg(long)]
    store: PathBuf,
    /// Hegemon node RPC URL (e.g., http://127.0.0.1:9944 or ws://127.0.0.1:9944)
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    ws_url: String,
    /// Stablecoin amount to burn
    #[arg(long)]
    amount: u64,
    /// Stablecoin asset id
    #[arg(long)]
    asset_id: u64,
    /// Transaction fee in native asset
    #[arg(long, default_value_t = 0)]
    fee: u64,
    /// Show what would happen without executing
    #[arg(long, default_value_t = false)]
    dry_run: bool,
}

/// Get wallet passphrase from the controlling terminal.
/// Uses rpassword to hide input from terminal.
fn get_passphrase(prompt: &str) -> Result<String> {
    eprint!("{}", prompt);
    let pass = rpassword::read_password().context("Failed to read passphrase from terminal")?;
    if pass.is_empty() {
        anyhow::bail!("Passphrase cannot be empty");
    }
    Ok(pass)
}

/// Get passphrase for wallet init (prompts twice for confirmation)
fn get_new_passphrase() -> Result<String> {
    eprint!("Enter new wallet passphrase: ");
    let pass1 = rpassword::read_password().context("Failed to read passphrase from terminal")?;
    if pass1.is_empty() {
        anyhow::bail!("Passphrase cannot be empty");
    }
    eprint!("Confirm passphrase: ");
    let pass2 = rpassword::read_password().context("Failed to read passphrase confirmation")?;
    if pass1 != pass2 {
        anyhow::bail!("Passphrases do not match");
    }
    Ok(pass1)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::PrintCryptoProfile => {
            let profile = transaction_circuit::proof::production_crypto_profile_attestation()?;
            println!("{}", serde_json::to_string(&profile)?);
            Ok(())
        }
        Commands::Launch(command) => launch_wallet_prepare::run(command),
        Commands::Generate { count, out } => cmd_generate(count, out),
        Commands::Address { root, index } => cmd_address(&root, index),
        Commands::TxCraft {
            root,
            inputs,
            recipients,
            merkle_root,
            fee,
            witness_out,
            ciphertext_out,
            rng_seed,
        } => cmd_tx_craft(TxCraftParams {
            root_hex: &root,
            inputs_path: inputs.as_path(),
            recipients_path: recipients.as_path(),
            witness_out: witness_out.as_path(),
            ciphertext_out: ciphertext_out.as_path(),
            merkle_root: merkle_root.as_str(),
            fee,
            rng_seed,
        }),
        Commands::Scan { ivk, ledger, out } => cmd_scan(&ivk, &ledger, out.as_deref()),
        Commands::Init(args) => cmd_init(args),
        Commands::SoloPayoutSchedule(args) => cmd_solo_payout_schedule(args),
        Commands::NodeSync(args) => cmd_node_sync(args),
        Commands::NodeDaemon(args) => cmd_node_daemon(args),
        Commands::Status(args) => cmd_status(args),
        Commands::AccountId(args) => cmd_account_id(args),
        Commands::ResetSync(args) => cmd_reset_sync(args),
        Commands::NodeSend(args) => cmd_node_send(args),
        Commands::NodeBatchSend(args) => cmd_node_batch_send(args),
        Commands::StablecoinMint(args) => cmd_stablecoin_mint(args),
        Commands::StablecoinBurn(args) => cmd_stablecoin_burn(args),
        Commands::ExportViewingKey(args) => cmd_export_viewing_key(args),
        Commands::PaymentProof(args) => cmd_payment_proof(args),
    }
}

fn cmd_generate(count: u32, out: Option<PathBuf>) -> Result<()> {
    let mut rng = StdRng::from_entropy();
    let root = RootSecret::from_rng(&mut rng);
    let keys = root.derive();
    let export = WalletExport::from_keys(&root, &keys, count)?;
    let json = serde_json::to_string_pretty(&export)?;
    if let Some(path) = out {
        write_private_file(&path, json.as_bytes())
            .with_context(|| format!("failed to write {}", path.display()))?;
    } else {
        println!("{}", json);
    }
    Ok(())
}

fn cmd_solo_payout_schedule(args: SoloPayoutArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = WalletStore::open_read_only(&args.store, &passphrase)?;
    let schedule = store
        .export_solo_payout_schedule(&args.output, args.chain_id, args.first_height, args.count)
        .with_context(|| format!("Write solo payout schedule {}", args.output.display()))?;
    println!(
        "Wrote public solo payout addresses for heights {} through {} to {}",
        schedule.first_height(),
        schedule.last_height(),
        args.output.display()
    );
    Ok(())
}

fn cmd_address(root_hex: &str, index: u32) -> Result<()> {
    let root = parse_root(root_hex)?;
    let keys = root.derive();
    let address = map_wallet(keys.poseidon2_v8_address(index))?.shielded_address();
    println!("{}", map_wallet(address.encode())?);
    Ok(())
}

fn cmd_tx_craft(params: TxCraftParams<'_>) -> Result<()> {
    let root = parse_root(params.root_hex)?;
    let keys = root.derive();
    let inputs: Vec<InputNoteWitness> = read_json(params.inputs_path)?;
    let recipients: Vec<RecipientSpec> = read_json(params.recipients_path)?;
    let mut rng = match params.rng_seed {
        Some(seed) => StdRng::seed_from_u64(seed),
        None => StdRng::from_entropy(),
    };
    let mut outputs = Vec::new();
    let mut ciphertexts = Vec::new();
    for spec in recipients {
        let address = map_wallet(ShieldedAddress::decode(&spec.address))?;
        let memo_bytes = spec
            .memo
            .as_deref()
            .map(|value| value.as_bytes().to_vec())
            .unwrap_or_default();
        let note = NotePlaintext::random(
            spec.value,
            spec.asset_id,
            MemoPlaintext::new(memo_bytes),
            &mut rng,
        );
        let ciphertext = map_wallet(NoteCiphertext::encrypt(&address, &note, &mut rng))?;
        ciphertexts.push(ciphertext);
        outputs.push(OutputNoteWitness {
            note: note.to_note_data(address.pk_recipient, address.pk_auth),
        });
    }
    let ciphertext_hashes = ciphertexts
        .iter()
        .map(|ciphertext| {
            let bytes = map_wallet(ciphertext.to_da_bytes())?;
            Ok(ciphertext_hash_bytes(&bytes))
        })
        .collect::<Result<Vec<_>>>()?;
    let witness = TransactionWitness {
        inputs,
        outputs,
        ciphertext_hashes,
        sk_spend: keys.spend.to_bytes(),
        merkle_root: parse_merkle_root(params.merkle_root)?,
        fee: params.fee,
        value_balance: 0,
        stablecoin: StablecoinPolicyBinding::default(),
        version: TransactionWitness::default_version_binding(),
    };
    write_json(params.witness_out, &witness)?;
    write_json(params.ciphertext_out, &ciphertexts)?;
    Ok(())
}

fn cmd_scan(ivk_path: &Path, ledger_path: &Path, out: Option<&Path>) -> Result<()> {
    let ivk: IncomingViewingKey = read_json(ivk_path)?;
    let ciphertexts: Vec<NoteCiphertext> = read_json(ledger_path)?;
    let mut totals: BTreeMap<u64, u64> = BTreeMap::new();
    let mut recovered = Vec::new();
    for (idx, ct) in ciphertexts.iter().enumerate() {
        if let Ok(note) = ivk.decrypt_note(ct) {
            *totals.entry(note.note.asset_id).or_default() += note.note.value;
            recovered.push(NoteSummary {
                index: idx as u64,
                asset_id: note.note.asset_id,
                value: note.note.value,
                diversifier_index: note.diversifier_index,
            });
        }
    }
    let report = BalanceReport { totals, recovered };
    let json = serde_json::to_string_pretty(&report)?;
    if let Some(path) = out {
        write_private_file(path, json.as_bytes())
            .with_context(|| format!("failed to write {}", path.display()))?;
    } else {
        println!("{}", json);
    }
    Ok(())
}

fn cmd_init(args: InitArgs) -> Result<()> {
    if args.viewing_key.is_some() && args.root_hex.is_some() {
        anyhow::bail!("specify either --root-hex or --viewing-key");
    }
    let passphrase = get_new_passphrase()?;
    let store = if let Some(path) = args.viewing_key {
        let ivk: IncomingViewingKey = read_json(&path)?;
        WalletStore::import_viewing_key(&args.store, &passphrase, ivk)?
    } else if let Some(root_hex) = args.root_hex {
        let root = parse_root(&root_hex)?;
        WalletStore::create_from_root(&args.store, &passphrase, root)?
    } else {
        WalletStore::create_full(&args.store, &passphrase)?
    };
    let mode = store.mode()?;
    println!("wallet initialized: mode={mode:?}");
    if mode == WalletMode::Full {
        println!("first address: {}", store.primary_address()?.encode()?);
    } else {
        println!("Watch-only wallet. Receive and mining addresses are unavailable.");
    }
    Ok(())
}

fn cmd_status(args: StatusArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let mut metadata_map: BTreeMap<u64, String> = BTreeMap::new();
    // Sync first unless --no-sync is specified
    if !args.no_sync {
        let store = match WalletStore::open(&args.store, &passphrase) {
            Ok(store) => store,
            Err(wallet::WalletError::StoreBusy) => {
                let snapshot = WalletStore::open_read_only(&args.store, &passphrase)?;
                println!("Wallet is open in another process; showing its persisted snapshot without additional sync.");
                return show_status(&snapshot, None);
            }
            Err(error) => return Err(error.into()),
        };
        let runtime = RuntimeBuilder::new_multi_thread()
            .enable_all()
            .build()
            .context("failed to create tokio runtime")?;

        metadata_map = runtime.block_on(async {
            println!("Syncing with {}...", args.ws_url);
            let client = Arc::new(
                NodeRpcClient::connect(&args.ws_url)
                    .await
                    .map_err(|e| anyhow!("Failed to connect: {}", e))?,
            );

            let store_arc = Arc::new(store);
            let engine = AsyncWalletSyncEngine::new(client.clone(), store_arc.clone());
            engine
                .sync_once()
                .await
                .map_err(|e| anyhow!("Sync failed: {}", e))?;
            let balances = store_arc.balances()?;
            let pending_balances = store_arc.pending_balances()?;
            let mut asset_ids = BTreeSet::new();
            asset_ids.extend(balances.keys().copied());
            asset_ids.extend(pending_balances.keys().copied());
            let mut metadata_map = BTreeMap::new();
            for asset_id in asset_ids.iter() {
                if let Ok(Some(metadata)) = client.asset_metadata(*asset_id).await {
                    metadata_map.insert(*asset_id, metadata);
                }
            }
            Ok::<_, anyhow::Error>(metadata_map)
        })?;
    }

    if args.no_sync {
        println!("Showing the last saved wallet snapshot without syncing.");
    }
    // Re-open to get synced state
    let store = WalletStore::open_read_only(&args.store, &passphrase)?;
    let metadata = if metadata_map.is_empty() {
        None
    } else {
        Some(&metadata_map)
    };
    show_status(&store, metadata)
}

fn cmd_reset_sync(args: StoreArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = WalletStore::open(&args.store, &passphrase)?;
    store.reset_sync_state()?;
    println!("wallet sync state reset (keys preserved)");
    Ok(())
}

fn native_balance_summary(balance: &PrivateSpendBalance) -> String {
    let mut lines = vec![format!(
        "PrivateSpend balance at synced block #{}",
        balance.synced_height
    )];
    for (label, amount) in [
        ("Ordinary available", balance.ordinary_available),
        ("Ordinary reserved", balance.ordinary_reserved),
        ("Immature rewards", balance.immature_coinbase),
        ("HTLC (conditional)", balance.htlc),
        ("Policy (conditional)", balance.policy),
        ("Treasury value", balance.treasury_value),
    ] {
        lines.push(format!(
            "  {label}: {}.{:08} HGN (atoms={}, notes={})",
            amount.atoms / 100_000_000,
            amount.atoms % 100_000_000,
            amount.atoms,
            amount.notes
        ));
    }
    if let Some(height) = balance.next_maturity_height {
        lines.push(format!("  Next reward maturity at block #{height}"));
    }
    if balance.accumulator_notes > 0 {
        lines.push(format!(
            "  Accumulator notes (bookkeeping only): {}",
            balance.accumulator_notes
        ));
    }
    for (asset, amount) in &balance.non_native {
        lines.push(format!(
            "  Asset {asset}: {} atomic units (notes={})",
            amount.atoms, amount.notes
        ));
    }
    lines.join("\n")
}

fn native_balance_status(store: &WalletStore) -> Result<String> {
    if store.mode()? == WalletMode::WatchOnly {
        return Ok("PrivateSpend balance unavailable for a watch-only wallet.".into());
    }
    let Some(genesis) = store.poseidon2_v8_canonical_hash(0)? else {
        return Ok("PrivateSpend balance unavailable until the wallet syncs.".into());
    };
    // A historical mirror can be initialized without a PrivateSpend network.
    match store.launch_context() {
        Ok(context) if context.genesis_hash() == genesis => (),
        Ok(_) => anyhow::bail!("wallet mirror differs from the pinned genesis"),
        Err(WalletError::InvalidState(reason)) => {
            return Ok(format!("PrivateSpend balance unavailable ({reason})."));
        }
        Err(error) => return Err(error.into()),
    }
    Ok(native_balance_summary(&store.private_spend_balance()?))
}

fn show_status(store: &WalletStore, metadata: Option<&BTreeMap<u64, String>>) -> Result<()> {
    println!("\n═══════════════════════════════════════");
    println!("            WALLET STATUS");
    println!("═══════════════════════════════════════\n");

    println!("{}\n", native_balance_status(store)?);

    if store.mode()? == WalletMode::Full {
        println!("Shielded Address: {}", store.primary_address()?.encode()?);
    } else {
        println!("Watch-only wallet. Receive and mining addresses are unavailable.");
    }

    println!();

    let balances = store.balances()?;
    let pending_balances = store.pending_balances()?;
    let mut asset_ids = BTreeSet::new();
    asset_ids.extend(balances.keys().copied());
    asset_ids.extend(pending_balances.keys().copied());

    if !asset_ids.is_empty() {
        println!("Legacy balances:");
        for asset_id in asset_ids.iter() {
            let spendable = balances.get(asset_id).copied().unwrap_or(0);
            let locked = pending_balances.get(asset_id).copied().unwrap_or(0);
            let total = spendable.saturating_add(locked);
            let label = if *asset_id == transaction_circuit::constants::NATIVE_ASSET_ID {
                "HGM".to_string()
            } else if let Some(meta) = metadata.and_then(|m| m.get(asset_id)) {
                format!("asset {} ({})", asset_id, meta)
            } else {
                format!("asset {}", asset_id)
            };
            if *asset_id == transaction_circuit::constants::NATIVE_ASSET_ID {
                println!("  {}: {:.8}", label, total as f64 / 100_000_000.0);
                if locked > 0 {
                    println!("    locked: {:.8}", locked as f64 / 100_000_000.0);
                }
            } else {
                println!("  {}: {}", label, total);
                if locked > 0 {
                    println!("    locked: {}", locked);
                }
            }
        }
    }

    let mut total_spendable_notes = Vec::new();
    for asset_id in asset_ids.iter() {
        let spendable_notes = store.spendable_notes(*asset_id)?;
        let locked_notes = store.pending_spend_notes(*asset_id)?;

        if spendable_notes.len() > wallet::MAX_INPUTS {
            println!(
                "  ⚠ Note consolidation needed for asset {}: {} notes exceeds {} max inputs",
                asset_id,
                spendable_notes.len(),
                wallet::MAX_INPUTS
            );
            let plan = wallet::ConsolidationPlan::estimate(spendable_notes.len());
            println!(
                "    Consolidation would take {} blocks and {} txs",
                plan.blocks_needed, plan.txs_needed
            );
        }

        if !locked_notes.is_empty() {
            println!(
                "  Pending notes for asset {}: {}",
                asset_id,
                locked_notes.len()
            );
        }

        total_spendable_notes.extend(spendable_notes);
    }

    if !total_spendable_notes.is_empty() && total_spendable_notes.len() <= 10 {
        println!("\nNote breakdown:");
        for (i, note) in total_spendable_notes.iter().enumerate() {
            println!(
                "  #{}: value={} asset_id={} position={}",
                i, note.recovered.note.value, note.recovered.note.asset_id, note.position
            );
        }
    }

    println!();

    // Show sync status
    let synced_height = store.last_synced_height()?;
    if synced_height != 0 || store.last_synced_block_hash()?.is_some() {
        println!("Legacy sync height: block #{}", synced_height);
    }

    // Show genesis hash (chain identity)
    if let Some(genesis) = store.genesis_hash()? {
        println!("Genesis: 0x{}", hex::encode(&genesis[..8]));
    }

    // Show pending transactions
    let pending = store.pending_transactions()?;
    if !pending.is_empty() {
        println!("\nPending transactions:");
        for tx in pending {
            let (status, confirmations_label, confirmations) = match tx.status {
                PendingStatus::InMempool => ("InMempool".to_string(), "confirmations", 0),
                PendingStatus::Mined { height } => (
                    format!("Mined(observed_at_height={})", height),
                    "observed_confirmations",
                    synced_height.saturating_sub(height) + 1,
                ),
            };

            println!(
                "  {} status={} {}={}",
                tx.tx_id.external_id(),
                status,
                confirmations_label,
                confirmations
            );
        }
    }

    println!();
    Ok(())
}

/// Print just the hex account ID (for use in shell command substitution)
fn cmd_account_id(args: StoreArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = WalletStore::open(&args.store, &passphrase)?;

    if let Ok(Some(derived)) = store.derived_keys() {
        let signing_seed = derived.spend.to_bytes();
        let account_id = wallet::ml_dsa_account_id_from_seed(&signing_seed);
        // Print ONLY the hex, no label, no newline decorations - for shell substitution
        println!("{}", hex::encode(account_id));
        Ok(())
    } else {
        anyhow::bail!("No derived keys found in wallet")
    }
}

fn cmd_export_viewing_key(args: ExportArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = WalletStore::open(&args.store, &passphrase)?;
    let ivk = store.incoming_key()?;
    let json = serde_json::to_string_pretty(&ivk)?;
    if let Some(path) = args.out {
        write_private_file(&path, json.as_bytes())
            .with_context(|| format!("failed to write {}", path.display()))?;
    } else {
        println!("{}", json);
    }
    Ok(())
}

fn cmd_payment_proof(args: PaymentProofCommands) -> Result<()> {
    match args {
        PaymentProofCommands::Create(args) => cmd_payment_proof_create(args),
        PaymentProofCommands::Verify(args) => cmd_payment_proof_verify(args),
        PaymentProofCommands::Purge(args) => cmd_payment_proof_purge(args),
    }
}

fn cmd_payment_proof_create(_args: PaymentProofCreateArgs) -> Result<()> {
    anyhow::bail!(
        "payment-proof create is unavailable: the retired disclosure proof backend is not linked"
    )
}

#[cfg(any())]
fn retired_cmd_payment_proof_create(args: PaymentProofCreateArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = WalletStore::open(&args.store, &passphrase)?;
    if store.mode()? == WalletMode::WatchOnly {
        anyhow::bail!("watch-only wallets cannot create payment proofs");
    }
    let tx_id = parse_hex_32(&args.tx)?;

    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to create tokio runtime")?;

    runtime.block_on(async {
        println!("Connecting to {}...", args.ws_url);
        let client = Arc::new(
            NodeRpcClient::connect(&args.ws_url)
                .await
                .map_err(|e| anyhow!("Failed to connect: {}", e))?,
        );

        let store_arc = Arc::new(store);
        let engine = AsyncWalletSyncEngine::new(client.clone(), store_arc.clone());

        println!("Syncing wallet...");
        engine
            .sync_once()
            .await
            .map_err(|e| anyhow!("Sync failed: {}", e))?;

        let record = store_arc
            .find_outgoing_disclosure(&tx_id, args.output)?
            .ok_or_else(|| {
                anyhow!(
                    "no outgoing disclosure record for tx {} output {}",
                    hex::encode(tx_id),
                    args.output
                )
            })?;

        let expected_commitment = note_commitment_bytes(
            record.note.value,
            record.note.asset_id,
            &record.note.pk_recipient,
            &record.note.pk_auth,
            &record.note.rho,
            &record.note.r,
        );
        if expected_commitment != record.commitment {
            anyhow::bail!("stored disclosure record has mismatched commitment");
        }

        let claim = PaymentDisclosureClaim {
            value: record.note.value,
            asset_id: record.note.asset_id,
            pk_recipient: record.note.pk_recipient,
            pk_auth: record.note.pk_auth,
            commitment: record.commitment,
        };
        let witness = PaymentDisclosureWitness {
            rho: record.note.rho,
            r: record.note.r,
        };
        let proof_bundle = prove_payment_disclosure(&claim, &witness)
            .map_err(|e| anyhow!("proof generation failed: {e}"))?;

        let leaf_index = store_arc
            .find_commitment_index(record.commitment)?
            .ok_or_else(|| anyhow!("commitment not found in wallet tree; sync again"))?;
        let tree = store_arc.commitment_tree()?;
        let auth_path = tree
            .authentication_path(leaf_index as usize)
            .map_err(|e| anyhow!("merkle path error: {e}"))?;
        let anchor = tree.root();
        let siblings = auth_path;

        let package = DisclosurePackage {
            version: 1,
            chain: DisclosureChainInfo {
                genesis_hash: record.genesis_hash,
            },
            claim: DisclosureClaim {
                recipient_address: record.recipient_address.clone(),
                pk_recipient: record.note.pk_recipient,
                pk_auth: record.note.pk_auth,
                value: record.note.value,
                asset_id: record.note.asset_id,
                commitment: record.commitment,
            },
            confirmation: DisclosureConfirmation {
                anchor,
                leaf_index,
                siblings,
            },
            proof: DisclosureProof {
                air_hash: proof_bundle.air_hash,
                bytes: encode_base64(&proof_bundle.proof_bytes),
            },
            disclosed_memo: memo_to_disclosed_string(&record),
        };

        let json = package.to_pretty_json()?;
        write_private_file(&args.out, json.as_bytes())
            .with_context(|| format!("failed to write {}", args.out.display()))?;
        println!("Wrote disclosure package to {}", args.out.display());
        Ok(())
    })
}

fn cmd_payment_proof_verify(_args: PaymentProofVerifyArgs) -> Result<()> {
    anyhow::bail!(
        "payment-proof verify is unavailable: the retired disclosure proof backend is not linked"
    )
}

#[cfg(any())]
fn retired_cmd_payment_proof_verify(args: PaymentProofVerifyArgs) -> Result<()> {
    let data = fs::read_to_string(&args.proof)
        .with_context(|| format!("failed to read {}", args.proof.display()))?;
    let package = DisclosurePackage::from_json_str(&data)?;
    if package.version != 1 {
        anyhow::bail!("unsupported disclosure package version {}", package.version);
    }

    let bound_recipient = decode_bound_recipient_address(&package.claim)?;
    ensure_canonical_asset_id(package.claim.asset_id)?;

    ensure_canonical_bytes48("commitment", &package.claim.commitment)?;
    ensure_canonical_bytes48("anchor", &package.confirmation.anchor)?;
    for (idx, sibling) in package.confirmation.siblings.iter().enumerate() {
        ensure_canonical_bytes48(&format!("siblings[{idx}]"), sibling)?;
    }

    if package.confirmation.siblings.len() != transaction_circuit::note::MERKLE_TREE_DEPTH {
        anyhow::bail!(
            "expected {} merkle siblings, got {}",
            transaction_circuit::note::MERKLE_TREE_DEPTH,
            package.confirmation.siblings.len()
        );
    }

    let commitment_felt = bytes48_to_felts(&package.claim.commitment)
        .ok_or_else(|| anyhow!("commitment is not a canonical field encoding"))?;
    let anchor_felt = bytes48_to_felts(&package.confirmation.anchor)
        .ok_or_else(|| anyhow!("anchor is not a canonical field encoding"))?;
    let sibling_felts = package
        .confirmation
        .siblings
        .iter()
        .map(|bytes| bytes48_to_felts(bytes).ok_or_else(|| anyhow!("non-canonical merkle sibling")))
        .collect::<Result<_, _>>()?;

    let merkle_path = MerklePath {
        siblings: sibling_felts,
    };
    if !merkle_path.verify(
        commitment_felt,
        package.confirmation.leaf_index,
        anchor_felt,
    ) {
        anyhow::bail!("merkle path verification failed");
    }

    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to create tokio runtime")?;

    runtime.block_on(async {
        println!("Connecting to {}...", args.ws_url);
        let client = NodeRpcClient::connect(&args.ws_url)
            .await
            .map_err(|e| anyhow!("Failed to connect: {}", e))?;

        let metadata = client.get_chain_metadata().await?;
        if metadata.genesis_hash != package.chain.genesis_hash {
            anyhow::bail!("genesis hash mismatch");
        }

        let anchor_valid = client.is_valid_anchor(&package.confirmation.anchor).await?;
        if !anchor_valid {
            anyhow::bail!("anchor is not valid on chain");
        }

        Ok(())
    })?;

    let proof_bytes = decode_base64(&package.proof.bytes)?;
    let bundle = PaymentDisclosureProofBundle {
        claim: PaymentDisclosureClaim {
            value: package.claim.value,
            asset_id: package.claim.asset_id,
            pk_recipient: package.claim.pk_recipient,
            pk_auth: package.claim.pk_auth,
            commitment: package.claim.commitment,
        },
        proof_bytes,
        air_hash: package.proof.air_hash,
    };

    verify_payment_disclosure(&bundle).map_err(|e| anyhow!(e.to_string()))?;
    let verified_claim = bundle.claim.clone();
    let recipient_address = map_wallet(bound_recipient.encode())?;

    let commitment_hex = format!("0x{}", hex::encode(verified_claim.commitment));
    let anchor_hex = format!("0x{}", hex::encode(package.confirmation.anchor));
    let chain_hex = format!("0x{}", hex::encode(package.chain.genesis_hash));
    println!(
        "VERIFIED paid value={} asset_id={} to={} commitment={} anchor={} chain={}",
        verified_claim.value,
        verified_claim.asset_id,
        recipient_address,
        commitment_hex,
        anchor_hex,
        chain_hex
    );

    if let Some(path) = args.credit_ledger {
        append_credit_record(
            &path,
            &package,
            &verified_claim,
            &recipient_address,
            args.case_id.as_deref(),
        )?;
    }

    Ok(())
}

fn cmd_payment_proof_purge(args: PaymentProofPurgeArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = WalletStore::open(&args.store, &passphrase)?;

    if args.all {
        let count = store.purge_all_outgoing_disclosures()?;
        println!("purged {count} disclosure records");
        return Ok(());
    }

    let tx = args
        .tx
        .as_deref()
        .ok_or_else(|| anyhow!("--tx is required unless --all is set"))?;
    let tx_id = ActionId48::new(parse_hex_48(tx)?);
    let output = args
        .output
        .ok_or_else(|| anyhow!("--output is required unless --all is set"))?;

    let removed = store.purge_outgoing_disclosure(&tx_id, output)?;
    if removed {
        println!("purged disclosure record for tx {} output {}", tx, output);
    } else {
        println!("no disclosure record found for tx {} output {}", tx, output);
    }
    Ok(())
}

#[cfg(any())]
fn memo_to_disclosed_string(record: &OutgoingDisclosureRecord) -> Option<String> {
    let memo = record.memo.as_ref()?;
    if memo.as_bytes().is_empty() {
        return None;
    }
    match String::from_utf8(memo.as_bytes().to_vec()) {
        Ok(text) => Some(text),
        Err(_) => Some(format!("base64:{}", encode_base64(memo.as_bytes()))),
    }
}

#[cfg(any())]
fn ensure_canonical_bytes48(label: &str, bytes: &[u8; 48]) -> Result<()> {
    if !is_canonical_bytes48(bytes) {
        anyhow::bail!("{} is not a canonical field encoding", label);
    }
    Ok(())
}

#[cfg(any())]
fn ensure_canonical_asset_id(asset_id: u64) -> Result<()> {
    if !transaction_circuit::constants::is_canonical_asset_id(asset_id) {
        anyhow::bail!("asset_id is not a canonical circuit asset identifier");
    }
    Ok(())
}

#[cfg(any())]
fn decode_bound_recipient_address(claim: &DisclosureClaim) -> Result<ShieldedAddress> {
    let recipient = ShieldedAddress::decode(&claim.recipient_address)?;
    if recipient.pk_recipient != claim.pk_recipient {
        anyhow::bail!("recipient address does not match pk_recipient");
    }
    if recipient.pk_auth != claim.pk_auth {
        anyhow::bail!("recipient address does not match pk_auth");
    }
    Ok(recipient)
}

fn parse_hex_32(input: &str) -> Result<[u8; 32]> {
    let trimmed = input.strip_prefix("0x").unwrap_or(input);
    let bytes = hex::decode(trimmed).map_err(|e| anyhow!("invalid hex: {e}"))?;
    if bytes.len() != 32 {
        anyhow::bail!("expected 32-byte hex value");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hex_48(input: &str) -> Result<[u8; 48]> {
    let trimmed = input.strip_prefix("0x").unwrap_or(input);
    let bytes = hex::decode(trimmed).map_err(|e| anyhow!("invalid hex: {e}"))?;
    if bytes.len() != 48 {
        anyhow::bail!("expected 48-byte hex value");
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_merkle_root(input: &str) -> Result<[u8; 48]> {
    let trimmed = input.trim();
    if trimmed.chars().all(|c| c.is_ascii_digit()) && trimmed.len() <= 16 {
        let value: u64 = trimmed
            .parse()
            .map_err(|e| anyhow!("invalid merkle root: {e}"))?;
        let mut out = [0u8; 48];
        out[40..48].copy_from_slice(&value.to_be_bytes());
        return Ok(out);
    }
    let hex = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex.len() <= 16 {
        let value =
            u64::from_str_radix(hex, 16).map_err(|e| anyhow!("invalid merkle root hex: {e}"))?;
        let mut out = [0u8; 48];
        out[40..48].copy_from_slice(&value.to_be_bytes());
        return Ok(out);
    }
    parse_hex_48(trimmed)
}

#[cfg(any())]
fn append_credit_record(
    path: &Path,
    package: &DisclosurePackage,
    verified_claim: &PaymentDisclosureClaim,
    recipient_address: &str,
    case_id: Option<&str>,
) -> Result<()> {
    let idempotence_key = format!("0x{}", hex::encode(verified_claim.commitment));
    let deposit_account_id = proof_bound_recipient_id(verified_claim);

    if path.exists() {
        let file = fs::File::open(path)?;
        let reader = BufReader::new(file);
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let value: serde_json::Value = serde_json::from_str(&line)
                .map_err(|e| anyhow!("invalid ledger JSONL entry: {e}"))?;
            if value.get("idempotence_key").and_then(|v| v.as_str()) == Some(&idempotence_key) {
                anyhow::bail!("commitment already credited in ledger");
            }
        }
    }

    let record = json!({
        "idempotence_key": idempotence_key,
        "deposit_account_id": deposit_account_id,
        "recipient_address": recipient_address,
        "value": verified_claim.value,
        "asset_id": verified_claim.asset_id,
        "commitment": format!("0x{}", hex::encode(verified_claim.commitment)),
        "anchor": format!("0x{}", hex::encode(package.confirmation.anchor)),
        "chain_genesis_hash": format!("0x{}", hex::encode(package.chain.genesis_hash)),
        "verified_at": Utc::now().to_rfc3339(),
        "case_id": case_id,
    });

    let mut file = open_private_append_file(path)?;
    writeln!(file, "{}", record)?;
    Ok(())
}

#[cfg(any())]
fn proof_bound_recipient_id(claim: &PaymentDisclosureClaim) -> String {
    format!(
        "disclosure-v1:{}:{}",
        hex::encode(claim.pk_recipient),
        hex::encode(claim.pk_auth)
    )
}

fn cmd_node_batch_send(_args: NodeBatchSendArgs) -> Result<()> {
    anyhow::bail!("node-batch-send was retired with the unsupported batch proof backend")
}

/// Sync wallet using native node RPC
fn cmd_node_sync(args: NodeSyncArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = Arc::new(WalletStore::open(&args.store, &passphrase)?);

    // Build async runtime
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to create tokio runtime")?;

    runtime.block_on(async {
        // Connect to Hegemon node
        println!("Connecting to {}...", args.ws_url);
        let client = Arc::new(
            NodeRpcClient::connect(&args.ws_url)
                .await
                .map_err(|e| anyhow!("Failed to connect: {}", e))?,
        );
        println!("Connected!");

        // Create sync engine with force-rescan if requested
        let engine =
            AsyncWalletSyncEngine::new(client, store).with_skip_genesis_check(args.force_rescan);

        if args.force_rescan {
            println!("Force rescan enabled - will reset wallet state if chain has changed");
        }

        let outcome = engine
            .sync_once()
            .await
            .map_err(|e| anyhow!("Sync failed: {}", e))?;

        print_sync_outcome(&outcome);
        Ok(())
    })
}

/// Run wallet daemon with native node WebSocket RPC
fn cmd_node_daemon(args: NodeDaemonArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = Arc::new(WalletStore::open(&args.store, &passphrase)?);

    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to create tokio runtime")?;

    runtime.block_on(async {
        // Connect to Hegemon node
        println!("Connecting to {}...", args.ws_url);
        let client = Arc::new(
            NodeRpcClient::connect(&args.ws_url)
                .await
                .map_err(|e| anyhow!("Failed to connect: {}", e))?,
        );
        println!("Connected to Hegemon node!");

        // Create sync engine
        let engine = AsyncWalletSyncEngine::new(client, store);

        if args.subscribe {
            println!("Starting continuous sync with block subscriptions...");
            if args.finalized_only {
                engine
                    .run_continuous_finalized(|outcome| {
                        print_sync_outcome(&outcome);
                    })
                    .await
                    .map_err(|e| anyhow!("Subscription sync failed: {}", e))?;
            } else {
                engine
                    .run_continuous(|outcome| {
                        print_sync_outcome(&outcome);
                    })
                    .await
                    .map_err(|e| anyhow!("Subscription sync failed: {}", e))?;
            }
        } else {
            // Polling mode (for compatibility)
            println!("Starting polling sync...");
            loop {
                match engine.sync_once().await {
                    Ok(outcome) => print_sync_outcome(&outcome),
                    Err(e) => eprintln!("Sync error: {}", e),
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }

        Ok(())
    })
}

fn env_bool(name: &str, default: bool) -> bool {
    std::env::var(name)
        .ok()
        .map(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(default)
}

fn is_proof_sidecar_rejection(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("proofbytesrequired")
        || lower.contains("missing proof bytes")
        || lower.contains("proof bytes require")
        || lower.contains("policy is not selfcontained")
}

fn is_sidecar_method_unavailable(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("method not found") || lower.contains("unknown method")
}

fn is_invalid_anchor_submission(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    (lower.contains("invalid transaction")
        || lower.contains("invalidtransaction")
        || lower.contains("invalidtransaction::custom"))
        && (lower.contains("custom error: 3")
            || lower.contains("custom error 3")
            || lower.contains("invalid anchor"))
}

async fn submit_bundle_with_fallback(
    client: &NodeRpcClient,
    bundle: &wallet::TransactionBundle,
    use_da_sidecar: bool,
    mut use_proof_sidecar: bool,
) -> Result<ActionId48, WalletError> {
    if use_da_sidecar {
        match client
            .submit_shielded_transfer_unsigned_sidecar_with_proof_mode(
                bundle,
                Some(use_proof_sidecar),
            )
            .await
        {
            Ok(hash) => Ok(hash),
            Err(WalletError::Rpc(msg)) if use_proof_sidecar && is_proof_sidecar_rejection(&msg) => {
                use_proof_sidecar = false;
                client
                    .submit_shielded_transfer_unsigned_sidecar_with_proof_mode(
                        bundle,
                        Some(use_proof_sidecar),
                    )
                    .await
            }
            Err(WalletError::Rpc(msg)) if is_sidecar_method_unavailable(&msg) => {
                Err(WalletError::Rpc(format!("sidecar RPC unavailable: {msg}")))
            }
            Err(err) => Err(err),
        }
    } else {
        // Self-contained unsigned submission is portable across miners and does
        // not depend on proposer-local sidecar stores.
        client.submit_shielded_transfer_unsigned(bundle).await
    }
}

/// Send transaction using native node RPC
fn cmd_node_send(args: NodeSendArgs) -> Result<()> {
    let specs: Vec<RecipientSpec> = read_json(&args.recipients)?;
    let randomized_specs = randomize_recipient_specs(&specs, args.randomize_memo_order);
    let recipients = parse_recipients(&randomized_specs).map_err(|e| anyhow!(e.to_string()))?;
    let metadata = transfer_recipients_from_specs(&randomized_specs);
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = WalletStore::open(&args.store, &passphrase)?;
    if store.mode()? == WalletMode::WatchOnly {
        anyhow::bail!("watch-only wallets cannot send");
    }

    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to create tokio runtime")?;

    runtime.block_on(async {
        // Connect and sync first
        println!("Connecting to {}...", args.ws_url);
        let client = Arc::new(
            NodeRpcClient::connect(&args.ws_url)
                .await
                .map_err(|e| anyhow!("Failed to connect: {}", e))?,
        );

        let store_arc = Arc::new(store);
        let engine = AsyncWalletSyncEngine::new(client.clone(), store_arc.clone());

        if args.no_sync {
            println!("Skipping initial sync (--no-sync).");
        } else {
            println!("Syncing wallet...");
            engine
                .sync_once()
                .await
                .map_err(|e| anyhow!("Sync failed: {}", e))?;
        }

        let output_asset = recipients
            .first()
            .map(|recipient| recipient.asset_id)
            .unwrap_or(transaction_circuit::constants::NATIVE_ASSET_ID);

        // Check if consolidation is needed
        // Sort by value descending to match tx_builder behavior
        let mut plan = wallet::ConsolidationPlan::estimate(0);
        let mut selected_count = 0;
        let mut total_needed = 0u64;
        if output_asset == transaction_circuit::constants::NATIVE_ASSET_ID {
            let mut notes = store_arc.spendable_notes(0)?; // 0 = native asset
            notes.sort_by(|a, b| b.recovered.note.value.cmp(&a.recovered.note.value));
            total_needed = recipients.iter().map(|r| r.value).sum::<u64>() + args.fee;
            let mut selected_value = 0u64;
            for note in &notes {
                if selected_value >= total_needed {
                    break;
                }
                selected_value += note.recovered.note.value;
                selected_count += 1;
            }
            plan = wallet::ConsolidationPlan::estimate(selected_count);
        } else if args.auto_consolidate {
            eprintln!("Warning: auto-consolidate only supports native asset transactions.");
        }

        if output_asset == transaction_circuit::constants::NATIVE_ASSET_ID && !plan.is_empty() {
            if args.dry_run {
                println!("\n=== DRY RUN ===");
                println!(
                    "Would need to consolidate {} notes to {} inputs",
                    selected_count,
                    wallet::MAX_INPUTS
                );
                println!("Consolidation plan:");
                println!("  ~{} transactions needed", plan.txs_needed);
                println!("\nRe-run with --auto-consolidate to execute.");
                return Ok(());
            }

            if !args.auto_consolidate {
                eprintln!(
                    "Error: Need {} notes but max is {} per transaction",
                    selected_count,
                    wallet::MAX_INPUTS
                );
                eprintln!(
                    "Suggestion: Add --auto-consolidate flag to automatically merge notes first"
                );
                eprintln!(
                    "  Consolidation would take ~{} transactions",
                    plan.txs_needed
                );
                return Err(anyhow!(wallet::WalletError::TooManyInputs {
                    needed: selected_count,
                    max: wallet::MAX_INPUTS,
                }));
            }

            // Execute targeted consolidation - only consolidate notes needed for this send
            println!(
                "\nConsolidating {} notes to cover {} HGM...",
                selected_count,
                total_needed as f64 / 100_000_000.0
            );
            wallet::execute_consolidation(store_arc.clone(), &client, total_needed, args.fee, true)
                .await
                .map_err(|e| anyhow!("Consolidation failed: {}", e))?;

            println!("\nProceeding with original transfer...");
        } else if output_asset == transaction_circuit::constants::NATIVE_ASSET_ID && args.dry_run {
            println!("\n=== DRY RUN ===");
            println!(
                "No consolidation needed. Would send {} HGM to {} recipient(s).",
                total_needed as f64 / 100_000_000.0,
                recipients.len()
            );
            return Ok(());
        } else if output_asset != transaction_circuit::constants::NATIVE_ASSET_ID && args.dry_run {
            let total = recipients.iter().map(|r| r.value).sum::<u64>();
            println!("\n=== DRY RUN ===");
            println!(
                "Would send {} units of asset {} to {} recipient(s).",
                total,
                output_asset,
                recipients.len()
            );
            return Ok(());
        }

        // Pre-flight nullifier check (fast - avoids wasted proof generation)
        println!("Checking note status...");
        if let Err(e) =
            wallet::tx_builder::precheck_nullifiers(&store_arc, &client, &recipients, args.fee)
                .await
        {
            // Show user-friendly error with suggested action
            eprintln!("Error: {}", e.user_message());
            if let Some(action) = e.suggested_action() {
                eprintln!("Suggestion: {}", action);
            }
            return Err(anyhow!(e));
        }

        // Build transaction (creates the active tx proof backend payload).
        println!("Building shielded transaction proof...");
        let mut built = build_transaction(&store_arc, &recipients, args.fee)?;
        if built.bundle.value_balance != 0 {
            return Err(anyhow!(
                "transparent pool disabled: value_balance must be 0 (got {})",
                built.bundle.value_balance
            ));
        }

        let mut anchor_attempt = 0u8;
        loop {
            let anchor_valid = client.is_valid_anchor(&built.bundle.anchor).await?;
            if anchor_valid {
                break;
            }
            if anchor_attempt >= 2 {
                return Err(anyhow!(
                    "wallet built an invalid anchor ({}) even after resync + full rescan",
                    hex::encode(built.bundle.anchor)
                ));
            }
            if anchor_attempt == 1 {
                store_arc.reset_sync_state()?;
            }
            anchor_attempt = anchor_attempt.saturating_add(1);
            engine
                .sync_once()
                .await
                .map_err(|e| anyhow!("Sync failed: {}", e))?;
            wallet::tx_builder::precheck_nullifiers(&store_arc, &client, &recipients, args.fee)
                .await
                .map_err(anyhow::Error::from)?;
            built = build_transaction(&store_arc, &recipients, args.fee)?;
        }

        store_arc.mark_notes_pending(&built.spent_note_indexes, true)?;

        // Match walletd/app defaults: inline ciphertext/proof transport unless
        // sidecar mode is explicitly enabled.
        let use_da_sidecar = env_bool("HEGEMON_WALLET_DA_SIDECAR", false);
        let use_proof_sidecar = env_bool("HEGEMON_WALLET_PROOF_SIDECAR", false);
        if use_da_sidecar {
            println!("Submitting unsigned shielded-to-shielded transfer (DA sidecar)...");
            println!("  (Ciphertexts uploaded out-of-band via da_submitCiphertexts)");
            println!("  (No transparent account required - ZK proof authenticates the spend)");
        } else {
            println!("Submitting unsigned shielded-to-shielded transfer...");
            println!("  (No transparent account required - ZK proof authenticates the spend)");
        }

        let mut retried_invalid_anchor = false;
        loop {
            let result = submit_bundle_with_fallback(
                &client,
                &built.bundle,
                use_da_sidecar,
                use_proof_sidecar,
            )
            .await;

            match result {
                Ok(tx_hash) => {
                    let genesis_hash = match store_arc.genesis_hash()? {
                        Some(hash) => hash,
                        None => {
                            let metadata = client.get_chain_metadata().await?;
                            store_arc.set_genesis_hash(metadata.genesis_hash)?;
                            metadata.genesis_hash
                        }
                    };
                    store_arc.record_outgoing_disclosures(
                        tx_hash,
                        genesis_hash,
                        built.outgoing_disclosures.clone(),
                    )?;
                    store_arc.record_pending_submission(
                        tx_hash,
                        built.nullifiers.clone(),
                        built.spent_note_indexes.clone(),
                        metadata,
                        args.fee,
                    )?;
                    println!("✓ Transaction submitted successfully!");
                    println!("  TX Hash: 0x{}", hex::encode(tx_hash.as_bytes()));
                    return Ok(());
                }
                Err(WalletError::Rpc(msg))
                    if !retried_invalid_anchor && is_invalid_anchor_submission(&msg) =>
                {
                    store_arc.mark_notes_pending(&built.spent_note_indexes, false)?;
                    retried_invalid_anchor = true;

                    engine
                        .sync_once()
                        .await
                        .map_err(|e| anyhow!("Sync failed after invalid anchor: {}", e))?;
                    wallet::tx_builder::precheck_nullifiers(
                        &store_arc,
                        &client,
                        &recipients,
                        args.fee,
                    )
                    .await
                    .map_err(anyhow::Error::from)?;

                    built = build_transaction(&store_arc, &recipients, args.fee)?;
                    let mut retry_anchor_attempt = 0u8;
                    loop {
                        let anchor_valid = client.is_valid_anchor(&built.bundle.anchor).await?;
                        if anchor_valid {
                            break;
                        }
                        if retry_anchor_attempt >= 1 {
                            return Err(anyhow!(
                                "wallet rebuilt an invalid anchor after submission retry ({})",
                                hex::encode(built.bundle.anchor)
                            ));
                        }
                        retry_anchor_attempt = retry_anchor_attempt.saturating_add(1);
                        engine
                            .sync_once()
                            .await
                            .map_err(|e| anyhow!("Sync failed after invalid anchor: {}", e))?;
                        wallet::tx_builder::precheck_nullifiers(
                            &store_arc,
                            &client,
                            &recipients,
                            args.fee,
                        )
                        .await
                        .map_err(anyhow::Error::from)?;
                        built = build_transaction(&store_arc, &recipients, args.fee)?;
                    }

                    store_arc.mark_notes_pending(&built.spent_note_indexes, true)?;
                    continue;
                }
                Err(e) => {
                    if is_ambiguous_submission_error(&e) {
                        let provisional_tx_id = provisional_pending_tx_id(&built.bundle);
                        store_arc.record_provisional_pending_submission(
                            provisional_tx_id,
                            built.nullifiers.clone(),
                            built.spent_note_indexes.clone(),
                            metadata.clone(),
                            args.fee,
                        )?;
                        return Err(anyhow!(
                            "Transaction submission status unknown (timeout/transport). Notes remain pending to prevent double-spend; run node-sync to reconcile. Original error: {}",
                            e
                        ));
                    }
                    store_arc.mark_notes_pending(&built.spent_note_indexes, false)?;
                    return Err(anyhow!("Transaction submission failed: {}", e));
                }
            }
        }
    })
}

fn cmd_stablecoin_mint(args: StablecoinMintArgs) -> Result<()> {
    let recipient_address = ShieldedAddress::decode(&args.recipient)?;
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = WalletStore::open(&args.store, &passphrase)?;
    if store.mode()? == WalletMode::WatchOnly {
        anyhow::bail!("watch-only wallets cannot mint");
    }
    if args.amount == 0 {
        anyhow::bail!("amount must be greater than zero");
    }
    if args.asset_id == transaction_circuit::constants::NATIVE_ASSET_ID {
        anyhow::bail!("stablecoin asset id cannot be native");
    }

    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to create tokio runtime")?;

    runtime.block_on(async {
        println!("Connecting to {}...", args.ws_url);
        let client = Arc::new(
            NodeRpcClient::connect(&args.ws_url)
                .await
                .map_err(|e| anyhow!("Failed to connect: {}", e))?,
        );

        let store_arc = Arc::new(store);
        let engine = AsyncWalletSyncEngine::new(client.clone(), store_arc.clone());
        println!("Syncing wallet...");
        engine
            .sync_once()
            .await
            .map_err(|e| anyhow!("Sync failed: {}", e))?;

        let memo = MemoPlaintext::new(args.memo.clone().unwrap_or_default().into_bytes());
        let recipients = vec![Recipient {
            address: recipient_address,
            value: args.amount,
            asset_id: args.asset_id,
            memo,
        }];

        let issuance_delta = -(args.amount as i128);
        let binding = client
            .stablecoin_policy_binding(args.asset_id, issuance_delta)
            .await?;

        if args.dry_run {
            println!("\n=== DRY RUN ===");
            println!(
                "Would mint {} units of asset {} to {} (fee {}).",
                args.amount, args.asset_id, args.recipient, args.fee
            );
            return Ok(());
        }

        println!("Checking note status...");
        precheck_nullifiers_with_binding(&store_arc, &client, &recipients, args.fee, &binding)
            .await?;

        println!("Building stablecoin issuance proof...");
        let built = build_transaction_with_binding(&store_arc, &recipients, args.fee, binding)?;

        let derived = store_arc
            .derived_keys()?
            .ok_or(WalletError::InvalidState("missing derived keys"))?;
        let signing_seed = derived.spend.to_bytes();

        store_arc.mark_notes_pending(&built.spent_note_indexes, true)?;

        let outgoing_disclosures = built.outgoing_disclosures.clone();
        println!("Submitting signed stablecoin issuance...");
        let result = client
            .submit_shielded_transfer_signed(&built.bundle, &signing_seed)
            .await;
        let mint_metadata = vec![TransferRecipient {
            address: args.recipient.clone(),
            value: args.amount,
            asset_id: args.asset_id,
            memo: args.memo.clone(),
        }];

        match result {
            Ok(tx_hash) => {
                let genesis_hash = match store_arc.genesis_hash()? {
                    Some(hash) => hash,
                    None => {
                        let metadata = client.get_chain_metadata().await?;
                        store_arc.set_genesis_hash(metadata.genesis_hash)?;
                        metadata.genesis_hash
                    }
                };
                store_arc.record_outgoing_disclosures(
                    tx_hash,
                    genesis_hash,
                    outgoing_disclosures,
                )?;
                store_arc.record_pending_submission(
                    tx_hash,
                    built.nullifiers.clone(),
                    built.spent_note_indexes.clone(),
                    mint_metadata,
                    args.fee,
                )?;
                println!("✓ Mint submitted successfully!");
                println!("  TX Hash: 0x{}", hex::encode(tx_hash.as_bytes()));
                Ok(())
            }
            Err(e) => {
                if is_ambiguous_submission_error(&e) {
                    let provisional_tx_id = provisional_pending_tx_id(&built.bundle);
                    store_arc.record_provisional_pending_submission(
                        provisional_tx_id,
                        built.nullifiers.clone(),
                        built.spent_note_indexes.clone(),
                        mint_metadata,
                        args.fee,
                    )?;
                    return Err(anyhow!(
                        "Mint submission status unknown (timeout/transport). Notes remain pending to prevent double-spend; run node-sync to reconcile. Original error: {}",
                        e
                    ));
                }
                store_arc.mark_notes_pending(&built.spent_note_indexes, false)?;
                Err(anyhow!("Mint submission failed: {}", e))
            }
        }
    })
}

fn cmd_stablecoin_burn(args: StablecoinBurnArgs) -> Result<()> {
    let passphrase = get_passphrase("Enter wallet passphrase: ")?;
    let store = WalletStore::open(&args.store, &passphrase)?;
    if store.mode()? == WalletMode::WatchOnly {
        anyhow::bail!("watch-only wallets cannot burn");
    }
    if args.amount == 0 {
        anyhow::bail!("amount must be greater than zero");
    }
    if args.asset_id == transaction_circuit::constants::NATIVE_ASSET_ID {
        anyhow::bail!("stablecoin asset id cannot be native");
    }

    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to create tokio runtime")?;

    runtime.block_on(async {
        println!("Connecting to {}...", args.ws_url);
        let client = Arc::new(
            NodeRpcClient::connect(&args.ws_url)
                .await
                .map_err(|e| anyhow!("Failed to connect: {}", e))?,
        );

        let store_arc = Arc::new(store);
        let engine = AsyncWalletSyncEngine::new(client.clone(), store_arc.clone());
        println!("Syncing wallet...");
        engine
            .sync_once()
            .await
            .map_err(|e| anyhow!("Sync failed: {}", e))?;

        let issuance_delta = args.amount as i128;
        let binding = client
            .stablecoin_policy_binding(args.asset_id, issuance_delta)
            .await?;

        if args.dry_run {
            println!("\n=== DRY RUN ===");
            println!(
                "Would burn {} units of asset {} (fee {}).",
                args.amount, args.asset_id, args.fee
            );
            return Ok(());
        }

        println!("Building stablecoin burn proof...");
        let built = build_stablecoin_burn(&store_arc, args.asset_id, args.fee, binding)?;

        let derived = store_arc
            .derived_keys()?
            .ok_or(WalletError::InvalidState("missing derived keys"))?;
        let signing_seed = derived.spend.to_bytes();

        store_arc.mark_notes_pending(&built.spent_note_indexes, true)?;
        let outgoing_disclosures = built.outgoing_disclosures.clone();
        println!("Submitting signed stablecoin burn...");
        let result = client
            .submit_shielded_transfer_signed(&built.bundle, &signing_seed)
            .await;

        match result {
            Ok(tx_hash) => {
                let genesis_hash = match store_arc.genesis_hash()? {
                    Some(hash) => hash,
                    None => {
                        let metadata = client.get_chain_metadata().await?;
                        store_arc.set_genesis_hash(metadata.genesis_hash)?;
                        metadata.genesis_hash
                    }
                };
                store_arc.record_outgoing_disclosures(
                    tx_hash,
                    genesis_hash,
                    outgoing_disclosures,
                )?;
                store_arc.record_pending_submission(
                    tx_hash,
                    built.nullifiers.clone(),
                    built.spent_note_indexes.clone(),
                    Vec::new(),
                    args.fee,
                )?;
                println!("✓ Burn submitted successfully!");
                println!("  TX Hash: 0x{}", hex::encode(tx_hash.as_bytes()));
                Ok(())
            }
            Err(e) => {
                if is_ambiguous_submission_error(&e) {
                    let provisional_tx_id = provisional_pending_tx_id(&built.bundle);
                    store_arc.record_provisional_pending_submission(
                        provisional_tx_id,
                        built.nullifiers.clone(),
                        built.spent_note_indexes.clone(),
                        Vec::new(),
                        args.fee,
                    )?;
                    return Err(anyhow!(
                        "Burn submission status unknown (timeout/transport). Notes remain pending to prevent double-spend; run node-sync to reconcile. Original error: {}",
                        e
                    ));
                }
                store_arc.mark_notes_pending(&built.spent_note_indexes, false)?;
                Err(anyhow!("Burn submission failed: {}", e))
            }
        }
    })
}

fn parse_root(hex_str: &str) -> Result<RootSecret> {
    let bytes = hex::decode(hex_str.trim())?;
    if bytes.len() != 32 {
        anyhow::bail!("root secret must be 32 bytes");
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(RootSecret::from_bytes(arr))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let data = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(serde_json::from_slice(&data)?)
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let data = serde_json::to_vec_pretty(value)?;
    write_private_file(path, &data).with_context(|| format!("failed to write {}", path.display()))
}

fn map_wallet<T>(value: std::result::Result<T, wallet::WalletError>) -> Result<T> {
    value.map_err(|err| anyhow!(err.to_string()))
}

fn sync_summary(outcome: &wallet::SyncOutcome) -> String {
    format!(
        "Native sync this pass: {} blocks, {} detached, {} commitments, {} ciphertexts, {} notes recovered, {} spent\nLegacy synced: {} commitments, {} ciphertexts, {} notes, {} spent",
        outcome.poseidon2_v8_blocks, outcome.poseidon2_v8_detached_blocks,
        outcome.poseidon2_v8_commitments, outcome.poseidon2_v8_ciphertexts,
        outcome.poseidon2_v8_recovered, outcome.poseidon2_v8_spent,
        outcome.commitments, outcome.ciphertexts, outcome.recovered, outcome.spent
    )
}

fn print_sync_outcome(outcome: &wallet::SyncOutcome) {
    println!("{}", sync_summary(outcome));
}

pub(crate) fn randomize_recipient_specs(
    specs: &[RecipientSpec],
    randomize: bool,
) -> Vec<RecipientSpec> {
    let mut randomized = specs.to_vec();
    if !randomize || randomized.len() <= 1 || !has_distinct_specs(specs) {
        return randomized;
    }
    let mut rng = StdRng::from_entropy();
    while randomized == specs {
        randomized.shuffle(&mut rng);
    }
    randomized
}

fn has_distinct_specs(specs: &[RecipientSpec]) -> bool {
    specs.windows(2).any(|window| window[0] != window[1])
}

struct TxCraftParams<'a> {
    root_hex: &'a str,
    inputs_path: &'a Path,
    recipients_path: &'a Path,
    witness_out: &'a Path,
    ciphertext_out: &'a Path,
    merkle_root: &'a str,
    fee: u64,
    rng_seed: Option<u64>,
}

#[derive(Serialize)]
struct WalletExport {
    root_secret: String,
    incoming_viewing_key: IncomingViewingKey,
    outgoing_viewing_key: OutgoingViewingKey,
    addresses: Vec<AddressExport>,
}

impl WalletExport {
    fn from_keys(root: &RootSecret, keys: &DerivedKeys, count: u32) -> Result<Self> {
        let root_hex = hex::encode(root.to_bytes());
        let ivk = IncomingViewingKey::from_keys(keys);
        let ovk = OutgoingViewingKey::from_keys(keys);
        let mut addresses = Vec::new();
        for index in 0..count {
            let shield = map_wallet(keys.poseidon2_v8_address(index))?.shielded_address();
            let encoded = map_wallet(shield.encode())?;
            addresses.push(AddressExport {
                index,
                address: encoded,
            });
        }
        Ok(Self {
            root_secret: root_hex,
            incoming_viewing_key: ivk,
            outgoing_viewing_key: ovk,
            addresses,
        })
    }
}

#[derive(Serialize)]
struct AddressExport {
    index: u32,
    address: String,
}

#[derive(Serialize)]
struct NoteSummary {
    index: u64,
    asset_id: u64,
    value: u64,
    diversifier_index: u32,
}

#[derive(Serialize)]
struct BalanceReport {
    totals: BTreeMap<u64, u64>,
    recovered: Vec<NoteSummary>,
}

#[cfg(test)]
mod wallet_display_tests {
    use super::*;
    use wallet::store::BalanceAmount;

    #[test]
    fn recovered_payment_is_available_separate_from_other_categories() {
        let balance = PrivateSpendBalance {
            synced_height: 1491,
            ordinary_available: BalanceAmount {
                atoms: 219_940_000,
                notes: 1,
            },
            ordinary_reserved: BalanceAmount { atoms: 1, notes: 1 },
            immature_coinbase: BalanceAmount {
                atoms: 400_000_000,
                notes: 1,
            },
            htlc: BalanceAmount {
                atoms: 10,
                notes: 1,
            },
            policy: BalanceAmount { atoms: 5, notes: 1 },
            ..Default::default()
        };
        let output = native_balance_summary(&balance);
        assert!(output.contains("synced block #1491"));
        assert!(output.contains("Ordinary available: 2.19940000 HGN (atoms=219940000, notes=1)"));
        assert!(output.contains("Ordinary reserved: 0.00000001 HGN"));
        assert!(output.contains("Immature rewards: 4.00000000 HGN"));
        assert!(output.contains("HTLC (conditional): 0.00000010 HGN"));
        assert!(output.contains("Policy (conditional): 0.00000005 HGN"));
    }

    #[test]
    fn unsynced_historical_and_watch_only_snapshots_do_not_claim_zero() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.wallet");
        let store = WalletStore::create_full(&path, "test").unwrap();
        let snapshot = WalletStore::open_read_only(&path, "test").unwrap();
        let watch = WalletStore::import_viewing_key(
            dir.path().join("view.wallet"),
            "test",
            store.incoming_key().unwrap(),
        )
        .unwrap();
        store.ensure_poseidon2_v8_genesis([1; 32]).unwrap();
        for wallet in [&snapshot, &store, &watch] {
            let output = native_balance_status(wallet).unwrap();
            assert!(output.contains("unavailable"));
            assert!(!output.contains(" HGN"));
        }
    }

    #[test]
    fn sync_summary_keeps_native_and_legacy_deltas_separate() {
        let summary = sync_summary(&wallet::SyncOutcome {
            poseidon2_v8_blocks: 5,
            poseidon2_v8_detached_blocks: 1,
            poseidon2_v8_commitments: 8,
            poseidon2_v8_ciphertexts: 6,
            poseidon2_v8_recovered: 2,
            poseidon2_v8_spent: 1,
            commitments: 3,
            ..Default::default()
        });
        assert!(summary.contains(
            "5 blocks, 1 detached, 8 commitments, 6 ciphertexts, 2 notes recovered, 1 spent"
        ));
        assert!(summary.contains("Legacy synced: 3 commitments, 0 ciphertexts, 0 notes, 0 spent"));
        assert!(!summary.contains("HGN"));
    }
}

#[cfg(test)]
mod rpc_argument_tests {
    use super::*;

    #[test]
    fn one_shot_rpc_defaults_are_http_and_ws_url_remains_compatible() {
        let sync = NodeSyncArgs::try_parse_from(["node-sync", "--store", "unused.wallet"]).unwrap();
        assert_eq!(sync.ws_url, "http://127.0.0.1:9944");
        let burn = StablecoinBurnArgs::try_parse_from([
            "stablecoin-burn",
            "--store",
            "unused.wallet",
            "--amount",
            "1",
            "--asset-id",
            "1",
        ])
        .unwrap();
        assert_eq!(burn.ws_url, "http://127.0.0.1:9944");
        let explicit_ws = NodeSyncArgs::try_parse_from([
            "node-sync",
            "--store",
            "unused.wallet",
            "--ws-url",
            "ws://localhost:9955",
        ])
        .unwrap();
        assert_eq!(explicit_ws.ws_url, "ws://localhost:9955");
    }
}
