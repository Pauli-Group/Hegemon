//! Fetch native proofs and verify them without opening a wallet or using a viewing key.
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use consensus_light_client::{
    nipopow::{self, Candidate, Genesis, Parameters, Proof, MAX_PROOF_BYTES},
    Hash32, NIPOPOW_ASERT_CHAIN_ID, NIPOPOW_FIXED_CHAIN_ID,
};
use jsonrpsee_core::{client::ClientT, rpc_params};
use jsonrpsee_http_client::HttpClientBuilder;
use serde::Deserialize;
use serde_json::json;
use std::{
    cmp::Ordering,
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, ValueEnum)]
enum Network {
    Fixed,
    Asert,
}
#[derive(Parser)]
#[command(about = "Fetch and verify Hegemon development-network NiPoPoWs")]
struct Cli {
    /// Security parameter for the superblock argument.
    #[arg(long, default_value_t = 24, global = true)]
    m: u16,
    /// Number of consecutive headers after the stable prefix.
    #[arg(long, default_value_t = 12, global = true)]
    k: u16,
    #[command(subcommand)]
    command: Command,
}
#[derive(clap::Args)]
struct Trust {
    #[arg(long, value_enum)]
    network: Network,
    /// Synthetic genesis block hash obtained independently from your chain spec or node.
    #[arg(long,value_parser=parse_hash)]
    genesis: Hash32,
}
#[derive(Subcommand)]
enum Command {
    /// Request a proof for a buried block and save it in binary format.
    Fetch {
        #[arg(long, default_value = "http://127.0.0.1:9944")]
        rpc: String,
        #[arg(long)]
        subject_height: u64,
        #[arg(long,value_parser=parse_hash)]
        tip: Option<Hash32>,
        /// Include every intervening header for exact fork comparison.
        #[arg(long)]
        exact: bool,
        output: PathBuf,
    },
    /// Prove the specified block belongs to an independently authenticated tip.
    Verify {
        #[command(flatten)]
        trust: Trust,
        #[arg(long,value_parser=parse_hash)]
        trusted_tip: Hash32,
        #[arg(long)]
        subject_height: u64,
        #[arg(long,value_parser=parse_hash)]
        subject: Hash32,
        proof: PathBuf,
    },
    /// Compare two independent proofs under one local genesis and m/k policy.
    Compare {
        #[command(flatten)]
        trust: Trust,
        left: PathBuf,
        right: PathBuf,
    },
}
fn parse_hash(raw: &str) -> Result<Hash32, String> {
    let mut out = [0; 32];
    hex::decode_to_slice(raw.strip_prefix("0x").unwrap_or(raw), &mut out)
        .map_err(|_| "expected a 32-byte hexadecimal hash".to_owned())?;
    Ok(out)
}
fn verified(path: &Path, trust: &Trust, params: Parameters) -> Result<Candidate> {
    let chain = match trust.network {
        Network::Fixed => NIPOPOW_FIXED_CHAIN_ID,
        Network::Asert => NIPOPOW_ASERT_CHAIN_ID,
    };
    let genesis = Genesis::new(chain, trust.genesis)?;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_PROOF_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    let proof = Proof::from_bytes(&bytes).context("decode proof file")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?;
    nipopow::verify(&genesis, params, now, &proof).context("verify proof")
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Exported {
    proof: String,
    tip_hash: String,
    subject_hash: String,
}
#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let params = Parameters { m: cli.m, k: cli.k };
    match cli.command {
        Command::Fetch {
            rpc,
            subject_height,
            tip,
            exact,
            output,
        } => {
            let http = HttpClientBuilder::default()
                .max_response_size((2 * MAX_PROOF_BYTES + 4096) as u32)
                .build(rpc)?;
            let request = json!({
                "subjectHeight": subject_height,
                "tipHash": tip.map(hex::encode),
                "exact": exact,
                "m": params.m,
                "k": params.k,
            });
            let result: Exported = http
                .request("hegemon_exportNiPoPoW", rpc_params![request])
                .await?;
            let bytes = hex::decode(
                result
                    .proof
                    .strip_prefix("0x")
                    .context("expected hexadecimal proof")?,
            )?;
            Proof::from_bytes(&bytes).context("decode exported proof")?;
            let directory = output
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut file = tempfile::NamedTempFile::new_in(directory)?;
            file.write_all(&bytes)?;
            file.as_file().sync_all()?;
            file.persist_noclobber(output)?;
            println!(
                "Fetched {} bytes. Peer reports tip {} and subject {}.",
                bytes.len(),
                result.tip_hash,
                result.subject_hash
            );
        }
        Command::Verify {
            trust,
            trusted_tip,
            subject_height,
            subject,
            proof,
        } => {
            let candidate = verified(&proof, &trust, params)?;
            candidate.verify_membership(trusted_tip, (subject_height, subject))?;
            println!(
                "Verified block {} at height {} under tip {}.",
                hex::encode(subject),
                subject_height,
                hex::encode(trusted_tip)
            );
        }
        Command::Compare { trust, left, right } => {
            let a = verified(&left, &trust, params)?;
            let b = verified(&right, &trust, params)?;
            match nipopow::compare(&a, &b).context("compare forks")? {
                Ordering::Equal => println!("Tie"),
                order => {
                    let (file, c) = if order == Ordering::Greater {
                        (left, a)
                    } else {
                        (right, b)
                    };
                    println!(
                        "Preferred {} at height {} with tip {}.",
                        file.display(),
                        c.tip().0,
                        hex::encode(c.tip().1)
                    );
                }
            }
        }
    }
    Ok(())
}
