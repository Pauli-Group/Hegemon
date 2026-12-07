//! Offline verification and bounded RPC and peer retrieval of FlyClient membership proofs.
use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use consensus_light_client::{
    flyclient::{
        history::Network,
        proof::{Membership, Request, MAX_PROOF_BYTES, PEER_PROTOCOL, UNAVAILABLE},
    },
    Hash32,
};
use jsonrpsee_core::{client::ClientT, rpc_params};
use jsonrpsee_http_client::HttpClientBuilder;
use network::{
    p2p::{Connection, WireMessage},
    PeerIdentity, ProtocolMessage,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    fs::File,
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(about = "Fetch and verify FlyClient membership on the ASERT Development rehearsal")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Fetch an opening under one retained tip. The response identifies its source's candidate.
    Fetch {
        #[arg(long, conflicts_with = "peer")]
        rpc: Option<String>,
        /// Use the native encrypted transport to a peer serving the given tip.
        #[arg(long, requires = "tip")]
        peer: Option<SocketAddr>,
        #[arg(long)]
        subject_height: u64,
        #[arg(long,value_parser=parse_hash)]
        tip: Option<Hash32>,
        output: PathBuf,
    },
    /// Verify membership offline against a tip obtained independently.
    Verify {
        #[arg(long,value_parser=parse_hash)]
        trusted_tip: Hash32,
        #[arg(long)]
        subject_height: u64,
        #[arg(long,value_parser=parse_hash)]
        subject: Hash32,
        #[arg(long, default_value_t = 1)]
        depth: u64,
        proof: PathBuf,
    },
}
fn parse_hash(raw: &str) -> Result<Hash32, String> {
    let mut out = [0; 32];
    hex::decode_to_slice(raw.strip_prefix("0x").unwrap_or(raw), &mut out)
        .map_err(|_| "expected a 32-byte hexadecimal hash".to_owned())?;
    Ok(out)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Exported {
    proof: String,
    tip_hash: String,
    subject_hash: String,
}

fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

async fn peer_fetch(peer: SocketAddr, request: Request) -> Result<Vec<u8>> {
    let mut conn = Connection::new(tokio::net::TcpStream::connect(peer).await?);
    let identity = PeerIdentity::generate_for_network(
        &rand::random::<[u8; 32]>(),
        Network::DEVELOPMENT.chain_id,
    );
    conn.handshake_initiator(&identity).await?;
    conn.send(WireMessage::Proto(ProtocolMessage {
        protocol: PEER_PROTOCOL,
        payload: request.encode().to_vec(),
    }))
    .await?;
    while let Some(message) = conn.recv().await? {
        match message {
            WireMessage::Ping => conn.send(WireMessage::Pong).await?,
            WireMessage::Proto(msg) if msg.protocol == PEER_PROTOCOL => {
                anyhow::ensure!(
                    msg.payload != UNAVAILABLE,
                    "peer cannot serve this height and tip"
                );
                anyhow::ensure!(
                    msg.payload.len() <= MAX_PROOF_BYTES,
                    "oversized FlyClient proof"
                );
                return Ok(msg.payload);
            }
            _ => {}
        }
    }
    Err(anyhow!("peer closed before returning a proof"))
}

async fn rpc_fetch(
    rpc: &str,
    height: u64,
    tip: Option<Hash32>,
) -> Result<(Vec<u8>, Hash32, Hash32)> {
    let http = HttpClientBuilder::default()
        .max_response_size((2 * MAX_PROOF_BYTES + 4096) as u32)
        .build(rpc)?;
    let result: Exported = http
        .request(
            "hegemon_exportNiPoPoW",
            rpc_params![json!({"subjectHeight":height,"tipHash":tip.map(hex::encode)})],
        )
        .await?;
    let bytes = hex::decode(
        result
            .proof
            .strip_prefix("0x")
            .context("expected hexadecimal proof")?,
    )?;
    let peer_tip = parse_hash(&result.tip_hash).map_err(anyhow::Error::msg)?;
    if tip.is_some_and(|t| t != peer_tip) {
        return Err(anyhow!("RPC served a different tip"));
    }
    let subject = parse_hash(&result.subject_hash).map_err(anyhow::Error::msg)?;
    Ok((bytes, peer_tip, subject))
}

#[tokio::main]
async fn main() -> Result<()> {
    let network = Network::DEVELOPMENT;
    match Cli::parse().command {
        Command::Fetch {
            rpc,
            peer,
            subject_height,
            tip,
            output,
        } => {
            let (bytes, expected_tip, subject) = if let Some(peer) = peer {
                let tip = tip.context("peer requests need a tip hash")?;
                let bytes = tokio::time::timeout(
                    Duration::from_secs(15),
                    peer_fetch(
                        peer,
                        Request {
                            tip,
                            height: subject_height,
                        },
                    ),
                )
                .await
                .context("FlyClient peer request timed out")??;
                let proof = Membership::decode(&network, &bytes)
                    .map_err(|e| anyhow!("decode peer proof: {e:?}"))?;
                (bytes, tip, proof.subject.pow_hash())
            } else {
                rpc_fetch(
                    rpc.as_deref().unwrap_or("http://127.0.0.1:9944"),
                    subject_height,
                    tip,
                )
                .await?
            };
            let proof = Membership::decode(&network, &bytes)
                .map_err(|e| anyhow!("decode exported opening: {e:?}"))?;
            proof
                .verify(
                    &network,
                    expected_tip,
                    subject_height,
                    subject,
                    1,
                    now_ms()?,
                )
                .map_err(|e| anyhow!("invalid exported opening: {e:?}"))?;
            let directory = output
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut file = tempfile::NamedTempFile::new_in(directory)?;
            file.write_all(&bytes)?;
            file.as_file().sync_all()?;
            file.persist_noclobber(output)?;
            println!(
                "Fetched {} bytes. Peer reports tip {} and subject {}.",
                bytes.len(),
                hex::encode(expected_tip),
                hex::encode(subject)
            );
        }
        Command::Verify {
            trusted_tip,
            subject_height,
            subject,
            depth,
            proof,
        } => {
            let mut bytes = Vec::new();
            File::open(proof)?
                .take(MAX_PROOF_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            let proof =
                Membership::decode(&network, &bytes).map_err(|e| anyhow!("decode proof: {e:?}"))?;
            let now = now_ms()?;
            proof
                .verify(&network, trusted_tip, subject_height, subject, depth, now)
                .map_err(|e| anyhow!("verify membership: {e:?}"))?;
            println!(
                "Verified block {} at height {} under tip {}.",
                hex::encode(subject),
                subject_height,
                hex::encode(trusted_tip)
            );
        }
    }
    Ok(())
}
