# Follow Hegemon ASERT forks on local Ethereum

Two Hegemon nodes mine competing forks. An Ethereum contract verifies a non-interactive proof of proof of work (NiPoPoW) for each tip and publishes the winner through `best()`. After Ethereum accepts both proofs, the losing Hegemon miner extends its fork. A relayer submits the new proof to the same contract, which updates its winning tip. [Solidity follower](contracts/AsertFollower.sol) · [Recorded run](evidence/summary.json)

## Run the two networks

From the repository root, use the pinned Rust toolchain and Node.js 20.19 or newer. The repository's first-run setup is `make setup`. For an already provisioned checkout, run the following commands.

```sh
make node
cd prototypes/asert-nipopow
npm ci
npm test
npm run demo -- --keep-running
```

The lockfile includes solc 0.8.30 and Anvil 1.7.1. The driver locates the release node in `target/release` or `CARGO_TARGET_DIR`. Set `HEGEMON_NODE_BIN` or `ANVIL_BIN` to use a specific executable. The command prints the run directory, then the two Hegemon RPC endpoints, Ethereum RPC endpoint and follower address. Each process binds to loopback. The default run stops all three nodes after writing the evidence. Pass `--out NEW_DIRECTORY` to select a fresh output directory.

Each Hegemon node uses its own block database and an empty `HEGEMON_SEEDS` list to produce the deliberate partition. Mining uses the native template builder, SHA256d nonce search, block import and persistence. The local miner clock advances historical timestamps at a 60-second target spacing. One miner initially advances by 30 seconds, so ASERT raises its difficulty. Operators keep NTP or chrony enabled for the native future-skew check. On the shared public testnet, all miners use the same approved `HEGEMON_SEEDS="hegemon.pauli.group:30333,devnet.hegemonprotocol.com:30333"` list to stay connected.

## Read the winner or submit another tip

A live run writes `endpoints.json` in its run directory. From the prototype directory, these commands read the contract's current winner and submit another proof from the nominal Hegemon node. Set `RUN` to the directory the driver printed.

```sh
ETHEREUM_RPC=$(jq -r .ethereum "$RUN/endpoints.json")
FOLLOWER=$(jq -r .follower "$RUN/endpoints.json")
HEGEMON_RPC=$(jq -r .nominal "$RUN/endpoints.json")

node --input-type=module -e '
  import {Contract, JsonRpcProvider} from "ethers";
  const [url,address]=process.argv.slice(1);
  const c=new Contract(address,["function best() view returns (bytes32,uint64,uint64)"],new JsonRpcProvider(url));
  const [tip,height,work]=await c.best();
  console.log({tip,height:String(height),work:String(work)});
' "$ETHEREUM_RPC" "$FOLLOWER"

npm run submit -- "$HEGEMON_RPC" "$ETHEREUM_RPC" "$FOLLOWER" 1750
```

Omit the height to submit the node's current tip. `hegemon_startMining` with parameters `{"threads":1}` and `hegemon_stopMining` control further local mining. The relayer reads the epoch from the deployed contract, obtains the candidate ID independently through `chain_getBlockHash`, then requests `hegemon_nipopowProof [tip_id, epoch_ms]`. The contract stores one partial verification per submitting address. `finish()` emits `VerifiedTip` and changes `best()` only after all required evidence passes. Ctrl-C in the demo terminal stops the local processes. [Relayer](relay.mjs)

## What Solidity verifies

The contract pins the Development genesis, chain ID and rules hash. The local manifest activates ASERT at height two. Block one has fixed bits `0x203fffff` and the anchor's parent time is the genesis timestamp. The integer ASERT arithmetic comes from Hegemon v0.11.6, with a one-hour half-life. The local network identity commits these choices. [Native profile and proof builder](../../node/src/native/nipopow.rs) · [Release arithmetic](https://github.com/Pauli-Group/Hegemon/blob/v0.11.6/consensus-light-client/src/asert.rs)

For short histories Solidity replays from genesis. For sparse proofs it authenticates the origin in the tip's Merkle mountain range (MMR), restores the boundary peaks and replays every transition in the exact work suffix. It independently derives the paper's SHA-256 work coordinates. Each historical opening must bind the mined header to the terminal MMR and reconstruct that header's own prefix commitment. Solidity checks the native BLAKE3 header prehash, Bitcoin80 PoW envelope, timestamp cutoff, compact target and work credit. The suffix also checks each expected ASERT target, parent, history commitment and cumulative-work increment. Ethereum receives 724-byte native header projections. All verification runs in ordinary EVM bytecode using the standard SHA-256 precompile. [Header verification](contracts/NativeHeader.sol) · [MMR verification](contracts/History.sol) · [Paper and sampler](https://github.com/willpiam/ASERT-NiPoPoWs/tree/6b5c8b33dd4427e2567df073cd52c848b0513390)

The local policy uses the paper's three-quarters relative windows, a per-block credit cap of 6, security parameter 8 and a 16-bit grinding allowance. Those settings require 275 draws per window. Exact suffixes cover many of the draws, and several coordinates can fall within one mined header. The contract bounds header heights to 4,095 and cumulative work to 64 bits. The evaluation epoch is fixed across candidates. The paper's security argument assumes an available honest body-validating reference, a bounded delivery delay and bounded relative mining competition. This experiment measures header verification and fork choice at demonstration parameters.

## Recorded comparison

The two nodes share block one and diverge at block two. Full native header replay checks every transition from genesis at the same epoch. Hegemon's existing fork-choice function compares the replayed results. Both Ethereum submission orders must yield the same winning ID, height and work.

| Candidate | Height | Cumulative work | Consecutive suffix headers | Historical headers opened |
| --- | ---: | ---: | ---: | ---: |
| Faster initial mining | 1,400 | 6,960 | 951 | 71 |
| Nominal mining | 1,500 | 6,000 | 1,188 | 52 |
| Nominal fork extended live | 1,750 | 7,000 | 1,188 | 77 |

The 1,400-block fork wins the first comparison. The previously losing fork takes the lead at height 1,750. At equal work 180, the height-45 candidate beats the height-44 candidate. At height two and work eight, the smaller displayed ID wins. Both tie-breaks are exercised in both orders. A corrupted MMR sibling produced a mined Ethereum receipt with status zero. An incomplete suffix or a missing historical sample also failed to finalize.

The initial sparse proofs cost about **636 million and 748 million gas** in total, spread over 133 and 129 successful transactions respectively. The driver sends up to 16 consecutive headers per transaction. The raw packet encoding, calldata and BLAKE3 verification costs matter when comparing these numbers to the paper's compact off-chain transports. [Decisions and gas measurements](evidence/summary.json)

The run writes proof packets, a transaction ledger, the original Ethereum JSON-RPC receipts, and their SHA-256 digests. The compressed artifacts below contain the exact files hashed in the summary. `gzip -dc` reproduces those bytes. [Proof packets](evidence/proofs.json.gz) · [Transaction ledger](evidence/transactions.json.gz) · [Ethereum receipts](evidence/receipts.json.gz)

## Verification commands

```sh
cargo test --locked --release -p consensus-light-client
cargo test --locked --release -p hegemon-node --lib nipopow
cargo test --locked --release -p hegemon-node --lib network_profile_
cd prototypes/asert-nipopow
npm ci
npm test
npm run demo
```

The native sampler has a transcript vector from the published Python reference. The consensus suite exercises all 14,000 upstream ASERT vectors. The Solidity primitive tests compare BLAKE3 against an independent library across single-chunk boundaries and check ASERT and compact-target edge cases.
