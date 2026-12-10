# Follow Hegemon ASERT forks on Ethereum

Two Hegemon nodes mine competing forks. An Ethereum contract verifies a non-interactive proof of proof of work (NiPoPoW) for each tip and publishes the winner through `best()`. After Ethereum accepts both proofs, the losing Hegemon miner extends its fork. A relayer submits the new proof to the same contract, which updates its winning tip. [Solidity follower](contracts/AsertFollower.sol) · [Recorded run](evidence/summary.json)

The same verifier runs on Ethereum Sepolia. A read-only companion can check any block ID in the accepted Hegemon history. The next companion interface also checks transaction IDs. [Public follower](#ethereum-sepolia) · [Random-block check](#check-a-hegemon-block-on-sepolia) · [Transaction membership](#verify-a-transaction)

## Run the two local networks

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

## Ethereum Sepolia

The public follower at `0xdf5843bf9CcDb9acC4a961b0A3e96D5AbCCA39B0` uses the same Solidity bytecode, Hegemon genesis and evaluation epoch as the local comparison. The sender submits the three recorded, locally mined proofs to one contract on Ethereum Sepolia (chain ID 11155111). Each completed proof emits a `VerifiedTip` event. [Sepolia contract](https://sepolia.etherscan.io/address/0xdf5843bf9CcDb9acC4a961b0A3e96D5AbCCA39B0) · [Deployment](https://sepolia.etherscan.io/tx/0xf6e0439c8a5812e13f9a0c7c65a0eeb7fb8e57465f662b4346a57952fd1137ba)

From this directory, read the live winner at the latest and finalized Ethereum blocks. The command checks the deployed runtime against the compiler output and prints the Hegemon ID, height and cumulative work.

```sh
npm ci
npm run sepolia -- status
```

Deployment and status use PublicNode by default. The audit reads historical contract state through Tenderly's public Sepolia gateway. Set `SEPOLIA_RPC_URL` to choose another endpoint with the RPC methods and history needed for the command. A host that requires an HTTP proxy can use Node.js 24 with `NODE_USE_ENV_PROXY=1`.

### Measured public fork choice

| Hegemon height | Cumulative work | Sepolia block | Gas used by proof | Final transaction |
| ---: | ---: | ---: | ---: | --- |
| 1,500 | 6,000 | 12,306,033 | 756,078,149 | [Receipt](https://sepolia.etherscan.io/tx/0xf6a90e43f786ea180d8c328cde20ffd7da4e604a74f4cb5d4f732a9ae4fe1c62) |
| 1,400 | 6,960 | 12,306,056 | 644,225,015 | [Receipt](https://sepolia.etherscan.io/tx/0x8c3aa33bb7c4cdf393ddf3ab91b551c8a0aebb1e2f02fc19389264734350ed5e) |
| 1,750 | 7,000 | 12,306,082 | 792,820,690 | [Receipt](https://sepolia.etherscan.io/tx/0x484eeb00175e91f6fdf54dbc0e30753335e57ff2e09d0f71aaf770901eba0a36) |

The shorter fork took the lead at 6,960 work. The original fork regained it at 7,000. Deployment and the three proofs used **2,212,874,735 gas** across 417 successful transactions and cost **0.002617771893115835 Sepolia ETH**. The audit checked every transaction's calldata and fee across 72 canonical Ethereum blocks. Historical calls at block 12,306,012 rejected a corrupted MMR sibling and a premature `finish()`. [Public receipts](evidence/sepolia.json) · [Finalized audit](evidence/sepolia-audit.json)

To independently verify the published ledger, run the following command from this directory.

```sh
npm run sepolia -- audit
```

### Check a Hegemon block on Sepolia

The membership contract at `0xE0861DfC974BD994332f3739ddD8AD7e39B62b8C` reads `best()` on the original follower at `0xdf5843bf9CcDb9acC4a961b0A3e96D5AbCCA39B0` on every call. The follower originally exposed historical openings only during fork-choice proof submissions. Its winning header ID also authenticates the root over its predecessors, so the companion can serve independent membership queries after those sessions finish. [Membership contract](https://sepolia.etherscan.io/address/0xE0861DfC974BD994332f3739ddD8AD7e39B62b8C) · [Solidity source](contracts/AsertBlockMembership.sol)

From `prototypes/asert-nipopow`, run the following commands to check a uniformly random Hegemon height from genesis through the accepted tip, inclusive. The script prints the Hegemon height and ID, accepted tip, Sepolia block and Boolean result. Each query uses `eth_call` and works without a wallet.

```sh
npm ci --omit=dev
npm run membership
```

By default the script builds its witness from the original miner's recorded 1,751 block IDs and tip header. Set `HEGEMON_RPC` to read the history directly from an ASERT Development node holding the accepted tip. The script walks native proof packets backwards by immutable tip ID. When the public winner changes, live mode can build openings for the new history. All Ethereum reads use one canonical Sepolia block hash. The default is the latest finalized block. `SEPOLIA_RPC_URL` selects another archive-capable endpoint. [Script](membership.mjs) · [Recorded native history](evidence/membership-history.json.gz)

The Solidity function is `verifyBlock(uint64 height, bytes32 blockId, (bytes tipHeader, bytes32[] peaks, bytes32[] siblings) proof) → bool`. For an ancestor, supply the winning native tip header, MMR peaks from largest tree to smallest, and sibling hashes from leaf to peak. The contract recomputes the tip's ID, matches the root to the supplied peaks, and opens the claimed ID at the claimed height. For the tip itself, supply the empty proof `("0x", [], [])`. A wrong ID, stale tip witness or malformed proof returns `false`. The companion also exposes `requireBlock` with the same arguments for callers who want a revert reason.

The live-node random draw selected Hegemon height 899. Its proof returned `true` at Sepolia block 12,306,348. An additional query succeeded for height 37, below the winning proof's exact suffix and outside its sampled headers. The competing fork's ID at height 1,400 and an altered sibling for block 899 both returned `false`. Replay the random draw with the following command. The `--proof` option prints the witness and complete Ethereum calldata. [Deployment, proof and checks](evidence/sepolia-membership.json)

```sh
npm run membership -- --height 899 --at 12306348 --proof
```

Sepolia finalized the deployment and this query by block 12,306,365. At that checkpoint the default command drew Hegemon height 1,275 and returned `true` from a clean installation.

To check an ID of your own, pass `--height` and `--block-id` together. For example, this real block was the losing fork's tip. The command prints `"verified": false` and exits with status 1.

```sh
npm run membership -- --height 1400 --block-id 0x21b78213d2c72cfe0c853795ef7df6ad6ff3f505fc0588be7273db27f881a785 --at 12306348
```

### Verify a transaction

`PremainnetChainMembership` exposes two Solidity views under the public pre-mainnet follower's current winner. `AsertChainMembership` exposes the same calls under the Development follower for local tests. [Pre-mainnet contract](contracts/PremainnetChainMembership.sol) · [Development contract](contracts/AsertChainMembership.sol)

| View | Proof |
| --- | --- |
| `verifyBlock(height, blockId, blockProof)` | Authenticate a block ID at the given height against the winning tip and its history MMR. |
| `verifyTransaction(transactionId, blockHeader, blockProof, actionProof)` | Recompute the enclosing block's ID from its 724-byte V2 header, verify its membership, and authenticate the 48-byte transaction ID at an index under that header's action commitment. |

Each returns a Boolean and works through `eth_call`. Supply the tip header, MMR peaks and leaf-to-peak siblings in `blockProof` for an ancestor. For a transaction in the tip itself, its exact `blockHeader` is still required and `blockProof` is empty.

The native V2 commitment hashes the domain `hegemon-native-extrinsics-v1`, the 32-bit little-endian action count and the ordered 48-byte IDs with BLAKE3. The helper `actionProof(actionIds, index)` builds the witness from those IDs in block order. It opens the chunk containing the ID and the following chunk if the ID crosses the boundary. Solidity derives the chunk positions, lengths and tree shape from the authenticated header and the supplied action index. Read each ID from the first 48 bytes of its SCALE action in `chain_getBlock` or use `chain_getBlockActionsChunk` to read a large block body. [Witness builder](action-proof.mjs) · [Action commitment verifier](contracts/ActionInclusion.sol)

Run the following command to exercise both views against public pre-mainnet block 1 in a read-only Sepolia simulation. The call uses the recorded block as the simulated follower's winner. At finalized Sepolia block 12,311,237, both views accepted the included data and the transaction view rejected a changed ID and an out-of-range index. [Public block and action](https://hegemonprotocol.com/testnet-api/v1/block/1) · [Recorded inputs](evidence/premainnet-membership-fixtures.json) · [Sepolia results](evidence/sepolia-transaction-membership.json)

```sh
npm run membership:simulate
```

### Use the combined Sepolia contract

`PremainnetChain` at `0x9a95e51b86D58ca621ac0f73780Bad4268E79A0B` accepts headers with `submit` and exposes `best()`, `verifyBlock`, and `verifyTransaction` at the same address. Both membership views read the winner returned by that contract's `best()`. The block and transaction proof formats match the original membership interface. Etherscan has verified the contract source and exposes all three views under **Read Contract**.

The constructor copied the verified height-4,737 winner and its difficulty state from the original Sepolia follower. Its `previousFollower()` getter identifies the migration source. The original address defines the trusted predecessor for this deployment, and the constructor checks its runtime code hash. The relayer stopped sending to the previous address and advanced the combined contract through height 4,801 in its first window. Two RPC providers verified a block and transaction under that winner. [Combined deployment](https://sepolia.etherscan.io/address/0x9a95e51b86D58ca621ac0f73780Bad4268E79A0B#readContract) · [Solidity source](contracts/PremainnetChain.sol) · [Handoff evidence](evidence/premainnet-combined-sepolia.json)

The status command accepts the combined address. A matching archive also lets the command query both membership views at the reported tip.

```sh
SEPOLIA_CHAIN_ADDRESS=0x9a95e51b86D58ca621ac0f73780Bad4268E79A0B \
  npm run premainnet:sepolia -- status latest
```

For another deployment using the existing follower run directory and signer, `preflight-chain ARCHIVE` simulates migration and an extension. With the previous watcher stopped, `deploy-chain ARCHIVE` settles any journaled window and verifies the migrated winner. Set `SEPOLIA_CHAIN_ADDRESS` to the recorded new address when starting `watch`.

### Follow public pre-mainnet on Sepolia

The pre-mainnet follower at `0x397B7463B9402c6d7755fFe5Bac1232A5f53C580` accepted the first 129 public Hegemon blocks at Sepolia block 12,311,469. The membership contract at `0x3e69Bc8CCeB7190A101A3F1dF5BA5B36FAD107Cc` verified block 73 and its allocated-reward transaction at that checkpoint on two independent RPC providers. A changed block ID and transaction ID returned `false`. The published 129-header archive reproduces the initial update. Etherscan verified the source for both contracts. Its follower page exposes `best()` under **Read Contract**. [Follower](https://sepolia.etherscan.io/address/0x397B7463B9402c6d7755fFe5Bac1232A5f53C580#readContract) · [Membership companion](https://sepolia.etherscan.io/address/0x3e69Bc8CCeB7190A101A3F1dF5BA5B36FAD107Cc#readContract) · [Receipts and view results](evidence/premainnet-live-sepolia.json)

Use an archive-capable Sepolia RPC to query the recorded checkpoint with the published headers. This query needs no signer or run directory.

```sh
SEPOLIA_RPC_URL=https://sepolia.gateway.tenderly.co npm run premainnet:sepolia -- status 0xbbdbad
```

`PremainnetFollower` bootstraps with the exact-header mode of the native construction. It accepts permissionless batches from the public genesis or from a batch endpoint it has already verified. The next batch provides that endpoint's header, its preceding history peaks and the consecutive new headers. The follower checks the work and difficulty of every new header across the legacy, ASERT and time-rolling rules. It ranks valid branches by cumulative work, height and the smaller displayed block ID. The membership companion reads that winner for both views. [Follower](contracts/PremainnetFollower.sol) · [Membership companion](contracts/PremainnetChainMembership.sol)

A header archive contains consecutive 724-byte SCALE `PowHeaderV2` rows starting at height 1. It may end at any synced height and may be gzip-compressed. The native export starts from a copy of the v0.11.6 node database. The standard header RPC omits the raw state root needed to identify a full header. [Proof script](premainnet-proof.mjs) · [Independent native verifier](https://github.com/willpiam/ASERT-NiPoPoWs/blob/master/native/readme.md)

Use the signer settings below and a separate `SEPOLIA_RUN_DIR` for this follower. Preflight statefully simulates both deployments and the first canonical update. Deploy writes the verified addresses and receipts to that run directory. Submit verifies the local archive framing and the accepted starting tip, then sends consecutive batches through the requested height. Status can use the archive to prove the block 1 transaction after the follower has advanced.

```sh
npm run premainnet:sepolia -- preflight
npm run premainnet:sepolia -- deploy
node premainnet-proof.mjs public-headers.scale.gz 1 33
npm run premainnet:sepolia -- submit public-headers.scale.gz 33
npm run premainnet:sepolia -- status finalized public-headers.scale.gz
```

Run a continuous relayer with the same Sepolia deployment run directory and testnet signer. Set `HEGEMON_RPC` to the pre-mainnet node's RPC if it differs from `http://127.0.0.1:9944`.

```sh
npm run premainnet:sepolia -- watch public-headers.scale.gz
```

The watcher starts submitting when the node is **more than 50 blocks ahead**. It verifies the archive endpoint against the node, simulates up to four consecutive batches per window, and resumes any journaled window after a restart. When it catches up, it checks again every 30 seconds. Add `--once` after the archive path to check once and submit at most one window.

The watcher budgets each window against the signer's current balance. It reduces the window and batch size as needed, down to one header per submission. If the signer cannot cover even that batch under the configured fee ceiling, the watcher keeps checking every 30 seconds and resumes when a batch fits.

Keep the archive current with the native exporter. If `HEGEMON_REFRESH_HEADERS` names an executable, the watcher calls it with the archive path when the current archive can no longer advance the follower. Use an atomic replacement for the archive. For a private node, `HEGEMON_STATUS_COMMAND` can supply the same data over its authorized connection. The executable prints a JSON object with `genesis`, `height`, and `tip`. When passed a height, it also returns the canonical block ID at that height as `ancestor`.

The exact bootstrap has verification work proportional to the additional headers. Activating sparse public-chain updates requires a policy for mining conditions and work limits. [Public bootstrap construction](https://github.com/willpiam/ASERT-NiPoPoWs/blob/master/paper/bootstrap.tex)

### Reproduce a public deployment

Set `SEPOLIA_ADDRESS` to a dedicated Sepolia signer you control. Use an Ethereum Web3 Secret Storage keystore and its password file for local signing. Choose a persistent directory for this run. The keystore, password, and run directory belong outside the checkout.

```sh
export SEPOLIA_ADDRESS=0xYourSepoliaSignerAddress
export SEPOLIA_KEYSTORE=/private/path/signer.keystore.json
export SEPOLIA_PASSWORD_FILE=/private/path/keystore.pass
export SEPOLIA_RUN_DIR=/private/path/asert-sepolia-run
npm run sepolia -- preflight
npm run sepolia -- run
```

Preflight reads the live balance and fees, checks Sepolia's genesis hash, and matches a contract creation simulation against the expected runtime. With sufficient test ETH it simulates each proof's beginning, first historical opening and first suffix batch using `eth_simulateV1`. The comparison uses 417 zero-value EIP-1559 transactions, including deployment. The configured fee ceiling is 2,000,000 wei per gas. The sum of all gas limits at that ceiling is **0.00763 Sepolia ETH**. Actual fees come from the mined receipts.

The public runner sends up to six consecutive nonces at once and checks each receipt. It reads the getter and event at each completed proof's block before starting the next candidate. To resume after an interruption, rerun the same command with the same signer and run directory. If the deployment block has aged out of the provider's state history, set `SEPOLIA_RPC_URL` to an archive endpoint for the resume. The manifest binds the first nonce, destination, calldata plan and fee policy. Signatures and transaction hashes are reproducible. Once the final proof's block reaches Ethereum finality, the runner writes `sepolia-result.json`.

```sh
npm run sepolia -- audit "$SEPOLIA_RUN_DIR/sepolia-result.json"
```

The read-only audit reconstructs the expected calldata for all 417 transactions, checks canonical blocks and receipts, recomputes fees, and compares the three public winners to native replay. Historical calls also check rejection of a corrupted MMR sibling and premature completion under the first proof session.
