# Follow local Hegemon proof of work on Ethereum

## Purpose and progress

A Solidity follower accepts proofs from two independently mined Hegemon forks. A user can read the winning Hegemon block ID on a local Ethereum node and compare it with full native header replay.

- [x] 2026-12-09 20:25 UTC. Published the revised paper at 6b5c8b3 and branched from Hegemon main at b3a9582e.
- [x] Activated ASERT on a distinct local Development chain and exported proofs of mined headers.
- [x] Verified exact suffixes, historical work samples and chain ranking in Solidity.
- [x] 2026-12-09 20:47 UTC. Mined both networks, checked both orders, rejected a corrupt opening and recorded the receipts.

## Context and orientation

The native node stores blocks in sled. Every V2 work header commits its parent, cumulative work, and a Merkle mountain range (MMR) over all earlier block IDs. The MMR is a forest of complete binary trees. The roots of those trees are its peaks. The research verifier picks random coordinates in cumulative work and checks each coordinate against a mined header's work interval and its own preceding MMR. It checks the most recent work by replaying every transition.

## Surprises and decisions

Main uses the legacy target scheduler. Release v0.11.6 supplies the integer ASERT calculation that derives a child's target from its parent's time and height and a fixed anchor. Activate that calculation from block two on a separately identified Development manifest. Block one has fixed bits and its parent's time is genesis time. This makes the ASERT anchor independent of the fork. Use the published three-quarters relative-window policy and a deliberately small demonstration security parameter. Keep hash and fork-choice rules native. Use the node's ordinary miner and block database. An optional Development mining clock lets two loopback nodes build real histories at different rates in a short run.

## Plan of work and interfaces

Implement the local profile in node/src/native and reuse the release arithmetic in consensus-light-client. Expose a bounded proof builder and an independent genesis replay over the node's stored canonical blocks. In prototypes/asert-nipopow implement an Ethereum verifier that checks native SHA256d work, BLAKE3 commitments, ASERT and work-coordinate challenges. Stream consecutive headers in transactions so a candidate can exceed one Ethereum block's gas budget. A verified candidate competes by cumulative work, then height, then smaller displayed ID.

## Concrete steps and validation

From the repository root build the node with make node. From prototypes/asert-nipopow install the pinned JavaScript dependencies with npm ci and run npm run demo with the built node and Anvil on the path. The driver starts fresh independent node databases and a local Ethereum chain, submits proofs in both orders and records transaction receipts. Acceptance requires a shorter higher-work winner, nonempty samples outside the exact suffix, rejection of corrupted evidence and agreement with native replay. Preserve the concrete results in this directory.

## Idempotence and recovery

Use a fresh run directory for every invocation and bind listeners to loopback. Stop only child processes created by the driver. Partial on-chain proof sessions cannot update the winner.

## Artifacts, dependencies and outcome

The native code uses the repository's SHA-256, BLAKE3, SCALE and header libraries. The Ethereum driver uses ethers, solc and a local Anvil node. The runbook and measured outcome are maintained alongside the prototype.

## Validation and outcome

The first fork accumulated 6,960 work at height 1,400. Its competitor accumulated 6,000 work at height 1,500. Ethereum selected the shorter chain in both orders. The relayer then observed a newly mined height-1,750 extension with 7,000 work and the existing contract switched to it. Native full replay agreed throughout. The runner exercised height and smaller-ID ties in both orders and recorded a failed Ethereum transaction for a corrupted historical opening. The example run completed in 717 local Ethereum blocks. The native transcript, 53 consensus light-client tests, network-profile checks and Solidity primitive tests passed.

The final implementation uses 275 draws per window, a 16-header transaction batch, a 15-million transaction gas limit and an isolated BLAKE3 implementation for native preimages of up to one chunk. The initial candidates consumed about 636 million and 748 million aggregate gas. The local verifier covers heights through 4,095 and uses demonstration security parameters. The runbook, evidence digests and complete compressed receipts are in prototypes/asert-nipopow.

Final revision records the measured gas and live fork-choice reversal, and includes the standalone relayer entry point for another proof submission.

## Public Ethereum Sepolia run

The public comparison uses the exact three locally mined packets in the recorded
experiment and the same Solidity artifact and evaluation epoch. Submit the nominal
fork, the faster fork, then the extension to one Sepolia contract. Verify the
three resulting best states against the recorded independent native replays. Use a
dedicated Sepolia signer, signed EIP-1559 transactions and a persistent nonce
journal. A restart recovers the deployment and pending transactions by hash.

- [x] Verified the public Sepolia chain ID and genesis, checked fees and created a dedicated testnet signer.
- [x] Matched the Sepolia runtime at its public address and rechecked native replay on both original Hegemon nodes.
- [x] Confirmed the height-1,500 candidate and checked its getter and event on Sepolia.
- [x] Confirmed the height-1,400 and height-1,750 fork changes, waited for Ethereum finality, and audited the public transactions against the original packets and native comparisons.

Sepolia charged 19,750,881 gas for deployment, matching the preflight simulation.
The runner uses a separate deployment gas limit and simulates creation, proof
setup, a historical opening and the first consecutive batch for each tip.
The fee ceiling for the entire fixed plan is 0.00763 Sepolia ETH.

All 417 transactions finalized at a total cost of 0.002617771893115835 Sepolia ETH. The evidence records the deployed bytecode hash, the three winners checked against native replay, receipt fees and historical rejection checks. [Public receipts](../prototypes/asert-nipopow/evidence/sepolia.json) · [Audit](../prototypes/asert-nipopow/evidence/sepolia-audit.json)

## Read-only block membership

Anyone should be able to choose a Hegemon height and ask Ethereum whether a specific block ID occupies it in the accepted history. Maintain this extension under `.agent/PLANS.md`. Work in `prototypes/asert-nipopow` on the existing prototype branch.

### Progress

- [x] Inspected the public follower, the native proof export and the Merkle mountain range (MMR) libraries. The accepted ID commits to the tip header and its root over all preceding block IDs.
- [x] Implemented the view and exercised ancestors, the tip, genesis, corrupted witnesses and two fork changes with real mined headers.
- [x] Deployed the companion at Sepolia block 12,306,340 and checked a random live-node block at 12,306,348. Replayed the identical calldata using a clean installation and the distributed history.
- [x] Confirmed the deployment and the original random query at finalized Sepolia block 12,306,365. The default command then drew height 1,275 and returned true.

### Decision log and discoveries

The first deployment exposes fork choice and discards a submitter's verification session on completion. Its Ethereum bytecode is immutable. Deploy a companion bound to that address. Every query reads the follower's current winner and authenticates the tip header before using its MMR root. The tip occupies the height just beyond its own MMR and can be checked by equality with the winner. A genesis-only chain uses the same direct check.

### Implementation, validation and recovery

Implement the Solidity view in `contracts/AsertBlockMembership.sol` with the existing native header and MMR checks. Build a per-height opening from mined block IDs. A local Hegemon node can supply successive contiguous header suffixes by immutable tip ID through `hegemon_nipopowProof`. Ship the small history for the public experiment so a checkout can also run the random query independently of either local miner. Pin all related Ethereum reads to one canonical block hash. Run `npm test` and `npm run membership` in the prototype directory. A valid random ancestor must return true, while an altered path or a block unique to the losing fork must fail. Repeating a check uses read-only RPC calls.

### Outcomes and retrospective

The companion at `0xE0861DfC974BD994332f3739ddD8AD7e39B62b8C` verified block 899 under the height-1,750 winner on Sepolia. Two providers agreed on the random proof and six additional controls. Every one of the 1,751 archived IDs also matched the original miner and passed a local EVM call. The actual witness, calldata and public receipt are in `prototypes/asert-nipopow/evidence/sepolia-membership.json`.

## Read-only transaction membership

The next membership interface checks a Hegemon transaction ID against the accepted header history. Maintain this extension under `.agent/PLANS.md`. Work in `prototypes/asert-nipopow`.

### Progress

- [x] Matched the released native V2 header fields and the ordered action ID commitment.
- [x] Implemented both view calls and verified split IDs, malformed paths and changes of winner with the Development follower.
- [x] Verified the public pre-mainnet block 1 action locally and in a read-only Sepolia simulation.

### Decision log and discoveries

The native `action_root` is BLAKE3 over a fixed domain, a little-endian action count and the concatenated 48-byte action IDs. BLAKE3's internal tree supports opening chunks of that same byte string. Authenticate the enclosing header under `best()`, then prove the claimed ID at its index by opening the one or two 1,024-byte chunks containing it. The verifier checks the chunk counter, length, position and root flag. An additive companion can inherit the deployed Development companion's block view and use the existing follower. The action witness format also applies to pre-mainnet V2 headers.

### Implementation, validation and recovery

Implement chunk verification in `contracts/Blake3Tree.sol` and parse the V2 action commitment in `contracts/ActionInclusion.sol`. Expose both views via `contracts/AsertChainMembership.sol`. Build witnesses from ordered native action IDs using `action-proof.mjs`. Use `npm test` to validate the witness at chunk, tree and block boundaries, then validate transaction membership across changes in the accepted fork. Compare the released public block header and committed action ID in a read-only Sepolia call.

The intended public-chain deployment uses `contracts/PremainnetChainMembership.sol`. It reads the accepted ID and height from the pre-mainnet follower, authenticates legacy and scheduled rolling headers using the released rule hashes, and uses the same action witness as Development. `npm run membership:simulate` checks public pre-mainnet block 1 and its action using a recorded winner in an Ethereum state override.

### Outcomes and retrospective

The local suite verified actions from blocks of up to 10,000 actions, including IDs that cross chunk boundaries. It also verified block 18,660 against a 50,000-header research fixture. At finalized Sepolia block 12,311,237, the read-only simulation accepted the exact public pre-mainnet block 1, its genesis ancestor and its committed action. It rejected a changed ID and an out-of-range index. [Sepolia simulation](../prototypes/asert-nipopow/evidence/sepolia-transaction-membership.json)

## Bootstrap the public pre-mainnet follower on Sepolia

Use the existing public genesis to verify canonical header batches already available on the Hegemon node. Deploy the read-only membership contract against that follower. Establish the first accepted history and query an actual transaction using the deployed contract. Follow `.agent/PLANS.md`.

### Progress

- [x] Verified the public genesis and the authorized native node's live sync progress.
- [x] Implemented the public follower's exact bootstrap and tested fork choice and scheduled difficulty.
- [x] Independently replayed all 41,553 exported headers from the partially synced node.
- [x] Submitted the first 129 canonical blocks and checked both deployed views on two Sepolia RPC providers.

### Surprises and discoveries

The live node's release RPC omits the raw 48-byte state root of historical headers. Standard RPC summaries cannot provide a batch's exact proof-of-work preimages. An offline snapshot exporter projects those bytes. Public block 1 already has a cross-checked exact header and action proof.

### Decision log

Use the construction's ordinary exact-header proof for the cold bootstrap. The deployed Development follower uses a different genesis and difficulty profile. Sparse public-chain updates would require a separately justified sampling policy and trial bounds. Exact verification from genesis needs neither a signer-controlled checkpoint nor a mining cap. Relayers can reuse any prefix the follower has already verified, including a prefix on an alternate fork. The winning tip is ranked by native cumulative work, height and the displayed ID.

### Plan of work

Introduce `PremainnetFollower` under `prototypes/asert-nipopow/contracts`. Reuse the V2 header decoder to validate proof of work. Check each transition's height, parent, time, exact legacy or ASERT target, full 48-byte work and history commitment. Remember the retarget and ASERT anchor state at the end of each accepted batch. The prefix advances only after the entire batch verifies. Build calldata from the exact header archive, using the existing Merkle mountain range witness builder. Check the public block 1 locally and in Sepolia before broadcasting. Verify both deployed view calls at a canonical checkpoint.

### Outcomes and retrospective

At Sepolia block 12,311,469, the deployed follower accepted Hegemon height 129 with cumulative work 4,917,533,310. Both providers opened the public block at height 73 and its allocated reward. Each rejected a different block ID and a changed transaction ID. A second provider independently checked all eleven receipts and their total fee of 0.000134659694721538 Sepolia ETH. The tested code also accepted the real headers across both rule changes in read-only simulations starting from endpoints verified by native replay. The public deployment used the exact bootstrap. The sparse public-chain policy still requires calibration. [Deployment and results](../prototypes/asert-nipopow/evidence/premainnet-live-sepolia.json)

## Relay the public pre-mainnet history automatically

Run the watcher against the deployed follower and the canonical archive from the pre-mainnet node. The watcher starts an update after a lag greater than 50 headers. It continues that update to the checked archive tip, then polls for the next trigger.

### Progress

- [x] Added the node and Sepolia height comparison, canonical archive check and recoverable submission windows.
- [x] Started the watcher and verified that it advanced the deployed follower from height 129.
- [x] Restarted the watcher through its persisted transaction window and confirmed subsequent canonical receipts.
- [x] Published the exact build for both addresses on Etherscan and confirmed each matching ABI and bytecode.

### Decision log and implementation

Check the public genesis and the deployed code before sending. Use the node's canonical block ID to validate the archive endpoint. The watcher builds consecutive batches of at most 16 headers and simulates up to four batches in order on Sepolia before signing. It records the exact batch and nonce for each transaction in the current window. A restart can re-sign and check the same transactions before preparing another window. The dedicated testnet signer uses the existing fee ceiling. A status command and an archive refresh command let the watcher use a node whose RPC listens on loopback.

### Outcomes and retrospective

The first check compared Sepolia height 129 with native height 57,908 and started the catch-up. A refreshed archive through height 57,908 passed independent native replay. A restart reused the four transaction hashes in its journal and continued through Hegemon height 2,433. Etherscan matched both contracts against the original Solidity 0.8.30 Standard JSON input. [Verified follower](https://sepolia.etherscan.io/address/0x397B7463B9402c6d7755fFe5Bac1232A5f53C580#code) · [Verified membership contract](https://sepolia.etherscan.io/address/0x3e69Bc8CCeB7190A101A3F1dF5BA5B36FAD107Cc#code)

## Serve fork choice and membership at one address

Add `PremainnetChain` so a caller can submit headers, read `best()` and verify a block or transaction against that same winning tip. Resume the Sepolia relay from the already verified winning history.

### Progress

- [x] Verified both membership views against the combined contract's own winning tip.
- [x] Checked migration from the existing immutable follower and verified that subsequent submissions advance the combined address.
- [x] Stopped the relay to the previous follower and moved the 50-block relay to the combined deployment.
- [x] Published the combined contract's exact Solidity build on Etherscan.

### Decision log and implementation

Inherit the exact follower so header validation and the fork-choice order remain identical. Authenticate the block membership witness against inherited state and verify the transaction against its enclosing block's action commitment. The constructor starts from genesis or copies the winner and difficulty context from the specified previous follower. Migration requires a known verified predecessor address. The runtime hash checks its code version. An imported endpoint supplies difficulty context for a later submission. A competing branch still needs valid headers and sufficient work to become best. The original deployment sources stay available so their public bytecode checks remain reproducible.

### Outcomes and retrospective

The combined contract imported Hegemon height 4,737 from the original public follower at Sepolia block 12,311,669. The first relay window brought it to height 4,801. Two RPC providers agreed on the new winner, the stopped follower's height, both historical membership checks and rejection of a changed transaction ID. Etherscan verified the deployed bytecode and ABI. [Deployment and handoff receipts](../prototypes/asert-nipopow/evidence/premainnet-combined-sepolia.json) · [Verified contract](https://sepolia.etherscan.io/address/0x9a95e51b86D58ca621ac0f73780Bad4268E79A0B#code)
