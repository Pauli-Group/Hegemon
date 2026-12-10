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
