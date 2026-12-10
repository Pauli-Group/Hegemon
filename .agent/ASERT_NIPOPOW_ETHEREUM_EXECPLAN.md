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
