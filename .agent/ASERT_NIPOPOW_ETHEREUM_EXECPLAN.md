# Follow local Hegemon proof of work on Ethereum

## Purpose and progress

A Solidity follower accepts proofs from two independently mined Hegemon forks. A user can read the winning Hegemon block ID on a local Ethereum node and compare it with full native header replay.

- [x] 2026-12-09 20:25 UTC. Published the revised paper at 6b5c8b3 and branched from Hegemon main at b3a9582e.
- [x] Activated ASERT on a distinct local Development chain and exported proofs of mined headers.
- [x] Verified exact suffixes, historical work samples and chain ranking in Solidity.
- [ ] Mine both networks, compare decisions in both orders, exercise rejection and record receipts.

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

Initial revision records the fork point, the arithmetic source and the end-to-end acceptance test.
