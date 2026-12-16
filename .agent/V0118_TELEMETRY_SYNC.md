# Measure CPU mining and reduce pre-mainnet historical import time

Maintain this document according to .agent/PLANS.md. Work from a10fa833b3dc48899c60697323bec50d98fc2379, the corrected v0.11.8. Keep the version, proof relation, network and running deployments unchanged.

## Purpose / Big Picture

After hours of sync, a miner should see current completed nonce trials per second as soon as work completes. A fresh node or restarting node must verify every transaction and reach the same state more quickly through the reported slow ranges. Measure both before making any rollout decision.

## Progress

- [x] 2026-12-16 18:27 UTC. Isolated the deployed source, read the design and traced both paths.
- [x] 2026-12-16 18:30 UTC. Captured a private offline copy of the chain data and started the control import.
- [x] 2026-12-16 18:41 UTC. Added active mining telemetry and bounded proof scheduling. Passed 85 focused tests and six two-worker search runs. Checked the 41 proof inputs and Cargo.lock against the release.
- [x] 2026-12-16 18:44 UTC. Built the release node, passed the 1,036 default native tests and six ASERT rehearsals. Twelve tests were marked ignored.
- [x] 2026-12-16 18:51 UTC. Exercised five minutes of the native worker loop with eight requested threads and two active workers. Seven archive and platform fixture checks also passed.
- [x] 2026-12-16 19:18 UTC. Validated identical historical imports and full reopens. Recorded timing limits and kept all artifacts local.

## Surprises & Discoveries

The pre-mainnet launch verifier uses the single-leaf fallback even when the state planner offers a window of four independent spends. The source-identity loader also hashes over one megabyte of constant HTLC source data repeatedly. The existing mining value divides all worker completions by node uptime including the long period before hashing.

## Decision Log

On December 16 the implementation team chose a process-local 60-second measurement with explicit total attempts and worker-active elapsed milliseconds. Keep the old average as a separately named value for comparison. Use the existing bounded proof pool only where canonical references are fixed. Asset checks, state application, first-error selection and ordered transitions stay sequential. No historical verification shortcuts are permitted.

## Context and Orientation

A leaf is a transaction with its exact public inputs and proof. In node/src/native/poseidon2_v8_state.rs the state planner chooses a bounded leaf window and applies results in block order. node/src/native/launch_v8_verifier.rs checks canonical references, ciphertext and proof. The mining loop in node/src/native/mining.rs completes batches of nonce attempts and node/src/native/node_impl.rs exposes them through the local JSON RPC named hegemon_miningStatus.

## Plan of Work

Instrument completed batches and active worker intervals under a small shared lock, exposing snapshots through the existing status method. Check pause, stop, restart, two workers and a long sync delay. Use the existing verifier on immutable inputs and keep the CPU and queue bounds. Check that an invalid proof still rejects the block. Check identical canonical roots and reopened state.

## Concrete Steps

From this worktree run the following with the pinned Rust toolchain and preloaded crates.

    cargo test --locked --offline --release -p hegemon-node --lib mining_telemetry
    cargo test --locked --offline --release -p hegemon-node --lib launch_v8_verifier
    cargo test --locked --offline --release -p hegemon-node --lib historical_sync_

The benchmark uses a separate copy of native-chain.sled named donor.sled inside a private directory with a marker named offline-bench. Never point this harness at a live database. Load the exact production manifest and import consecutive bounded responses from genesis through 18,660 into a new temporary receiver. Use the same build settings and test overlay on both trees.

## Validation and Acceptance

Require equality at each page tip and every height, a matching digest of the complete V8 tree, a successful full reopen and no changed acceptance criteria. Compare time inside the production sync importer, separately from reboot and network latency. Compare measured mining rates with counted attempts and elapsed time. User-visible RPC counters must reset on process restart, remain monotone within one process and exclude time waiting to sync from the recent rate.

## Idempotence and Recovery

Create each benchmark receiver in an empty temporary directory. Keep live stores closed to the benchmark. On failure preserve logs and repeat only interrupted or affected stages. No release publication, tag change, host migration or network join is part of this plan.

## Artifacts and Notes

Local measurements and the common harness live in output/operations/v0.11.8-telemetry-sync-20261216 in the main checkout. Record reproducible commands and timing boundaries there.

## Interfaces and Dependencies

Use the existing Rust standard library, parking_lot, rayon and sled. Keep proof verification behind Poseidon2V8ExactLeafVerifier. Add numeric hash_rate_lifetime, hashes_total, mining_active_ms and hash_rate_window_ms to the existing hash_rate result.

## Outcomes & Retrospective

The implementation is in 8fdc84197897824e50748617fbca0942a1893d17. The original hashrate followed lifetime uptime. Backdating the clock by 12,840 seconds and running 8,388,608 known nonce attempts exposed the dilution. Accurate recent readings now start with the first completed batch. The five-minute worker test counted all 585,105,408 scheduled trials after draining. Search behavior and the two-thread cap are unchanged.

All 306 pages and 18,660 block hashes matched. The candidate imported in 685.45 seconds versus 976.48 and 1,037.19 seconds. The complete V8 digest was e0f1c353556684ef4188eea464f4a84beaca65f34c20671579dbfab1708086ed. Reopening took 770.50 seconds versus 1,046.42 and 1,031.78 seconds. At height 10,911 serial and parallel results matched on three valid spends and each of three individual mutations. The external report includes the harness, raw receipts, individual height bands and workload overlap. The results measure receiver work on a shared host. Transfer, peer pacing and sync to the current public tip remain outside this measurement.

To repeat the local receiver measurement, use the artifact directory above. Run bash reproduce.sh with the absolute path of this implementation checkout and the absolute path of an offline pre-mainnet sled copy as its two arguments. The fresh sources come from the base commit with the implementation files overlaid for the candidate. Both test binaries use the same test-only importer. Run python3 -I -B compare.py . in the original artifact directory to validate the recorded checks and recompute the summaries. Across eight interleaved fixed-work comparisons per build after all replays finished, the candidate reported a median 1,844,966 attempts per second versus 1,844,970 independently measured. The released node reported 653 versus 1,868,171. The candidate's raw median was 1.24% lower with overlapping trial ranges. The rollout decision remains separate.
