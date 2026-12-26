# Run the shielded bridge continuously on a single computer

This living plan follows .agent/PLANS.md.

## Purpose / Big Picture

Observe whether an independent client can claim an authorized shielded deposit while one miner, a second validating node, a wallet and a recursive prover run on real clocks. Keep the public wallet network unchanged.

## Progress

- [x] 2026-12-26. Checked the native test profile, wallet journal, proof tools and local Anvil.
- [x] 2026-12-26. Started persistent workers and verified recovery of the miner, validator and wallet after the first inclusion.
- [x] 2026-12-26. Connected proof generation, timed publication, independent claims and measurements in the bridge repository.
- [ ] Confirm all three payments on the live history and report throughput and costs.

## Surprises & Discoveries

Reward maturity needs 120 blocks. The local guest verifies the pinned development genesis and actual retarget schedule. Proving this prefix on four CPUs may take longer than the freshness window.

## Decision Log

Keep all native activation behind the existing ignored test fixture. Use separate processes with private disk queues for block and transaction transport. Mine a bootstrap history ending near system time. After maturity, only mine on real elapsed intervals. The proof must start at genesis. The live EVM policy changes only freshness to 3,600 seconds.

## Outcomes & Retrospective

The independent validator and disposable wallet followed the miner across
the first deposit at 122 and all three restarts. Native replay and the guest
agreed through 129. The first eight-header STARK verified and survived an
interrupted next batch. Live settlement is pending. The separate ignored
`mined_bridge_round_trip` regression passed, including a lost acknowledgement
and a branch change. Keep those results distinct from live measurements.

## Context and Orientation

Read DESIGN.md and METHODS.md and docs/BRIDGE_DEPOSIT_TESTNET.md. node/src/native/local_deposit_lifecycle.rs already exercises mining, admission and recovery with disposable data. Add live workers beside that test. Wallet and database files stay in a fresh private directory outside both repositories.

## Plan of Work

Export each mined block atomically. The independent node decodes and imports full blocks and publishes ordered public messages only after validation. The wallet scans only that validated history. Journal each original action before delivery and reconcile the canonical receipt across restarts. Start supervised local jobs and measure progress from durable files.

## Concrete Steps

Build the release test harness with cargo test --release --offline --locked -p hegemon-node --features bridge-deposit-fixtures --lib --no-run. Run the live supervisor from the bridge implementation as described in the accompanying documentation.

## Validation and Acceptance

Observe the same height and hash in both nodes and a real authorized debit. Check that a restart resumes without paying twice. Settlement needs independent proof verification, both freshness checks, the unchanged waiting period and one correct balance change per deposit. Record incomplete stages as pending.

## Idempotence and Recovery

Preserve the directory, wallet and proof cache. Do not start a second writer. On restart re-export missing bodies and recheck ancestry. A conflicting history stops the experiment. Never contact public peers, Sepolia or paid compute.

## Artifacts and Notes

Only public snapshots can be supplied to the claimant. Logs and custody data stay local.

## Interfaces and Dependencies

Use the pinned test manifest, native exact block decoder, wallet journal, existing Guest and Fold programs, local Groth16 assets, Foundry and Unix sockets. No access to an external signer is needed.
