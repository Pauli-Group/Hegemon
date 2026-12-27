# Recover local shielded deposits and publish checked blocks

This living ExecPlan follows .agent/PLANS.md.

## Purpose / Big Picture

A wallet should retain a payment across a lost reply without exposing a new spend. A separate claimant must be able to follow validated blocks without the wallet or an ever-growing file. Rehearse both on isolated chain 31337.

## Progress

- [x] 2026-12-27 04:39 UTC. Inspected the private journal, the development profile and the previous run.
- [x] 2026-12-27 04:55 UTC. Implemented independent wallet shuffles, opt-in retirement, retained retries and per-height public projections. The release-mode native lifecycle passed in 93.47 seconds. It covered lost acknowledgement, encrypted reopen, expiry, rollback, a shorter heavier fork and re-inclusion at 129.
- [x] 2026-12-27 04:58 UTC. The wallet test exercised all 256 shuffle bytes. Started the separate wall-clock rehearsal with the bridge supervisor and a fresh private directory.
- [ ] Check the final automated report for three payments, exact retry and the interrupted worker recoveries.

## Surprises & Discoveries

The miner already replays its persisted request until inclusion. The original wallet waited after acknowledgement. The delivery callback must remain safe even if acknowledgement precedes mining.

## Decision Log

2026-12-27. Keep all changes opt-in. A nullifier is a public marker that prevents using an input twice. Changing a dummy marker during reconstruction can single out a real input. Retry retained bytes, never rebuild an exposed action automatically. Require explicit acknowledgement of linkage and an unpaid destination before retiring an expired deposit.

## Outcomes & Retrospective

Evidence and remaining limits will be recorded after testing.

## Context and Orientation

wallet/src/bridge_deposit_journal.rs extends the encrypted private journal. The development authority pins the disposable network. node/src/native/live_local_bridge.rs runs a miner, an independent validating peer and a wallet in separate processes. The validator authenticates the ordered messages against the header before exporting them.

## Plan of Work

Shuffle both arrays before proving in wallet/src/private_spend_build/bridge_deposit.rs. Share the canonical expiry checks in wallet/src/private_spend_journal.rs. Retain retired actions across restart and restore reservations on rollback. Use atomic per-height records and a tip pointer in the test peer. Consume pages through the sibling bridge checkout's local read-only service.

## Concrete Steps

From the Hegemon root with the pinned Rust toolchain and cached dependencies, run

    cargo test --locked --offline --release -p wallet --features bridge-deposit-testnet,private-spend-dev-artifacts --lib bridge_deposit
    cargo test --locked --offline --release -p hegemon-node --features bridge-deposit-fixtures --lib mined_bridge_round_trip -- --ignored --nocapture

The test uses disposable nodes. For the long trial use the bridge repository's scripts/m4/LIVE.md with the resulting test executable.

## Validation and Acceptance

Check the same transaction on retry, change recovery with either slot order, refusal before expiry or on stale state, explicit release at expiry, and rollback restoring the hold. A claimant must receive only encoded headers and ordered messages.

## Idempotence and Recovery

Keep the private directory across restarts. Never reuse a directory across different networks. Release is opt-in and cannot authorize replay. A missing or inconsistent page halts the consumer until the peer publishes a consistent history.

## Artifacts and Notes

Keep test logs and signatures outside the repository. The network remains isolated and its assets have no value.

## Interfaces and Dependencies

Use the existing WalletStore, DevelopmentPrivateSpendAuthority, OS randomness, serde_json and atomic tempfile persistence. No active node RPC or shared testnet activation changes.

2026-12-27. Created for the 4B.2 operational review.

## Validation notes

A transport acknowledgement can precede loss without ever producing a receipt. Retry the retained bytes once per newly checked height while the reference is valid. The loopback drill compares the first dropped payload to the new handoff before allowing mining. Explicit retirement applies to development deposits alone. Nonpayment and consent remain the responsibility of the local operator. The bridge supervisor, proof and receipt evidence stay in the sibling bridge project.
