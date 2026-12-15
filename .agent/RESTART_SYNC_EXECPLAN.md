# Resume sync immediately after retained-chain verification

This living plan follows `.agent/PLANS.md`. Baseline is v0.11.8, commit `55919ba352a881ec4424f70cece89d9e6665fae7`.

## Purpose / Big Picture

A node that verified its saved chain must be able to import the next requested page or direct child without diagnostic RPC calls. ASERT, the active difficulty adjustment algorithm, needs the exact activation anchor and the timestamp of its parent. The startup verifier already authenticates these ancestors.

## Progress

- [x] 2026-12-15 16:34 UTC. Traced a cold startup walk, local import deferrals, and the effect of mining status reads.
- [x] 2026-12-15 16:36 UTC. Reproduced the first post-restart import failure on the original v0.11.8 code.
- [x] 2026-12-15 16:38 UTC. Seeded the bounded cache from the completely validated snapshot. All six difficulty lifecycle tests passed.
- [x] 2026-12-15 16:39 UTC. Verified the default schedule and recorded regression coverage and limits.

## Surprises & Discoveries

The mining status method asks for the next target, advancing a pending ancestry lookup even on a relay. A deferred range import can require another download after the ordinary cooldown. Both the saved tip and its predecessor can be consulted during the first import.

## Decision Log

Reuse the verified chain in memory only. Maintain full startup validation, exact fork ancestry, live anchor rereads, independent proof verification, storage format and request limits. Never accept a checkpoint in lieu of replay.

## Context and Orientation

`node/src/native/node_impl.rs` opens and verifies the retained chain, memoizes ASERT ancestry by exact parent hash and checks live stored rows. `node/src/native/asert_tests.rs` uses a development-only activation height and easy proof of work so a deep chain is practical to test. The production activation remains unchanged.

## Plan of Work

First reproduce the cold behavior on a saved chain deeper than the per-call parent budget. Next reuse the already validated canonical suffix before any network or mining work. Finally require direct import and response import without polling and check the fallback after eviction.

## Concrete Steps

Run from the checkout with a private target directory.

    cargo test --release --locked --offline -p hegemon-node --lib --no-default-features --features asert-rehearsal -- asert_native_
    cargo test --release --locked --offline -p hegemon-node --lib --no-default-features -- sync transport fork request_missing_blocks recovery_cursor stored_losing_compact_tip startup

## Validation and Acceptance

Require exact first-call import and correct next difficulty, including near the activation boundary. Divergent anchors, changed stored rows, invalid work and stale state must still reject. Verify both a non-mining relay and a mining configuration on isolated test state.

## Idempotence and Recovery

Disposable databases keep test history separate from live data. All cache entries disappear at shutdown and are rebuilt from the next successful verification. Restoring the previous binary requires no database migration.

## Artifacts and Notes

Record test observations separately from any live deployment. The operator requested replacement under the original v0.11.8 version. Retain the old commit and digests for comparison and recovery.

## Interfaces and Dependencies

Use the existing validated canonical snapshot, native block projections and capped ASERT cache. No new wire, RPC or persistent fields are required.

## Outcomes & Retrospective

The original first page at a saved height of 540 deferred calculation at ancestor 412. The corrected node accepted the next 64 blocks in one response without any mining status calls. A second reopen accepted a direct announcement on the first attempt. A third reopen returned the exact next difficulty immediately. The test explicitly clears the cache in the cold fallback case, retaining the bounded continuation and changed-storage rejection checks. All six ASERT rehearsal tests and all 234 selected normal-schedule tests passed locally. These checks use disposable test chains. They do not promise a time bound for proof replay, disconnected peers or arbitrary forks.

This revision records the pre-publication result. The rehearsal feature is confined to a separate test executable after packaging.
