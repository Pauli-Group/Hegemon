# Bound private-spend wallet recovery writes

This ExecPlan follows .agent/PLANS.md and is maintained with the patch.

## Purpose / Big Picture

A user restoring an encrypted wallet should not need to repeatedly write
all of its historical block hashes at every height. The file currently
stores the full journal and each validated block rewrites it. The goal is
to preserve the real chain, recovery and payment checks while reducing
the number of durable snapshots and bounding the work lost on restart.
No node source, network, proof, or wallet format change is necessary.

## Progress

- [x] (2026-12-23 22:00Z) Inspect v0.12.3 (da3923ead3a1496654495909ddb0b590c12aa4e3) and select its actual release branch as the PR base.
- [x] (2026-12-23 22:03Z) Implement exclusive staged private-spend replay, adaptive durable checkpoints, and single rollback to the canonical ancestor; route sync, status and send/wait through it.
- [x] (2026-12-23 22:04Z) Add disposable wallet interruption, failure, reorg, real encrypted change, retained reservation and checkpoint count regressions; update documentation.
- [x] (2026-12-23 22:08Z) Pinned Rust 1.91.1 checks and 46 targeted tests passed; record remaining qualification gaps.

## Surprises & Discoveries

The existing birthday scan only works on fresh randomly created keys; it
must not be reused to skip ownership scans for restored keys. This patch
uses a separate staging flag. The shared wallet daemon can have other
readers or writers of the same state and cannot reuse an exclusive CLI
handle without a separate synchronization design. It remains unchanged.
The full in-memory journal still clones per block; this patch solves the
quadratic whole-file write schedule, not every CPU cost.

## Decision Log

Decision (2026-12-23): retain the file format and atomic publication
primitive, rather than introduce a new storage database. A minimum
32-block interval avoids frequent initial writes; floor(saved height/256)
bounds the loss on interruption proportionally and makes cumulative
hash-field writes linear in final chain height for uninterrupted full
recovery. The exact final prefix is always flushed. Exclusive ownership
prevents ordinary commands from using an unpublished suffix. Failures
invalidate the replay handle and force reopening from disk.

## Outcomes & Retrospective

The result is an isolated wallet-only patch with unchanged validation and
no payment handoff prior to durable reconciliation. Pinned Rust 1.91.1
checked the private-spend binary with default features and with
private-spend-dev-artifacts. Six new library tests passed (93.54 seconds),
eight existing recovery tests passed (35.72 seconds), 28 private-spend CLI
unit tests passed and four app integration tests passed: 46 tests total,
zero failures. Targeted rustfmt and git diff --check passed. The existing
make setup script could not install system packages without root privileges;
we installed the pinned Rust toolchain locally and compiled the wallet
without changing system packages. No node build, live devnet or release
qualification was performed. Deterministic modeled checkpoint counts are
not performance measurements.

## Context and Orientation

wallet/src/bin/private_spend.rs owns the encrypted WalletStore. Its
sync function checks a common ancestor against an already trusted full
node, reads bounded ranges and applies blocks with the source authority.
wallet/src/store.rs reconciles notes and payment reservations and normally
writes with a synced temporary file, rename and Unix parent directory
sync. wallet/src/store/private_spend_replay.rs owns that same writer and
has no interface for spending; it uses the ordinary apply and write
methods. wallet/src/bin/private_spend/send.rs retains the exclusive
handle through preparation, proving, resynchronization and the
one-time RPC handoff.

## Plan of Work

First inspect the actual installed version and select the release branch,
not the older main branch. Install the pinned Rust toolchain in a
disposable development environment. Add a separate staging flag and
owning replay guard. Checkpoint only after the block transition and
reconciliation succeed. Use the full existing atomic file publication and
disable the staging flag only after the final canonical tip check/flush.
On error or cancellation the private owned handle is discarded.

Then verify recovery with disposable wallets using the real encrypted file
and retained-test canonical fixtures, including an interrupted prefix,
invalid block/write failure, fork replacement, actual encrypted change and
a previously durable pending reservation. Tests must never use production
wallet material or submit actions. Recheck the normal send CLI tests. Do
not merge the PR or alter release authorization/pins.

## Concrete Steps

From repository root run:

    cargo check --locked -p wallet --bin private-spend
    cargo test --locked -p wallet --lib private_spend_replay
    cargo test --locked -p wallet --lib private_spend_recovery
    cargo check --locked -p wallet --bin private-spend --features private-spend-dev-artifacts
    cargo test --locked -p wallet --bin private-spend
    cargo test --locked -p wallet --test private_spend_app

The release controller is separate and requires updated exact source
review by the project maintainers; no production qualification is claimed.

## Validation and Acceptance

At H32 the fixture file changes once; interruption at H39 reopens H32,
then finishes H39. An invalid parent or failed write cannot return a
wallet handle. Reorg from a saved prefix replays the replacement branch.
Recovered ordinary change and the original reservation survive restart.
At 100,000 heights the modeled hash bytes fall from 320,003,200,000 to
1,586,851,968 (902 snapshots); the million-height model is under 20 GB.
The ordinary send path still performs its durable pre-handoff checks.

## Idempotence and Recovery

All tests use temporary files; running again does not touch existing
wallets. Restore/sync can reopen the same file after an interruption.
A failed final canonical check or snapshot write returns an error; the
previous durable wallet and its reservation history are not cleared.
On-disk publication retains the existing atomic rename contract. Preserve
the original encrypted file and all backups; do not spend from a separate
restored copy until pending history is reconciled.

## Interfaces and Dependencies

No new dependencies. PrivateSpendReplay consumes WalletStore and returns
it only after a successful finish, preserving the OS-level writer lock;
it uses the existing source and feature-gated Development authority
implementations. Node RPC and proof rules remain unchanged.
