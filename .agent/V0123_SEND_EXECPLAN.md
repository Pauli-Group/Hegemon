# Send one ordinary HGN payment with one unlock

Maintain this plan according to .agent/PLANS.md.

## Purpose / Big Picture

Configure a local node once for wallet use. A person can send an ordinary HGN payment with one unlock even if a block arrives during proof generation. A read-only node must refuse before the wallet asks for a password or reserves money. No command changes a service or retries a payment.

## Progress

- [x] (2026-12-20 22:37Z) Isolated the previous candidate 316266e49c, inspected the RPC policy, wallet journal and release constraints, and built the baseline CLI tests offline.
- [x] (2026-12-20 22:50Z) Added and checked the opt-in local node configuration, including mainnet parsing and HTTP limits.
- [x] (2026-12-20 22:50Z) Implemented one-session payments, automatic selection and optional inclusion checks.
- [x] (2026-12-20 22:50Z) Exercised synthetic payments, addressed independent review, documented migration and prepared native inventory inputs.

## Surprises & Discoveries

The release node replays from genesis on each startup. The existing public-submit policy accepts local ordinary payments but its general read budget is small for catch-up. The original split commands each open the wallet. An ordinary proof prepared before a restart can expire before the node is ready. The wallet already has an encrypted journal, a durable record of pending payments.

## Decision Log

On 2026-12-20 the implementation retained Safe by default and chose an explicit startup shortcut for existing loopback public-submit. This preserves the existing policy and operator control. The wallet uses the existing proof and submission path in a single process. It retains the split commands for manual and offline use. It will never infer a safe retry from an error. The production gate requires a direct implementation child of v0.12.2 and a separate measured inventory commit. Preserve 316266e49c on its own branch.

## Outcomes & Retrospective

The updated CLI proved and sent once to a loopback test double, then recognized its action in a synthetic block in one session. Reopen showed the correct change and no remaining hold. A late method refusal left a cancellable local reservation. A wrong acknowledgement retained uncertainty. An expired wait preserved the acknowledgement. Real network inclusion and production authorization remain separate.

Review identified a potential duplicate if synchronization settled a previously unresolved payment. Check the journal both before and after sync. Keep a new proof in Prepared through the second sync so an orphaned reference can be cancelled. The logical wallet RPC option belongs to the flattened admission arguments to preserve the frozen network profile. The prior release candidate remains on its original branch.

## Context and Orientation

The node serves JSON-RPC, a method-based interface, on a local port. Safe permits reads. Public-submit adds the approved transaction handoff. The CLI in wallet/src/bin/private_spend.rs opens a wallet, applies canonical blocks, then builds a proof for a particular block called its reference parent. The encrypted wallet retains a Candidate until submission. Immediately before bytes leave it, the journal records possible exposure. A successful acknowledgement bears a transaction ID. A canonical block receipt establishes inclusion separately.

## Plan of Work

First add an explicit local startup selection in node/src/native and test its policy and exclusions. Next add send to the CLI and wallet/src/bin/private_spend/app.rs, reuse native balance inventory for ordinary input selection, and share submission and acknowledgement checks with submit. Check discovery and connected chain state before unlock and after proving. Last, test synthetic payments and failure cases, update operator docs and produce new local source measurements.

## Concrete Steps

Run from this worktree with Rust 1.91.1 and an isolated Cargo target.

    cargo test --locked --offline -p wallet --bin private-spend --test private_spend_app
    cargo test --locked --offline -p wallet --lib private_spend
    cargo test --locked --offline -p wallet --test node_rpc
    cargo test --locked --offline -p hegemon-node --lib -- wallet_rpc public_admission::tests rpc_policy_gates rpc_cors_defaults lean_generated_rpc_admission_vectors_match_production public_rpc_http_tests

For the final two-commit source measurement use the exact sequence in docs/releases/SMZL_REVIEW.md. Build the implementation directly on 86b7e5e8dd, run python3 -I -B scripts/check_v012_ntime_inventory.py --measure into a temporary file, commit only the measured JSON in config/mainnet/0.12/ci-source-v0123.json, and run the same checker without arguments. Never reuse the previous release measurements.

## Validation and Acceptance

Observe Safe rejection before password input, exactly one unlock and handoff on success, a matching acknowledgement, and a retained reservation on ambiguous results. Exercise changed tips, expiry and input restrictions. Check ordinary and submit still function separately. All tests must use disposable local fixtures. Do not touch a live node, wallet, credential or network.

## Idempotence and Recovery

Repeat tests in fresh temporary directories. Do not retry a payment or release a reservation on failure. Inspect the original attempt and canonical chain before deciding what to do. Keep the previous candidate, older measurements and operator data intact.

## Artifacts and Notes

The focused wallet library suite passed 74 tests. The CLI and app suites passed 32. The RPC client suite passed 13 with six existing live-node tests ignored. The node admission, configuration and HTTP suites passed 31. The synthetic payment exercised a two HGN recipient, 1,000-atom fee, 199,999,000 atoms of change and one simulated canonical inclusion at height 135. The fake chain supplies no consensus approval.

## Interfaces and Dependencies

Use the existing wallet store, source authority, RPC discovery, public admission limits, Clap and JSON response protocol. Preserve the proof, chain, encrypted storage format and dependency lock.

Initial plan recorded on 2026-12-20 to isolate the operator workflow from the live environment.

Updated on 2026-12-20 to record review fixes, synthetic results and the required inventory sequence.
