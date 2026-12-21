# Make v0.12.3 restore and report private payments and import shallow forks efficiently


This plan follows .agent/PLANS.md. Maintain the progress, observations, decisions and results below while working.

## Purpose / Big Picture


An encrypted backup made before a payment should be able to recover its change. A phone and the desktop should show the same native HGN inventory. App authors should be able to use a pipe and parse a stable response. A node resolving a one-block fork should verify the winning replacement against its already checked parent without replaying the whole chain twice.

## Progress


- [x] (2026-12-20 09:00Z) Checked out v0.12.2 at 86b7e5e8dd8f126a7d437acbc8e3eb60d92f8f38. Read the H2691 incident and verified the release and wallet conventions.
- [x] (2026-12-20 09:18Z) Implemented bounded discovery and encrypted migration with negative controls.
- [x] (2026-12-20 09:18Z) Shared native inventory and activity across CLI, daemon and desktop. Added pipe input and versioned output.
- [x] (2026-12-20 09:18Z) Integrated range reads, bounded retry and a conservative fresh-key birthday.
- [x] (2026-12-20 09:18Z) Reused the verified shallow fork path and bounded duplicate import pressure.
- [x] (2026-12-20 09:18Z) Tested the integrated code and prepared the native input list and release contract.
- [x] (2026-12-20 09:23Z) Qualified the initial macOS arm64 candidate at 6d9ce64a3b. Retained it separately for exact review.
- [x] (2026-12-20 09:33Z) Independent Daybreak Blue source reviews covered wallet recovery, native sync, clients and release controls. The client review requested saved receipts on a network mismatch. Supplemental review reproduced a repeated-restore balance gap and identified a birthday fork issue and publication races.
- [x] (2026-12-20 09:38Z) Added regression cases, corrected recovery and first-scan durability, separated saved inventory from current status and corrected import accounting and cache eviction handling.
- [x] (2026-12-20 09:38Z) Passed the wallet, daemon and focused node tests including the two-page H2691 case. The review and replacement candidate receipts live separately under /private/tmp/hegemon-v0123-reviews.
- [ ] After freezing this implementation, bind its measured CI inventory as a separate commit, run the local release gates and independently recheck the exact corrections. Record results externally to preserve the binding.

## Surprises & Discoveries


The prior incident recorded 5,382 replay calls for one winning block at height 2,691. In the wallet a stale backup can hold the key without recording the later address index. The old command reads three or more RPC methods per block and the server charges each item even in a batch.

## Decision Log


On 2026-12-20 Codex chose an explicit bounded restore range in a fresh destination. Failed builds and sparse issuance make a universal fixed stopping gap unreliable. A birthday is a chain position observed before generating fresh keys. It can save historical decryption work. All chain proofs and state transitions still run. Only the first scan of a newly generated wallet may use this optimization. The restore command tries 20 additional indices by default. The caller may choose 0 to 1,024. An authenticated match updates the cursor in the block transaction. A separate explicit registration reserves every requested index. Widening after sync requires a fresh destination because the local mirror does not retain every ciphertext. A recovered copy lacks outstanding local reservations. Reconcile with the original before spending. The user excluded any public gateway. This combined maintenance change requires the full release inventory because the node also changes.

## Context and Orientation


Start at the v0.12.2 tag. wallet/src/store.rs owns encrypted wallet state. A note represents a received output and a commitment is its public identifier. A local attempt identifies a wallet process, while a submitted action has a different public identifier. wallet/src/private_spend_balance.rs computes the available and reserved totals after synchronization. A range is a small connected group of consecutive blocks. The node and wallet must agree about the block hash, parent and canonical body. A checkpoint is state already validated by the local node. A replacement at the same height can use that shared parent when available.

## Plan of Work


First add offline recovery to wallet/src/store/private_spend_recovery.rs, birth metadata in private_spend_birthday.rs and optional time records in wallet/src/private_spend_journal.rs. Require local backup recovery to a new store. Test skipped indices, restored change, pre-upgrade decoding and interrupted processing.

Next build JSON projections in wallet/src/private_spend_balance.rs and private_spend_history.rs. Use them in wallet/src/bin/private_spend.rs and walletd/src/main.rs and display distinct available and unavailable states in hegemon-app. Preserve current interactive callers. Test machine readable success and failure without a terminal.

Add validated range handling to node/src/native/rpc.rs and wallet/src/node_rpc.rs, then consume it from both CLI and wallet/src/async_sync.rs. Keep bounded retry specific to temporary read failures. Verify linkage, missing-method fallback and invalid data rejection. In node/src/native/service.rs route a shallow replacement through the existing validated importer and handle duplicate work without losing a distinct valid block. Measure actual replay calls.

Finally update the software version in protocol/versioning/src/lib.rs and maintenance inputs under config/mainnet/0.12. Preserve the chain, proof and dependency pins and qualify the source separately from any public roll-out.

## Concrete Steps


From the worktree root with the pinned Rust toolchain run the following with a separate target directory and a test profile optimized at level one. The wallet tests use a disposable loopback listener. The height 2,691 fixture is explicitly selected because it builds a long chain. Run the desktop test and type checks from hegemon-app. Run the source checks from the worktree root after binding the separate CI inventory commit.

    cargo test --offline --locked -p wallet -p walletd --lib --bin private-spend --bin wallet --bin walletd --test private_spend_app --no-fail-fast
    cargo test --offline --locked -p hegemon-node --lib shallow_sync -- --test-threads=1
    cargo test --offline --locked -p hegemon-node --lib shallow_sync_h2691_single_replacement -- --ignored --nocapture --test-threads=1
    (cd hegemon-app && npm run typecheck && npm run check:ui-guards && npm test -- --maxWorkers=2 && node --test tests/desktop-address.mjs && npm run build)

For the implementation commit alone, use the following measurement command. Commit the resulting file alone. Use a clean checkout of that second commit and the normal release environment for the remaining commands.

    python3 -I -B scripts/check_v012_ntime_inventory.py --measure > /tmp/measured-v0123.json
    cp /tmp/measured-v0123.json config/mainnet/0.12/ci-source-v0123.json
    git add config/mainnet/0.12/ci-source-v0123.json
    git commit -m "Bind the v0.12.3 CI inventory to the wallet and node implementation"
    python3 -I -B scripts/check_v012_ntime_inventory.py
    python3 -I -B scripts/check_v012_release.py source
    make v012-candidate

## Validation and Acceptance


Require exactly 49,999,000 available atoms after restoring the synthetic one-HGN backup, paying half an HGN and a fee of 1,000 atoms. Test that older encrypted stores still open, interrupted reads stay resumable, submitted spends remain distinct from attempts, a stale wallet is never represented as a current zero, and an unsupported range method falls back to bounded chunks. Reject wrong hashes or malformed responses. A one-block fork with a verified parent must do bounded replay work, with the same winning hash and verified state as normal import. Preserve the full fallback path. No client should submit a payment to recover from a read failure.

## Idempotence and Recovery


Use temporary fixtures only. Never reuse a wallet path for restore. Increase search coverage by starting a new destination with the required interval. Keep the original for reconciliation. A new installation can reopen V20 and V21 files, while an older application cannot open V22. Re-run tests with isolated state. If a gate fails, keep the output and repair its source before proceeding. The implementation commit is followed by a single generated CI inventory commit. Publishing, deployment and private wallet access are outside scope.

## Artifacts and Notes


Local logs belong under /private/tmp/hegemon-v0123-evidence. Save build failures separately from final test reports. Do not treat local checks as cross-platform qualification.

## Interfaces and Dependencies


WalletStore::extend_private_spend_recovery takes an inclusive index interval. WalletStore::private_spend_balance_json is a single-snapshot amount projection. The CLI accepts --passphrase-stdin and --json. NodeRpcClient::canonical_block_range takes inclusive start and end heights and returns a non-empty prefix. chain_getBlockActionsRange takes start and count. Keep Cargo.lock unchanged.

## Outcomes & Retrospective


The synthetic stale backup initially missed the change. Searching the next 20 indices recovered exactly 49,999,000 atoms, persisted the discovery across restart and advanced issuance only through the discovered address. The wallet and daemon run passed 375 tests, with five existing ignored tests. The desktop passed type checking, UI guards, 77 renderer tests, 12 address tests and the production renderer build. The packaged desktop and physical phones remain untested.

The node passed the targeted import, publication and range checks. In the synthetic height 2,691 case the replacement took 76.922125 ms with one replay call. The previous investigation observed 5,382 calls on the old path. This is a local development fixture. It cannot predict production latency. The missing-parent-checkpoint test used full replay. No alternate proof, checkpoint distribution service, remote release or live wallet operation was introduced.

Revision on 2026-12-20 after integration added the default trial window to handle ordinary stale backups without requiring users to know the precise change index. The separate inventory commit and local qualification receipts bind the final source without changing this plan after measurement.


## Review revision on 2026-12-20


A second recovery of a partially restored backup returned 49,999,000 instead of 50,999,000 atoms. The initial replay had found index 3 first. A new search from index 4 dropped index 2. The revised code keeps covered indices behind the cursor and retains the previous trial suffix. A no-hit search leaves allocation unchanged. Multi-send tests demonstrate both the limit of fixed coverage and how a wider search recovers the remaining change.

The connected first scan now owns its handle and stages its prefix in memory. A separate read-only address display during setup cannot cause a skipped payment to become durable on a replacement branch. The birth block must match before publication. Interrupted setup resumes from the durable genesis snapshot. Standalone wallet handles scan ownership normally.

A writer losing a publication race now counts zero imports. A snapshot can still use its validated parent if the 512-entry checkpoint cache evicts that parent while inserting the winner. A cache miss before validation uses full replay. A corrupt checkpoint remains an error. The admission, queue and completion regression exercised two encoded pages without live sockets. The final page took 83.857 ms at height 2,691 and both pages together caused one replay. The previous direct-helper result above measures a different path.

The revised wallet and daemon suites passed 380 tests with five ignored. The node passed 11 focused tests, the explicit long case and 46 related controls. An encrypted abandonment regression covers V20, V21 reopen and V22 migration in private_spend_expiry_tests.rs. The desktop now keeps saved receipts visible on a network mismatch, with current status and ordinary network operations disabled. The gateway remains separate.

A follow-up desktop review found that sync could use a corrected wallet RPC while sending still depended on the saved profile. The desktop now checks the explicit endpoint, binds the observation to that edit and wallet session, and rechecks before each network operation. The desktop passed type checking, UI guards, 88 renderer tests, 12 address tests and the build. In a compiled renderer with simulated IPC, an offline profile and a wrong-genesis profile both reproduced the old problem. Both now show saved receipts, sync only to the checked replacement and enable sending and disclosures. These tests did not transmit a payment or create a disclosure.

## Solo transfer recovery revision, 2026-12-20

### Purpose, context and orientation

An ordinary transfer to a solo payout schedule uses a child key selected by the schedule chain and absolute height, with address index zero within that child. This is independent of the transfer block. The normal reward scanner uses the creation height and the normal transfer scanner tries root addresses. Neither choice finds an early ordinary payment to a later scheduled address.

### Progress

- [x] 16:14 UTC. Preserved both prior candidate branches and applied the reviewed implementation to the local recovery branch.
- [x] 16:17 UTC. Identified the common input builder and asset fee picker as separate consumers of note authority.
- [x] 16:20 UTC. Implemented bounded recovery, read-only preview and encrypted V23 storage.
- [x] 16:24 UTC. The production path accepted an incoming proof and a second proof spending the recovered note in synthetic history.
- [x] 16:26 UTC. Wallet and daemon tests passed, including the explicit start height, changed source and idempotence cases. The local CLI harness rejected a changed canonical hash before save.
- [ ] Refresh qualification in a fresh checkout of the final inventory commit. Store receipts alongside the build because any additional source edit invalidates the inventory.

### Decision log and interfaces

Use one explicitly verified schedule entry per recovered full-wallet copy. Reuse the pinned canonical mirror already on disk. A read-only SoloRecovery streams blocks in order from an inclusive height and authenticates both output slots against that mirror. No issuance, journal reset or ordinary birthday shortcut applies during this historical pass. The selected chain and height and per-note tree positions travel in a V23 encrypted envelope around the frozen V22 metadata. This avoids changing old positional encodings and keeps the derivation height independent from the creation height.

### Plan of work and milestones

First update wallet/src/private_spend.rs, wallet/src/poseidon2_v8_launch_sync.rs, wallet/src/private_spend_build.rs and wallet/src/asset_spend_store.rs to use the selected authority for ordinary recovered notes. Next add wallet/src/store/solo_recovery.rs, integrate V23 in wallet/src/store.rs and expose private-spend solo-recover through wallet/src/bin/private_spend.rs. Then run the tests and package. This change uses existing key, note, RPC and file primitives. It adds no dependencies or proof changes.

### Concrete steps, validation and acceptance

At the repository root run cargo test --locked -p wallet --lib solo and cargo test --locked -p wallet -p walletd --lib --bins --tests. The fixture should find two nonconsecutive payments in opposite slots before their schedule height, preserve a later primary payment and retain reservations on repeated import. Verify the checked CLI on synthetic inputs. Rebind source and run make v012-candidate in a clean checkout after the inventory commit.

### Idempotence and recovery

The source is a closed, synchronized wallet copy. Preview never writes. A save rechecks the source under its writer lock and installs a fresh encrypted file without replacing an existing path. Repeated scans must agree at the same canonical position. Existing attempts remain authoritative. Preserve the source and retry with a new destination after interruption.

### Surprises and discoveries

The asset fee selector also builds an input from ordinary PrivateSpend notes. It needs the same ownership selection as the ordinary send builder.

### Outcomes and retrospective

The suite passed 420 tests with 12 ignored. The long test ran separately with cargo test --locked -p wallet --lib async_sync::tests::solo_recovery_source_proof_spends_child -- --ignored --exact --test-threads=1. The synthetic source test received 50,000,000 atoms at 676 and spent that input at 677 to return 49,999,000 atoms to the primary address. CLI preview, save and reopen agreed on the exact amount against a local synthetic RPC fixture. No external funds or submission were involved. The French instructions in wallet/RECUPERATION_SOLO_FR.txt describe the operator workflow and platform limits. The separate release receipts apply only after the inventory commit.
