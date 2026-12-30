# Authorize a shielded deposit for a local Ethereum devnet

## Purpose / Big Picture

A holder of ordinary shielded HGN should be able to lock 100,000,000 test atoms and receive private change. A node must derive one public message paying the named local Ethereum account only after checking a real spend proof. The miner earns the fee alone. This is a one-way test with no withdrawal. Production networks and Sepolia must remain unavailable.

## Progress

- [x] 2026-12-23. Selected v0.12.3 (da3923ea), inspected the existing private spend, action routing and message roots.
- [x] 2026-12-23. Implemented the message encoder, separate ordinary spend proof and encrypted wallet change.
- [x] 2026-12-23. Checked the public development manifest, chain ID, spend relation and genesis of testnet.hegemonprotocol.com over HTTPS. Reconstructed genesis locally.
- [x] 2026-12-23. Verified a real deposit proof in the native store, including rejection tests, replay, atomic failure and rollback.
- [x] 2026-12-23. Checked the emitted message with the bridge Solidity library on a disposable Anvil chain.
- [ ] Future network integration. Recheck the deployed binaries, complete wallet submission and retries, coordinate new rules and rehearse rollback before any activation. Keep the release registry unchanged.

## Surprises & Discoveries

The default branch predates v0.12.0. The published testnet configuration in this checkout describes the old 0.11 chain. Neither identifies a new private testnet. Hegemon also pins the ordinary proof identity to source bytes including the transaction library root and Cargo.lock. The public testnet ordinary proof digest matches config/mainnet/0.12/smzl.pins.json. Its node reports a development candidate with only private spends enabled and up to eight proof actions per block. The HTTPS RPC omits the binary version. A separate check identified v0.12.0 on the shared testnet. A legacy authority test used a larger HTLC byte limit than a valid development manifest allows. The test now checks the lesser of each route limit and the manifest limit. Runtime limits did not change.

## Decision Log

Use the dedicated bridge-deposit-testnet feature. Keep the launch registry and ordinary spend untouched. A nullifier is the public marker that prevents a private note from being spent twice. Derive the two tags from the existing nullifiers. Pin a nonzero settlement address and local EVM chain 31337. Treat the chain ID, genesis and contract as trusted network data. No claimant can choose these. Use only disposable test data while activation is unconfigured.

## Outcomes & Retrospective

The wallet authorized a 100,000,000 atom deposit with a 2,000 atom fee and 29,998,000 atoms of encrypted change. The store rejected a redirected payout with a recomputed root and restored both spent markers on rollback. The same payment retained its ID when included at a new height. The Anvil probe matched the ID and rejected both amount and root mutations. Those first store tests used synthetic headers and rewards. The isolated full-node follow-up below uses mined blocks.

## Context and Orientation

The public spend in protocol/shielded-pool/src/private_spend_transport.rs carries the Merkle root (a digest of all notes), two nullifiers, two change commitments, ciphertext commitments and the fee. The spend relation in circuits/transaction/src/private_spend/circuit.rs verifies ownership and conservation of value with hidden inputs. protocol/kernel/src/bridge.rs computes the 48-byte block message root. The legacy outbound action has no debit and stays disabled.

## Plan of Work

Derive the payout identifier and intent from the fixed source network, two nullifiers, destination, amount and recipient. Bind the intent and locked amount into a separate proof transcript. Use the existing checked balance equation with a debit equal to the fee plus locked amount. Restrict the proof itself to ordinary inputs. Verify the canonical reference, spent markers and all proof bytes before exposing the lock and message. Keep the real fee in the public transition. Run negative tests for every boundary before considering block import and a network activation.

## Concrete Steps

From the repository root use Rust 1.91.1. Use temporary databases and disposable keys.

    set -eo pipefail
    cargo check --locked -p hegemon-node --lib
    cargo check --locked -p hegemon-node --lib --features bridge-deposit-testnet
    cargo test --locked -p protocol-kernel --lib --features bridge-deposit-testnet
    cargo test --release --locked -p transaction-circuit --features bridge-deposit-testnet,private-spend-dev-artifacts --lib bridge_deposit -- --include-ignored
    cargo test --release --locked -p hegemon-node --features bridge-deposit-fixtures --lib native::launch_v8_verifier::tests::
    cargo test --release --locked -p hegemon-node --features bridge-deposit-fixtures --lib bridge_deposit -- --include-ignored --nocapture 2>&1 | tee target/deposit-test.log

The last command emits one public M4_RECEIPT. For the Solidity check use a trusted sibling checkout of willpiam/hegemon-ethereum-bridge revision c94e604 with its verifier dependencies installed by scripts/verifier.sh in the implementation directory. Put Anvil, Cast and Solidity 0.8.30 on PATH. From the Hegemon root run

    python3 scripts/test_bridge_deposit_anvil.py ../hegemon-ethereum-bridge/hegemon-to-ethereum-relay-implementation target/deposit-test.log

Expect the probe on 31337 to accept the same deposit ID and reject the changed amount and root.

## Validation and Acceptance

A successful proof spends more than the locked amount, returns positive change and binds the recipient. The verifier must reject malformed addresses, unknown networks, reused nullifiers, altered amounts, altered recipients and invalid proofs before any effects. The default build must accept the published mainnet proof identity and refuse the new route.

## Idempotence and Recovery

Local tests may run repeatedly. Discard the test state after each run. Activation requires an exact testnet identity and a coordinated rule change. No existing database, process or network manifest is edited by these steps.

## Artifacts and Notes

Do not publish witness secrets. Public fixtures can include message bytes, hashes and claimed values. Generated proof data belongs in temporary storage.

## Interfaces and Dependencies

Use the existing BLAKE3 message framing, the existing Smallwood proof engine, the kernel BridgeMessageV1 and the node's native shielded pool. No additional cryptographic dependencies are required.

Recorded and updated on 2026-12-23. The running development manifest replaced the initial disposable identity so the tests detect a wrong network before activation. See docs/BRIDGE_DEPOSIT_TESTNET.md for the public pins and activation boundaries.

## Local mining and settlement follow-up

The full-node run uses the real NativeNode in an isolated Rust integration test with temporary databases, zero peers and no networking tasks. No test may connect to a deployed node, read an operator wallet, send a live transaction or alter the shared development manifest. The Hegemon build under test is a local fork of the pinned development genesis. The new authoring and import paths are compiled only in the explicitly selected test harness. No deployed service needs to be stopped.

### Progress

- [x] 2026-12-23. Located the existing native proof of work, maturity, wallet and fresh import tests. Selected them as the foundation for an isolated experiment.
- [x] 2026-12-23. Mine a spendable reward, authorize one test HGN, verify fee accounting, membership, wallet recovery, rejection and replay in the full node.
- [x] 2026-12-23. Authenticate the mined history in a local Ethereum relay and verify both ancestry proofs before mint. Exercise failure and retry cases on Anvil.
- [x] 2026-12-23. Publish reproducible commands, actual results, remaining limitations and the rollout boundary.

### Decisions and validation

For full blocks the canonical encoded action is the durable lock record. Reconstruct its public message and lock ID using the included proof's public inputs. Verify the V8 transition in the canonical database transaction and require the header to commit to the same message root. This avoids an additional write outside the native import transaction. Run the release node tests with bridge-deposit-fixtures enabled. The previous isolated V8 tests remain a separate, lower-level check. Use public headers and deposit data only for Ethereum. Keep wallet and node state outside the repository and use a new disposable Anvil instance for each run.

The native test on 2026-12-23 produced 100,000,000 locked atoms, 2,000 in fees and 299,998,000 in private change. Peer replay rejected mined headers with a missing debit or false root. An announcement alone could not attach a branch below a restarted node's verified checkpoint cache. Processing ordinary sync responses allowed full replay without trusting the stored checkpoint. The shorter branch at 131 beat 132 by work on the restarted node and on Anvil. A replacement deposit at 129 retained its ID. Anvil paid once and rejected reuse. See docs/BRIDGE_DEPOSIT_TESTNET.md for the exact commands and the boundary between this local reference relay and the later recursive proof relay.

## Local wallet delivery and recursive relay


This continuation follows .agent/PLANS.md. A sender must be able to restart after submitting a deposit and try again without spending twice. The local Ethereum recipient should be paid from verified recursive proofs of the same privately mined history. Keep the shared node, release registry and every live wallet or contract untouched. Do not push the local commits.

### Progress


- [x] 2026-12-23. Inspected the working local spend, relay programs and proof toolchain.
- [x] 2026-12-23. Build a development-only header checker and recursive joiner that bind the local genesis, rules, work and ordered headers. Prove the two settlement tips and verify real Groth16 seals on Anvil.
- [x] 2026-12-23. Persist the exact authorized carrier before exposing it, replay it on retry and reconcile inclusion, rollback and expiry after restart.
- [x] 2026-12-23. Check failure behavior, document local reproduction and record the results and scope.

### Context and plan of work


The native Rust test in node/src/native/local_deposit_lifecycle.rs drives wallet/src/private_spend_build/bridge_deposit.rs and the same native pending-action and sync paths as the isolated deposit experiment. Use wallet-owned persistence and explicit network and spend checks. Reuse the receipt verifier in the sibling hegemon-ethereum-bridge repository. A STARK is a proof of guest execution. Its journal is the public output. A fold verifies two proofs and binds adjacent restart states. The Groth16 wrapper compresses a verified STARK for the local EVM verifier. Never accept a development receipt or unverified caller-supplied checkpoint.

### Validation and recovery


Run the mined_bridge_round_trip command in docs/BRIDGE_DEPOSIT_TESTNET.md from this checkout. Reopen the encrypted wallet between delivery attempts. Expect the same payment, one fee and one canonical debit. Test a lost acknowledgement and re-inclusion after a fork. Use only a temporary in-process node and a disposable Anvil instance. Cache public proof artifacts separately, validate them before resuming and rerun any incomplete step. A wrong network, receipt or restart state must fail before mint.


### Result and remaining scope

The local wallet at 4a66389d8f57 stored the full action and preserved its exact bytes after an interrupted delivery, three missing replies and a wrong acknowledgement. The store holds an exclusive file lock, so the test reads an encrypted snapshot taken just before admission. It reopens the actual wallet after the callback. The fresh native run included the same action at 121 and, after replacement, at 129. The expired attempt on the empty branch stayed reserved. The normal wallet build, 21 active journal tests and 91 selected native checks passed.

The wider wallet check found four failures for disabled non-native asset fixtures. The 31-source AssetSpend digest starts with 113d357de348 at both the pre-bridge revision da3923ea and this branch. The approved pin starts with ca5887169d89. Leave the unqualified profile disabled. These fixtures exercise a different relation from a native HGN deposit.

The sibling local-settlement branch's scripts/m4/PROOFS.md describes the development prover and the Anvil replay. The original public mining record was used for the two leaf STARKs, the recursive STARK and both Groth16 seals. The contract recorded 124, accepted 127 and paid the deposit from 121 exactly once. A fresh mining record with the new retry behavior also passed guest execution and direct Anvil settlement. Sealed reorganization tests and a public rollout remain outside this run.

## Prove competing histories and let a stranger claim locally


This extension follows .agent/PLANS.md. The purpose is to let an unrelated Anvil account independently recover the claim after a Hegemon reorganization. That process should need only an export of canonical public blocks from one branch and read access to the local settlement. It must be able to deliver a payment without a wallet, generator database, preselected proof path or trusted deposit ID.

### Progress


- [x] 2026-12-23. Checked the saved public history and prior proof hashes and started the competing development chain proof at height 130.
- [x] 2026-12-23. Exported ordered messages reconstructed from canonical actions before and after the fork. The native test passed in 140.61 seconds, including the independently synchronized node comparison.
- [x] 2026-12-23. Repeated the entire fresh wallet, mining, export and direct Anvil test through the bridge runner. The claimant ran in a new directory after the native test databases closed. Both payment orders passed.
- [x] 2026-12-23. Verified the genuine 1–130 receipt on the replacement history from the earlier public archive. It took about 71 minutes on four local CPU threads.
- [x] 2026-12-23. Verified seven leaf STARKs, five folds and seven seals. The guest rejected reversed batches and a cross-branch join between consecutive heights. The proof relay rejected the weaker fork, switched at 131, and rejected the old proof paired with the new 132 journal.
- [x] 2026-12-23. Delivered the claim in an independent process, tested refusals and archived the public results in the bridge implementation under evidence/m4/public and evidence/m4/zk.

### Surprises & Discoveries


The old bridge witness RPC is inactive. The node already reconstructs public messages from canonical actions in bridge_messages_from_actions. Keep all output in the isolated test. No production RPC or wallet access is needed.

### Decision Log


Publish an atomic file per snapshot using the native block projections and ordered message bytes. Sharing a static file lets a second process claim after the original test databases have gone away. Use Unix IPC only for the disposable Anvil chain. Keep the native consensus rules, shared testnet, live relay and production wallets untouched. Keep all commits local.

### Validation and recovery


Run the mined_bridge_round_trip test as documented in docs/BRIDGE_DEPOSIT_TESTNET.md with HEGEMON_LOCAL_BRIDGE_DIR set to a new temporary directory. Read public data only after successful exit. Expect canonical views for the original branch through 132 and the heavier branch through 135. The claimant must discover deposit 121 or 129 and the matching recorded checkpoint and confirm inclusion under the Ethereum winner. A stale branch, changed recipient or premature claim must fail. A second mint with the same spend must fail even after rollback on Hegemon.

Run scripts/m4/check.sh in the bridge implementation with cached dependencies. Compare the verified tips against native work 264 at 132, 262 at alternate 130 and 266 at alternate 131. Rebuild missing receipts from the same saved public history. Never mix fresh wallet data with older seals.

### Outcomes & Retrospective


The branch through 130 had work 262 and lost to 132 with work 264. Block 131 with work 266 overtook it. The earlier claim then failed. The new checkpoint at 132 had to wait independently. A wrapper accepted at 119 seconds stayed ineligible even after more time elapsed. From a separate snapshot, acceptance at 120 seconds allowed the claimant to pay using 129 → 132 → 135. In the opposite order it paid using 121 → 124 → 127 and re-inclusion could not mint again. Each run ended with 100,000,000 atoms at the committed recipient and none at the claimant.

The fresh mining run exercised the native export and direct verification. The sealed run used public views reconstructed from the older saved history so it could reuse its original receipts. Reproduce it in the bridge implementation with python3 scripts/m4/local-deposit.py evidence/m4/local/mined.json.gz --forks --seals evidence/m4/zk --public-dir evidence/m4/public. The header proof depends on honest source-chain validation of the debit. The experiment supplies files only, has no public deployment and cannot undo a paid claim after a deep reorganization.

## Stabilize the local deposit before a shared test

This extension follows .agent/PLANS.md and builds on the local mining experiment above. Users should be able to reopen a wallet across harmless edits and prove any admitted block on the development chain. Keep all testing offline. Publish the Hegemon changes only on milestone-4/native-shielded-deposit and the companion bridge changes on master. This supersedes the earlier local-only publication decision.

### Progress

- [x] 2026-12-24. Recovered the existing 48-byte proof relation identifier from 73859012. Confirmed that a legacy message appended after a deposit was outside the per-deposit check.
- [x] 2026-12-24. Froze the v1 identifier, retained the reviewed base constraint check and tested the independent source fingerprint.
- [x] 2026-12-24. Checked the complete ordered message list in the native test fixture and tested mixed messages, the zero ordinal, wallet recovery and real block replay.
- [x] 2026-12-24. Exercised the companion settlement with the new local history and the original proof archive.

### Surprises & Discoveries

The existing private spend digest hashes source files too. Do not derive a persisted identifier from a fresh digest. Keep the existing base approval check separate and fail closed on an unreviewed base.

### Decision Log

Version one allows one deposit per spend with ordinal zero. Preserve the original identifier for the wire and wallet. Use a separate regression check to demand review of implementation changes. Keep the development guest bound to the same 18-message rule and preserve the stricter eight-proof limit. Legacy outbound actions stay disabled.

### Plan of Work and interfaces

In circuits/transaction/src/proof/bridge_deposit.rs make relation_id() return its fixed v1 bytes. Add regression checks to bridge_deposit/tests.rs. In node/src/native/admission.rs bound the complete bridge_messages_from_actions projection before construction and import can accept a block. Test with a real deposit in local_deposit_lifecycle.rs. This projection test can use synthetic outbound actions without enabling the legacy application.

### Concrete steps and validation

Use the offline release test commands in docs/BRIDGE_DEPOSIT_TESTNET.md with cached dependencies. Run the ignored mined_bridge_round_trip on disposable databases. Expect 18 projected messages to fit and 19 to fail even when the last action is from another family. Confirm the identifier begins 7b0f0b03, original retries preserve bytes and the shorter heavier branch still wins. In the bridge implementation replay scripts/m4/check.sh with the pinned upstream checkout, and use the fresh mining record on disposable Anvil. The archived proofs belong to a different earlier wallet.

### Recovery and outcomes

Tests can rerun in a new temporary directory. Keep the original wallet format and archived receipts. Review any implementation changes for compatibility before refreshing the separate test fingerprint.

The offline release runs passed 48 kernel tests, five deposit circuit tests, two native deposit tests and the separate ignored mining test. The mining fixture kept both ordinal bytes zero and accepted 18 projected messages while refusing 19. A lost acknowledgement produced a byte-identical retry. The branch at 131 beat the original at 132 and the deposit moved from 121 to 129. The shared wallet network was untouched.

The bridge guest replayed both fresh histories. The direct Anvil run paid once after a verifier migration and blocked a second mint when paid before cutover. The companion check.sh also passed for the separate archived wallet with genuine recursive proofs and Groth16 seals. These tests cover a local verifier replacement with matching states. They do not authorize a network upgrade.

## Milestone 4C. Bind an EVM destination to the trusted route

The [bridge plan](https://github.com/willpiam/hegemon-ethereum-bridge/blob/a83f8346df88d36c639d2184454f1ed316872fbc/hegemon-to-ethereum-relay-implementation/milestones.md#4c-settle-a-deposit-on-sepolia) calls for a separate Hegemon testnet with deposits disabled until a scheduled upgrade. Previously the kernel put chain 31337 into every deposit. Let the trusted route supply the EVM chain ID. Exercise Sepolia (11155111) entirely offline. Leave the node and wallet pinned to their existing Anvil fixture.

In `protocol/kernel/src/bridge/bridge_deposit.rs`, use the same nonzero destination in the deposit ID, authorization intent and public message. Compare the Sepolia bytes with the first public vector in the bridge repository at `hegemon-to-ethereum-relay-implementation/evidence/m4/deposits.json`. Preserve the existing Anvil vector and wire identifier. Review the source changes before updating the test fingerprint. Use the [local test commands](../docs/BRIDGE_DEPOSIT_TESTNET.md) to check the kernel, real spend proofs and native rejection of an unconfigured route.

- [x] 2026-12-29. Prove both destinations locally and reject a proof relabelled for the other chain.
- [x] 2026-12-29. Exercise candidate heights 120 and 121 in the isolated Anvil fixture, including rewind, pin migration and rejection of a changed schedule.
- [x] 2026-12-29. For the separate testnet, pin its own genesis and rehearse a height-based upgrade with historical replay. Leave that route inactive until the address, proof version and publication trial have been verified.

All 49 kernel tests, five deposit circuit tests and three native deposit tests passed. The wallet randomizes its two change outputs before encryption. A native test assumed the nonzero value always came first. It now recovers each output in its original slot and compares the pair of values after sorting. The wallet permutation and encryption are unchanged.

The fresh isolated miner recovered from a lost acknowledgement with identical bytes. The competing branch won at 131 against 132 and moved the same deposit from 121 to 129. The RISC Zero guest executed both histories. On Anvil the direct verifier paid 100,000,000 atoms once in each scenario, whether the fork came before or after payment. The separate bridge checks replayed archived Groth16 proofs. This rehearsal did not generate new header proofs or send any Sepolia transactions.

## Milestone 4C.4. Deliver a test payment to Sepolia


This continuation follows .agent/PLANS.md. The dedicated network owner wants a one-way lock of one valueless HGN, followed by a claim on a different computer using only the publicly served headers and messages. Use the existing full test wallet. Keep the public wallet testnet, mainnet, production registry and historical rules unchanged.

### Progress

- [x] 2026-12-30 05:05 UTC. Confirmed both dedicated peers agree, five verified contracts and seven finalized checkpoints from 200 to 357. The minimum remaining freshness was 636 seconds.
- [x] 2026-12-30 05:18 UTC. Built both opt-in binaries and passed six kernel checks. A private network namespace reopened both peers at 430. The validator authenticated all 430 headers and empty message lists. The copied full wallet synced to 430.
- [x] 2026-12-30 05:36 UTC. Both opt-in peers agreed at 447 and resumed mining. The node authority test passed. Giving the follower access to the public checksums let it resume from 431. The private wallet synced to 451. A clean public reader reconstructed the last pre-upgrade checkpoint, 357, from HTTPS and checked it against Sepolia.
- [ ] Verify the first fresh post-activation checkpoint from the independent claimant and the source before releasing the retained payment. The jobs behind bridge revision d3c6e53 run without an interactive operator.
- [ ] Check one inclusion and its independently delivered Sepolia payment.

### Surprises & Discoveries

The launch node used a separate patch for header bytes. The legacy export method refuses this protocol. Return the exact header and ordered message bytes on hash lookups in the dedicated loopback build, without enabling the legacy witness.

### Decision Log

On 30 December 2026 Bob selected an additional compile-time feature named bridge-4c-sepolia so default builds and the prior isolated rehearsals keep their original rules. Pin height 472, the verified settlement 0x6069DAE91c8d04B1C9b409d96dd976CBaBd6AA7F and the v1 relation in protocol/kernel/src/bridge/bridge_deposit/schedule.rs. Only the private author needs submission. The validator remains read-only.

### Context and plan of work

A checkpoint is a verified chain tip. The earlier work above defines the wallet journal and candidate height. Add a wallet command in wallet/src/bin/private_spend.rs to scan canonical blocks, spend one mature reward with fee 2,000 atoms, keep change private, and retry the same journaled bytes. Use node/src/native/rpc.rs to read a canonical block by hash and recompute its message commitment. The public exporter retains just those projections. The independent client checks them against the verified relay before building the two ancestry paths.

### Concrete steps and acceptance

In the Hegemon root, with Rust 1.91.1, run

    cargo test --release --locked --offline -p protocol-kernel --features bridge-4c-sepolia bridge_deposit
    cargo build --release --locked --offline -p hegemon-node -p wallet --bin hegemon-node --bin private-spend --features hegemon-node/bridge-4c-sepolia,wallet/bridge-4c-sepolia

Check both sides of the height boundary and rejection on a different chain, relation or genesis. Preserve the two data directories and check matching identities, proof of work and state before resuming the one miner. Verify the private wallet's journal after inclusion. Never generate a second spend on retry.

### Idempotence and recovery

Keep old binaries and a stopped database snapshot for pre-activation recovery. After activation use binaries enforcing the same schedule. If a peer disagrees stop mining and reconcile. If an acknowledgement is lost, synchronize the wallet before retrying. Never expose a wallet or RPC credential to the claim client or public evidence.

### Outcomes & Retrospective

Activation, deposit and claim remain separate checks. Only a canonical lock and a finalized single mint prove delivery.
