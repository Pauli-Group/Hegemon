# Rehearse the dedicated bridge upgrade

This living plan follows .agent/PLANS.md and extends .agent/milestone-4-testnet-deposit.md. Update it with each result.

## Purpose / Big Picture

A wallet should lock test HGN only once the dedicated chain has an approved Ethereum destination. Both the wallet and every validator must agree on the first block that can contain a deposit, even after a fork. Prove this in disposable databases. The running chain and ordinary builds must keep rejecting deposits.

## Progress

- [x] 2026-12-29 21:52 UTC. Inspected the old Anvil-only gate and identified the old wallet pins, test-only action projection and missing RPC admission path.
- [x] 2026-12-29 22:07 UTC. Wired the wallet and node to the same empty schedule. Checked the dedicated manifest against its launch digest.
- [x] 2026-12-29 22:27 UTC. A disposable copy used the scheduled Sepolia route with a synthetic settlement address. The original node rejected all tested heights. The non-fixture feature build passed cargo check.

## Surprises & Discoveries

The old delivery test used direct peer staging. It could not catch a disagreement between the wallet and the JSON request parser. The author and validator on the CCX33 intentionally expose no submission method.

The private request parser now recognizes deposits. The test for the earlier prohibition needs separate assertions for syntax and public submission policy. Native unit tests embed files from other network fixtures, so the isolated build includes those compile-time inputs as well. The test runner checks that one test passed and actually selected the dedicated chain.

## Decision Log

On 29 December 2026 Bob chose a source-controlled schedule with no runtime override. A height, settlement address and relation ID (the identifier of the debit proof rules) form a release decision. A transaction cannot supply that decision. The old Anvil authorization remains confined to node tests. A local rehearsal can substitute a test address in a disposable build, with no network tasks or credentials.

## Outcomes & Retrospective

The existing network stays unchanged. A real schedule needs the verified deployment and a passing publication trial. The trial requires seven finalized acceptances including six consecutive replacements, each with at least five minutes left on its predecessor.

A real mined reward funded a 100,000,000-atom lock at height 121. Change was 299,998,000 atoms and the fee was 2,000. A lost reply and byte-identical resubmissions produced one pending entry. The peer discarded the deposit on a competing branch, then accepted its original bytes at 129. A shorter branch at 131 overtook height 132 by work. Replay matched the winning chain. This exercised the private dispatcher in-process, with no live transport, Ethereum transaction or service migration.

## Context and Orientation

The protocol kernel defines the destination and public lock. The wallet reserves two inputs, proves a debit, and saves one exact action in its encrypted journal before sending it. A nullifier is the public tag preventing a note from being spent twice. Native admission checks the next block, mining and peer replay check each candidate block, and the wallet checks the block it is scanning. Replacing a branch must undo the lock and restore its reservation.

## Plan of Work

Add the dedicated network identifiers and height predicate to protocol/kernel/src/bridge/bridge_deposit. Select the same route in node/src/native/launch_v8_verifier/bridge_deposit.rs, the action projection in admission.rs and the wallet journal and scanner. Extend the private submission path in node_impl.rs and the exact request parser. Keep public submission unchanged. Reuse node/src/native/local_deposit_lifecycle.rs for an offline experiment.

## Concrete Steps

From the root, use the locked toolchain. Run cargo test --release --locked -p protocol-kernel --features bridge-deposit-testnet --lib and cargo test --release --locked -p hegemon-node --features bridge-deposit-fixtures --lib deposit. Run the offline upgrade rehearsal described in docs/BRIDGE_DEPOSIT_TESTNET.md. No remote host or key is required.

## Validation and Acceptance

Require rejection on a wrong chain, wrong proof, wrong destination or a pre-activation block. Admit the same canonical action through RPC twice after a lost reply with exactly one pending entry. Check mining, independent peer replay, rollback and reinclusion. Test both the overall message budget and the private proof budget. Confirm that checked-in source has no scheduled activation.

## Idempotence and Recovery

Use fresh temporary stores and a disposable full wallet. Do not point these tests at a running node. Repeating a run creates a new isolated history. A production release must retain all old rules at heights below the new boundary.

## Artifacts and Notes

The bridge repository records the dedicated launch manifest and chain pins under hegemon-to-ethereum-relay-implementation/evidence/m4/4c. No wallet or private journal belongs in those files.

## Interfaces and Dependencies

Use the existing kernel LocalRoute and V8 proof statement. Validate the network, manifest digest and genesis before selecting the route. No change to the proof encoding, proof backend or private spend procedure is necessary.

The implementation added private request parsing after the original delivery test exposed a gap in coverage. The rehearsal uses a one-day clock offset in the disposable build so a recent genesis can support historical test mining. No real clock changes.
