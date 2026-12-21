# Recover a single expired ordinary payment rejected by Safe RPC


## Purpose / Big Picture


An operator with a verified history of one direct Safe-policy refusal can retire the retained payment without creating, exporting or submitting an action. The normal submit path should discover a disabled method while the payment is still local. The existing expiry command remains limited to unsubmitted candidates.


## Progress


- [x] (2026-12-20 19:39 UTC) Traced the issue on clean ea3c826dd4 and compared the v0.12.2 path.
- [x] (2026-12-20 19:47 UTC) Implemented preflight, historical evidence check, encrypted provenance and CLI.
- [x] (2026-12-20 19:54 UTC) Tested synthetic expiry, refusal and reorg behavior. Documented the operator requirements and addressed two independent reviews.


## Surprises & Discoveries


The CLI shares the submission-bytes handoff with export. A detached receipt and a retry after an acknowledgement can also produce SubmissionUncertain. The original journal contains no error record or operation type. Safe returns generic code -32602 before dispatch in node/src/native/rpc.rs. Neither that number nor an unspent balance authenticates the history.


## Decision Log


On 2026-12-20 the implementer chose to fail closed before disclosure using rpc_methods and an exact fresh tip check. Once the wallet hands out bytes or detaches a receipt, record exposure durably. Never use a later response to undo this marker. Only an operator who can independently establish the full historical provenance may use a single-attempt, explicit legacy retirement after sync and expiry. Preserve the original action and revive its hold on rollback.


## Context and Orientation


In wallet/src/bin/private_spend.rs the submit command calls the encrypted journal before RPC. In wallet/src/private_spend_journal.rs the journal holds the inputs, reference parent R and exact bytes. R+13 is the last eligible block, since the window applies to the next block's parent. The wallet must have processed that height on the same canonical branch. The current expiry checks already require every owned input unspent, an attached reference and no other live hold.


## Plan of Work


Keep existing on-disk status numbers unchanged. Append internal exposure and retirement distinctions and protect older readers via the metadata envelope in wallet/src/store.rs. Continue displaying existing statuses. Reuse the candidate checks under the writer lock. Parse a small local operator attestation with the exact original error and per-attempt bindings. Support a check before applying. Only read current node state to establish authority and sync. The recovery command must never request outbound bytes.


## Concrete Steps


In /private/tmp/hegemon-v0123-ready use a private temporary Cargo target and cached dependencies. Run cargo test --locked --offline -p wallet --lib store::private_spend_journal::expiry_tests:: and cargo test --locked --offline -p wallet --bin private-spend. Use only local synthetic fixtures and static RPC responses. Run rustfmt on edited Rust files, then git diff --check. Do not use live services or real wallets.


## Validation and Acceptance


Recreate a retained pre-upgrade uncertain row, test missing or ambiguous provenance, expiry immediately before and at R+13, wrong tip, conflicts and spent inputs, rollback, restart, terminal outbound rejection and byte preservation. Verify future preflight stops before handoff and prior disclosure or detachment excludes retirement.


## Idempotence and Recovery


Recheck the same attempt after an interrupted write. The guarded retirement cannot succeed twice. Preview can synchronize the wallet but cannot save a retirement. Wallet file changes use the existing encrypted atomic writer. Keep original encrypted backups offline.


## Artifacts and Notes


The existing expiry fixture builds local reward openings and framed synthetic actions without proving or sending. Release qualifications for the old commit do not extend to edited code.


## Interfaces and Dependencies


Use the existing Clap CLI, serde, jsonrpsee and wallet state mutex. No new dependencies, node changes, public gateway or consensus changes.

Initial plan, 2026-12-20. Recorded the applicability check and the provenance limits before implementation.


## Outcomes and retrospective


The encrypted StoredStatus codec preserves the old discriminants. A handoff writes ExposureRecorded. A legacy refusal uses RetiredDisabled. A retired action later seen on a detached branch becomes RetiredExposed, terminal and reserved indefinitely. Two independent reviewers identified this reorg case and a positional-array deserialization issue. Tests now include both, a conflicting replacement and rejection of unlabeled records. No external endpoint was used.

The complete original jsonrpsee 0.24.11 diagnostic can be a source for the operator record if independently correlated. A synthetic typed error displayed InvalidParams and data None for -32602. This is no evidence that a given user's payment or error satisfies the requirements. Wallet startup and sync can write before validation even during preview.

The focused tests passed on Apple Silicon. The wallet library had eight expiry and recovery tests, four restore tests and seventeen adjacent checks. The private-spend CLI had twenty-five passes. Five additional invalid CLI invocations stopped before unlock or transport. Fourteen governance tests passed. The terminal regression checks are local and use fabricated data. The release source inventory requires a new implementation directly above v0.12.2 followed by a separate inventory commit. Preserve the previous candidate and its receipts. No prior platform or production disposition is transferable.

To repeat the library checks after the commands above, use the following filters from the repository root.

    cargo test --locked --offline -p wallet --lib -- store::private_spend_recovery::tests::
    cargo test --locked --offline -p wallet --lib -- store::private_spend_journal::tests::private_spend_journal_ store::private_spend_history::tests:: store::private_spend_journal::tests::private_exported_body_survives_revived_native_hold_and_blocks_resubmission store::private_spend_journal::tests::private_prepared_and_native_proving_conflicts_cannot_acquire_export_capability private_spend_balance_excludes_reserved_inputs_and_releases_them restored_rpc_wallet_pins_exact_reward_chain_before_advancing fresh_birthday_checks_history_and_scans_a_replacement_after_rollback birthday_skipped_prefix_never_survives_interruption_or_replacement upgraded_rpc_wallet_

Revision on 2026-12-20. Added final regression results and clarified the historical evidence and writable preview boundaries after independent review.
