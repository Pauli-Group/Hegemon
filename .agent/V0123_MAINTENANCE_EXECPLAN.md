# Qualify v0.12.3 without operating the treasury

This living plan follows .agent/PLANS.md.


## Purpose and context

The public node must issue the scheduled reward to the exact published recipient. A routine distribution should have no need for a real treasury withdrawal or backup. Starting from b15dc1ef0cabdbcfbb4b07b7380cd0b10cac3a0e, bind that narrower claim to its own decision format. Keep the complete production launch claim available. Neither measurement grants permission to publish.


## Progress

- [x] 2026-12-21 00:18Z. Verified the original 35 lifecycle flags and located the separate official restore requirement.
- [x] 2026-12-21 00:24Z. Implemented distinct source, decision and native verification and controls.
- [x] 2026-12-21 00:34Z. Five independent Daybreak reviews completed on the first pin. Separated the launch selector from distribution, bound the release tag and full history, joined typed action and replay logs and the detached block, and took the helper from the committed archive. Added workflow regressions.
- [x] 2026-12-21 00:46Z. Second review led to retained native header checks and structured process readbacks. Exact test transcripts reproduced the 13 stock results. Added a zero-rho regression and checked the digest helper against the pinned root dependencies.
- [ ] Repeat independent review and native platform qualification on the new measurement. Preserve results separately from the frozen source.


## Surprises & Discoveries

The source authorization checks run even in shallow tag checkouts. Git history is available for the separate complete inventory check. Both have to bind the same maintenance scope. The v0.12.2 treasury rule and public address already match this patch.


## Decision Log

On 2026-12-21 the maintainer asked for public reward checks without operating the treasury. Separate the official key restore and payment from this software claim. Preserve the paid ordinary, lock, approval and finalization cases, their rollback and replay, and all independent source and platform reviews. Select the contract only from the reviewed, hash-pinned index. Make the public actor immutable. Use disposable identities for private restore and payment tests.


## Plan of Work and milestones

First add scripts/v012_maintenance.py and scripts/v012_reward.py. The first restricts the eligible release, derives a versioned subject and checks additional public evidence. The second verifies the public reward fields in each scheduled native body. Integrate them in scripts/v012_authorization.py and scripts/check_v012_release.py. Bind the selected profile explicitly in scripts/check_release_crypto_profile.py and scripts/security-audit.sh. Keep the existing dispatcher and tag jobs. A missing decision must still stop the release.

Then update the full-history inventory in scripts/check_v012_ntime_inventory.py, the source hashes in scripts/check_v012_scope.py and the release-candidate.json control list under config/mainnet/0.12. Record actual governance test results and refresh the pending inputs in config/formal-security-blueprint.json. Retain the previous source inventory and add the new measurement in a separate commit. Verify source eligibility and both lists of review inputs.

Finally run independent Daybreak reviews against the exact change, resolve findings and test the final pin on Apple Silicon, Intel macOS, Windows and Linux. Measure native packages and isolated genesis checks. Assemble privately and verify the retained evidence. Keep platform receipts separate from paid histories and approval.


## Concrete steps and acceptance

Use Python 3, Git with full local history and the pinned Rust toolchain at the repository root. No service or real wallet is needed.

    python3 -IB scripts/test_v012_maintenance.py
    python3 -IB scripts/test_v012_reward.py
    bash scripts/maintenance/test_issuance.sh
    python3 -IB scripts/check_v012_ntime_inventory.py --measure

Capture the final command outside the checkout at the implementation commit. Add its output alone as config/mainnet/0.12/ci-maintenance-v0123.json. On that clean commit run the following commands.

    python3 -IB scripts/check_v012_ntime_inventory.py
    python3 -IB scripts/check_v012_release.py maintenance-review-inputs
    python3 -IB scripts/check_v012_release.py review-inputs
    python3 -IB scripts/check_private_spend_launch_authorization.py --require-authorized

Expect 34 maintenance and 35 full flags, separate subjects, no automatic approval, and an explicit denial on the final command. Test wrong inputs and missing records. Require passing public issuance cases at blocks 60 and 120, a development fork and a fresh 180-block import. Never treat these as an official withdrawal.


## Idempotence, interfaces and recovery

Use a clean separate worktree. Repeat measurements into new directories, retaining failures. Recreate the implementation directly on the pinned parent if a correction changes the measured tree. Derive the subject from checked-in policy and measured products. Source inputs, the paid lifecycle, public observations, votes and executable hashes must all match the selected contract. No environment switch, review argument or build outcome substitutes for a decision.


## Outcomes & Retrospective

The local qualification report will retain final commit identities, review results and logs separately so closing the packet cannot mutate the reviewed source.

Initial plan recorded on 2026-12-21 to separate software testing from custody.

2026-12-21. The synthetic 180-block join passed, and both formats rejected mixed subjects. Retain final review and build outcomes separately to keep the measured commit immutable.

## Isolated payment revision

The 196bad61db candidate coupled production proof identity to the network where a fee is paid. Its four disposable Development runs passed without qualifying. Preserve that candidate separately. Build a new implementation directly on the measured b15dc1ef0c parent with its own inventory child. No user assets are needed.

- [x] Reproduced the history and fee mismatch in the old receipts and independently replayed a separate capture.
- [ ] Bind the published funding destination and source proof relation to the isolated fixture. Keep production binary and genesis records. Require 267 raw frames, ordered actions, controls and a separately built native verifier on each host. Reject substitutions, partial executions, missing controls, reused histories and attempts to authorize launch.
- [ ] Correct the scoped model descriptions and vector coverage. Refresh the governed digests, rerun checks and submit the exact diff to independent readers.
- [ ] Rebuild and qualify all four targets in clean private storage. Reconcile the separate source and platform decisions before any release tag.

The new check is a second way to establish payment behavior within the reviewed maintenance contract. Test-only source is appended only to disposable node test copies. A binary supplied by an evidence record is never executed by the release checker. Keep the test and package executables distinct. Source, packaged H0, issuer, reviewer, raw histories, test modules and all log references must match. The caller cannot select a weaker launch path. Preserve full launch requirements, the production source and artifact decisions, and the refusal on absent evidence. See docs/releases/SMZL_REVIEW.md for the replay commands and acceptance checks.
