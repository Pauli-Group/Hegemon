# Distribute the v0.12.3 wallet and synchronization update

Maintain this ExecPlan on codex/maintenance-release according to .agent/PLANS.md.

## Purpose

Ship an update to existing SMZL users without activating a network. Users need a
backed-up wallet, a compatible node and verifiable packages. The release record
must identify the exact native products across both repositories.

## Progress

- [x] 2026-12-21 05:27 UTC. Identified both published v0.12.2 tags, their common
  controller e1694853a2, the four-commit candidate da3923ead3 and the isolated runs.
- [x] 2026-12-21 05:31 UTC. Checked the frozen scope, all 41 inputs and both
  historical profiles. Started native matrix 50735805749 at 25e9e34af7.
- [x] 2026-12-21 05:34 UTC. Reproduced the payment report digest. Confirmed
  both range and fallback paths on synthetic data with the same reopened tip.
- [x] 2026-12-21 06:14 UTC. All four native jobs passed at the first attempt.
  Daybreak rechecked the suite selectors and resolved the range evidence request.
- [x] 2026-12-21 06:20 UTC. Reproduced isolated evidence. Compared both
  drafts and all assets with the original archives. The independent record
  review supported distribution.
- [x] 2026-12-21 06:21 UTC. Both promotions passed. Verified both tags,
  latest releases, notes and asset inventories. Anonymous checksum downloads
  matched the assembled bytes.

## Surprises & Discoveries

The candidate launch workflow requires a production decision. The published
v0.12.2 update used a separate distribution controller. All 41 proof inputs
match, but the changed node also serves ranges, admits wallet requests and
handles forks. These paths need targeted regression coverage.

## Decision Log

Keep the product revision unchanged. Review every changed path and check every
tracked byte before executing product code. Retain the normal production gate
for changes to chain identity, dependency graph, consensus, proof or treasury.
Count the four independently replayed Development histories as functional
evidence at the product source revision. Check the actual distributed binaries
separately on their native platforms. No production keys or mining are needed.

## Plan of work and validation

1. In separate controller and product checkouts, run the scope tests, then
   python3 -IB scripts/check_maintenance_scope.py --source /path/to/product.
   Review the exact diff and test names. A wrong parent, path, byte, protected
   input or changed approval must stop the build.
2. Trigger release-maintenance.yml from the reviewed controller. Require one
   successful job per native platform. Verify archives, manifests, startup at
   genesis, retained proof checks and regression logs using collect_maintenance.py.
   Recheck payment components against the retained isolated histories. Record
   the reviewed workflow, run, component digest and asset hashes.
3. Use publish_maintenance.py as described in docs/releases/MAINTENANCE.md.
   Verify both drafts before a single record change. Verify both public tags
   and every digest afterwards. An existing different tag stops distribution.

## Idempotence and recovery

Keep original archives and receipts. Start collection in a fresh directory.
Resume only matching partial drafts. Never replace a published version.

## Outcomes & Retrospective

[Build 50735805749](https://github.com/Pauli-Group/Hegemon/actions/runs/50735805749)
passed 206 named tests and 35 proof checks on each host. The command selected
four range and eleven shallow-sync tests. A review question about the count
was resolved against the actual executable and the recorded test names.
A separate Development fixture exercised the wallet sync engine through H35
with both range support and a simulated missing method.

[Publication record](../config/maintenance/v0.12.3.json) at d1d8b04dec promoted
the same 44 assets to [Pauli-Group](https://github.com/Pauli-Group/Hegemon/releases/tag/v0.12.3)
and [HegemonProtocol](https://github.com/HegemonProtocol/Hegemon/releases/tag/v0.12.3).
Both tags resolve to da3923ead3a1496654495909ddb0b590c12aa4e3.
The SHA-256 of each SHA256SUMS file is
609895acaf93025440ee865b313c40145a198e12fef809e856b06479b529aa13.
No production decision, deployment or treasury transaction was made.

Revision note, 2026-12-21. Recorded actual hosted results and public readback
after promotion. The controller and product pins remain unchanged.
