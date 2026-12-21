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
- [ ] Complete independent review and four-platform builds.
- [ ] Collect one successful build, bind isolated evidence and verify both drafts.
- [ ] Promote the recorded drafts and verify the public digests and targets.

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

Pending the independent review, build and public verification.
