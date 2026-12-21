# SMZL production verification

This checkout contains no independent approval. The node, local build, source measurements, product checks and production authorization have separate scopes. Keep the approved historical registry unchanged. Its pre-mainnet identity cannot authorize this network. The version-specific registry identifies only the proposed subject.

## Reproducing the v0.12.3 source inventory

Use a clean checkout with full Git history. The governance refresh
`b15dc1ef0cabdbcfbb4b07b7380cd0b10cac3a0e` retains the original implementation
and its inventory `ci-source-v0123.json` following v0.12.2. The maintenance
implementation directly follows that refresh. Its child adds only
`config/mainnet/0.12/ci-maintenance-v0123.json`. Run from the repository root
at that child.

    python3 -I -B scripts/check_v012_ntime_inventory.py
    python3 -I -B scripts/test_check_v012_ntime_inventory.py
    python3 -I -B scripts/check_v012_release.py source
    python3 -I -B scripts/test_check_v012_release.py

The first command recomputes the inventory from the implementation commit.
It checks every previously tracked native input and all Rust sources in
`node`, `wallet` and `walletd`. To reproduce the inventory bytes separately,
run `python3 -I -B scripts/check_v012_ntime_inventory.py --measure` in a
clean checkout of the implementation commit. Save stdout outside the checkout
and compare it byte for byte with the added JSON. Both measurements carry
no approval. Use the combined native qualification path for this candidate.

## v0.12.3 maintenance distribution

Use `python3 -IB scripts/check_v012_release.py maintenance-review-inputs`.
This measures a distinct review subject. The default `review-inputs` below
still measures the full launch claim. The two are mutually exclusive.
Only the schema in the independently pinned index selects the verifier.
There is no environment or command-line selection during authorization.

For maintenance use `hegemon.smzl.maintenance-evidence.v1` with the same
tracked index, descriptors, decision structure and four targets. Bind G1–G6,
the source observations, G7 and every platform decision to this exact subject.
G6 covers public issuance and disposable actors. The full contract remains
the baseline for every obligation except the expressly scoped custody changes.
No official signing, restore, handoff or treasury address substitution is
permitted. An independent reviewer must check the entire diff, including
every policy, measurement and test file, plus both software inventories.

Use the exact 34 lifecycle flags in the measured subject. Omit
`treasury_payout` entirely. Replace official key restoration with an
independent disposable actor restore. Test the ordinary spend and threshold
features using disposable recipients and funds. The shared wallet readback
applies to the disposable role. Public fresh-node checks use the actual
pinned recipient. Keep all nine action proofs, six proof cases, reorg and
resubmission checks, native execution, policy and restart obligations.
Provide all named observations with separate, scope-bound logs. Include
the following regressions in the independently inspected evidence.

    python3 -IB scripts/test_v012_authorization.py
    python3 -IB scripts/test_v012_maintenance.py
    python3 -IB scripts/test_v012_isolated.py
    python3 -IB scripts/test_v012_reward.py
    bash scripts/maintenance/test_issuance.sh

Install Rust 1.91.1 before checking maintenance evidence or running these
tests. The reader builds a temporary digest adapter from its own locked
manifest under scripts/maintenance/digest. It uses the root lock's BLAKE3
library version and checksums. The last command needs the locked offline
Rust dependencies. It runs the
stock development-chain tests and a supplemental public-selector test
in a disposable copy. Neither those tests nor a height-zero run replaces
the paid histories.

### Isolated payment evidence

Only an independently pinned maintenance review may use
`hegemon.smzl.isolated-payments.v1` as its nested lifecycle record.
The production package and H0 records retain the original identity,
four distinct native programs, zero peers, mining disabled and Safe RPC.
Check the exact public treasury address and proof relation in both runs.
The Development fixture uses its own pinned chain, genesis, easy fixed
target and disposable actors. It exercises wallet construction, payment
and admission through native test APIs. The packaged CLI and its production
network do not perform the isolated payments. All 34 behavioral checks
remain in scope. Independent reviewers still check the named observations
and the provenance of each build, wallet role, replay and log.

Use the measured inventory commit. On each native host make two clean,
separate copies of the tree, with dedicated storage, no operator settings,
no peers and no external RPC. Append exactly the bytes of
`scripts/maintenance/isolated/capture.rs` to the end of
`node/src/native/solo_payout_rotation_lifecycle.rs` in the first copy.
Append only `replay.rs` from the same directory in the second copy. Build
each with the pinned compiler and locked offline inputs.

    cargo test --release --offline --locked -p hegemon-node --lib --no-default-features --features solo-payout-rehearsal --no-run

Run each resulting test binary with `--ignored --exact NAME --test-threads=1 --nocapture`.
Both names start with `native::treasury_lifecycle_tests::solo_payout_rotation::`.
Use `paid_maintenance` with a new empty records directory. Pass only the
267 public files in that directory to `replay_captured_maintenance`. Preserve
the raw output of each successful selector as capture.log or replay.log,
preceded by two SHA-256 lines for the test binary and the appended source
module. Use a space between each lowercase hash and its file name.
Keep any wallet or operator data outside the records and logs.

Neither Rust test writes isolated.json. The trusted host controller must
preserve both distinct binaries and record each process exit in a separate
capture.status or replay.status file. Use the actual program exit, including
when output goes through a pipe. From the clean measured checkout, run
the following on the same host with the target triple and paths of those
two binaries. HOST contains both logs, both status files and records/.

    python3 -IB scripts/record_v012_isolated.py --directory "$HOST" --target "$TRIPLE" --capture-binary "$CAPTURE_BIN" --replay-binary "$REPLAY_BIN"

This reads the binaries without executing them, compares their digests to
the logs, checks both status files and checks the replay input digest.
A build controller may emit the same receipt directly from these observations.
Preserve the raw build commands, compiler versions, machine and job identity,
source checkout, executable measurements, raw process statuses and isolation
evidence separately. Independent reviewers must authenticate those records.
The static reader checks byte and log consistency. Log text alone cannot
establish which programs ran, who built them or which machine ran them.

The controller writes isolated.json with schema
`hegemon.smzl.isolated-run.v1`, platform (Rust target triple), source_head,
source_index_tree, capture_sha256, replay_sha256, capture_log_sha256,
replay_log_sha256, records_sha256 and integer capture_exit and replay_exit.
Use the digest of the concatenated binary file digests in ASCII basename
order from the replay. Require two real, successful processes. Retain the
build and execution logs independently for review.

Collect these directories as macos-arm64, macos-x86_64, linux-x86_64 and
windows-x86_64 beneath INPUT. SCOPES contains LABEL-products.json and
maintenance-LABEL-h0.json from independently verified packaged runs.
Use an absolute fresh OUTPUT directory and the same producer as for H0.

    python3 -IB scripts/qualify_v012_isolated.py --input "$INPUT" --scopes "$SCOPES" --output "$OUTPUT" --producer "$PRODUCER"

This checks the production H0 join, source and test module hashes, ordered
block bodies, work, public funding and fees, event schedule, controls,
discarded branches, host receipts, reported replay results and distinct histories.
The history file uses one little-endian u32 size followed by each file in
ASCII basename order. Keep successful output only. The checker writes
component descriptors in a separate directory. It cannot issue approvals.
Any decision must be a direct child of the measured source. The trust
slot, G1–G7, individual observations, platform decisions and artifact
rechecks still apply. Never put the Development profile into a production
H0 record or a full launch claim.

### Packaged payment evidence

Use exactly the fields in `scripts/v012_maintenance.py` RUN_FIELDS for
each lifecycle. Its `public_rewards` descriptor pins one JSON record with
`scope_sha256`, `funding_sha256`, the exact `unexercised` list from
the measured subject, `batches`, `first_maturity`, `detached_body` and
`observations`. Supply a continuous
history from block 1 through a tip between 180 and 3,600 within the initial
subsidy epoch. The reader joins the 60-block allocations to the same bodies
as the action proofs. Each batch includes height, block_hash, body_sha256,
slot (zero-based), commitment (lowercase hex of the 56 wire bytes) and
action_sha256. Both replay tips must equal the final canonical block hash.
Retain the losing block 60 in the same format as a canonical body. It
must share block 59 and contain the specified losing reward. Pin separate
detach, immature, mature, restart and fresh_sync records. Each includes
a distinct raw log. The two replay records bind the ordered block hash
and body digest pairs plus the complete batch list.

For each of the nine named actions supply an `action_results` entry with
separate construction, admission and rejection descriptors. Each record
binds the exact binary, scope, action, carrier and proof digests, case,
reference parent, inclusion height and block. See `verify_execution` for
the event fields and selector mapping. Preserve the disposable builder's
selected mode, the node's proof and state acceptance, and the negative
control showing invalid proof rejection without a state change. Reviewers
must authenticate each underlying log. The private selector cannot be
inferred from the common carrier.

In maintenance only, include `header_hex` in every canonical and losing
body record. Use the 724 SCALE bytes of PowHeaderV2 in lowercase hex
without a prefix. The reader recomputes the action root and block hash.
Retain each execution capture as JSON in the referenced .log with
scope_sha256, product_sha256, event, integer exit 0 and output. The
capture must come from the observed process or its independent recorder.
Keep arguments, secrets, real wallet data and production credentials out.

* For construction, retain the subcommand, candidate line, exported
  digest and the post-inclusion attempts fields in `check_actions`.
  Capture the accepted RPC result, pending action digest and inclusion
  header view separately. Use a fresh isolated negative control on the
  reference parent, retaining the failed action descriptor, actual proof
  rejection result and identical before and after header views.
* For this rehearsal, start the losing branch at block 60. Record adoption
  of the higher-work winning branch at block 61. Keep both tip readbacks
  and the block 60 lookup after adoption. Record native mature-set results
  for the two commitments at tips 178 and 179. For each replay preserve
  the independent data directory identifier digest, final header view,
  complete canonical hash and body digest pairs and reward commitments.
  See `state_view` and `verify_execution` for the exact field projections.

Matching records alone cannot establish who ran the products or the
validity of a chain. Reviewers must authenticate the recorder, data
directory provenance, work and fork choice, and reproduce native
validation, including membership, before approving a decision.

For first_maturity record the first commitment, immature_tip at 178,
eligible_parent at 179, inclusion_height 180, detached_block and
detached_commitment of the losing allocation, and detached_excluded
set to true. Eligibility denotes the first permitted height only. Do not
spend the official note. Independently check the raw native log and
the underlying history for commitment recomputation, actual application,
maturity, losing-branch removal, proof checks, restart and fresh replay.
The Python reader checks public wire structure and linkage. It cannot
authenticate execution or verify the proof relation.

The distinct `hegemon.smzl.maintenance-authorization.v1` receipt permits
only reviewed software distribution and explicitly disclaims official
custody. Native acceptance requires replay of the whole decision against
the actual manifest. Use `--smzl-distribution` for the profile check.
The explicit `--private-spend-launch` check requires full launch authority.
The release workflow fetches full history and checks the implementation,
inventory and decision ancestry before packaging. Its tag must equal
the reviewed product version prefixed with `v`. Public cutover remains
separate.

## Full launch review

Run `python3 -I -B scripts/check_v012_release.py review-inputs` on a clean checkout. Save the output outside Git. Verify the complete checkout and diff, including the historical exclusions separately bound by scripts/check_v012_scope.py. The source projection hashes the sorted JSON map of Git paths to mode and SHA-256. Only the single pinned digest assignment in scripts/check_v012_release.py is normalized to None. Release evidence has its own closed path and hash inventory. Preserve the exact native inventory in `config/mainnet/0.12/smzl-build-inputs.sha256`, proof grammar, chain ID, genesis, treasury allocation, ASERT anchor, network profile and proof source digest.

Independent maintainers must review the new verifier and evidence format before approving any pin. The only allowed root is release-evidence/v0.12-production/review.json. Its exact SHA-256 belongs in the reviewed checker, never an environment variable or an argument. The root schema is hegemon.smzl.production-evidence.v1. It binds the measured subject, named producer, six actual gate records, supporting observations, independent G7 decision and all four native platform decisions. See scripts/v012_authorization.py for field names. Hash canonical sorted compact JSON with SHA-256 for decision subjects. The source scope includes the producer. G7 binds that scope, all gate pins and all supporting observations. Each platform decision binds the source scope, G7 and that platform record excluding its own review. Reviewers must authenticate provenance, endpoints, assumptions, independence and the exact scope of the retained logs before pinning. Checksums alone cannot establish authorship.

Supply only reviewed public evidence. Every descriptor includes path, bytes and sha256. Records must be regular tracked files. Use exact compiler readouts, the PR205 F1/F4 contract, current formal and policy closure, native source deltas and current dependency evidence. Each target needs all four products, actual H0 and fresh lifecycle evidence including the paid path, canonical bodies, proof and carrier bytes, rollback, resubmission, restart and fresh sync. A five-case backend receipt or a historical CPU store cannot supply this evidence. The full lifecycle requires 35 gates. The single-key external harness supplies only 26. The nine approval and finalization cases and composite custody, substitution and policy evidence remain independent obligations. No disposition equating public readback or a disposable payout spend to an official treasury spend is implemented. A single-key composite successor requires separate semantic review and verification before it can supply missing obligations. Do not obtain official keys to complete these tests.

## Lifecycle evidence

The full run needs nine distinct action records covering six proof cases. Use the exact action_cases map in review-inputs. Retain both fee actions, both locks, claim, refund, both approvals and finalization. For each, supply the original action, carrier and proof, the wallet verification result, the final inclusion height and block hash, and the parent reference encoded in the carrier. Each canonical_bodies entry pins a JSON record containing scope_sha256, height, block_hash, parent_hash, body_hex and body_sha256. Retain the raw SCALE vector from the native chunk readback in lowercase hexadecimal, starting at height one. The verifier checks ancestry, reference and byte inclusion. Cryptographic and state validation still require actual independent execution.

The historical lifecycle runner consumes an older authorization and records body digests. It cannot supply this new evidence. Prepare observations in a separate unapproved environment, without treating a successful measurement as a production decision. Never substitute a test treasury for the pinned one.

## What the gate checks

The final source command is `python3 -I -B scripts/check_private_spend_launch_authorization.py --require-authorized`. Repeat with `--artifact-manifest target/release/hegemon-release-artifacts.json` on each native host, using the corresponding target directory on Intel macOS. The stock verifier binds actual HEAD, index, full source hash, lock, paths, sizes and binary hashes. The reviewed product projection excludes only the commit-dependent source fields. The receipt binds those live fields and the exact raw manifest separately. Rebuild and compare after the reviewed commit. The private crypto profile repeats authorization and the shell rechecks the result. A zero child exit or partial JSON cannot supply approval. None of these steps authorizes public cutover.

Since v0.12.2 the tag workflow fetches full history for the source gate,
checks the v0.12 inventory and ancestry, and pins the Elan installer
URL to commit `36ddaff586712bd1b667caf5ee2a55137eb5a89a`. The installer
checksum, publication gates and 36-file asset layout are unchanged. The
release contract and CI policy bind the updated workflow bytes.

After independently authenticating the complete assembly, run
`python3 -I -B scripts/prepare_v012_companion.py create --assets PATH --directory NEW`,
then repeat with `verify` and the same paths. The separate local companion
contains network inputs, release notes and reconstructed build manifests.
It includes no executable helper and leaves the tag assets untouched.
Independent release owners decide whether to distribute it.
