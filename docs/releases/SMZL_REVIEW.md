# SMZL production verification

This checkout contains no independent approval. The node, local build, source measurements, product checks and production authorization have separate scopes. Keep the approved historical registry unchanged. Its pre-mainnet identity cannot authorize this network. The version-specific registry identifies only the proposed subject.

## Reproducing the v0.12.3 source inventory

Use a clean checkout with full Git history. The first commit directly follows
v0.12.2 (`86b7e5e8dd8f126a7d437acbc8e3eb60d92f8f38`) and contains the
node, wallet, installer, documentation and review input changes. The second
commit adds only `config/mainnet/0.12/ci-source-v0123.json`, measured from
the first commit. With the second commit checked out, run these commands
from the repository root.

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

## What reviewers receive

Run `python3 -I -B scripts/check_v012_release.py review-inputs` on a clean checkout. Save the output outside Git. Verify the complete checkout and diff, including the historical exclusions separately bound by scripts/check_v012_scope.py. The source projection hashes the sorted JSON map of Git paths to mode and SHA-256. Only the single pinned digest assignment in scripts/check_v012_release.py is normalized to None. Release evidence has its own closed path and hash inventory. Preserve the exact native inventory in `config/mainnet/0.12/smzl-build-inputs.sha256`, proof grammar, chain ID, genesis, treasury allocation, ASERT anchor, network profile and proof source digest.

Independent maintainers must review the new verifier and evidence format before approving any pin. The only allowed root is release-evidence/v0.12-production/review.json. Its exact SHA-256 belongs in the reviewed checker, never an environment variable or an argument. The root schema is hegemon.smzl.production-evidence.v1. It binds the measured subject, named producer, six actual gate records, supporting observations, independent G7 decision and all four native platform decisions. See scripts/v012_authorization.py for field names. Hash canonical sorted compact JSON with SHA-256 for decision subjects. The source scope includes the producer. G7 binds that scope, all gate pins and all supporting observations. Each platform decision binds the source scope, G7 and that platform record excluding its own review. Reviewers must authenticate provenance, endpoints, assumptions, independence and the exact scope of the retained logs before pinning. Checksums alone cannot establish authorship.

Supply only reviewed public evidence. Every descriptor includes path, bytes and sha256. Records must be regular tracked files. Use exact compiler readouts, the PR205 F1/F4 contract, current formal and policy closure, native source deltas and current dependency evidence. Each target needs all four products, actual H0 and fresh lifecycle evidence including the paid path, canonical bodies, proof and carrier bytes, rollback, resubmission, restart and fresh sync. A five-case backend receipt or a historical CPU store cannot supply this evidence. The full lifecycle requires 35 gates. The single-key external harness supplies only 26. The nine approval and finalization cases and composite custody, substitution and policy evidence remain independent obligations. No disposition equating public readback or a disposable payout spend to an official treasury spend is implemented. A single-key composite successor requires separate semantic review and verification before it can supply missing obligations. Do not obtain official keys to complete these tests.

## Lifecycle evidence

The full run needs nine distinct action records covering six proof cases. Use the exact action_cases map in review-inputs. Retain both fee actions, both locks, claim, refund, both approvals and finalization. For each, supply the original action, carrier and proof, the wallet verification result, the final inclusion height and block hash, and the parent reference encoded in the carrier. Each canonical_bodies entry pins a JSON record containing scope_sha256, height, block_hash, parent_hash, body_hex and body_sha256. Retain the raw SCALE vector from the native chunk readback in lowercase hexadecimal, starting at height one. The verifier checks ancestry, reference and byte inclusion. Cryptographic and state validation still require actual independent execution.

The historical lifecycle runner consumes an older authorization and records body digests. It cannot supply this new evidence. Prepare observations in a separate unapproved environment, without treating a successful measurement as a production decision. Never substitute a test treasury for the pinned one.

## What the gate checks

The final source command is `python3 -I -B scripts/check_private_spend_launch_authorization.py --require-authorized`. Repeat with `--artifact-manifest target/release/hegemon-release-artifacts.json` on each native host, using the corresponding target directory on Intel macOS. The stock verifier binds actual HEAD, index, full source hash, lock, paths, sizes and binary hashes. The reviewed product projection excludes only the commit-dependent source fields. The receipt binds those live fields and the exact raw manifest separately. Rebuild and compare after the reviewed commit. The private crypto profile repeats authorization and the shell rechecks the result. A zero child exit or partial JSON cannot supply approval. None of these steps authorizes public cutover.

The only change to the tag workflow since v0.12.2 pins the Elan installer
URL to commit `36ddaff586712bd1b667caf5ee2a55137eb5a89a`. The installer
checksum, publication gates and 36-file asset layout are unchanged. The
release contract and CI policy bind the updated workflow bytes.

After independently authenticating the complete assembly, run
`python3 -I -B scripts/prepare_v012_companion.py create --assets PATH --directory NEW`,
then repeat with `verify` and the same paths. The separate local companion
contains network inputs, release notes and reconstructed build manifests.
It includes no executable helper and leaves the tag assets untouched.
Independent release owners decide whether to distribute it.
