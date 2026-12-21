#!/usr/bin/env bash
# Run from a checkout with Rust 1.91.1 and the locked dependencies already cached.
# CARGO_TARGET_DIR may point to a trusted, isolated build cache. By default the
# source tree, build products, and test stores all go away together on exit.
set -euo pipefail
umask 077

here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
export GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=file RUSTUP_AUTO_INSTALL=0
pin=$(git -C "$repo" rev-parse --verify 'HEAD^{commit}')
toolchain=$(rustup which --toolchain 1.91.1 cargo)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
case $cargo_home in /*) ;; *) cargo_home=$PWD/$cargo_home ;; esac
work=$(mktemp -d "${TMPDIR:-/tmp}/hegemon-issuance.XXXXXXXX")
work=$(cd "$work" && pwd -P)
trap 'rm -rf -- "$work"' EXIT
target=${CARGO_TARGET_DIR:-$work/target}
case $target in /*) ;; *) target=$PWD/$target ;; esac
mkdir "$work/source" "$work/home" "$work/tmp"
echo "Testing committed source $pin in a disposable copy"
git -C "$repo" archive --format=tar "$pin" | tar -xf - -C "$work/source"
cd "$work/source"
cmp -s "$here/test_issuance.sh" scripts/maintenance/test_issuance.sh || {
    echo "Run the committed issuance driver" >&2
    exit 1
}

# Never inherit operator settings, wallet paths, RPC endpoints or mining flags.
# Cargo's offline mode also makes missing registry dependencies a hard failure.
offline() {
    env -i HOME="$work/home" TMPDIR="$work/tmp" PATH="${toolchain%/*}:$PATH" \
        CARGO_HOME="$cargo_home" CARGO_TARGET_DIR="$target" CARGO_NET_OFFLINE=true \
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" RAYON_NUM_THREADS=2 \
        CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
        RUST_TEST_THREADS=1 "$@"
}

# A misspelled filter alone would silently pass with zero tests. Check both
# the names actually executed and each group's independent count.
check_group() {
    local label=$1 count=$2 log="$work/tests.log"
    shift 2
    echo "Running $label ($count)"
    if ! offline cargo test --locked --offline --color never --lib "$@" >"$log" 2>&1; then
        cat "$log" >&2
        return 1
    fi
    sed -n '/^running [0-9]/,$p' "$log"
    python3 -I -B - "$label" "$count" "$log" "$@" <<'PY'
import json
from pathlib import Path
import re
import sys

label, count, path, *args = sys.argv[1:]
text = Path(path).read_text()
expected = [name for name in args[args.index("--") + 1:] if not name.startswith("--")]
observed = re.findall(r"^test (\S+) \.\.\. ", text, re.M)
counts = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored;", text, re.M)
if counts != [count] or len(set(expected)) != int(count) or sorted(observed) != sorted(expected):
    raise SystemExit(f"{label}: expected {count} exact tests {expected}, got {observed}")

if label == "development-lifecycle":
    schema = "hegemon.native-treasury-cadence-lifecycle.v1"
    line, = (row for row in text.splitlines() if schema in row)
    receipt = json.loads(line[line.index("{"):])
    checks = ("boundary_reorg", "miner_omission_preserved_accrual", "pending_separate_from_issued",
              "cold_restart", "independent_fresh_sync", "exact_canonical_rows")
    if not (receipt["schema"] == schema and receipt["status"] == "PASSED"
            and receipt["height"] == 180 and receipt["treasury_cadence_blocks"] == 60
            and receipt["maturity_blocks"] == 120 and receipt["production_authority"] is False
            and receipt["proof_components_generated"] == receipt["source_proof_units"] == 0
            and receipt["supply_digest"] == str(58 * 400_000_000 + 3 * 6_000_000_000)
            and receipt["canonical_first_treasury_commitment"] != receipt["orphan_treasury_commitment"]
            and all(receipt[key] is True for key in checks)):
        raise SystemExit("Unexpected Development cadence receipt")

if label == "public-issuance":
    cases = re.findall(r"PUBLIC_REWARD claim=(true|false) height=(\d+) ", text)
    if cases != [(claim, str(h)) for claim in ("true", "false") for h in (1, 59, 60, 61, 119, 120, 121)]:
        raise SystemExit("Incomplete public reward selection coverage")
PY
}

offline rustc -V
offline cargo -V
dev=(-p hegemon-node --no-default-features --features development-candidate,wallet/rpc-client,wallet/private-spend-dev-artifacts)
exact=(-- --test-threads=1 --exact --nocapture)

# Unmodified tests first. Only the disposable Development network exercises PoW,
# fork choice, restart and fresh replay. It uses its own synthetic test recipients.
check_group development-lifecycle 1 "${dev[@]}" "${exact[@]}" --ignored \
    native::treasury_lifecycle_tests::native_treasury_cadence_boundary_reorg_restart_and_fresh_sync
check_group development-controls 7 "${dev[@]}" "${exact[@]}" \
    native::poseidon2_v8_coinbase_tests::treasury_cadence_activation_is_exact_and_legacy_history_stays_valid \
    native::poseidon2_v8_coinbase_tests::treasury_cadence_rejects_early_missing_duplicate_zero_wrong_value_and_policy \
    native::poseidon2_v8_coinbase_tests::treasury_cadence_miner_forfeiture_fees_and_actual_supply_are_independent \
    native::poseidon2_v8_coinbase_tests::treasury_cadence_zero_batches_and_final_exhaustion_residual \
    native::pool_rpc_tests::pool_reward_reports_exact_split_recipient_maturity_and_orphan_status \
    native::pool_rpc_tests::pool_reward_unknown_absent_and_exact_parameter_grammar \
    native::poseidon2_v8_state::tests::reward_maturity_excludes_both_roles_until_h_plus_120_and_reorgs_release
check_group consensus-arithmetic 3 -p consensus "${exact[@]}" \
    treasury::tests::activation_and_fresh_genesis_boundaries_do_not_reaccrue_history \
    treasury::tests::exact_rounding_crosses_halving_and_pays_final_residual \
    treasury::tests::checked_bounds_and_branch_height_reconstruction
check_group release-pins 2 -p hegemon-node --no-default-features "${exact[@]}" \
    native::mainnet_launch_tests::v012_paid_schedule_does_not_refork_at_historical_boundaries \
    native::mainnet_launch_tests::v012_release_target_and_genesis_anchor

# This module needs private selector methods. Add it only to the archive copy,
# after all stock tests. Mainnet parameters are public inputs, never a live node.
cat scripts/maintenance/public_issuance.rs >> node/src/native/node_impl.rs
check_group public-issuance 1 -p hegemon-node --no-default-features "${exact[@]}" \
    native::node_impl::public_issuance_supplement::exact_release_reward_selection_without_authoring
echo "PASS $pin: 13 stock tests, 1 supplemental test, 14 public reward selections"
