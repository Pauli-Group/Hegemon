#!/usr/bin/env bash
set -euo pipefail

if [ -d "${HOME:-}/.elan/bin" ]; then
  export PATH="${HOME}/.elan/bin:$PATH"
fi

usage() {
  cat <<'EOF'
Usage: ./scripts/check-core.sh [lint|test|test-base|test-transaction-lib|test-transaction-integration|test-wallet|test-wallet-base|test-wallet-multisig-setup|test-wallet-multisig-builders|test-node|test-node-default|test-node-minimal|test-asert|build|all]

lint   Run the default formatting and lint gate.
test   Run the default fast Rust test gate.
test-base        Run the shared crypto, consensus, network, protocol, bridge, and policy tests.
test-transaction-lib Run the transaction-circuit library tests.
test-transaction-integration Run the transaction-circuit integration tests.
test-wallet      Run the wallet tests.
test-wallet-base Run wallet tests, including fail-closed multisig routes.
test-wallet-multisig-setup Run the multisig setup authorization rejection regression.
test-wallet-multisig-builders Run the multisig value-lock authorization rejection regression.
test-node        Run both hegemon-node library feature profiles.
test-node-default Run the default hegemon-node library feature profile.
test-node-minimal Run the no-default-features hegemon-node library profile.
test-asert       Run isolated ASERT activation and arithmetic regressions.
build  Build the release node, wallet, and walletd binaries.
all    Run lint, test, and build gates.
EOF
}

run_lint() {
  python3 -I -B scripts/test_check_qualified_formatting.py
  python3 -I -B scripts/test_check_qualified_clippy.py
  local formatting_checker=scripts/check_qualified_formatting.py
  if [ -f config/ntime-rolling-v0115.json ]; then
    python3 -I -B scripts/test_check_ntime_candidate_formatting.py
    formatting_checker=scripts/check_ntime_candidate_formatting.py
  elif [ -f config/combined-upgrade-candidate-20261108.json ]; then
    formatting_checker=scripts/check_combined_candidate_formatting.py
  fi
  python3 -I -B "$formatting_checker" --manifest workspace
  python3 -I -B "$formatting_checker" --manifest htlc
  python3 -I -B "$formatting_checker" --manifest proof-backend
  python3 scripts/check_native_startup_policy.py
  python3 -B scripts/check_smallwood_v5_candidate_gate.py
  # Keep correctness and suspicious-code diagnostics blocking. Style and unused
  # experimental/replay helpers remain visible warnings, not protocol rewrites.
  python3 -I -B scripts/check_qualified_clippy.py \
    -p hegemon-node \
    -p protocol-kernel \
    -p protocol-shielded-pool \
    -p wallet \
    -p network \
    -p consensus \
    -p consensus-light-client \
    -p synthetic-crypto \
    -p transaction-circuit \
    -p block-circuit \
    -p cashvm-bridge \
    --all-targets
  python3 -I -B scripts/check_qualified_clippy.py \
    -p superneo-backend-lattice \
    -p superneo-hegemon \
    -p superneo-bench \
    -p native-backend-ref \
    -p native-backend-timing \
    --all-targets
}

prepare_test_environment() {
  export PROPTEST_CASES="${PROPTEST_CASES:-${PROPTEST_MAX_CASES:-64}}"
  unset PROPTEST_MAX_CASES
}

run_test_base() {
  prepare_test_environment
  # Full-history live identity and inventory, then authenticated historical positives.
  python3 -I -B scripts/check_v012_release.py source
  python3 -I -B scripts/check_v012_ntime_source.py
  python3 -I -B scripts/test_check_v012_ntime_source.py
  python3 -I -B scripts/test_check_v012_ntime_candidate.py
  python3 -I -B scripts/check_v012_ntime_inventory.py
  python3 -I -B scripts/test_check_v012_ntime_inventory.py
  python3 -I -B scripts/check_v012_ntime_history.py \
    scripts/test_check_ntime_rolling_source.py scripts/check_ntime_rolling_source.py \
    scripts/test_check_ntime_rolling_candidate.py
  cargo test -p synthetic-crypto
  cargo test -p consensus-light-client
  cargo test -p consensus
  cargo test -p block-circuit
  cargo test -p network
  cargo test -p protocol-kernel
  cargo test -p protocol-shielded-pool
  cargo test -p cashvm-bridge
  cargo test --test security_pipeline -- --nocapture
  python3 -B scripts/check_release_launcher_policy.py >/dev/null
  python3 -B scripts/test_check_release_launcher_policy.py
  python3 -B scripts/test_release_launcher_boundaries.py
  python3 -B scripts/test_release_artifact_manifest.py
  python3 -I -B scripts/test_qualify_combined_upgrade.py
  python3 -I -B scripts/test_qualify_ntime_rolling.py
  python3 -I -B scripts/test_package_v0115_release.py
  python3 -I -B scripts/test_prepare_v0115_release.py
  python3 -I -B scripts/test_check_v0115_crypto_consumer.py
  python3 -B scripts/test_check_release_crypto_profile.py
  python3 -B .agent/hardening/smallwood-pqc-zk/test_strict_profile.py
  python3 -B scripts/test_check_smallwood_v5_candidate_gate.py
  python3 -B scripts/check_smallwood_v5_candidate_gate.py
  python3 -B -m unittest discover -s scripts/tests -p test_rp05_crosshost_supervisor.py
  python3 -B scripts/test_bitcoin_asic_stratum.py
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}" cargo test --locked \
    --manifest-path experimental/htlc-prototype/Cargo.toml
}

run_test_transaction_lib() {
  prepare_test_environment
  # Release allocator state between selected tests. Inactive asset/recovery and
  # historical split-route qualifications remain separate coordinator runs;
  # active HGN/policy/HTLC tests stay required. No deferred run is a pass.
  python3 -I -B scripts/test_isolate_transaction_lib.py
  python3 -I -B scripts/isolate_transaction_lib.py \
    --skip private_multisig_accumulator::tests::private_multisig_accumulator_matches_lean_vectors \
    --skip proof::tests::lean_generated_transaction_proof_wrapper_wire_vectors_match_production \
    --skip smallwood_frontend::tests::lean_generated_smallwood_candidate_wrapper_admission_vectors_match_production \
    --skip smallwood_frontend::tests::lean_generated_smallwood_production_constraint_maps_match_every_production_row \
    --skip smallwood_frontend::tests::lean_generated_legacy_level5_transcript_binding_vectors_match_runtime_codec \
    --skip asset_recovery_capsule_v1::tests::actual_graph_rejects_wrong_secret_owner_commitment_and_ciphertext \
    --skip asset_recovery_capsule_v1::tests::segment_graphs_repeat_opening_checks_and_cover_exact_chacha_stream \
    --skip asset_recovery_chacha_v1::tests::four_block_240_byte_graph_matches_host_and_rejects_mutations \
    --skip asset_recovery_geometry_v1::emit_exact_graph_costs \
    --skip asset_spend_v1::tests::asset_spend_combined_graph_reuses_policy_for_all_operations \
    --skip asset_spend_v1::tests::asset_spend_combined_policy_credentials_cover_entire_reference_window \
    --skip asset_spend_v1::tests::asset_spend_credential_horizon_covers_later_policy_branch \
    --skip asset_spend_v1::tests::asset_spend_policy_height_authority_and_release_are_mandatory \
    --skip asset_spend_v1::tests::asset_spend_recovery_shares_nullifier_and_cannot_bypass_current_policy \
    --skip asset_spend_v1::tests::asset_spend_policy_credentials_bind_full_owner_and_zero_change \
    --skip smallwood_frontend::tests::lean_generated_smallwood_verifier_statement_projection_vectors_match_production \
    --skip smallwood_recursive::tests::lean_generated_smallwood_recursive_envelope_wire_vectors_match_production \
    --skip smallwood_htlc_transport::tests::strict_source_projection_stays_inside_independent_carrier_cap
  # Compile the isolated facade against the current native engine and check
  # public binding plus signed/durable host HTLC admission. Large experimental
  # proof generation remains an explicit qualification step, not a CI loop.
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}" cargo test --locked \
    --manifest-path experimental/htlc-prototype/proof-backend/Cargo.toml \
    --test binding --test reference_workflow
}

run_test_transaction_integration() {
  prepare_test_environment
  cargo test -p transaction-circuit --test security_fuzz
  cargo test -p transaction-circuit --test smallwood_public_statement_binding
  cargo test -p transaction-circuit --test transaction
}

run_test_wallet() {
  prepare_test_environment
  cargo test -p wallet
}

run_test_wallet_base() {
  prepare_test_environment
  cargo test -p wallet
}

run_test_wallet_multisig_setup() {
  prepare_test_environment
  ./scripts/run_exact_cargo_lib_test.sh wallet \
    tx_builder::tests::multisig_setup_builder_fails_closed_without_fresh_authority
}

run_test_wallet_multisig_builders() {
  prepare_test_environment
  ./scripts/run_exact_cargo_lib_test.sh wallet \
    tx_builder::tests::multisig_value_lock_fails_closed_without_fresh_authority
}

run_test_node_default() {
  prepare_test_environment
  cargo test -p hegemon-node --lib
  run_test_asert
}

run_test_node_minimal() {
  prepare_test_environment
  cargo test -p hegemon-node --lib --no-default-features
}

run_test_asert() {
  prepare_test_environment
  cargo test --locked -p consensus-light-client --lib
  cargo test --locked -p consensus-light-client --test asert_formal
  cargo check --locked -p consensus-light-client --no-default-features
  cargo test --locked -p hegemon-node --lib --features asert-rehearsal asert_
}

run_test_node() {
  run_test_node_default
  run_test_node_minimal
}

run_test() {
  run_test_base
  run_test_transaction_lib
  run_test_transaction_integration
  run_test_wallet
  run_test_node
}

run_build() {
  ./scripts/build_release_artifacts.sh
}

case "${1:-all}" in
  lint)
    run_lint
    ;;
  test)
    run_test
    ;;
  test-base)
    run_test_base
    ;;
  test-transaction-lib)
    run_test_transaction_lib
    ;;
  test-transaction-integration)
    run_test_transaction_integration
    ;;
  test-wallet)
    run_test_wallet
    ;;
  test-wallet-base)
    run_test_wallet_base
    ;;
  test-wallet-multisig-setup)
    run_test_wallet_multisig_setup
    ;;
  test-wallet-multisig-builders)
    run_test_wallet_multisig_builders
    ;;
  test-node)
    run_test_node
    ;;
  test-node-default)
    run_test_node_default
    ;;
  test-node-minimal)
    run_test_node_minimal
    ;;
  test-asert)
    run_test_asert
    ;;
  build)
    run_build
    ;;
  all)
    run_lint
    run_test
    run_build
    ;;
  *)
    usage >&2
    exit 1
    ;;
esac
