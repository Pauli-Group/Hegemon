#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FORMAL_MANIFEST="$ROOT/scripts/hegemon_formal_core/Cargo.toml"
if [ "$#" -gt 1 ]; then
  printf 'usage: %s [all|preflight|checker|lean|vectors|policy]\n' "$0" >&2
  exit 2
fi
MODE="${1:-all}"
case "$MODE" in
  all|preflight|checker|lean|vectors|policy) ;;
  *)
    printf 'usage: %s [all|preflight|checker|lean|vectors|policy]\n' "$0" >&2
    exit 2
    ;;
esac

GOVERNANCE_TESTS=(
  tests::governance_active_gate_evidence_rejects_matrix_mutation
  tests::governance_active_goal_rejects_authority_redirection
  tests::governance_active_goal_rejects_complete_at_partial_closure
  tests::governance_active_goal_rejects_string_only_gate_recipe
  tests::governance_blueprint_rejects_claim_authority_mismatch
  tests::governance_claims_accept_explicit_tombstone_against_pinned_baseline
  tests::governance_claims_reject_coordinated_deletion_without_tombstone
  tests::governance_claims_reject_tombstoned_required_conditional_target
  tests::governance_claims_reject_unexecuted_gate_record
  tests::governance_conditional_authority_cannot_be_marked_production_eligible
  tests::governance_conditional_matrix_track_rejects_closed_relabeling
  tests::governance_gate_evidence_rejects_incomplete_test_report
  tests::governance_gate_evidence_rejects_policy_source_mutations
  tests::governance_smallwood_conditional_tracks_remain_open_in_policy
)

run_stage() {
  [ "$MODE" = all ] || [ "$MODE" = "$1" ]
}

require_governance_test_inventory() {
  local expected_inventory
  local actual_inventory
  expected_inventory="$(printf '%s: test\n' "${GOVERNANCE_TESTS[@]}")"
  if ! actual_inventory="$(
    cargo test --quiet --manifest-path "$FORMAL_MANIFEST" --lib governance_ -- --list
  )"; then
    printf 'failed to enumerate the formal governance test inventory\n' >&2
    return 1
  fi
  if [ "$actual_inventory" != "$expected_inventory" ]; then
    printf 'formal governance test inventory drifted from the pinned 14-test set\n' >&2
    printf 'expected:\n%s\nobserved:\n%s\n' \
      "$expected_inventory" "$actual_inventory" >&2
    return 1
  fi
}

if [ -d "${HOME:-}/.cargo/bin" ]; then
  export PATH="${HOME}/.cargo/bin:$PATH"
fi
if [ -d "${HOME:-}/.elan/bin" ]; then
  export PATH="${HOME}/.elan/bin:$PATH"
fi

run_formal_core() {
  cargo run --quiet --manifest-path "$FORMAL_MANIFEST" -- "$@"
}

run_exact_lib_test() {
  local package="$1"
  local test_name="$2"
  shift 2
  "$ROOT/scripts/run_exact_cargo_lib_test.sh" "$package" "$test_name" "$@"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

require_pinned_model_checker() {
  local label="$1"
  local bin_var="$2"
  local sha_var="$3"
  local bin_path="${!bin_var:-}"
  local expected_sha="${!sha_var:-}"

  if [ -z "$bin_path" ]; then
    printf '%s requested but %s is unset; refusing to claim model-checker evidence\n' "$label" "$bin_var" >&2
    exit 2
  fi
  if [ -z "$expected_sha" ]; then
    printf '%s requested but %s is unset; refusing to claim unpinned model-checker evidence\n' "$label" "$sha_var" >&2
    exit 2
  fi
  if [ ! -x "$bin_path" ]; then
    printf '%s binary is not executable: %s\n' "$label" "$bin_path" >&2
    exit 2
  fi

  local actual_sha
  actual_sha="$(sha256_file "$bin_path")"
  if [ "$actual_sha" != "$expected_sha" ]; then
    printf '%s binary sha256 mismatch for %s\nexpected: %s\nactual:   %s\n' \
      "$label" "$bin_path" "$expected_sha" "$actual_sha" >&2
    exit 2
  fi
  printf '%s\n' "$bin_path"
}

printf '=== Hegemon formal-core gate ===\n'

if run_stage checker || run_stage preflight; then
printf '\n[0a/14] Checking the exact formal governance test inventory\n'
require_governance_test_inventory

printf '\n[0b/14] Executing the pinned formal governance test suite\n'
cargo test --quiet --manifest-path "$FORMAL_MANIFEST" --lib governance_

if [ "${HEGEMON_FORMAL_GATE_SELF_TEST:-0}" != 1 ]; then
  printf '\n[0c/14] Checking formal gate CLI and inventory fail-closed behavior\n'
  bash "$ROOT/scripts/test_formal_gate_cli_args.sh"
fi

printf '\n[0/14] Checking shipped native runtime dependency graph\n'
bash "$ROOT/scripts/check_native_runtime_dependencies.sh"

printf '\n[0d/14] Checking generated SmallWood production constraint table\n'
bash "$ROOT/scripts/check_smallwood_production_constraint_table.sh"

printf '\n[0e/14] Checking exact HGV8RP03 Lean relation-program components\n'
bash "$ROOT/scripts/check_poseidon2_v8_relation_program_components_lean.sh"

printf '\n[1/14] Checking formal-core checker formatting\n'
cargo fmt --manifest-path "$FORMAL_MANIFEST" -- --check

printf '\n[2/14] Running formal-core checker tests\n'
cargo test --quiet --manifest-path "$FORMAL_MANIFEST" -- \
  --skip tests::closed_track_propositions_match_independent_rust_policy
fi

if run_stage lean || run_stage preflight; then
printf '\n[3/14] Checking Lean formal proof kernel\n'
bash "$ROOT/scripts/check_lean_formal.sh"

printf '\n[3b/14] Checking elaborated closed-track proposition policy\n'
cargo test --quiet --manifest-path "$FORMAL_MANIFEST" \
  tests::closed_track_propositions_match_independent_rust_policy -- --exact

printf '\n[8/14] Checking active goal progress measure\n'
run_formal_core check-active-goal-progress "$ROOT/config/active-goal-progress.json"
fi

if run_stage vectors; then
printf '\n[4/14] Verifying Lean-generated Rust conformance vectors\n'
(
  cd "$ROOT/formal/lean"
  diff -u \
    "$ROOT/testdata/formal_core_vectors/poseidon2_v8_hash_kernel_refinement.json" \
    <(lake exe gen_poseidon2_v8_constraint_refinement_vectors)
  diff -u \
    "$ROOT/testdata/formal_core_vectors/poseidon2_v8_rp04_hash_kernel_refinement.json" \
    <(lake exe gen_poseidon2_v8_rp04_constraint_refinement_vectors)
  diff -u \
    "$ROOT/testdata/formal_core_vectors/poseidon2_v8_relation_program_transcript.json" \
    <(lake exe gen_poseidon2_v8_relation_program_vectors)
  diff -u \
    "$ROOT/testdata/formal_core_vectors/poseidon2_v8_semantic_adequacy.json" \
    <(lake exe gen_poseidon2_v8_semantic_adequacy_vectors)
)
run_exact_lib_test \
  transaction-circuit \
  smallwood_poseidon2_v8_hash_constraints::tests::lean_generated_v8_hash_kernel_refinement_vectors_match_source
# The Lean transcript above is historical. The active feed-forward KAT checks current
# source bytes, identity and unchanged proof caps; it is not Lean generation.
run_exact_lib_test \
  transaction-circuit \
  smallwood_poseidon2_v8_program::tests::feedforward_program_fixture_matches_source_identity_and_existing_proof_caps
LEAN_BRIDGE_VECTORS="$(mktemp)"
LEAN_BRIDGE_CHECKPOINT_OUTPUT_VECTORS="$(mktemp)"
LEAN_BRIDGE_LONG_RANGE_VECTORS="$(mktemp)"
LEAN_BRIDGE_HEADER_MMR_VECTORS="$(mktemp)"
LEAN_BRIDGE_HEADER_MMR_TRANSCRIPT_VECTORS="$(mktemp)"
LEAN_BRIDGE_FLYCLIENT_VECTORS="$(mktemp)"
LEAN_COMMITMENT_TREE_APPEND_VECTORS="$(mktemp)"
LEAN_DA_ROOT_VECTORS="$(mktemp)"
LEAN_SHIELDED_VECTORS="$(mktemp)"
LEAN_CONSENSUS_VECTORS="$(mktemp)"
LEAN_HEADER_VECTORS="$(mktemp)"
LEAN_MINER_IDENTITY_VECTORS="$(mktemp)"
LEAN_NATIVE_TX_LEAF_ADMISSION_VECTORS="$(mktemp)"
LEAN_POW_VECTORS="$(mktemp)"
LEAN_PROOF_POLICY_VECTORS="$(mktemp)"
LEAN_PROVEN_BATCH_BINDING_VECTORS="$(mktemp)"
LEAN_RECEIPT_ROOT_ADMISSION_VECTORS="$(mktemp)"
LEAN_RECURSIVE_BLOCK_ADMISSION_VECTORS="$(mktemp)"
LEAN_RECURSIVE_BLOCK_V2_VERIFIER_SURFACE_VECTORS="$(mktemp)"
LEAN_RECURSIVE_PUBLIC_REPLAY_VECTORS="$(mktemp)"
LEAN_RECURSIVE_SEMANTIC_INPUT_VECTORS="$(mktemp)"
LEAN_STATEMENT_ANCHOR_ADMISSION_VECTORS="$(mktemp)"
LEAN_SUPPLY_VECTORS="$(mktemp)"
LEAN_TREASURY_BATCH_SUPPLY_VECTORS="$(mktemp)"
LEAN_SUPPLY_INVARIANT_VECTORS="$(mktemp)"
LEAN_TREE_TRANSITION_VECTORS="$(mktemp)"
LEAN_VERSION_POLICY_VECTORS="$(mktemp)"
LEAN_ACTION_ORDER_VECTORS="$(mktemp)"
LEAN_ACTION_REQUEST_PROJECTION_ADMISSION_VECTORS="$(mktemp)"
LEAN_ACTION_REQUEST_RAW_JSON_PROJECTION_VECTORS="$(mktemp)"
LEAN_ATOMIC_COMMIT_MANIFEST_ADMISSION_VECTORS="$(mktemp)"
LEAN_ACTION_HASH_ADMISSION_VECTORS="$(mktemp)"
LEAN_ACTION_ROOT_TRANSCRIPT_VECTORS="$(mktemp)"
LEAN_ACTION_STATE_EFFECT_VECTORS="$(mktemp)"
LEAN_ACTION_STREAM_EFFECT_VECTORS="$(mktemp)"
LEAN_ACTION_PLAN_APPLICATION_ADMISSION_VECTORS="$(mktemp)"
LEAN_ACTION_WIRE_REPLAY_PROJECTION_ADMISSION_VECTORS="$(mktemp)"
LEAN_ANNOUNCED_BLOCK_ADMISSION_VECTORS="$(mktemp)"
LEAN_BLOCK_INDEX_RELOAD_VECTORS="$(mktemp)"
LEAN_CANONICAL_STATE_RELOAD_VECTORS="$(mktemp)"
LEAN_BRIDGE_REPLAY_RELOAD_VECTORS="$(mktemp)"
LEAN_PENDING_ACTION_RELOAD_VECTORS="$(mktemp)"
LEAN_ACTION_SCOPE_ADMISSION_VECTORS="$(mktemp)"
LEAN_BLOCK_ACTION_VALIDATION_VECTORS="$(mktemp)"
LEAN_BLOCK_ACTION_REPLAY_PUBLICATION_VECTORS="$(mktemp)"
LEAN_PENDING_ACTION_FIELD_PROJECTION_VECTORS="$(mktemp)"
LEAN_BRIDGE_ACTION_PAYLOAD_ADMISSION_VECTORS="$(mktemp)"
LEAN_BRIDGE_ACTION_RESOURCE_ADMISSION_VECTORS="$(mktemp)"
LEAN_BRIDGE_MINT_REPLAY_POLICY_VECTORS="$(mktemp)"
LEAN_BRIDGE_MINT_PAYLOAD_ADMISSION_VECTORS="$(mktemp)"
LEAN_BRIDGE_MINT_PAYLOAD_RAW_ADMISSION_VECTORS="$(mktemp)"
LEAN_BRIDGE_VERIFIER_REGISTRATION_POLICY_VECTORS="$(mktemp)"
LEAN_BRIDGE_WITNESS_BACKSCAN_VECTORS="$(mktemp)"
LEAN_BRIDGE_WITNESS_EXPORT_ADMISSION_VECTORS="$(mktemp)"
LEAN_INBOUND_BRIDGE_RECEIPT_ADMISSION_VECTORS="$(mktemp)"
LEAN_RISC0_RELEASE_VERIFIER_VECTORS="$(mktemp)"
LEAN_NATIVE_BACKEND_REVIEW_POLICY_VECTORS="$(mktemp)"
LEAN_NATIVE_BACKEND_ALGEBRA_VECTORS="$(mktemp)"
LEAN_NATIVE_BACKEND_RELEASE_POSTURE_VECTORS="$(mktemp)"
LEAN_RELEASE_PQ_BINARY_POLICY_VECTORS="$(mktemp)"
LEAN_CI_RELEASE_GATE_VECTORS="$(mktemp)"
LEAN_DEPENDENCY_AUDIT_POLICY_VECTORS="$(mktemp)"
LEAN_ESSENCE_CORE_VECTORS="$(mktemp)"
LEAN_TRANSFER_ACTION_PAYLOAD_ADMISSION_VECTORS="$(mktemp)"
LEAN_TRANSFER_STATE_ADMISSION_VECTORS="$(mktemp)"
LEAN_BLOCK_ARTIFACT_BINDING_ADMISSION_VECTORS="$(mktemp)"
LEAN_BLOCK_COMMITMENT_ADMISSION_VECTORS="$(mktemp)"
LEAN_BLOCK_REPLAY_REFINEMENT_VECTORS="$(mktemp)"
LEAN_CANDIDATE_ARTIFACT_ADMISSION_VECTORS="$(mktemp)"
LEAN_CANDIDATE_ARTIFACT_SCALE_WIRE_VECTORS="$(mktemp)"
LEAN_CANDIDATE_ARTIFACT_COUPLING_ADMISSION_VECTORS="$(mktemp)"
LEAN_CANONICAL_REORG_CHAIN_ADMISSION_VECTORS="$(mktemp)"
LEAN_CANONICAL_REORG_PERSISTENCE_ADMISSION_VECTORS="$(mktemp)"
LEAN_CODEC_ADMISSION_VECTORS="$(mktemp)"
LEAN_PENDING_ACTION_SCALE_WIRE_VECTORS="$(mktemp)"
LEAN_COINBASE_ACCOUNTING_ADMISSION_VECTORS="$(mktemp)"
LEAN_COINBASE_ACTION_PAYLOAD_ADMISSION_VECTORS="$(mktemp)"
LEAN_COINBASE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS="$(mktemp)"
LEAN_OUTBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS="$(mktemp)"
LEAN_INBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS="$(mktemp)"
LEAN_BRIDGE_VERIFIER_REGISTRATION_SCALE_WIRE_VECTORS="$(mktemp)"
LEAN_SHIELDED_TRANSFER_INLINE_SCALE_WIRE_VECTORS="$(mktemp)"
LEAN_SHIELDED_TRANSFER_SIDECAR_SCALE_WIRE_VECTORS="$(mktemp)"
LEAN_MINEABLE_ACTION_ADMISSION_VECTORS="$(mktemp)"
LEAN_BLOCK_BODY_CHUNK_TRANSPORT_ADMISSION_VECTORS="$(mktemp)"
LEAN_PENDING_ACTION_CANONICALITY_VECTORS="$(mktemp)"
LEAN_NULLIFIER_ACCUMULATOR_VECTORS="$(mktemp)"
LEAN_MINED_WORK_ADMISSION_VECTORS="$(mktemp)"
LEAN_MINED_BLOCK_COMMIT_PUBLICATION_VECTORS="$(mktemp)"
LEAN_WORK_TEMPLATE_ADMISSION_VECTORS="$(mktemp)"
LEAN_RECURSIVE_ARTIFACT_CONTEXT_ADMISSION_VECTORS="$(mktemp)"
LEAN_RESOURCE_BUDGET_ADMISSION_VECTORS="$(mktemp)"
LEAN_BOUNDED_REQUEST_ADMISSION_VECTORS="$(mktemp)"
LEAN_PREHEAVY_RESOURCE_BOUND_SURFACE_VECTORS="$(mktemp)"
LEAN_RPC_ADMISSION_VECTORS="$(mktemp)"
LEAN_SIDECAR_UPLOAD_ADMISSION_VECTORS="$(mktemp)"
LEAN_SIDECAR_UPLOAD_RAW_JSON_PROJECTION_VECTORS="$(mktemp)"
LEAN_STAGED_CIPHERTEXT_RELOAD_VECTORS="$(mktemp)"
LEAN_STAGED_PROOF_RELOAD_VECTORS="$(mktemp)"
LEAN_STABLECOIN_POLICY_AUTHORIZATION_VECTORS="$(mktemp)"
LEAN_STORAGE_DURABILITY_ADMISSION_VECTORS="$(mktemp)"
LEAN_SYNC_ADMISSION_VECTORS="$(mktemp)"
LEAN_SYNC_BLOCK_RANGE_PUBLICATION_ADMISSION_VECTORS="$(mktemp)"
LEAN_SYNC_RAW_INGRESS_VECTORS="$(mktemp)"
LEAN_SYNC_RESPONSE_IMPORT_VECTORS="$(mktemp)"
LEAN_SYNC_BLOCK_CHUNK_ADMISSION_VECTORS="$(mktemp)"
LEAN_NETWORK_SECURE_CHANNEL_VECTORS="$(mktemp)"
LEAN_PQ_NOISE_VECTORS="$(mktemp)"
LEAN_FRAME_RESOURCE_ADMISSION_VECTORS="$(mktemp)"
LEAN_PEER_STORE_CAPACITY_ADMISSION_VECTORS="$(mktemp)"
LEAN_QUEUE_RESOURCE_ADMISSION_VECTORS="$(mktemp)"
LEAN_NOTE_CIPHERTEXT_WIRE_VECTORS="$(mktemp)"
LEAN_WALLET_OUTPUT_BATCH_VECTORS="$(mktemp)"
LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS="$(mktemp)"
LEAN_NATIVE_TX_LEAF_ARTIFACT_VECTORS="$(mktemp)"
LEAN_NATIVE_RECEIPT_ROOT_VECTORS="$(mktemp)"
LEAN_TRANSACTION_VECTORS="$(mktemp)"
LEAN_AIR_BALANCE_BOUNDARY_VECTORS="$(mktemp)"
LEAN_NOTE_COMMITMENT_INPUT_VECTORS="$(mktemp)"
LEAN_NULLIFIER_INPUT_VECTORS="$(mktemp)"
LEAN_SMALLWOOD_SPEND_AUTHORIZATION_VECTORS="$(mktemp)"
LEAN_PRIVATE_MULTISIG_ACCUMULATOR_VECTORS="$(mktemp)"
LEAN_SMALLWOOD_CANDIDATE_WRAPPER_ADMISSION_VECTORS="$(mktemp)"
LEAN_SMALLWOOD_PUBLIC_STATEMENT_BINDING_VECTORS="$(mktemp)"
LEAN_SMALLWOOD_VERIFIER_STATEMENT_PROJECTION_VECTORS="$(mktemp)"
LEAN_SMALLWOOD_PRODUCTION_CONSTRAINT_REFINEMENT_VECTORS="$(mktemp)"
LEAN_ACCEPTED_SMALLWOOD_BLOCK_COMPOSITION_VECTORS="$(mktemp)"
LEAN_SMALLWOOD_RECURSIVE_ENVELOPE_WIRE_VECTORS="$(mktemp)"
LEAN_SMALLWOOD_TRANSCRIPT_BINDING_VECTORS="$(mktemp)"
LEAN_MERKLE_VECTORS="$(mktemp)"
LEAN_PUBLIC_INPUT_VECTORS="$(mktemp)"
LEAN_PUBLIC_INPUT_BINDING_VECTORS="$(mktemp)"
LEAN_PROOF_STATEMENT_BINDING_VECTORS="$(mktemp)"
LEAN_PROOF_WRAPPER_ADMISSION_VECTORS="$(mktemp)"
LEAN_PROOF_WRAPPER_WIRE_VECTORS="$(mktemp)"
LEAN_STATEMENT_HASH_VECTORS="$(mktemp)"
LEAN_TX_VALIDITY_CLAIM_MATCHING_VECTORS="$(mktemp)"
trap 'rm -f "$LEAN_TREASURY_BATCH_SUPPLY_VECTORS" "$LEAN_BRIDGE_VECTORS" "$LEAN_BRIDGE_CHECKPOINT_OUTPUT_VECTORS" "$LEAN_BRIDGE_LONG_RANGE_VECTORS" "$LEAN_BRIDGE_HEADER_MMR_VECTORS" "$LEAN_BRIDGE_HEADER_MMR_TRANSCRIPT_VECTORS" "$LEAN_BRIDGE_FLYCLIENT_VECTORS" "$LEAN_COMMITMENT_TREE_APPEND_VECTORS" "$LEAN_DA_ROOT_VECTORS" "$LEAN_SHIELDED_VECTORS" "$LEAN_CONSENSUS_VECTORS" "$LEAN_HEADER_VECTORS" "$LEAN_MINER_IDENTITY_VECTORS" "$LEAN_NATIVE_TX_LEAF_ADMISSION_VECTORS" "$LEAN_POW_VECTORS" "$LEAN_PROOF_POLICY_VECTORS" "$LEAN_PROVEN_BATCH_BINDING_VECTORS" "$LEAN_RECEIPT_ROOT_ADMISSION_VECTORS" "$LEAN_RECURSIVE_BLOCK_ADMISSION_VECTORS" "$LEAN_RECURSIVE_BLOCK_V2_VERIFIER_SURFACE_VECTORS" "$LEAN_RECURSIVE_PUBLIC_REPLAY_VECTORS" "$LEAN_RECURSIVE_SEMANTIC_INPUT_VECTORS" "$LEAN_STATEMENT_ANCHOR_ADMISSION_VECTORS" "$LEAN_SUPPLY_VECTORS" "$LEAN_SUPPLY_INVARIANT_VECTORS" "$LEAN_TREE_TRANSITION_VECTORS" "$LEAN_VERSION_POLICY_VECTORS" "$LEAN_ACTION_ORDER_VECTORS" "$LEAN_ACTION_REQUEST_PROJECTION_ADMISSION_VECTORS" "$LEAN_ACTION_REQUEST_RAW_JSON_PROJECTION_VECTORS" "$LEAN_ATOMIC_COMMIT_MANIFEST_ADMISSION_VECTORS" "$LEAN_ACTION_HASH_ADMISSION_VECTORS" "$LEAN_ACTION_ROOT_TRANSCRIPT_VECTORS" "$LEAN_ACTION_STATE_EFFECT_VECTORS" "$LEAN_ACTION_STREAM_EFFECT_VECTORS" "$LEAN_ACTION_PLAN_APPLICATION_ADMISSION_VECTORS" "$LEAN_ACTION_WIRE_REPLAY_PROJECTION_ADMISSION_VECTORS" "$LEAN_ANNOUNCED_BLOCK_ADMISSION_VECTORS" "$LEAN_BLOCK_INDEX_RELOAD_VECTORS" "$LEAN_CANONICAL_STATE_RELOAD_VECTORS" "$LEAN_BRIDGE_REPLAY_RELOAD_VECTORS" "$LEAN_PENDING_ACTION_RELOAD_VECTORS" "$LEAN_ACTION_SCOPE_ADMISSION_VECTORS" "$LEAN_BLOCK_ACTION_VALIDATION_VECTORS" "$LEAN_BLOCK_ACTION_REPLAY_PUBLICATION_VECTORS" "$LEAN_PENDING_ACTION_FIELD_PROJECTION_VECTORS" "$LEAN_BRIDGE_ACTION_PAYLOAD_ADMISSION_VECTORS" "$LEAN_BRIDGE_ACTION_RESOURCE_ADMISSION_VECTORS" "$LEAN_BRIDGE_MINT_REPLAY_POLICY_VECTORS" "$LEAN_BRIDGE_MINT_PAYLOAD_ADMISSION_VECTORS" "$LEAN_BRIDGE_VERIFIER_REGISTRATION_POLICY_VECTORS" "$LEAN_BRIDGE_WITNESS_BACKSCAN_VECTORS" "$LEAN_BRIDGE_WITNESS_EXPORT_ADMISSION_VECTORS" "$LEAN_INBOUND_BRIDGE_RECEIPT_ADMISSION_VECTORS" "$LEAN_RISC0_RELEASE_VERIFIER_VECTORS" "$LEAN_NATIVE_BACKEND_REVIEW_POLICY_VECTORS" "$LEAN_NATIVE_BACKEND_ALGEBRA_VECTORS" "$LEAN_NATIVE_BACKEND_RELEASE_POSTURE_VECTORS" "$LEAN_RELEASE_PQ_BINARY_POLICY_VECTORS" "$LEAN_CI_RELEASE_GATE_VECTORS" "$LEAN_DEPENDENCY_AUDIT_POLICY_VECTORS" "$LEAN_ESSENCE_CORE_VECTORS" "$LEAN_TRANSFER_ACTION_PAYLOAD_ADMISSION_VECTORS" "$LEAN_TRANSFER_STATE_ADMISSION_VECTORS" "$LEAN_BLOCK_ARTIFACT_BINDING_ADMISSION_VECTORS" "$LEAN_BLOCK_COMMITMENT_ADMISSION_VECTORS" "$LEAN_CANDIDATE_ARTIFACT_ADMISSION_VECTORS" "$LEAN_CANDIDATE_ARTIFACT_SCALE_WIRE_VECTORS" "$LEAN_CANDIDATE_ARTIFACT_COUPLING_ADMISSION_VECTORS" "$LEAN_CANONICAL_REORG_CHAIN_ADMISSION_VECTORS" "$LEAN_CODEC_ADMISSION_VECTORS" "$LEAN_PENDING_ACTION_SCALE_WIRE_VECTORS" "$LEAN_COINBASE_ACCOUNTING_ADMISSION_VECTORS" "$LEAN_COINBASE_ACTION_PAYLOAD_ADMISSION_VECTORS" "$LEAN_COINBASE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS" "$LEAN_OUTBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS" "$LEAN_INBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS" "$LEAN_BRIDGE_VERIFIER_REGISTRATION_SCALE_WIRE_VECTORS" "$LEAN_SHIELDED_TRANSFER_INLINE_SCALE_WIRE_VECTORS" "$LEAN_SHIELDED_TRANSFER_SIDECAR_SCALE_WIRE_VECTORS" "$LEAN_MINEABLE_ACTION_ADMISSION_VECTORS" "$LEAN_BLOCK_BODY_CHUNK_TRANSPORT_ADMISSION_VECTORS" "$LEAN_PENDING_ACTION_CANONICALITY_VECTORS" "$LEAN_NULLIFIER_ACCUMULATOR_VECTORS" "$LEAN_MINED_WORK_ADMISSION_VECTORS" "$LEAN_MINED_BLOCK_COMMIT_PUBLICATION_VECTORS" "$LEAN_WORK_TEMPLATE_ADMISSION_VECTORS" "$LEAN_RECURSIVE_ARTIFACT_CONTEXT_ADMISSION_VECTORS" "$LEAN_RESOURCE_BUDGET_ADMISSION_VECTORS" "$LEAN_BOUNDED_REQUEST_ADMISSION_VECTORS" "$LEAN_PREHEAVY_RESOURCE_BOUND_SURFACE_VECTORS" "$LEAN_RPC_ADMISSION_VECTORS" "$LEAN_STAGED_CIPHERTEXT_RELOAD_VECTORS" "$LEAN_STAGED_PROOF_RELOAD_VECTORS" "$LEAN_STABLECOIN_POLICY_AUTHORIZATION_VECTORS" "$LEAN_STORAGE_DURABILITY_ADMISSION_VECTORS" "$LEAN_SYNC_ADMISSION_VECTORS" "$LEAN_SYNC_BLOCK_RANGE_PUBLICATION_ADMISSION_VECTORS" "$LEAN_SYNC_RESPONSE_IMPORT_VECTORS" "$LEAN_NETWORK_SECURE_CHANNEL_VECTORS" "$LEAN_PQ_NOISE_VECTORS" "$LEAN_FRAME_RESOURCE_ADMISSION_VECTORS" "$LEAN_PEER_STORE_CAPACITY_ADMISSION_VECTORS" "$LEAN_QUEUE_RESOURCE_ADMISSION_VECTORS" "$LEAN_NOTE_CIPHERTEXT_WIRE_VECTORS" "$LEAN_WALLET_OUTPUT_BATCH_VECTORS" "$LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS" "$LEAN_NATIVE_TX_LEAF_ARTIFACT_VECTORS" "$LEAN_NATIVE_RECEIPT_ROOT_VECTORS" "$LEAN_TRANSACTION_VECTORS" "$LEAN_NOTE_COMMITMENT_INPUT_VECTORS" "$LEAN_NULLIFIER_INPUT_VECTORS" "$LEAN_SMALLWOOD_SPEND_AUTHORIZATION_VECTORS" "$LEAN_PRIVATE_MULTISIG_ACCUMULATOR_VECTORS" "$LEAN_SMALLWOOD_CANDIDATE_WRAPPER_ADMISSION_VECTORS" "$LEAN_SMALLWOOD_PUBLIC_STATEMENT_BINDING_VECTORS" "$LEAN_SMALLWOOD_VERIFIER_STATEMENT_PROJECTION_VECTORS" "$LEAN_SMALLWOOD_PRODUCTION_CONSTRAINT_REFINEMENT_VECTORS" "$LEAN_ACCEPTED_SMALLWOOD_BLOCK_COMPOSITION_VECTORS" "$LEAN_SMALLWOOD_RECURSIVE_ENVELOPE_WIRE_VECTORS" "$LEAN_SMALLWOOD_TRANSCRIPT_BINDING_VECTORS" "$LEAN_MERKLE_VECTORS" "$LEAN_PUBLIC_INPUT_VECTORS" "$LEAN_PUBLIC_INPUT_BINDING_VECTORS" "$LEAN_PROOF_STATEMENT_BINDING_VECTORS" "$LEAN_PROOF_WRAPPER_ADMISSION_VECTORS" "$LEAN_PROOF_WRAPPER_WIRE_VECTORS" "$LEAN_STATEMENT_HASH_VECTORS" "$LEAN_TX_VALIDITY_CLAIM_MATCHING_VECTORS" "$LEAN_CANONICAL_REORG_PERSISTENCE_ADMISSION_VECTORS" "$LEAN_SYNC_BLOCK_CHUNK_ADMISSION_VECTORS" "$LEAN_SYNC_RAW_INGRESS_VECTORS"' EXIT
(
  cd "$ROOT/formal/lean"
  lake exe gen_bridge_vectors > "$LEAN_BRIDGE_VECTORS"
  lake exe gen_bridge_checkpoint_output_vectors > "$LEAN_BRIDGE_CHECKPOINT_OUTPUT_VECTORS"
  lake exe gen_bridge_long_range_vectors > "$LEAN_BRIDGE_LONG_RANGE_VECTORS"
  lake exe gen_bridge_header_mmr_vectors > "$LEAN_BRIDGE_HEADER_MMR_VECTORS"
  lake exe gen_bridge_header_mmr_transcript_vectors > "$LEAN_BRIDGE_HEADER_MMR_TRANSCRIPT_VECTORS"
  lake exe gen_bridge_flyclient_vectors > "$LEAN_BRIDGE_FLYCLIENT_VECTORS"
  lake exe gen_commitment_tree_append_vectors > "$LEAN_COMMITMENT_TREE_APPEND_VECTORS"
  lake exe gen_da_root_vectors > "$LEAN_DA_ROOT_VECTORS"
  lake exe gen_shielded_vectors > "$LEAN_SHIELDED_VECTORS"
  lake exe gen_consensus_vectors > "$LEAN_CONSENSUS_VECTORS"
  lake exe gen_header_vectors > "$LEAN_HEADER_VECTORS"
  lake exe gen_miner_identity_vectors > "$LEAN_MINER_IDENTITY_VECTORS"
  lake exe gen_native_tx_leaf_admission_vectors > "$LEAN_NATIVE_TX_LEAF_ADMISSION_VECTORS"
  lake exe gen_pow_vectors > "$LEAN_POW_VECTORS"
  lake exe gen_proof_policy_vectors > "$LEAN_PROOF_POLICY_VECTORS"
  lake exe gen_proven_batch_binding_vectors > "$LEAN_PROVEN_BATCH_BINDING_VECTORS"
  lake exe gen_receipt_root_admission_vectors > "$LEAN_RECEIPT_ROOT_ADMISSION_VECTORS"
  lake exe gen_recursive_block_admission_vectors > "$LEAN_RECURSIVE_BLOCK_ADMISSION_VECTORS"
  lake exe gen_recursive_block_v2_verifier_surface_vectors > "$LEAN_RECURSIVE_BLOCK_V2_VERIFIER_SURFACE_VECTORS"
  lake exe gen_recursive_public_replay_vectors > "$LEAN_RECURSIVE_PUBLIC_REPLAY_VECTORS"
  lake exe gen_recursive_semantic_input_vectors > "$LEAN_RECURSIVE_SEMANTIC_INPUT_VECTORS"
  lake exe gen_statement_anchor_admission_vectors > "$LEAN_STATEMENT_ANCHOR_ADMISSION_VECTORS"
  lake exe gen_supply_vectors > "$LEAN_SUPPLY_VECTORS"
  lake exe gen_treasury_batch_supply_vectors > "$LEAN_TREASURY_BATCH_SUPPLY_VECTORS"
  cmp "$LEAN_TREASURY_BATCH_SUPPLY_VECTORS" "$ROOT/formal/core/treasury_batch_supply_vectors.json"
  lake exe gen_supply_invariant_vectors > "$LEAN_SUPPLY_INVARIANT_VECTORS"
  lake exe gen_tree_transition_vectors > "$LEAN_TREE_TRANSITION_VECTORS"
  lake exe gen_version_policy_vectors > "$LEAN_VERSION_POLICY_VECTORS"
  lake exe gen_action_order_vectors > "$LEAN_ACTION_ORDER_VECTORS"
  lake exe gen_action_request_projection_admission_vectors > "$LEAN_ACTION_REQUEST_PROJECTION_ADMISSION_VECTORS"
  lake exe gen_action_request_raw_json_projection_vectors > "$LEAN_ACTION_REQUEST_RAW_JSON_PROJECTION_VECTORS"
  lake exe gen_atomic_commit_manifest_admission_vectors > "$LEAN_ATOMIC_COMMIT_MANIFEST_ADMISSION_VECTORS"
  lake exe gen_action_hash_admission_vectors > "$LEAN_ACTION_HASH_ADMISSION_VECTORS"
  lake exe gen_action_root_transcript_vectors > "$LEAN_ACTION_ROOT_TRANSCRIPT_VECTORS"
  lake exe gen_action_state_effect_vectors > "$LEAN_ACTION_STATE_EFFECT_VECTORS"
  lake exe gen_action_stream_effect_vectors > "$LEAN_ACTION_STREAM_EFFECT_VECTORS"
  lake exe gen_action_plan_application_admission_vectors > "$LEAN_ACTION_PLAN_APPLICATION_ADMISSION_VECTORS"
  lake exe gen_action_wire_replay_projection_admission_vectors > "$LEAN_ACTION_WIRE_REPLAY_PROJECTION_ADMISSION_VECTORS"
  lake exe gen_announced_block_admission_vectors > "$LEAN_ANNOUNCED_BLOCK_ADMISSION_VECTORS"
  lake exe gen_block_index_reload_vectors > "$LEAN_BLOCK_INDEX_RELOAD_VECTORS"
  lake exe gen_canonical_state_reload_vectors > "$LEAN_CANONICAL_STATE_RELOAD_VECTORS"
  lake exe gen_bridge_replay_reload_vectors > "$LEAN_BRIDGE_REPLAY_RELOAD_VECTORS"
  lake exe gen_pending_action_reload_vectors > "$LEAN_PENDING_ACTION_RELOAD_VECTORS"
  lake exe gen_action_scope_admission_vectors > "$LEAN_ACTION_SCOPE_ADMISSION_VECTORS"
  lake exe gen_block_action_validation_vectors > "$LEAN_BLOCK_ACTION_VALIDATION_VECTORS"
  lake exe gen_block_action_replay_publication_vectors > "$LEAN_BLOCK_ACTION_REPLAY_PUBLICATION_VECTORS"
  lake exe gen_pending_action_field_projection_vectors > "$LEAN_PENDING_ACTION_FIELD_PROJECTION_VECTORS"
  lake exe gen_bridge_action_payload_admission_vectors > "$LEAN_BRIDGE_ACTION_PAYLOAD_ADMISSION_VECTORS"
  lake exe gen_bridge_action_resource_admission_vectors > "$LEAN_BRIDGE_ACTION_RESOURCE_ADMISSION_VECTORS"
  lake exe gen_bridge_mint_replay_policy_vectors > "$LEAN_BRIDGE_MINT_REPLAY_POLICY_VECTORS"
  lake exe gen_bridge_mint_payload_admission_vectors > "$LEAN_BRIDGE_MINT_PAYLOAD_ADMISSION_VECTORS"
  lake exe gen_bridge_mint_payload_raw_admission_vectors > "$LEAN_BRIDGE_MINT_PAYLOAD_RAW_ADMISSION_VECTORS"
  lake exe gen_bridge_verifier_registration_policy_vectors > "$LEAN_BRIDGE_VERIFIER_REGISTRATION_POLICY_VECTORS"
  lake exe gen_bridge_witness_backscan_vectors > "$LEAN_BRIDGE_WITNESS_BACKSCAN_VECTORS"
  lake exe gen_bridge_witness_export_admission_vectors > "$LEAN_BRIDGE_WITNESS_EXPORT_ADMISSION_VECTORS"
  lake exe gen_inbound_bridge_receipt_admission_vectors > "$LEAN_INBOUND_BRIDGE_RECEIPT_ADMISSION_VECTORS"
  lake exe gen_risc0_release_verifier_vectors > "$LEAN_RISC0_RELEASE_VERIFIER_VECTORS"
  lake exe gen_native_backend_review_policy_vectors > "$LEAN_NATIVE_BACKEND_REVIEW_POLICY_VECTORS"
  lake exe gen_native_backend_algebra_vectors > "$LEAN_NATIVE_BACKEND_ALGEBRA_VECTORS"
  lake exe gen_native_backend_release_posture_vectors > "$LEAN_NATIVE_BACKEND_RELEASE_POSTURE_VECTORS"
  lake exe gen_release_pq_binary_policy_vectors > "$LEAN_RELEASE_PQ_BINARY_POLICY_VECTORS"
  lake exe gen_ci_release_gate_vectors > "$LEAN_CI_RELEASE_GATE_VECTORS"
  lake exe gen_dependency_audit_policy_vectors > "$LEAN_DEPENDENCY_AUDIT_POLICY_VECTORS"
  lake exe gen_essence_core_vectors > "$LEAN_ESSENCE_CORE_VECTORS"
  lake exe gen_transfer_action_payload_admission_vectors > "$LEAN_TRANSFER_ACTION_PAYLOAD_ADMISSION_VECTORS"
  lake exe gen_transfer_state_admission_vectors > "$LEAN_TRANSFER_STATE_ADMISSION_VECTORS"
  lake exe gen_stablecoin_policy_authorization_vectors > "$LEAN_STABLECOIN_POLICY_AUTHORIZATION_VECTORS"
  lake exe gen_block_artifact_binding_admission_vectors > "$LEAN_BLOCK_ARTIFACT_BINDING_ADMISSION_VECTORS"
  lake exe gen_block_commitment_admission_vectors > "$LEAN_BLOCK_COMMITMENT_ADMISSION_VECTORS"
  lake exe gen_block_replay_refinement_vectors > "$LEAN_BLOCK_REPLAY_REFINEMENT_VECTORS"
  lake exe gen_candidate_artifact_admission_vectors > "$LEAN_CANDIDATE_ARTIFACT_ADMISSION_VECTORS"
  lake exe gen_candidate_artifact_scale_wire_vectors > "$LEAN_CANDIDATE_ARTIFACT_SCALE_WIRE_VECTORS"
  lake exe gen_candidate_artifact_coupling_admission_vectors > "$LEAN_CANDIDATE_ARTIFACT_COUPLING_ADMISSION_VECTORS"
  lake exe gen_canonical_reorg_chain_admission_vectors > "$LEAN_CANONICAL_REORG_CHAIN_ADMISSION_VECTORS"
  lake exe gen_canonical_reorg_persistence_admission_vectors > "$LEAN_CANONICAL_REORG_PERSISTENCE_ADMISSION_VECTORS"
  lake exe gen_codec_admission_vectors > "$LEAN_CODEC_ADMISSION_VECTORS"
  lake exe gen_pending_action_scale_wire_vectors > "$LEAN_PENDING_ACTION_SCALE_WIRE_VECTORS"
  lake exe gen_coinbase_accounting_admission_vectors > "$LEAN_COINBASE_ACCOUNTING_ADMISSION_VECTORS"
  lake exe gen_coinbase_action_payload_admission_vectors > "$LEAN_COINBASE_ACTION_PAYLOAD_ADMISSION_VECTORS"
  lake exe gen_coinbase_action_payload_scale_wire_vectors > "$LEAN_COINBASE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS"
  lake exe gen_outbound_bridge_action_payload_scale_wire_vectors > "$LEAN_OUTBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS"
  lake exe gen_inbound_bridge_action_payload_scale_wire_vectors > "$LEAN_INBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS"
  lake exe gen_bridge_verifier_registration_scale_wire_vectors > "$LEAN_BRIDGE_VERIFIER_REGISTRATION_SCALE_WIRE_VECTORS"
  lake exe gen_shielded_transfer_inline_scale_wire_vectors > "$LEAN_SHIELDED_TRANSFER_INLINE_SCALE_WIRE_VECTORS"
  lake exe gen_shielded_transfer_sidecar_scale_wire_vectors > "$LEAN_SHIELDED_TRANSFER_SIDECAR_SCALE_WIRE_VECTORS"
  lake exe gen_mineable_action_admission_vectors > "$LEAN_MINEABLE_ACTION_ADMISSION_VECTORS"
  lake exe gen_block_body_chunk_transport_admission_vectors > "$LEAN_BLOCK_BODY_CHUNK_TRANSPORT_ADMISSION_VECTORS"
  lake exe gen_pending_action_canonicality_vectors > "$LEAN_PENDING_ACTION_CANONICALITY_VECTORS"
  lake exe gen_nullifier_accumulator_vectors > "$LEAN_NULLIFIER_ACCUMULATOR_VECTORS"
  lake exe gen_mined_work_admission_vectors > "$LEAN_MINED_WORK_ADMISSION_VECTORS"
  lake exe gen_mined_block_commit_publication_vectors > "$LEAN_MINED_BLOCK_COMMIT_PUBLICATION_VECTORS"
  lake exe gen_work_template_admission_vectors > "$LEAN_WORK_TEMPLATE_ADMISSION_VECTORS"
  lake exe gen_recursive_artifact_context_admission_vectors > "$LEAN_RECURSIVE_ARTIFACT_CONTEXT_ADMISSION_VECTORS"
  lake exe gen_resource_budget_admission_vectors > "$LEAN_RESOURCE_BUDGET_ADMISSION_VECTORS"
  lake exe gen_bounded_request_admission_vectors > "$LEAN_BOUNDED_REQUEST_ADMISSION_VECTORS"
  lake exe gen_preheavy_resource_bound_surface_vectors > "$LEAN_PREHEAVY_RESOURCE_BOUND_SURFACE_VECTORS"
  lake exe gen_rpc_admission_vectors > "$LEAN_RPC_ADMISSION_VECTORS"
  lake exe gen_sidecar_upload_admission_vectors > "$LEAN_SIDECAR_UPLOAD_ADMISSION_VECTORS"
  lake exe gen_sidecar_upload_raw_json_projection_vectors > "$LEAN_SIDECAR_UPLOAD_RAW_JSON_PROJECTION_VECTORS"
  lake exe gen_staged_ciphertext_reload_vectors > "$LEAN_STAGED_CIPHERTEXT_RELOAD_VECTORS"
  lake exe gen_staged_proof_reload_vectors > "$LEAN_STAGED_PROOF_RELOAD_VECTORS"
  lake exe gen_storage_durability_admission_vectors > "$LEAN_STORAGE_DURABILITY_ADMISSION_VECTORS"
  lake exe gen_sync_admission_vectors > "$LEAN_SYNC_ADMISSION_VECTORS"
  lake exe gen_sync_block_chunk_admission_vectors > "$LEAN_SYNC_BLOCK_CHUNK_ADMISSION_VECTORS"
  lake exe gen_sync_block_range_publication_admission_vectors > "$LEAN_SYNC_BLOCK_RANGE_PUBLICATION_ADMISSION_VECTORS"
  lake exe gen_sync_raw_ingress_vectors > "$LEAN_SYNC_RAW_INGRESS_VECTORS"
  lake exe gen_sync_response_import_vectors > "$LEAN_SYNC_RESPONSE_IMPORT_VECTORS"
  lake exe gen_network_secure_channel_vectors > "$LEAN_NETWORK_SECURE_CHANNEL_VECTORS"
  lake exe gen_pq_noise_vectors > "$LEAN_PQ_NOISE_VECTORS"
  lake exe gen_frame_resource_admission_vectors > "$LEAN_FRAME_RESOURCE_ADMISSION_VECTORS"
  lake exe gen_peer_store_capacity_admission_vectors > "$LEAN_PEER_STORE_CAPACITY_ADMISSION_VECTORS"
  lake exe gen_queue_resource_admission_vectors > "$LEAN_QUEUE_RESOURCE_ADMISSION_VECTORS"
  lake exe gen_note_ciphertext_wire_vectors > "$LEAN_NOTE_CIPHERTEXT_WIRE_VECTORS"
  lake exe gen_wallet_output_batch_vectors > "$LEAN_WALLET_OUTPUT_BATCH_VECTORS"
  lake exe gen_ciphertext_archive_boundary_vectors > "$LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS"
  lake exe gen_native_tx_leaf_artifact_vectors > "$LEAN_NATIVE_TX_LEAF_ARTIFACT_VECTORS"
  lake exe gen_native_receipt_root_vectors > "$LEAN_NATIVE_RECEIPT_ROOT_VECTORS"
  lake exe gen_transaction_vectors > "$LEAN_TRANSACTION_VECTORS"
  lake exe gen_note_commitment_input_vectors > "$LEAN_NOTE_COMMITMENT_INPUT_VECTORS"
  lake exe gen_nullifier_input_vectors > "$LEAN_NULLIFIER_INPUT_VECTORS"
  lake exe gen_smallwood_spend_authorization_vectors > "$LEAN_SMALLWOOD_SPEND_AUTHORIZATION_VECTORS"
  lake exe gen_private_multisig_accumulator_vectors > "$LEAN_PRIVATE_MULTISIG_ACCUMULATOR_VECTORS"
  lake exe gen_smallwood_candidate_wrapper_admission_vectors > "$LEAN_SMALLWOOD_CANDIDATE_WRAPPER_ADMISSION_VECTORS"
  lake exe gen_smallwood_public_statement_binding_vectors > "$LEAN_SMALLWOOD_PUBLIC_STATEMENT_BINDING_VECTORS"
  lake exe gen_smallwood_verifier_statement_projection_vectors > "$LEAN_SMALLWOOD_VERIFIER_STATEMENT_PROJECTION_VECTORS"
  lake exe gen_smallwood_production_constraint_refinement_vectors > "$LEAN_SMALLWOOD_PRODUCTION_CONSTRAINT_REFINEMENT_VECTORS"
  lake exe gen_accepted_smallwood_block_composition_vectors > "$LEAN_ACCEPTED_SMALLWOOD_BLOCK_COMPOSITION_VECTORS"
  lake exe gen_smallwood_recursive_envelope_wire_vectors > "$LEAN_SMALLWOOD_RECURSIVE_ENVELOPE_WIRE_VECTORS"
  lake exe gen_smallwood_transcript_binding_vectors > "$LEAN_SMALLWOOD_TRANSCRIPT_BINDING_VECTORS"
  lake exe gen_merkle_vectors > "$LEAN_MERKLE_VECTORS"
  lake exe gen_public_input_vectors > "$LEAN_PUBLIC_INPUT_VECTORS"
  lake exe gen_public_input_binding_vectors > "$LEAN_PUBLIC_INPUT_BINDING_VECTORS"
  lake exe gen_proof_statement_binding_vectors > "$LEAN_PROOF_STATEMENT_BINDING_VECTORS"
  lake exe gen_proof_wrapper_admission_vectors > "$LEAN_PROOF_WRAPPER_ADMISSION_VECTORS"
  lake exe gen_proof_wrapper_wire_vectors > "$LEAN_PROOF_WRAPPER_WIRE_VECTORS"
  lake exe gen_statement_hash_vectors > "$LEAN_STATEMENT_HASH_VECTORS"
  lake exe gen_tx_validity_claim_matching_vectors > "$LEAN_TX_VALIDITY_CLAIM_MATCHING_VECTORS"
)
HEGEMON_LEAN_BRIDGE_VECTORS="$LEAN_BRIDGE_VECTORS" \
  cargo test -p protocol-kernel lean_generated_bridge_vectors_match_production -- --nocapture
HEGEMON_LEAN_BRIDGE_CHECKPOINT_OUTPUT_VECTORS="$LEAN_BRIDGE_CHECKPOINT_OUTPUT_VECTORS" \
  cargo test -p consensus-light-client lean_generated_bridge_checkpoint_output_vectors_match_production -- --nocapture
HEGEMON_LEAN_BRIDGE_LONG_RANGE_VECTORS="$LEAN_BRIDGE_LONG_RANGE_VECTORS" \
  cargo test -p consensus-light-client lean_generated_long_range_shape_vectors_match_production -- --nocapture
cargo test -p consensus-light-client long_range_proof_wire_decoders_match_independent_raw_oracle --lib -- --nocapture
HEGEMON_LEAN_BRIDGE_HEADER_MMR_VECTORS="$LEAN_BRIDGE_HEADER_MMR_VECTORS" \
  cargo test -p consensus-light-client lean_generated_header_mmr_shape_vectors_match_production -- --nocapture
HEGEMON_LEAN_BRIDGE_HEADER_MMR_TRANSCRIPT_VECTORS="$LEAN_BRIDGE_HEADER_MMR_TRANSCRIPT_VECTORS" \
  cargo test -p consensus-light-client lean_generated_header_mmr_transcript_vectors_match_production -- --nocapture
HEGEMON_LEAN_BRIDGE_FLYCLIENT_VECTORS="$LEAN_BRIDGE_FLYCLIENT_VECTORS" \
  cargo test -p consensus-light-client lean_generated_flyclient_vectors_match_production -- --nocapture
HEGEMON_LEAN_COMMITMENT_TREE_APPEND_VECTORS="$LEAN_COMMITMENT_TREE_APPEND_VECTORS" \
  cargo test -p consensus lean_generated_commitment_tree_append_vectors_match_production -- --nocapture
cargo test -p state-merkle commitment_tree_independent_oracle_append_roots_paths_and_bounds -- --nocapture
HEGEMON_LEAN_DA_ROOT_VECTORS="$LEAN_DA_ROOT_VECTORS" \
  cargo test -p consensus lean_generated_da_root_vectors_match_production -- --nocapture
cargo test -p state-da da_merkle_oracle_matches_production_and_rejects_orientation_mutations -- --nocapture
cargo test -p state-da da_proof_verifier_rejects_overlong_paths_before_hash_replay -- --nocapture
HEGEMON_LEAN_SHIELDED_VECTORS="$LEAN_SHIELDED_VECTORS" \
  cargo test -p protocol-shielded-pool lean_generated_nullifier_vectors_match_production -- --nocapture
cargo test -p protocol-shielded-pool nullifier_state_matches_independent_transition_oracle -- --nocapture
cargo test -p consensus nullifier_set_matches_sorted_unique_commitment_oracle_and_rejects_duplicates --lib -- --nocapture
HEGEMON_LEAN_CONSENSUS_VECTORS="$LEAN_CONSENSUS_VECTORS" \
  cargo test -p consensus lean_generated_fork_choice_vectors_match_production -- --nocapture
HEGEMON_LEAN_CONSENSUS_VECTORS="$LEAN_CONSENSUS_VECTORS" \
  cargo test -p hegemon-node lean_generated_native_fork_choice_vectors_match_production -- --nocapture
HEGEMON_LEAN_HEADER_VECTORS="$LEAN_HEADER_VECTORS" \
  cargo test -p consensus lean_generated_header_preimage_vectors_match_production -- --nocapture
HEGEMON_LEAN_MINER_IDENTITY_VECTORS="$LEAN_MINER_IDENTITY_VECTORS" \
  cargo test -p consensus lean_generated_miner_identity_vectors_match_production -- --nocapture
HEGEMON_LEAN_NATIVE_TX_LEAF_ADMISSION_VECTORS="$LEAN_NATIVE_TX_LEAF_ADMISSION_VECTORS" \
  cargo test -p consensus lean_generated_native_tx_leaf_admission_vectors_match_production -- --nocapture
HEGEMON_LEAN_POW_VECTORS="$LEAN_POW_VECTORS" \
  cargo test -p consensus lean_generated_pow_admission_vectors_match_production -- --nocapture
HEGEMON_LEAN_POW_VECTORS="$LEAN_POW_VECTORS" \
  cargo test -p consensus-light-client lean_generated_pow_admission_vectors_match_light_client -- --nocapture
(
  cd "$ROOT/formal/lean"
  lake exe gen_pow_v3_vectors > "$LEAN_POW_VECTORS"
)
HEGEMON_LEAN_POW_V3_VECTORS="$LEAN_POW_VECTORS" \
  cargo test -p consensus-light-client v3::tests::lean_generated_pow_v3_vectors_match_rust --lib --no-default-features -- --exact --nocapture
HEGEMON_LEAN_PROOF_POLICY_VECTORS="$LEAN_PROOF_POLICY_VECTORS" \
  cargo test -p consensus lean_generated_proof_policy_vectors_match_production -- --nocapture
HEGEMON_LEAN_PROVEN_BATCH_BINDING_VECTORS="$LEAN_PROVEN_BATCH_BINDING_VECTORS" \
  cargo test -p consensus lean_generated_proven_batch_binding_vectors_match_production -- --nocapture
cargo test -p consensus proven_batch_binding_rejects_da_chunk_count_mismatch -- --nocapture
HEGEMON_LEAN_RECEIPT_ROOT_ADMISSION_VECTORS="$LEAN_RECEIPT_ROOT_ADMISSION_VECTORS" \
  cargo test -p consensus lean_generated_receipt_root_admission_vectors_match_production -- --nocapture
HEGEMON_LEAN_RECURSIVE_BLOCK_ADMISSION_VECTORS="$LEAN_RECURSIVE_BLOCK_ADMISSION_VECTORS" \
  cargo test -p consensus lean_generated_recursive_block_admission_vectors_match_production -- --nocapture
cargo test -p consensus recursive_block_v1_fixed_wire_cap_and_parser_match_oracle --lib -- --nocapture
HEGEMON_LEAN_RECURSIVE_BLOCK_V2_VERIFIER_SURFACE_VECTORS="$LEAN_RECURSIVE_BLOCK_V2_VERIFIER_SURFACE_VECTORS" \
  cargo test -p block-recursion lean_generated_recursive_block_v2_verifier_surface_vectors_match_production -- --nocapture
cargo test -p block-recursion recursive_block_v2_raw_fixed_width_oracle_matches_parser_boundaries -- --nocapture
HEGEMON_LEAN_RECURSIVE_PUBLIC_REPLAY_VECTORS="$LEAN_RECURSIVE_PUBLIC_REPLAY_VECTORS" \
  cargo test -p block-recursion lean_generated_recursive_public_replay_vectors_match_production -- --nocapture
HEGEMON_LEAN_RECURSIVE_SEMANTIC_INPUT_VECTORS="$LEAN_RECURSIVE_SEMANTIC_INPUT_VECTORS" \
  cargo test -p consensus lean_generated_recursive_semantic_input_vectors_match_production -- --nocapture
HEGEMON_LEAN_STATEMENT_ANCHOR_ADMISSION_VECTORS="$LEAN_STATEMENT_ANCHOR_ADMISSION_VECTORS" \
  cargo test -p consensus lean_generated_statement_anchor_admission_vectors_match_production -- --nocapture
HEGEMON_LEAN_SUPPLY_VECTORS="$LEAN_SUPPLY_VECTORS" \
  cargo test -p consensus lean_generated_supply_vectors_match_production -- --nocapture
HEGEMON_LEAN_SUPPLY_INVARIANT_VECTORS="$LEAN_SUPPLY_INVARIANT_VECTORS" \
  cargo test -p consensus lean_generated_supply_invariant_vectors_match_production -- --nocapture
HEGEMON_LEAN_TREE_TRANSITION_VECTORS="$LEAN_TREE_TRANSITION_VECTORS" \
  cargo test -p consensus lean_generated_tree_transition_vectors_match_production -- --nocapture
cargo test -p consensus \
  append_ -- --nocapture
HEGEMON_LEAN_VERSION_POLICY_VECTORS="$LEAN_VERSION_POLICY_VECTORS" \
  cargo test -p consensus lean_generated_version_policy_vectors_match_production -- --nocapture
HEGEMON_LEAN_SUPPLY_VECTORS="$LEAN_SUPPLY_VECTORS" \
  cargo test -p hegemon-node lean_generated_native_supply_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ACTION_ORDER_VECTORS="$LEAN_ACTION_ORDER_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_order_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ACTION_REQUEST_PROJECTION_ADMISSION_VECTORS="$LEAN_ACTION_REQUEST_PROJECTION_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_request_projection_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ACTION_REQUEST_RAW_JSON_PROJECTION_VECTORS="$LEAN_ACTION_REQUEST_RAW_JSON_PROJECTION_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_request_raw_json_projection_vectors_match_production --lib --no-default-features -- --nocapture
cargo test -p hegemon-node action_request_projection_accepts_supported_route_fixtures --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ATOMIC_COMMIT_MANIFEST_ADMISSION_VECTORS="$LEAN_ATOMIC_COMMIT_MANIFEST_ADMISSION_VECTORS" \
  run_exact_lib_test \
    hegemon-node \
    native::tests::lean_generated_atomic_commit_manifest_admission_vectors_match_production \
    --no-default-features
HEGEMON_LEAN_ACTION_HASH_ADMISSION_VECTORS="$LEAN_ACTION_HASH_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_hash_admission_vectors_match_production --lib --no-default-features -- --nocapture
cargo test -p hegemon-node block_actions_reject --lib --no-default-features -- --nocapture
cargo test -p hegemon-node load_pending_actions_ --lib --no-default-features -- --nocapture
run_exact_lib_test hegemon-node native::tests::reorg_pending_legacy_conflict_preserves_first_index_owner_but_authorizes_neither --no-default-features
run_exact_lib_test hegemon-node native::tests::reorg_pending_revalidation_quarantines_unauthorized_duplicate_nullifiers --no-default-features
cargo test -p hegemon-node load_staged_sizes_ --lib --no-default-features -- --nocapture
cargo test -p hegemon-node load_staged_proofs_ --lib --no-default-features -- --nocapture
cargo test -p hegemon-node canonical_state_reload_ --lib --no-default-features -- --nocapture
cargo test -p hegemon-node bridge_replay_reload_ --lib --no-default-features -- --nocapture
cargo test -p hegemon-node block_index_reload_ --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ACTION_ROOT_TRANSCRIPT_VECTORS="$LEAN_ACTION_ROOT_TRANSCRIPT_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_root_transcript_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ACTION_STATE_EFFECT_VECTORS="$LEAN_ACTION_STATE_EFFECT_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_state_effect_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ACTION_STREAM_EFFECT_VECTORS="$LEAN_ACTION_STREAM_EFFECT_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_stream_effect_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ACTION_PLAN_APPLICATION_ADMISSION_VECTORS="$LEAN_ACTION_PLAN_APPLICATION_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_plan_application_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ACTION_WIRE_REPLAY_PROJECTION_ADMISSION_VECTORS="$LEAN_ACTION_WIRE_REPLAY_PROJECTION_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_wire_replay_projection_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ANNOUNCED_BLOCK_ADMISSION_VECTORS="$LEAN_ANNOUNCED_BLOCK_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_announced_block_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BLOCK_INDEX_RELOAD_VECTORS="$LEAN_BLOCK_INDEX_RELOAD_VECTORS" \
  cargo test -p hegemon-node lean_generated_block_index_reload_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_CANONICAL_STATE_RELOAD_VECTORS="$LEAN_CANONICAL_STATE_RELOAD_VECTORS" \
  cargo test -p hegemon-node lean_generated_canonical_state_reload_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BRIDGE_REPLAY_RELOAD_VECTORS="$LEAN_BRIDGE_REPLAY_RELOAD_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_replay_reload_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_PENDING_ACTION_RELOAD_VECTORS="$LEAN_PENDING_ACTION_RELOAD_VECTORS" \
  cargo test -p hegemon-node lean_generated_pending_action_reload_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_ACTION_SCOPE_ADMISSION_VECTORS="$LEAN_ACTION_SCOPE_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_action_scope_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BLOCK_ACTION_VALIDATION_VECTORS="$LEAN_BLOCK_ACTION_VALIDATION_VECTORS" \
  cargo test -p hegemon-node lean_generated_block_action_validation_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BLOCK_ACTION_REPLAY_PUBLICATION_VECTORS="$LEAN_BLOCK_ACTION_REPLAY_PUBLICATION_VECTORS" \
  cargo test -p hegemon-node lean_generated_block_action_replay_publication_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_PENDING_ACTION_FIELD_PROJECTION_VECTORS="$LEAN_PENDING_ACTION_FIELD_PROJECTION_VECTORS" \
  cargo test -p hegemon-node lean_generated_pending_action_field_projection_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BRIDGE_ACTION_PAYLOAD_ADMISSION_VECTORS="$LEAN_BRIDGE_ACTION_PAYLOAD_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_action_payload_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BRIDGE_ACTION_RESOURCE_ADMISSION_VECTORS="$LEAN_BRIDGE_ACTION_RESOURCE_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_action_resource_admission_vectors_match_production --lib --no-default-features -- --nocapture
cargo test -p hegemon-node bridge_inbound_resource_projection_uses_native_caps --lib --no-default-features -- --nocapture
cargo test -p hegemon-node bridge_inbound_proof_receipt_resource_rejects_before_receipt_decode_or_verify --lib --no-default-features -- --nocapture
cargo test -p hegemon-node bridge_inbound_message_payload_resource_rejects_before_receipt_verify --lib --no-default-features -- --nocapture
cargo test -p hegemon-node active_v3_bridge_routes_reject_before_payload_staging_or_witness_reads --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BRIDGE_WITNESS_BACKSCAN_VECTORS="$LEAN_BRIDGE_WITNESS_BACKSCAN_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_witness_backscan_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BRIDGE_WITNESS_EXPORT_ADMISSION_VECTORS="$LEAN_BRIDGE_WITNESS_EXPORT_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_witness_export_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_INBOUND_BRIDGE_RECEIPT_ADMISSION_VECTORS="$LEAN_INBOUND_BRIDGE_RECEIPT_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_inbound_bridge_receipt_admission_vectors_match_production --lib --no-default-features -- --nocapture
cargo test -p hegemon-node inbound_bridge_receipt_confirmation_count_overflow_fails_closed --lib --no-default-features -- --nocapture
HEGEMON_LEAN_RISC0_RELEASE_VERIFIER_VECTORS="$LEAN_RISC0_RELEASE_VERIFIER_VECTORS" \
  cargo test -p hegemon-node lean_generated_risc0_release_verifier_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_NATIVE_BACKEND_ALGEBRA_VECTORS="$LEAN_NATIVE_BACKEND_ALGEBRA_VECTORS" \
  run_exact_lib_test \
    superneo-backend-lattice \
    tests::lean_generated_native_backend_algebra_vectors_match_production
python3 "$ROOT/scripts/check_native_backend_review_policy_vectors.py" \
  "$LEAN_NATIVE_BACKEND_REVIEW_POLICY_VECTORS" \
  "$ROOT/testdata/native_backend_vectors/bundle.json"
python3 "$ROOT/scripts/check_native_backend_release_posture_policy_vectors.py" \
  "$LEAN_NATIVE_BACKEND_RELEASE_POSTURE_VECTORS" \
  --package "$ROOT/audits/native-backend-128b/native-backend-128b-review-package.tar.gz"
python3 "$ROOT/scripts/check_release_pq_binary_policy_vectors.py" \
  "$LEAN_RELEASE_PQ_BINARY_POLICY_VECTORS"
python3 "$ROOT/scripts/check_ci_release_gate_policy.py" \
  "$LEAN_CI_RELEASE_GATE_VECTORS" \
  --ci-workflow "$ROOT/.github/workflows/ci.yml" \
  --formal-crypto-workflow "$ROOT/.github/workflows/formal-crypto.yml" \
  --release-workflow "$ROOT/.github/workflows/release.yml" \
  --ruleset-export "$ROOT/.github/rulesets/hegemon-release-required-checks.json"
python3 -B "$ROOT/scripts/test_check_ci_release_gate_policy.py"
python3 -B "$ROOT/scripts/test_check_smallwood_production_authorization.py"
(
  cd "$ROOT/formal/lean"
  python3 -m json.tool "$LEAN_BRIDGE_MINT_REPLAY_POLICY_VECTORS" >/dev/null
  python3 -m json.tool "$LEAN_BRIDGE_MINT_PAYLOAD_ADMISSION_VECTORS" >/dev/null
  python3 -m json.tool "$LEAN_BRIDGE_MINT_PAYLOAD_RAW_ADMISSION_VECTORS" >/dev/null
  python3 -m json.tool "$LEAN_BRIDGE_VERIFIER_REGISTRATION_POLICY_VECTORS" >/dev/null
  python3 -m json.tool "$LEAN_BOUNDED_REQUEST_ADMISSION_VECTORS" >/dev/null
  python3 -m json.tool "$LEAN_SIDECAR_UPLOAD_RAW_JSON_PROJECTION_VECTORS" >/dev/null
)
HEGEMON_LEAN_BRIDGE_MINT_REPLAY_POLICY_VECTORS="$LEAN_BRIDGE_MINT_REPLAY_POLICY_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_mint_replay_policy_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BRIDGE_MINT_PAYLOAD_ADMISSION_VECTORS="$LEAN_BRIDGE_MINT_PAYLOAD_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_mint_payload_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BRIDGE_MINT_PAYLOAD_ADMISSION_VECTORS="$LEAN_BRIDGE_MINT_PAYLOAD_ADMISSION_VECTORS" \
  cargo test -p cashvm-bridge lean_generated_cashvm_mint_binding_vectors_match_production --lib -- --nocapture
HEGEMON_LEAN_BRIDGE_MINT_PAYLOAD_RAW_ADMISSION_VECTORS="$LEAN_BRIDGE_MINT_PAYLOAD_RAW_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_mint_payload_raw_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BRIDGE_VERIFIER_REGISTRATION_POLICY_VECTORS="$LEAN_BRIDGE_VERIFIER_REGISTRATION_POLICY_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_verifier_registration_policy_vectors_match_production --lib --no-default-features -- --nocapture
python3 "$ROOT/scripts/check_dependency_audit_policy_vectors.py" \
  "$LEAN_DEPENDENCY_AUDIT_POLICY_VECTORS"
python3 "$ROOT/scripts/check_essence_core_vectors.py" \
  "$LEAN_ESSENCE_CORE_VECTORS" \
  "$ROOT/config/formal-essence-progress.json"
DEPENDENCY_AUDIT_UNUSED_AUDIT="$(mktemp)"
DEPENDENCY_AUDIT_UNUSED_POLICY="$(mktemp)"
cat > "$DEPENDENCY_AUDIT_UNUSED_AUDIT" <<'JSON'
{
  "vulnerabilities": {
    "list": []
  },
  "warnings": {}
}
JSON
cat > "$DEPENDENCY_AUDIT_UNUSED_POLICY" <<'JSON'
{
  "schema": 1,
  "generated_at_utc": "2099-01-01",
  "waivers": [
    {
      "id": "RUSTSEC-2099-0001",
      "package": "stale-package",
      "version": "1.0.0",
      "kind": "vulnerability",
      "expires": "2099-01-01",
      "tracking": "DEP-2099-0001",
      "reason": "Synthetic stale waiver used to prove the dependency-audit gate rejects waiver drift.",
      "owner": "release-engineering",
      "reviewed_at": "2026-06-18",
      "remediation": "Remove this synthetic stale waiver before any release."
    }
  ]
}
JSON
set +e
DEPENDENCY_AUDIT_UNUSED_OUTPUT="$("$ROOT/scripts/dependency-audit-gate.sh" \
  --audit-json "$DEPENDENCY_AUDIT_UNUSED_AUDIT" \
  --policy "$DEPENDENCY_AUDIT_UNUSED_POLICY" 2>&1)"
DEPENDENCY_AUDIT_UNUSED_STATUS=$?
set -e
if [ "$DEPENDENCY_AUDIT_UNUSED_STATUS" -eq 0 ]; then
  printf 'dependency-audit gate accepted an unused synthetic waiver\n' >&2
  exit 1
fi
if [[ "$DEPENDENCY_AUDIT_UNUSED_OUTPUT" != *"unused dependency audit waivers"* ]]; then
  printf 'dependency-audit gate rejected the synthetic waiver for the wrong reason:\n%s\n' \
    "$DEPENDENCY_AUDIT_UNUSED_OUTPUT" >&2
  exit 1
fi
cat > "$DEPENDENCY_AUDIT_UNUSED_AUDIT" <<'JSON'
{
  "vulnerabilities": {
    "list": [
      {
        "advisory": {
          "id": "RUSTSEC-2099-0002",
          "title": "Synthetic dependency finding for malformed waiver metadata"
        },
        "package": {
          "name": "metadata-package",
          "version": "1.0.0"
        }
      }
    ]
  },
  "warnings": {}
}
JSON
cat > "$DEPENDENCY_AUDIT_UNUSED_POLICY" <<'JSON'
{
  "schema": 1,
  "generated_at_utc": "2099-01-01",
  "waivers": [
    {
      "id": "RUSTSEC-2099-0002",
      "package": "metadata-package",
      "version": "1.0.0",
      "kind": "vulnerability",
      "expires": "2099-01-01",
      "tracking": "DEP-2099-0002",
      "reason": "Synthetic waiver used to prove release metadata is mandatory.",
      "owner": "release-engineering",
      "reviewed_at": "2026-06-18"
    }
  ]
}
JSON
set +e
DEPENDENCY_AUDIT_MISSING_METADATA_OUTPUT="$("$ROOT/scripts/dependency-audit-gate.sh" \
  --audit-json "$DEPENDENCY_AUDIT_UNUSED_AUDIT" \
  --policy "$DEPENDENCY_AUDIT_UNUSED_POLICY" 2>&1)"
DEPENDENCY_AUDIT_MISSING_METADATA_STATUS=$?
set -e
if [ "$DEPENDENCY_AUDIT_MISSING_METADATA_STATUS" -eq 0 ]; then
  printf 'dependency-audit gate accepted a synthetic waiver missing remediation metadata\n' >&2
  exit 1
fi
if [[ "$DEPENDENCY_AUDIT_MISSING_METADATA_OUTPUT" != *"missing required fields: remediation"* ]]; then
  printf 'dependency-audit gate rejected the malformed metadata waiver for the wrong reason:\n%s\n' \
    "$DEPENDENCY_AUDIT_MISSING_METADATA_OUTPUT" >&2
  exit 1
fi
HEGEMON_LEAN_TRANSFER_ACTION_PAYLOAD_ADMISSION_VECTORS="$LEAN_TRANSFER_ACTION_PAYLOAD_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_transfer_action_payload_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_TRANSFER_STATE_ADMISSION_VECTORS="$LEAN_TRANSFER_STATE_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_transfer_state_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_STABLECOIN_POLICY_AUTHORIZATION_VECTORS="$LEAN_STABLECOIN_POLICY_AUTHORIZATION_VECTORS" \
  cargo test -p hegemon-node lean_generated_stablecoin_policy_authorization_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BLOCK_ARTIFACT_BINDING_ADMISSION_VECTORS="$LEAN_BLOCK_ARTIFACT_BINDING_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_block_artifact_binding_admission_vectors_match_production --lib --no-default-features -- --nocapture
  cargo test -p hegemon-node materialized_sidecar_transfer_payload_builds_consensus_da_blob --lib --no-default-features -- --nocapture
  cargo test -p hegemon-node materialized_sidecar_da_blob_excludes_inbound_bridge_replay_rows --lib --no-default-features -- --nocapture
  cargo test -p hegemon-node materialized_sidecar_da_blob_bridge_first_excludes_replay_rows --lib --no-default-features -- --nocapture
  cargo test -p hegemon-node pending_action_raw_bytes_project_to_validated_materialized_replay_rows --lib --no-default-features -- --nocapture
  cargo test -p hegemon-node canonical_index_rebuild_projects_decoded_materialized_wire_rows --lib --no-default-features -- --nocapture
cargo test -p hegemon-node canonical_index_rebuild_rejects_malleable_action_bytes_before_projection_rows --lib --no-default-features -- --nocapture
cargo test -p hegemon-node block_range_projects_decoded_materialized_wire_rows --lib --no-default-features -- --nocapture
cargo test -p hegemon-node mined_commit_startup_replay_matches_canonical_publication_rows --lib --no-default-features -- --nocapture
cargo test -p hegemon-node mined_commit_rejects_meta_action_bytes_not_matching_planned_actions --lib --no-default-features -- --nocapture
cargo test -p hegemon-node mined_commit_rejects_ciphertext_hash_size_count_mismatch_before_sled_mutation --lib --no-default-features -- --nocapture
cargo test -p hegemon-node action_block_commit_reloads_canonical_sled_state --lib --no-default-features -- --nocapture
cargo test -p hegemon-node apply_planned_actions_rejects_commitment_batch_overflow_atomically --lib --no-default-features -- --nocapture
cargo test -p hegemon-node action_byte_drift --lib --no-default-features -- --nocapture
cargo test -p hegemon-node committed_sidecar_replay_materializes_ciphertext_from_archive --lib --no-default-features -- --nocapture
run_exact_lib_test hegemon-node native::tests::startup_rejects_retired_sidecar_without_repairing_hash_drifted_archive --no-default-features
run_exact_lib_test hegemon-node native::tests::startup_rejects_committed_inactive_sidecar_before_archive_materialization --no-default-features
run_exact_lib_test hegemon-node native::tests::restarted_reorg_rejects_both_mixed_route_orders_without_sidecar_or_bridge_writes --no-default-features
run_exact_lib_test hegemon-node native::tests::heavier_reorg_preserves_hash_bound_staging_without_reviving_retired_sidecar --no-default-features
HEGEMON_LEAN_BLOCK_COMMITMENT_ADMISSION_VECTORS="$LEAN_BLOCK_COMMITMENT_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_block_commitment_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_TREASURY_BATCH_SUPPLY_VECTORS="$LEAN_TREASURY_BATCH_SUPPLY_VECTORS" \
  run_exact_lib_test hegemon-node native::treasury_formal_tests::lean_generated_treasury_batch_supply_vectors_match_production --no-default-features
HEGEMON_LEAN_BLOCK_REPLAY_REFINEMENT_VECTORS="$LEAN_BLOCK_REPLAY_REFINEMENT_VECTORS" \
  cargo test -p hegemon-node lean_generated_block_replay_refinement_vectors_match_production --lib --no-default-features -- --nocapture
run_exact_lib_test hegemon-node native::tests::announced_smzl_replay_state_root_mismatch_precedes_private_spend_metadata_binding --no-default-features
run_exact_lib_test hegemon-node native::tests::announced_block_proof_authority_precedes_replay_and_payload_validation --no-default-features
HEGEMON_LEAN_CANDIDATE_ARTIFACT_ADMISSION_VECTORS="$LEAN_CANDIDATE_ARTIFACT_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_candidate_artifact_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_CANDIDATE_ARTIFACT_SCALE_WIRE_VECTORS="$LEAN_CANDIDATE_ARTIFACT_SCALE_WIRE_VECTORS" \
  cargo test -p hegemon-node lean_generated_candidate_artifact_scale_wire_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_CANDIDATE_ARTIFACT_COUPLING_ADMISSION_VECTORS="$LEAN_CANDIDATE_ARTIFACT_COUPLING_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_candidate_artifact_coupling_admission_vectors_match_production --lib --no-default-features -- --nocapture
run_exact_lib_test hegemon-node native::tests::historical_candidate_binding_checks_encoded_inline_da_chunk_count --no-default-features
run_exact_lib_test hegemon-node native::tests::announced_empty_block_da_count_rejected_before_publication_and_corrected_body_imports --no-default-features
run_exact_lib_test hegemon-node native::tests::shielded_transfer_rejects_inactive_candidate_before_da_count_coupling --no-default-features
HEGEMON_LEAN_CANONICAL_REORG_CHAIN_ADMISSION_VECTORS="$LEAN_CANONICAL_REORG_CHAIN_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_canonical_reorg_chain_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_CANONICAL_REORG_PERSISTENCE_ADMISSION_VECTORS="$LEAN_CANONICAL_REORG_PERSISTENCE_ADMISSION_VECTORS" \
  run_exact_lib_test \
    hegemon-node \
    native::tests::lean_generated_canonical_reorg_persistence_admission_vectors_match_production \
    --no-default-features
HEGEMON_LEAN_CODEC_ADMISSION_VECTORS="$LEAN_CODEC_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_codec_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_PENDING_ACTION_SCALE_WIRE_VECTORS="$LEAN_PENDING_ACTION_SCALE_WIRE_VECTORS" \
  cargo test -p hegemon-node lean_generated_pending_action_scale_wire_vectors_match_production --lib --no-default-features -- --nocapture
cargo test -p hegemon-node pending_action_exact_decode_matches_scale_decode_oracle_on_mutation_corpus --lib --no-default-features -- --nocapture
cargo test -p hegemon-node consensus_route_scale_exact_decoders_match_raw_decode_oracle_on_mutation_corpus --lib --no-default-features -- --nocapture
cargo test -p hegemon-node native_block_meta_bincode_budget --lib --no-default-features -- --nocapture
cargo test -p hegemon-node native_block_meta_exact_decode_matches_bincode_oracle_on_mutation_corpus --lib --no-default-features -- --nocapture
cargo test -p hegemon-node block_action_byte_budget --lib --no-default-features -- --nocapture
run_exact_lib_test block-circuit native_commitment::tests::retired_commitment_verifier_rejects_empty_and_populated_wrappers
run_exact_lib_test block-circuit native_commitment::tests::retired_provers_reject_without_mutating_tree_while_statement_commitment_remains_available
HEGEMON_LEAN_COINBASE_ACCOUNTING_ADMISSION_VECTORS="$LEAN_COINBASE_ACCOUNTING_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_coinbase_accounting_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_COINBASE_ACTION_PAYLOAD_ADMISSION_VECTORS="$LEAN_COINBASE_ACTION_PAYLOAD_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_coinbase_action_payload_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_COINBASE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS="$LEAN_COINBASE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS" \
  cargo test -p hegemon-node lean_generated_coinbase_action_payload_scale_wire_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_OUTBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS="$LEAN_OUTBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS" \
  cargo test -p hegemon-node lean_generated_outbound_bridge_action_payload_scale_wire_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_INBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS="$LEAN_INBOUND_BRIDGE_ACTION_PAYLOAD_SCALE_WIRE_VECTORS" \
  cargo test -p hegemon-node lean_generated_inbound_bridge_action_payload_scale_wire_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BRIDGE_VERIFIER_REGISTRATION_SCALE_WIRE_VECTORS="$LEAN_BRIDGE_VERIFIER_REGISTRATION_SCALE_WIRE_VECTORS" \
  cargo test -p hegemon-node lean_generated_bridge_verifier_registration_scale_wire_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_SHIELDED_TRANSFER_INLINE_SCALE_WIRE_VECTORS="$LEAN_SHIELDED_TRANSFER_INLINE_SCALE_WIRE_VECTORS" \
  cargo test -p hegemon-node lean_generated_shielded_transfer_inline_scale_wire_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_SHIELDED_TRANSFER_SIDECAR_SCALE_WIRE_VECTORS="$LEAN_SHIELDED_TRANSFER_SIDECAR_SCALE_WIRE_VECTORS" \
  cargo test -p hegemon-node lean_generated_shielded_transfer_sidecar_scale_wire_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_MINEABLE_ACTION_ADMISSION_VECTORS="$LEAN_MINEABLE_ACTION_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_mineable_action_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BLOCK_BODY_CHUNK_TRANSPORT_ADMISSION_VECTORS="$LEAN_BLOCK_BODY_CHUNK_TRANSPORT_ADMISSION_VECTORS" \
  run_exact_lib_test hegemon-node native::transport_tests::lean_generated_block_body_chunk_transport_admission_vectors_match_production --no-default-features
HEGEMON_LEAN_PENDING_ACTION_CANONICALITY_VECTORS="$LEAN_PENDING_ACTION_CANONICALITY_VECTORS" \
  run_exact_lib_test hegemon-node native::pending_action_canonicality_tests::lean_generated_pending_action_canonicality_vectors_match_production --no-default-features
HEGEMON_LEAN_NULLIFIER_ACCUMULATOR_VECTORS="$LEAN_NULLIFIER_ACCUMULATOR_VECTORS" \
  run_exact_lib_test hegemon-node native::nullifier_accumulator::tests::lean_nullifier_accumulator_vectors_match_rust --no-default-features
HEGEMON_LEAN_MINED_WORK_ADMISSION_VECTORS="$LEAN_MINED_WORK_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_mined_work_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_MINED_BLOCK_COMMIT_PUBLICATION_VECTORS="$LEAN_MINED_BLOCK_COMMIT_PUBLICATION_VECTORS" \
  run_exact_lib_test \
    hegemon-node \
    native::tests::lean_generated_mined_block_commit_publication_vectors_match_production \
    --no-default-features
HEGEMON_LEAN_WORK_TEMPLATE_ADMISSION_VECTORS="$LEAN_WORK_TEMPLATE_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_work_template_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_RECURSIVE_ARTIFACT_CONTEXT_ADMISSION_VECTORS="$LEAN_RECURSIVE_ARTIFACT_CONTEXT_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_recursive_artifact_context_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_RESOURCE_BUDGET_ADMISSION_VECTORS="$LEAN_RESOURCE_BUDGET_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_resource_budget_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_BOUNDED_REQUEST_ADMISSION_VECTORS="$LEAN_BOUNDED_REQUEST_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_bounded_request_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_PREHEAVY_RESOURCE_BOUND_SURFACE_VECTORS="$LEAN_PREHEAVY_RESOURCE_BOUND_SURFACE_VECTORS" \
  cargo test -p hegemon-node lean_generated_preheavy_resource_bound_surface_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_RPC_ADMISSION_VECTORS="$LEAN_RPC_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_rpc_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_SIDECAR_UPLOAD_ADMISSION_VECTORS="$LEAN_SIDECAR_UPLOAD_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_sidecar_upload_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_SIDECAR_UPLOAD_RAW_JSON_PROJECTION_VECTORS="$LEAN_SIDECAR_UPLOAD_RAW_JSON_PROJECTION_VECTORS" \
  cargo test -p hegemon-node lean_generated_sidecar_upload_raw_json_projection_vectors_match_production --lib --no-default-features -- --nocapture
cargo test -p hegemon-node mixed_batch_atomically --lib --no-default-features -- --nocapture
run_exact_lib_test hegemon-node native::tests::inactive_sidecar_submission_preserves_staged_bytes_across_reopen --no-default-features
run_exact_lib_test hegemon-node native::tests::submit_sidecar_action_rejects_before_consuming_embedded_staged_proof --no-default-features
HEGEMON_LEAN_STAGED_CIPHERTEXT_RELOAD_VECTORS="$LEAN_STAGED_CIPHERTEXT_RELOAD_VECTORS" \
  cargo test -p hegemon-node lean_generated_staged_ciphertext_reload_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_STAGED_PROOF_RELOAD_VECTORS="$LEAN_STAGED_PROOF_RELOAD_VECTORS" \
  cargo test -p hegemon-node lean_generated_staged_proof_reload_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_STORAGE_DURABILITY_ADMISSION_VECTORS="$LEAN_STORAGE_DURABILITY_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_storage_durability_admission_vectors_match_production --lib --no-default-features -- --nocapture
bash "$ROOT/scripts/test-node.sh" sigterm-shutdown
HEGEMON_LEAN_SYNC_ADMISSION_VECTORS="$LEAN_SYNC_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_sync_admission_vectors_match_production --lib --no-default-features -- --nocapture
HEGEMON_LEAN_SYNC_BLOCK_CHUNK_ADMISSION_VECTORS="$LEAN_SYNC_BLOCK_CHUNK_ADMISSION_VECTORS" \
  run_exact_lib_test \
    hegemon-node \
    native::tests::lean_generated_sync_block_chunk_admission_vectors_match_production \
    --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::oversized_legacy_metadata_chunk_fallback_is_closed_at_v3_import_seam \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::chunk_preflight_rejects_unsolicited_malformed_and_expired_sessions_without_growth \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::chunk_completion_reserve_failure_cools_down_authorized_request \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::announce_tip_is_unverified_request_planning_evidence_and_never_opens_gate \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::native_sync_message_variant_ordinals_are_append_only \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::native_sync_legacy_variant_bytes_remain_frozen_across_append_only_extensions \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::native_sync_chunk_digest_domain_and_record_schema_are_independently_pinned \
  --no-default-features
HEGEMON_LEAN_SYNC_RAW_INGRESS_VECTORS="$LEAN_SYNC_RAW_INGRESS_VECTORS" \
  run_exact_lib_test \
    hegemon-node \
    native::tests::lean_generated_sync_raw_ingress_vectors_match_production \
    --no-default-features
HEGEMON_LEAN_SYNC_RESPONSE_IMPORT_VECTORS="$LEAN_SYNC_RESPONSE_IMPORT_VECTORS" \
  run_exact_lib_test \
    hegemon-node \
    native::tests::lean_generated_sync_response_import_vectors_match_production \
    --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::all_known_disconnected_winning_suffix_backfills_then_reorgs \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::all_known_winning_sync_corrupt_parent_cycle_is_terminal \
  --no-default-features
# Require the surrounding fork, mining and live-queue recovery regressions.
run_exact_lib_test \
  hegemon-node \
  native::tests::fork_recovery_qualification_tests::restart_after_short_known_prefix_recovers_large_winning_tip \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::fork_recovery_qualification_tests::restart_after_short_known_prefix_preserves_large_losing_tip \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::fork_recovery_qualification_tests::restart_after_durable_noncanonical_page_reuses_exact_rows_and_finishes \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::fork_recovery_qualification_tests::old_valid_prefix_preserves_a_growing_same_peer_target \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::fork_recovery_qualification_tests::old_wrong_parent_prefix_cannot_evict_a_newer_target \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::fork_recovery_qualification_tests::wrong_peer_cannot_consume_a_request_but_right_peer_can_finish \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::asic_cached_solution_rejects_closed_gate_then_survives_durable_loser_resolution \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::asic_equal_height_reorg_rejects_old_valid_solution_then_accepts_new_parent_work \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::asic_restart_discards_jobs_and_waits_for_durable_verified_recovery \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::asic_import_busy_preserves_solved_job_for_retry_after_recovery \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::delayed_loser_resolution_cannot_authorize_work_for_a_newer_unresolved_tip \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::cpu_loop_does_no_hashing_until_durable_loser_resolution_then_mines \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::cpu_solved_work_waiting_for_import_must_recheck_a_newly_closed_sync_gate \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::resolved_canonical_target_allows_better_equal_height_discovery_and_mining \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::service::sync_queue_qualification_tests::live_queue_known_prefix_pages_finish_winning_and_losing_competing_tips \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::service::sync_queue_qualification_tests::live_blocked_queue_old_completion_preserves_new_target_and_continues \
  --no-default-features
# Require exact known-loser announcement admission and retained-work regressions.
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::duplicate_stored_loser_compact_hints_never_close_gate_for_retained_asic_solution \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::mining_recovery_qualification_tests::unknown_equal_height_and_higher_hints_keep_retained_asic_solution_gated_without_write \
  --no-default-features
run_exact_lib_test \
  hegemon-node \
  native::tests::sync_liveness_tests::stored_loser_classification_preserves_a_newer_unknown_target_and_backfill \
  --no-default-features
HEGEMON_LEAN_SYNC_BLOCK_RANGE_PUBLICATION_ADMISSION_VECTORS="$LEAN_SYNC_BLOCK_RANGE_PUBLICATION_ADMISSION_VECTORS" \
  cargo test -p hegemon-node lean_generated_sync_block_range_publication_admission_vectors_match_production --lib --no-default-features -- --nocapture
cargo test -p hegemon-node native_sync_response_count_uses_bounded_request_item_gate --lib --no-default-features -- --nocapture
cargo test -p hegemon-node native_sync_response_range_caps_overwide_response_with_bounded_request_item_facts --lib --no-default-features -- --nocapture
cargo test -p hegemon-node block_range_rejects --lib --no-default-features -- --nocapture
run_exact_lib_test hegemon-node native::tests::sidecar_observer_rejects_timestamped_wires_and_preserves_canonical_projection --no-default-features
run_exact_lib_test hegemon-node native::tests::materialized_sidecar_observer_projection_is_deterministic_for_one_v3_body --no-default-features
cargo test -p network --lib pq_connection_info_and_relay_config_do_not_change_wire_or_consensus_payload_projection -- --nocapture
cargo test -p network oversized_handshake_frame_is_rejected --lib -- --nocapture
cargo test -p network record_addresses_filters_and_caps_per_peer_entries --lib -- --nocapture
cargo test -p network peer_sends_do_not_await_full_queues --lib -- --nocapture
run_exact_lib_test network p2p::tests::split_connection_drains_simultaneous_large_frames_and_preserves_nonce_state
run_exact_lib_test network p2p::tests::cancelled_partial_split_write_poisoned_session_cannot_reuse_nonce
run_exact_lib_test network peer_manager::tests::rejected_duplicate_does_not_refresh_stale_active_session
run_exact_lib_test network peer_manager::tests::closed_session_can_be_replaced_without_old_disconnect_removing_new_session
run_exact_lib_test network service::tests::bounded_peer_deliveries_preserve_fifo_without_blocking_other_peers
run_exact_lib_test network service::tests::bounded_peer_delivery_cap_and_failed_session_release_all_retained_messages
run_exact_lib_test network service::tests::full_protocol_handler_does_not_suspend_other_protocols
run_exact_lib_test network service::tests::peer_driver_receives_while_its_large_frame_write_is_backpressured
HEGEMON_LEAN_NETWORK_SECURE_CHANNEL_VECTORS="$LEAN_NETWORK_SECURE_CHANNEL_VECTORS" \
  cargo test -p network lean_generated_secure_channel_vectors_match_production -- --nocapture
HEGEMON_LEAN_PQ_NOISE_VECTORS="$LEAN_PQ_NOISE_VECTORS" \
  cargo test -p pq-noise lean_generated_pq_noise_vectors_match_production -- --nocapture
cargo test -p pq-noise encapsulate_with_seed_consumes_supplied_seed -- --nocapture
cargo test -p network encapsulate_with_seed_consumes_supplied_seed --lib -- --nocapture
HEGEMON_LEAN_PQ_NOISE_VECTORS="$LEAN_PQ_NOISE_VECTORS" \
  cargo test -p network lean_generated_pq_wrapper_completion_vectors_match_network_transport --lib -- --nocapture
HEGEMON_LEAN_PQ_NOISE_VECTORS="$LEAN_PQ_NOISE_VECTORS" \
  cargo test -p network lean_generated_pq_wrapper_completion_vectors_match_native_transport --lib -- --nocapture
HEGEMON_LEAN_FRAME_RESOURCE_ADMISSION_VECTORS="$LEAN_FRAME_RESOURCE_ADMISSION_VECTORS" \
  cargo test -p network lean_generated_frame_resource_admission_vectors_match_production -- --nocapture
cargo test -p network network_wire_decode_matches_marker_limit_postcard_oracle_on_mutation_corpus -- --nocapture
HEGEMON_LEAN_PEER_STORE_CAPACITY_ADMISSION_VECTORS="$LEAN_PEER_STORE_CAPACITY_ADMISSION_VECTORS" \
  cargo test -p network lean_generated_peer_store_capacity_vectors_match_production -- --nocapture
HEGEMON_LEAN_QUEUE_RESOURCE_ADMISSION_VECTORS="$LEAN_QUEUE_RESOURCE_ADMISSION_VECTORS" \
  cargo test -p network lean_generated_queue_resource_admission_vectors_match_production -- --nocapture
HEGEMON_LEAN_FRAME_RESOURCE_ADMISSION_VECTORS="$LEAN_FRAME_RESOURCE_ADMISSION_VECTORS" \
  cargo test -p pq-noise lean_generated_frame_resource_admission_vectors_match_production -- --nocapture
cargo test -p pq-noise pq_noise_decode_matches_marker_limit_postcard_oracle_on_mutation_corpus -- --nocapture
HEGEMON_LEAN_NOTE_CIPHERTEXT_WIRE_VECTORS="$LEAN_NOTE_CIPHERTEXT_WIRE_VECTORS" \
  cargo test -p wallet lean_generated_note_ciphertext_wire_vectors_match_production -- --nocapture
cargo test -p wallet note_ciphertext_chain_and_da_parsers_match_independent_byte_oracle_on_mutation_corpus --test note_ciphertext_wire_vectors -- --nocapture
HEGEMON_LEAN_WALLET_OUTPUT_BATCH_VECTORS="$LEAN_WALLET_OUTPUT_BATCH_VECTORS" \
  cargo test -p wallet lean_generated_wallet_output_batch_vectors_match_production --lib -- --nocapture
HEGEMON_LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS="$LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS" \
  cargo test -p hegemon-node lean_generated_ciphertext_archive_boundary_vectors_match_native_rpc --lib --no-default-features -- --nocapture
HEGEMON_LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS="$LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS" \
  cargo test -p wallet lean_generated_wallet_page_admission_vectors_match_production --lib -- --nocapture
HEGEMON_LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS="$LEAN_CIPHERTEXT_ARCHIVE_BOUNDARY_VECTORS" \
  cargo test -p wallet lean_generated_wallet_sync_snapshot_vectors_match_production_helper --lib -- --nocapture
cargo test -p wallet note_ciphertext_version_gate_rejects_unsupported_wire_and_crypto_formats --lib -- --nocapture
cargo test -p wallet from_da_bytes_rejects_ --lib -- --nocapture
cargo test -p wallet decode_ciphertext_entries_ --lib -- --nocapture
cargo test -p wallet decrypt_rejects --lib -- --nocapture
cargo test -p wallet encrypt_same_plaintext_to_same_address_uses_fresh_kem_randomness --lib -- --nocapture
cargo test -p wallet reencryption_preserves_public_ciphertext_summary_shape --lib -- --nocapture
cargo test -p wallet local_wallet_bookkeeping_does_not_change_public_ciphertext_projection --lib -- --nocapture
cargo test -p wallet local_address_metadata_does_not_change_public_ciphertext_projection --lib -- --nocapture
cargo test -p wallet full_view_decrypt_binds_plaintext_note_data_commitment_and_witness --lib -- --nocapture
# The production source manifest is intentionally empty until the retained
# proof and release gates authorize a route. Exercise that fail-closed wallet
# boundary here.
cargo test -p wallet fresh_transaction_builder_rejects_direct_artifact_bypass_before_proving --release --lib -- --nocapture
cargo test -p wallet stablecoin_policy_admission --lib -- --nocapture
cargo test -p synthetic-crypto note_encryption::tests::test_decrypt_rejects --lib -- --nocapture
# The Poseidon2 production candidate uses the direct canonical SMZ9 carrier.
# SuperNEO receipt wrapping is retired and is not a production-readiness gate.
cargo test -p protocol-shielded-pool poseidon2_production_transport::tests::smz9_profile6_roundtrip_is_additive_exact_and_rejects_smz8_everywhere --lib -- --exact --nocapture
cargo test -p protocol-shielded-pool poseidon2_pending_action_artifact::tests::maximum_shape_codec_is_exact_and_every_frozen_outer_mutation_rejects --lib -- --exact --nocapture
HEGEMON_LEAN_TRANSACTION_VECTORS="$LEAN_TRANSACTION_VECTORS" \
  cargo test -p transaction-circuit lean_generated_balance_vectors_match_production -- --nocapture
HEGEMON_LEAN_NOTE_COMMITMENT_INPUT_VECTORS="$LEAN_NOTE_COMMITMENT_INPUT_VECTORS" \
  cargo test -p wallet lean_generated_note_commitment_input_vectors_match_wallet_plaintext_note_data --lib -- --nocapture
HEGEMON_LEAN_NOTE_COMMITMENT_INPUT_VECTORS="$LEAN_NOTE_COMMITMENT_INPUT_VECTORS" \
  cargo test -p transaction-circuit lean_generated_note_commitment_input_vectors_match_production -- --nocapture
HEGEMON_LEAN_NULLIFIER_INPUT_VECTORS="$LEAN_NULLIFIER_INPUT_VECTORS" \
  cargo test -p transaction-circuit lean_generated_nullifier_input_vectors_match_production -- --nocapture
cargo test -p transaction-circuit commitment_inputs_use_shared_core_preimage -- --nocapture
cargo test -p transaction-circuit nullifier_inputs_use_shared_core_preimage -- --nocapture
HEGEMON_LEAN_SMALLWOOD_SPEND_AUTHORIZATION_VECTORS="$LEAN_SMALLWOOD_SPEND_AUTHORIZATION_VECTORS" \
  cargo test -p transaction-circuit smallwood_spend_authorization_matches_lean_vectors_when_present -- --nocapture
HEGEMON_LEAN_PRIVATE_MULTISIG_ACCUMULATOR_VECTORS="$LEAN_PRIVATE_MULTISIG_ACCUMULATOR_VECTORS" \
  cargo test -p transaction-circuit private_multisig_accumulator_matches_lean_vectors -- --nocapture
HEGEMON_LEAN_SMALLWOOD_TRANSCRIPT_BINDING_VECTORS="$LEAN_SMALLWOOD_TRANSCRIPT_BINDING_VECTORS" \
  run_exact_lib_test \
    transaction-circuit \
    smallwood_frontend::tests::lean_generated_legacy_level5_transcript_binding_vectors_match_runtime_codec
HEGEMON_LEAN_SMALLWOOD_PUBLIC_STATEMENT_BINDING_VECTORS="$LEAN_SMALLWOOD_PUBLIC_STATEMENT_BINDING_VECTORS" \
  cargo test -p transaction-circuit --test smallwood_public_statement_binding lean_generated_smallwood_public_statement_binding_vectors_match_production -- --nocapture
HEGEMON_LEAN_SMALLWOOD_VERIFIER_STATEMENT_PROJECTION_VECTORS="$LEAN_SMALLWOOD_VERIFIER_STATEMENT_PROJECTION_VECTORS" \
  run_exact_lib_test \
    transaction-circuit \
    smallwood_frontend::tests::lean_generated_smallwood_verifier_statement_projection_vectors_match_production
HEGEMON_LEAN_SMALLWOOD_PRODUCTION_CONSTRAINT_REFINEMENT_VECTORS="$LEAN_SMALLWOOD_PRODUCTION_CONSTRAINT_REFINEMENT_VECTORS" \
  run_exact_lib_test \
    transaction-circuit \
    smallwood_frontend::tests::lean_generated_smallwood_production_constraint_maps_match_every_production_row
HEGEMON_LEAN_ACCEPTED_SMALLWOOD_BLOCK_COMPOSITION_VECTORS="$LEAN_ACCEPTED_SMALLWOOD_BLOCK_COMPOSITION_VECTORS" \
  run_exact_lib_test \
    consensus \
    proof::tests::lean_generated_accepted_smallwood_block_identity_vectors_match_production
HEGEMON_LEAN_ACCEPTED_SMALLWOOD_BLOCK_COMPOSITION_VECTORS="$LEAN_ACCEPTED_SMALLWOOD_BLOCK_COMPOSITION_VECTORS" \
  run_exact_lib_test \
    hegemon-node \
    native::tests::lean_generated_accepted_smallwood_block_supply_vectors_match_production \
    --no-default-features
cargo test -p transaction-circuit packed_smallwood_frontend_compact_bindings_inline_merkle_skip_initial_mds_witness_satisfies_constraints --lib -- --nocapture
cargo test -p transaction-circuit packed_smallwood_frontend_inline_merkle_rejects_spend_secret_not_matching_input_pk_auth -- --nocapture
cargo test -p transaction-circuit packed_smallwood_inline_merkle_rejects --lib -- --nocapture
cargo test -p transaction-circuit packed_smallwood_inline_merkle_rejects_active_output_binding_mutation --lib -- --nocapture
cargo test -p transaction-circuit packed_smallwood_inline_merkle_rejects_inactive_output_ciphertext_hash --lib -- --nocapture
cargo test -p transaction-circuit packed_smallwood_inline_merkle_rejects_public_balance_mutation --lib -- --nocapture
cargo test -p transaction-circuit packed_smallwood_inline_merkle_rejects_public_stablecoin_delta_mutation --lib -- --nocapture
HEGEMON_LEAN_SMALLWOOD_CANDIDATE_WRAPPER_ADMISSION_VECTORS="$LEAN_SMALLWOOD_CANDIDATE_WRAPPER_ADMISSION_VECTORS" \
  cargo test -p transaction-circuit lean_generated_smallwood_candidate_wrapper_admission_vectors_match_production --lib -- --nocapture
HEGEMON_LEAN_SMALLWOOD_RECURSIVE_ENVELOPE_WIRE_VECTORS="$LEAN_SMALLWOOD_RECURSIVE_ENVELOPE_WIRE_VECTORS" \
  cargo test -p transaction-circuit lean_generated_smallwood_recursive_envelope_wire_vectors_match_production --lib -- --nocapture
HEGEMON_LEAN_MERKLE_VECTORS="$LEAN_MERKLE_VECTORS" \
  cargo test -p transaction-circuit lean_generated_merkle_path_vectors_match_production -- --nocapture
HEGEMON_LEAN_PUBLIC_INPUT_VECTORS="$LEAN_PUBLIC_INPUT_VECTORS" \
  cargo test -p transaction-circuit lean_generated_public_input_shape_vectors_match_production -- --nocapture
HEGEMON_LEAN_PUBLIC_INPUT_BINDING_VECTORS="$LEAN_PUBLIC_INPUT_BINDING_VECTORS" \
  cargo test -p transaction-circuit lean_generated_public_input_binding_vectors_match_production -- --nocapture
HEGEMON_LEAN_PROOF_STATEMENT_BINDING_VECTORS="$LEAN_PROOF_STATEMENT_BINDING_VECTORS" \
  cargo test -p protocol-shielded-pool lean_generated_proof_statement_binding_vectors_match_production -- --nocapture
HEGEMON_LEAN_PROOF_WRAPPER_ADMISSION_VECTORS="$LEAN_PROOF_WRAPPER_ADMISSION_VECTORS" \
  cargo test -p transaction-circuit lean_generated_proof_wrapper_admission_vectors_match_production -- --nocapture
HEGEMON_LEAN_PROOF_WRAPPER_WIRE_VECTORS="$LEAN_PROOF_WRAPPER_WIRE_VECTORS" \
  cargo test -p transaction-circuit lean_generated_transaction_proof_wrapper_wire_vectors_match_production -- --nocapture
cargo test -p transaction-circuit transaction_proof_wrapper_exact_decode_matches_bincode_oracle_on_mutation_corpus -- --nocapture
cargo test -p tx-proof-manifest manifest_rejects_nested_proof_wrapper_admission_failures --release -- --nocapture
HEGEMON_LEAN_STATEMENT_HASH_VECTORS="$LEAN_STATEMENT_HASH_VECTORS" \
  cargo test -p transaction-circuit lean_generated_statement_hash_vectors_match_production -- --nocapture
HEGEMON_LEAN_STATEMENT_HASH_VECTORS="$LEAN_STATEMENT_HASH_VECTORS" \
  cargo test -p consensus lean_generated_statement_hash_vectors_match_production -- --nocapture
HEGEMON_LEAN_TX_VALIDITY_CLAIM_MATCHING_VECTORS="$LEAN_TX_VALIDITY_CLAIM_MATCHING_VECTORS" \
  cargo test -p consensus lean_generated_tx_validity_claim_matching_vectors_match_production --lib -- --nocapture
cargo test -p consensus tx_validity_ --lib -- --nocapture

# Both generated-vector tests return early when their input is absent.
(
  export HEGEMON_LEAN_NATIVE_TX_LEAF_ARTIFACT_VECTORS="$LEAN_NATIVE_TX_LEAF_ARTIFACT_VECTORS"
  export HEGEMON_LEAN_NATIVE_RECEIPT_ROOT_VECTORS="$LEAN_NATIVE_RECEIPT_ROOT_VECTORS"
  python3 -IB - <<'PY'
import hashlib
import json
import os
from pathlib import Path

for name, schema, groups in (
    ("HEGEMON_LEAN_NATIVE_TX_LEAF_ARTIFACT_VECTORS", 2,
     ("native_tx_leaf_artifact_cases", "native_tx_leaf_projection_count_cases")),
    ("HEGEMON_LEAN_NATIVE_RECEIPT_ROOT_VECTORS", 1, ("native_receipt_root_cases",)),
):
    raw = Path(os.environ[name]).read_bytes()
    data = json.loads(raw)
    if data.get("schema_version") != schema:
        raise SystemExit(f"{name} requires schema {schema}")
    for group in groups:
        if not isinstance(data.get(group), list) or not data[group]:
            raise SystemExit(f"{name} requires nonempty {group}")
    counts = " ".join(f"{key}={len(data[key])}" for key in groups)
    print(f"{name} schema={schema} {counts} sha256={hashlib.sha256(raw).hexdigest()}")
PY
  for test_name in \
    tests::lean_generated_native_tx_leaf_artifact_vectors_match_production \
    tests::native_tx_leaf_artifact_parser_matches_raw_byte_oracle_regression \
    tests::lean_generated_native_receipt_root_vectors_match_production \
    tests::native_receipt_root_parser_matches_independent_oracle_on_mutation_corpus
  do
    run_exact_lib_test superneo-hegemon "$test_name" 2>&1 |
      awk '{ print } /skipping generated Lean vector check/ { skipped = 1 } END { if (skipped) exit 97 }'
  done
)
fi

if run_stage policy; then
printf '\n[5/14] Auditing formal-core checker dependencies\n'
if ! command -v cargo-audit >/dev/null 2>&1; then
  printf 'cargo-audit is not installed. Install with: cargo install cargo-audit --version 0.22.2 --locked\n' >&2
  exit 2
fi
(
  cd "$ROOT/scripts/hegemon_formal_core"
  cargo audit --color never --deny warnings
)

printf '\n[6/14] Checking formal inventory\n'
run_formal_core check-formal-inventory --root "$ROOT"

printf '\n[7/14] Checking system-model fail-closed gates\n'
run_formal_core check-system-model-gates "$ROOT/config/system-model-assumption-gates.json"

printf '\n[9/14] Checking formal security claims ledger\n'
run_formal_core check-claims "$ROOT/config/formal-security-claims.json"

printf '\n[10/14] Checking formal security blueprint DAG\n'
run_formal_core check-blueprint "$ROOT/config/formal-security-blueprint.json" --claims "$ROOT/config/formal-security-claims.json"

printf '\n[11/14] Verifying independent bridge vectors\n'
run_formal_core verify-bridge-vectors "$ROOT/testdata/formal_core_vectors/bridge_messages.json"

printf '\n[12/14] Checking native backend reference and historical rejection regressions\n'
# The retained bundle names retired parameters. Do not treat it as a current
# RP05 proof package: test its fail-closed rejection and current codec/hash
# correspondence. Strict tag-release package attestation remains separate.
cargo test --locked -p native-backend-ref --lib

printf '\n[13/14] Checking historical native backend review posture (not RP05 authority)\n'
bash "$ROOT/scripts/check_native_backend_release_posture.sh" \
  --package "$ROOT/audits/native-backend-128b/native-backend-128b-review-package.tar.gz"

printf '\n[14/14] Model checker pass\n'
if [ "${HEGEMON_FORMAL_RUN_MODEL_CHECKERS:-0}" = "1" ]; then
  TLC_BIN="$(require_pinned_model_checker "TLC" HEGEMON_TLC_BIN HEGEMON_TLC_SHA256)"
  APALACHE_BIN="$(require_pinned_model_checker "Apalache" HEGEMON_APALACHE_BIN HEGEMON_APALACHE_SHA256)"
  (
    cd "$ROOT/circuits/formal"
    "$TLC_BIN" -deadlock transaction_balance.tla -config transaction_balance.cfg
  )
  (
    cd "$ROOT/consensus/spec/formal"
    "$TLC_BIN" -deadlock pow_longest_chain.tla -config pow_longest_chain.cfg
  )
  (
    cd "$ROOT/circuits/formal"
    "$APALACHE_BIN" check --max-steps=20 --inv=BalanceInvariant transaction_balance.tla
  )
  (
    cd "$ROOT/consensus/spec/formal"
    "$APALACHE_BIN" check --max-steps=20 --inv=ForkChoiceInvariant pow_longest_chain.tla
  )
else
  printf 'model-checker execution not requested; this gate is not claiming TLC/Apalache evidence\n'
fi
fi

printf '\n=== Hegemon formal-core %s gate passed ===\n' "$MODE"
