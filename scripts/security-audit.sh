#!/bin/bash
# scripts/security-audit.sh
#
# PQ Security Audit Script - Phase 15.1.1
# Scans the codebase for forbidden classical cryptographic primitives.
#
# This script ensures the codebase contains ZERO elliptic curve, RSA, pairing,
# Groth16/PLONK/Halo2, or trusted-setup implementations, as mandated by the
# PQ-ONLY security policy.
#
# Usage:
#   ./scripts/security-audit.sh           # Full audit
#   ./scripts/security-audit.sh --quick   # Skip cargo.lock (faster)
#   ./scripts/security-audit.sh --fix     # Show suggested fixes
#   ./scripts/security-audit.sh --require-binary --binary-manifest target/release/hegemon-release-artifacts.json --node-bin target/release/hegemon-node --binary target/release/wallet --binary target/release/walletd --binary target/release/private-spend
#
# Exit codes:
#   0 - Audit passed (no forbidden primitives)
#   1 - Audit failed (forbidden primitives found)

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Parse arguments
QUICK=false
FIX=false
REQUIRE_BINARY=false
ALLOW_UNAPPROVED_PROFILE=false
NODE_BIN=""
BINARY_MANIFEST=""
BINARY_BINS=()

usage() {
    cat <<'USAGE'
usage: scripts/security-audit.sh [--quick] [--fix] [--require-binary] [--allow-unapproved-profile] [--binary-manifest PATH] [--node-bin PATH] [--binary PATH ...]
USAGE
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --quick)
            QUICK=true
            shift
            ;;
        --fix)
            FIX=true
            shift
            ;;
        --require-binary)
            REQUIRE_BINARY=true
            shift
            ;;
        --allow-unapproved-profile)
            ALLOW_UNAPPROVED_PROFILE=true
            shift
            ;;
        --binary-manifest)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                usage >&2
                exit 2
            fi
            BINARY_MANIFEST="$2"
            shift 2
            ;;
        --binary-manifest=*)
            BINARY_MANIFEST="${1#*=}"
            if [ -z "$BINARY_MANIFEST" ]; then
                usage >&2
                exit 2
            fi
            shift
            ;;
        --node-bin)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                usage >&2
                exit 2
            fi
            NODE_BIN="$2"
            shift 2
            ;;
        --node-bin=*)
            NODE_BIN="${1#*=}"
            if [ -z "$NODE_BIN" ]; then
                usage >&2
                exit 2
            fi
            shift
            ;;
        --binary)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                usage >&2
                exit 2
            fi
            BINARY_BINS+=("$2")
            shift 2
            ;;
        --binary=*)
            BINARY_PATH="${1#*=}"
            if [ -z "$BINARY_PATH" ]; then
                usage >&2
                exit 2
            fi
            BINARY_BINS+=("$BINARY_PATH")
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -z "$NODE_BIN" ]; then
    NODE_BIN="$PROJECT_ROOT/target/release/hegemon-node"
elif [[ "$NODE_BIN" != /* ]]; then
    NODE_BIN="$PROJECT_ROOT/$NODE_BIN"
fi
RELEASE_BINS=("$NODE_BIN")
for binary_path in "${BINARY_BINS[@]}"; do
    if [[ "$binary_path" != /* ]]; then
        binary_path="$PROJECT_ROOT/$binary_path"
    fi
    RELEASE_BINS+=("$binary_path")
done
if [ -n "$BINARY_MANIFEST" ] && [[ "$BINARY_MANIFEST" != /* ]]; then
    BINARY_MANIFEST="$PROJECT_ROOT/$BINARY_MANIFEST"
fi

cd "$PROJECT_ROOT"

echo "========================================"
echo "   PQ Security Audit: Hegemon v0.1.0"
echo "========================================"
echo ""
echo "Scanning for forbidden classical cryptographic primitives..."
echo "Target: ZERO ECC, ZERO RSA, ZERO pairings, ZERO trusted-setup SNARKs"
echo ""

VIOLATIONS=0
WARNINGS=0
BINARY_PROFILE_CHECKED=false
BINARY_PROFILE_AUTHORIZED=false
BINARY_PRIVATE_LAUNCH_AUTHORIZED=false
BINARY_MAINTENANCE_AUTHORIZED=false
BINARY_CURRENT_BACKEND_ATTESTED=false
BINARY_COMBINED_SOFTWARE_CANDIDATE_ATTESTED=false
BINARY_NTIME_SOFTWARE_CANDIDATE_ATTESTED=false

if [ -n "${HEGEMON_LEAN_RELEASE_PQ_BINARY_POLICY_VECTORS:-}" ]; then
    echo "=== Step 0: Lean Release PQ Binary Policy Vector Check ==="
    echo ""
    python3 "$PROJECT_ROOT/scripts/check_release_pq_binary_policy_vectors.py" \
        "$HEGEMON_LEAN_RELEASE_PQ_BINARY_POLICY_VECTORS"
    echo ""
fi

# ---------------------------------------------------------------------------
# Step 1: Grep scan for forbidden primitive names in source code
# ---------------------------------------------------------------------------

echo "=== Step 1: Source Code Pattern Scan ==="
echo ""

# Some trust-boundary code has to name a forbidden primitive in order to reject
# it explicitly. Keep those branches auditable without letting real use sites
# disappear from the report.
# Exempt only this complete transparent-verifier metadata declaration. Source
# matches have an rg/grep file:line prefix; binary strings must match as-is.
# Extra text (including a primitive on the same line) remains reportable.
# Ambiguous colon-containing source paths remain reportable as well.
filter_transparent_metadata_matches() {
    local mode="$1"
    local match source_line
    while IFS= read -r match; do
        source_line="$match"
        if [ "$mode" = source ] && [[ "$match" =~ ^([^:]+):([0-9]+):(.*)$ ]]; then
            source_line="${BASH_REMATCH[3]}"
        fi
        if printf '%s\n' "$source_line" | grep -Eq '^[[:space:]]*"verification_key"[[:space:]]*:[[:space:]]*"transparent source graph, exact public binding and fixed profile; no trusted setup"[[:space:]]*,[[:space:]]*$'; then
            continue
        fi
        printf '%s\n' "$match"
    done
}

filter_reject_only_matches() {
    while IFS= read -r match; do
        [ -z "$match" ] && continue
        if [[ "$match" =~ ^(.+):([0-9]+):(.*)$ ]]; then
            local file="${BASH_REMATCH[1]}"
            local line="${BASH_REMATCH[2]}"
            local start=$((line > 3 ? line - 3 : 1))
            local end=$((line + 4))
            local context
            context="$(sed -n "${start},${end}p" "$file" 2>/dev/null || true)"
            local source_line="${BASH_REMATCH[3]}"
            if printf '%s\n' "$source_line" | grep -Eiq 'not accepted|not allowed|reject|unsupported|forbidden'; then
                continue
            fi
            if printf '%s\n' "$source_line" | grep -Eq '=>[[:space:]]*[{]?' && \
               printf '%s\n' "$context" | grep -Eiq 'return[[:space:]]+Err|Err[[:space:]]*\(' && \
               printf '%s\n' "$context" | grep -Eiq 'not accepted|not allowed|reject|unsupported|forbidden'; then
                continue
            fi
        fi
        printf '%s\n' "$match"
    done
}

search_source_pattern() {
    local pattern="$1"

    if command -v rg >/dev/null 2>&1; then
        rg -n -i -H --color never --hidden --no-ignore \
            --glob '*.rs' \
            --glob '*.toml' \
            --glob '!target/**' \
            --glob '!**/target/**' \
            --glob '!.git/**' \
            --glob '!**/.git/**' \
            -- "$pattern" "$PROJECT_ROOT"
    else
        grep -rniE "$pattern" \
            --include="*.rs" --include="*.toml" \
            "$PROJECT_ROOT" 2>/dev/null \
            | grep -v "target/" \
            | grep -v ".git/"
    fi
}

# Function to check a single pattern
check_pattern() {
    local pattern="$1"
    local description="$2"
    
    printf "Checking for '%s'... " "$pattern"
    
    # Search in Rust and Cargo files, excluding target/, .git/, comments, test
    # output, and this audit script. Prefer ripgrep so CI does not repeatedly
    # traverse generated build artifacts for every forbidden primitive pattern.
    raw_matches=$(search_source_pattern "$pattern" 2>/dev/null \
        | grep -v "security-audit.sh" \
        | grep -v "FORBIDDEN" \
        | grep -v "# VIOLATION" \
        | grep -v "// FORBIDDEN" \
        | grep -v "//!" \
        | grep -v "/// " \
        | grep -v "execplan" \
        | grep -v "THREAT_MODEL" \
        | grep -v "METHODS.md" \
        | grep -v "README.md" \
        | grep -v "DESIGN.md" \
        | grep -v "pq_params_audit.rs" \
        | grep -v "stark_soundness.rs" \
        | grep -v "println!" \
        | grep -v "keywords =" \
        | grep -v "// " \
        || true)
    matches=$(printf '%s\n' "$raw_matches" | filter_transparent_metadata_matches source | filter_reject_only_matches)
    
    if [ -n "$matches" ]; then
        printf "${RED}❌ FOUND${NC}\n"
        echo "  Reason: $description"
        echo "  Matches:"
        echo "$matches" | head -10 | sed 's/^/    /'
        match_count=$(echo "$matches" | wc -l | tr -d ' ')
        if [ "$match_count" -gt 10 ]; then
            echo "    ... and $((match_count - 10)) more"
        fi
        echo ""
        return 1
    else
        printf "${GREEN}✅ Clean${NC}\n"
        return 0
    fi
}

# Check all forbidden patterns
check_pattern "groth16" "Pairing-based SNARK (BLS12-381), quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "(^|[^[:alnum:]_])rsa([^[:alnum:]_]|$)" "RSA signature/encryption, Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "ed25519" "Elliptic curve signature (Curve25519), Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "x25519" "Elliptic curve ECDH (Curve25519), Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "ecdh" "Elliptic curve Diffie-Hellman, Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "ecdsa" "Elliptic curve signature, Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "secp256k1" "Bitcoin curve, Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "secp256r1" "NIST P-256 curve, Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "p256" "NIST P-256 curve, Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "bls12" "Pairing-friendly curve (Groth16), quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "bn254" "Pairing-friendly curve, quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "jubjub" "Embedded curve for SNARKs, quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "babyjubjub" "Embedded curve for SNARKs, quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "(^|[^[:alnum:]_])pallas([^[:alnum:]_]|$)" "Halo2 curve, quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "(^|[^[:alnum:]_])vesta([^[:alnum:]_]|$)" "Halo2 curve, quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "curve25519" "Elliptic curve, Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "dalek" "Curve25519 library, quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "ristretto" "Curve25519 variant, Shor-breakable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "halo2" "ECC-based zkSNARK, quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "(^|[^[:alnum:]_])plonk([^[:alnum:]_y]|$)" "Polynomial commitment SNARK (often ECC), check dependencies" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "trusted[[:space:]_-]*setup" "Trusted-setup proof system artifact, not PQ-clean release policy" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "powers[[:space:]_-]*of[[:space:]_-]*tau" "Trusted-setup ceremony artifact, not PQ-clean release policy" || VIOLATIONS=$((VIOLATIONS + 1))
check_pattern "(^|[^[:alnum:]_])kzg([^[:alnum:]_]|$)" "Pairing-based polynomial commitment, quantum-vulnerable" || VIOLATIONS=$((VIOLATIONS + 1))

echo ""

# ---------------------------------------------------------------------------
# Step 2: Check Cargo.lock for ECC crate dependencies
# ---------------------------------------------------------------------------

if [ "$QUICK" = false ]; then
    echo "=== Step 2: Cargo.lock Dependency Scan ==="
    echo ""
    
    if [ ! -f "$PROJECT_ROOT/Cargo.lock" ]; then
        printf "${YELLOW}⚠️  WARNING: Cargo.lock not found, skipping dependency scan${NC}\n"
        WARNINGS=$((WARNINGS + 1))
    else
        # ECC crates that indicate quantum-vulnerable dependencies
        ECC_CRATES="curve25519-dalek ed25519-dalek x25519-dalek k256 p256 secp256k1 rsa ark-ec ark-bls12-381 ark-bn254 ark-poly-commit bellman groth16 halo2_proofs halo2_gadgets pasta_curves plonk kzg"
        
        for crate in $ECC_CRATES; do
            echo -n "Checking for '$crate' in Cargo.lock... "
            if grep -q "name = \"$crate\"" "$PROJECT_ROOT/Cargo.lock"; then
                echo -e "${RED}❌ FOUND${NC}"
                version=$(grep -A1 "name = \"$crate\"" "$PROJECT_ROOT/Cargo.lock" | grep version | head -1)
                echo "  Dependency: $crate ($version)"
                VIOLATIONS=$((VIOLATIONS + 1))
            else
                echo -e "${GREEN}✅ Not present${NC}"
            fi
        done
    fi
    
    echo ""
fi

# ---------------------------------------------------------------------------
# Step 3: Check native node binary for ECC symbols
# ---------------------------------------------------------------------------

echo "=== Step 3: Native Binary Symbol Scan ==="
echo ""

# v0.12 requires the independently pinned source and native lifecycle decision.
# Keep the historical paths separate, including their diagnostic mode.
release_crypto_profile() {
    local legacy_output private_output
    if [ -e "$PROJECT_ROOT/config/mainnet/0.12" ] || \
        [ -e "$PROJECT_ROOT/scripts/check_v012_release.py" ] || \
        grep -Fq 'RELEASE_VERSION: &str = "0.12.' "$PROJECT_ROOT/protocol/versioning/src/lib.rs"; then
        if [ "$ALLOW_UNAPPROVED_PROFILE" != false ]; then
            printf '%s\n' "v0.12 release audit requires production authorization" >&2
            return 1
        fi
        if ! private_output=$(python3 -I -B "$PROJECT_ROOT/scripts/check_release_crypto_profile.py" \
            --manifest "$BINARY_MANIFEST" --require-executed --smzl-distribution); then
            return 1
        fi
        if [ -z "$private_output" ] || [ "$(type -t python3)" != file ]; then
            printf '%s\n' "v0.12 requires independent review and a verified receipt" >&2
            return 1
        fi
        local rechecked
        if ! rechecked=$(python3 -I -B "$PROJECT_ROOT/scripts/check_v012_release.py" \
            verify-profile "$BINARY_MANIFEST" <<< "$private_output") || [ "$private_output" != "$rechecked" ]; then
            printf '%s\n' "v0.12 independent review or profile mismatch" >&2
            return 1
        fi
        printf '%s\n' "$rechecked"
        return 0
    fi
    if legacy_output=$(python3 "$PROJECT_ROOT/scripts/check_release_crypto_profile.py" "${PROFILE_ARGS[@]}" 2>&1); then
        printf '%s\n' "$legacy_output"
        return 0
    fi
    if [ "$ALLOW_UNAPPROVED_PROFILE" = false ] && \
        private_output=$(python3 "$PROJECT_ROOT/scripts/check_release_crypto_profile.py" \
            --manifest "$BINARY_MANIFEST" --require-executed --private-spend-launch 2>&1); then
        printf '%s\n' "$private_output"
        return 0
    fi
    printf '%s\n' "$legacy_output" "${private_output:-}" >&2
    return 1
}

if [ "$REQUIRE_BINARY" = true ]; then
    if [ -z "$BINARY_MANIFEST" ]; then
        echo -e "${RED}❌ RELEASE MANIFEST REQUIRED${NC}"
        echo "  --require-binary requires --binary-manifest"
        VIOLATIONS=$((VIOLATIONS + 1))
    elif [ "${#RELEASE_BINS[@]}" -ne 4 ]; then
        echo -e "${RED}❌ EXACT ARTIFACT SET REQUIRED${NC}"
        echo "  Expected node, wallet, walletd, and private-spend paths"
        VIOLATIONS=$((VIOLATIONS + 1))
    elif python3 -B "$PROJECT_ROOT/scripts/check_smallwood_v5_candidate_gate.py" \
        --root "$PROJECT_ROOT" >/dev/null && \
        python3 "$PROJECT_ROOT/scripts/release_artifact_manifest.py" verify \
        --manifest "$BINARY_MANIFEST" \
        --expect "hegemon-node:hegemon-node:${RELEASE_BINS[0]#"$PROJECT_ROOT"/}" \
        --expect "wallet:wallet:${RELEASE_BINS[1]#"$PROJECT_ROOT"/}" \
        --expect "walletd:walletd:${RELEASE_BINS[2]#"$PROJECT_ROOT"/}" \
        --expect "wallet:private-spend:${RELEASE_BINS[3]#"$PROJECT_ROOT"/}" >/dev/null && \
        PROFILE_ARGS=(--manifest "$BINARY_MANIFEST" --require-executed) && \
        { [ "$ALLOW_UNAPPROVED_PROFILE" = false ] || PROFILE_ARGS+=(--allow-unapproved-profile); } && \
        PROFILE_RESULT=$(release_crypto_profile) && \
        PROFILE_SCOPE=$(python3 -c 'import json, re, sys
p = json.load(sys.stdin)
if p.get("passed") is not True:
    raise SystemExit("release profile did not pass")
if p.get("production_authority") is True and p.get("mode") == "executed":
    print("legacy")
elif (p.get("mode") == "executed-smzl-maintenance"
      and p.get("authorization_scope") == "v0.12.3-maintenance-public-issuance"
      and p.get("production_authority") is False and p.get("public_cutover_authorized") is False
      and p.get("private_spend_launch_authority") is False
      and p.get("maintenance_distribution_authority") is True
      and p.get("receipt", {}).get("schema") == "hegemon.smzl.maintenance-authorization.v1"
      and p["receipt"].get("artifact_authorized") is True
      and p["receipt"].get("source_authorized") is True
      and p["receipt"].get("treasury_custody_verified") is False
      and p["receipt"].get("public_cutover_authorized") is False):
    print("maintenance")
elif (p.get("mode") == "executed-smzl-release"
      and p.get("authorization_scope") == "v0.12-smzl-reviewed-source-and-native-lifecycle"
      and p.get("production_authority") is False and p.get("public_cutover_authorized") is False
      and p.get("private_spend_launch_authority") is True
      and p.get("receipt", {}).get("schema") == "hegemon.smzl.authorization.v1"
      and p["receipt"].get("artifact_authorized") is True
      and p["receipt"].get("source_authorized") is True
      and p["receipt"].get("public_cutover_authorized") is False):
    print("private")
elif (p.get("production_authority") is False and p.get("private_spend_launch_authority") is True
      and p.get("mode") == "executed-private-spend-launch"
      and p.get("authorization_scope") == "source-owned-current86-private-spend-launch"):
    print("private")
elif (p.get("mode") == "executed-ntime-rolling-software-candidate"
      and p.get("authorization_scope") == "exact-v0115-premainnet-source-proof-h0-and-ntime-lifecycle"
      and p.get("software_version") == "0.11.5"
      and all(p.get(field) is False for field in (
          "production_authority", "private_spend_launch_authority", "current_network_G8_qualified",
          "production_authorized", "deployment_verified", "public_cutover_authorized",
          "mainnet_authorized", "activation_authorized", "physical_asic_qualified",
          "cryptographic_security_approved"))
      and all(p.get(field) is True for field in (
          "actual_new_binary_proof_verification", "affected_lifecycle_verified", "fresh_ntime_lifecycle_verified"))
      and all(isinstance(p.get(field), str) and re.fullmatch("[0-9a-f]{64}", p[field])
              for field in ("candidate_binding_sha256", "source_inventory_sha256", "artifact_manifest_sha256"))
      and isinstance(p.get("artifact_sha256"), dict)
      and set(p["artifact_sha256"]) == {"hegemon-node", "wallet", "walletd", "private-spend"}
      and all(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)
              for value in p["artifact_sha256"].values())
      and isinstance(p.get("target_triple"), str)
      and re.fullmatch("[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+){2,3}", p["target_triple"])
      and isinstance(p.get("identity"), dict)
      and p["identity"].get("schema") == "hegemon.private-spend.native-launch-identity.v2"
      and p["identity"].get("kind") == "PrivateSpend"
      and p["identity"].get("network_profile") == "pre-mainnet"
      and p["identity"].get("relation_id") == "Hegemon.PrivateSpend.BoundedPolicy.CompFF01.Packed.v4"
      and type(p["identity"].get("public_words")) is int and p["identity"]["public_words"] == 86
      and all(isinstance(p["identity"].get(field), str)
              and re.fullmatch("[0-9a-f]{%d}" % length, p["identity"][field])
              for field, length in (("chain_id", 64), ("genesis_hash", 64),
                                    ("manifest_digest", 128), ("relation_digest", 128)))):
    print("ntime-software-candidate")
elif (p.get("mode") == "executed-combined-upgrade-software-candidate"
      and all(p.get(field) is False for field in (
          "production_authority", "private_spend_launch_authority", "current_network_G8_qualified",
          "public_cutover_authorized", "mainnet_authorized", "activation_authorized", "physical_asic_qualified"))
      and p.get("actual_new_binary_proof_verification") is True
      and p.get("affected_lifecycle_verified") is True
      and all(isinstance(p.get(field), str) and re.fullmatch("[0-9a-f]{64}", p[field])
              for field in ("candidate_binding_sha256", "artifact_manifest_sha256"))
      and isinstance(p.get("target_triple"), str)
      and re.fullmatch("[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+){2,3}", p["target_triple"])
      and isinstance(p.get("identity"), dict)
      and p["identity"].get("schema") == "hegemon.private-spend.native-launch-identity.v2"
      and p["identity"].get("kind") == "PrivateSpend"
      and p["identity"].get("network_profile") == "pre-mainnet"
      and p["identity"].get("relation_id") == "Hegemon.PrivateSpend.BoundedPolicy.CompFF01.Packed.v4"
      and type(p["identity"].get("public_words")) is int and p["identity"]["public_words"] == 86
      and all(isinstance(p["identity"].get(field), str)
              and re.fullmatch("[0-9a-f]{%d}" % length, p["identity"][field])
              for field, length in (("chain_id", 64), ("genesis_hash", 64),
                                    ("manifest_digest", 128), ("relation_digest", 128)))):
    print("combined-software-candidate")
elif (p.get("production_authority") is False and p.get("private_spend_launch_authority") is False
      and (p.get("mode"), p.get("authorization_scope")) in (
          ("executed-exact-source-backend-h0", "exact-current-source-current-binary-backend-and-h0-only"),
          ("executed-exact-sync-import-source-backend-h0", "exact-sync-import-source-current-binary-backend-and-h0-only"),
          ("executed-exact-v0113-premainnet-source-backend-h0", "exact-v0113-premainnet-source-current-binary-backend-and-h0-only"))
      and p.get("actual_new_binary_proof_verification") is True
      and p.get("current_network_G8_qualified") is False
      and p.get("fresh_network_lifecycle_verified") is False
      and p.get("state_admission_verified") is False
      and p.get("public_cutover_authorized") is False
      and p.get("historical_G8_reused") is True
      and p.get("predecessor_lifecycle_reexecuted") is False):
    print("current-backend")
elif p.get("production_authority") is False and p.get("mode") == "review-unapproved-profile":
    print("review")
else:
    raise SystemExit("release profile scope is unauthorized")' <<< "$PROFILE_RESULT"); then
        echo -e "${GREEN}✅ Release manifest and scoped crypto profile checks passed${NC}"
        BINARY_PROFILE_CHECKED=true
        if [ "$PROFILE_SCOPE" = legacy ]; then
            BINARY_PROFILE_AUTHORIZED=true
        elif [ "$PROFILE_SCOPE" = maintenance ]; then
            BINARY_MAINTENANCE_AUTHORIZED=true
        elif [ "$PROFILE_SCOPE" = private ]; then
            BINARY_PRIVATE_LAUNCH_AUTHORIZED=true
        elif [ "$PROFILE_SCOPE" = current-backend ]; then
            BINARY_CURRENT_BACKEND_ATTESTED=true
        elif [ "$PROFILE_SCOPE" = combined-software-candidate ]; then
            BINARY_COMBINED_SOFTWARE_CANDIDATE_ATTESTED=true
        elif [ "$PROFILE_SCOPE" = ntime-software-candidate ]; then
            BINARY_NTIME_SOFTWARE_CANDIDATE_ATTESTED=true
        fi
    else
        echo -e "${RED}❌ RELEASE ARTIFACT ATTESTATION FAILED${NC}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

for release_bin in "${RELEASE_BINS[@]}"; do
if [ -f "$release_bin" ]; then
    echo "Checking: $release_bin"
    if ! command -v strings >/dev/null 2>&1; then
        echo -e "${RED}❌ CANNOT SCAN${NC}"
        echo "  Required tool not found: strings"
        VIOLATIONS=$((VIOLATIONS + 1))
    else
        symbol_matches=$(
            strings "$release_bin" 2>/dev/null \
                | grep -iE "curve25519|secp|ecdsa|ed25519|x25519|bls12|bn254|jubjub|groth16|halo2|trusted[[:space:]_-]*setup|powers[[:space:]_-]*of[[:space:]_-]*tau" \
                | filter_transparent_metadata_matches binary \
                || true
            strings "$release_bin" 2>/dev/null \
                | grep -iE "(^|[^[:alnum:]_])pallas([^[:alnum:]_]|$)|(^|[^[:alnum:]_])vesta([^[:alnum:]_]|$)|(^|[^[:alnum:]_.])rsa([^[:alnum:]]|$)|(^|[^[:alnum:]])rsa_|(^|[^[:alnum:]_])plonk([^[:alnum:]_y]|$)|(^|[^[:alnum:]_])kzg([^[:alnum:]_]|$)" \
                || true
        )
        if [ -n "$symbol_matches" ]; then
            echo -e "${RED}❌ FOUND${NC}"
            echo "$symbol_matches" | head -10 | sed 's/^/    /'
            VIOLATIONS=$((VIOLATIONS + 1))
        else
            echo -e "${GREEN}✅ No forbidden ECC symbols${NC}"
        fi
    fi
else
    if [ "$REQUIRE_BINARY" = true ]; then
        echo -e "${RED}❌ FOUND${NC}"
        echo "  Required release binary not found: $release_bin"
        VIOLATIONS=$((VIOLATIONS + 1))
    else
        echo -e "${YELLOW}⚠️  WARNING: release binary not found; run the release build before binary scan: $release_bin${NC}"
        WARNINGS=$((WARNINGS + 1))
    fi
fi
done

echo ""

# ---------------------------------------------------------------------------
# Step 4: Check critical crypto modules
# ---------------------------------------------------------------------------

echo "=== Step 4: Critical Module Verification ==="
echo ""

# Check pq-noise uses ML-KEM (not X25519)
echo -n "Checking pq-noise uses ML-KEM-1024... "
if grep -q "ml-kem" "$PROJECT_ROOT/pq-noise/Cargo.toml" && \
   grep -q "ML-KEM-1024" "$PROJECT_ROOT/pq-noise/src"/*.rs 2>/dev/null; then
    echo -e "${GREEN}✅ Uses ML-KEM-1024${NC}"
elif grep -q "ML-KEM" "$PROJECT_ROOT/crypto/src"/*.rs 2>/dev/null; then
    echo -e "${GREEN}✅ Uses ML-KEM via crypto crate${NC}"
else
    echo -e "${YELLOW}⚠️  Could not verify ML-KEM usage${NC}"
    WARNINGS=$((WARNINGS + 1))
fi

# Check native identity/signing uses ML-DSA (not Ed25519)
echo -n "Checking native signing uses ML-DSA-65... "
if grep -q "ML_DSA\|MlDsa\|ml_dsa" "$PROJECT_ROOT/crypto/src"/*.rs "$PROJECT_ROOT/network/src"/*.rs "$PROJECT_ROOT/node/src"/*.rs 2>/dev/null; then
    echo -e "${GREEN}✅ Uses ML-DSA-65${NC}"
else
    echo -e "${YELLOW}⚠️  Could not verify ML-DSA usage${NC}"
    WARNINGS=$((WARNINGS + 1))
fi

# Check the exact release artifacts report the production SmallWood path.
echo -n "Checking shielded protocol uses SmallWood STARK/FRI proofs... "
if [ "$BINARY_MAINTENANCE_AUTHORIZED" = true ]; then
    echo -e "${GREEN}✅ v0.12.3 distribution and public rewards attested. Treasury custody, launch and public cutover remain outside scope.${NC}"
elif [ "$BINARY_PRIVATE_LAUNCH_AUTHORIZED" = true ]; then
    echo -e "${GREEN}✅ Current private CompFF01 profile attested; legacy global profile authority remains false${NC}"
elif [ "$BINARY_CURRENT_BACKEND_ATTESTED" = true ]; then
    echo -e "${GREEN}✅ Exact current-source binary backend proofs and H0 attested; fresh-network G8 and launch authority remain false${NC}"
elif [ "$BINARY_COMBINED_SOFTWARE_CANDIDATE_ATTESTED" = true ]; then
    echo -e "${GREEN}✅ Combined software candidate proofs, H0 and affected lifecycle attested; production, launch, activation, mainnet, public cutover and physical ASIC authority remain false${NC}"
elif [ "$BINARY_NTIME_SOFTWARE_CANDIDATE_ATTESTED" = true ]; then
    echo -e "${GREEN}✅ v0.11.5 software candidate proofs, H0 and fresh nTime lifecycle attested; production, launch, deployment, activation, mainnet, public cutover and physical ASIC authority remain false${NC}"
elif [ "$BINARY_PROFILE_AUTHORIZED" = true ]; then
    echo -e "${GREEN}✅ Compiled V4/Gamma SmallWood profile attested${NC}"
elif [ "$BINARY_PROFILE_CHECKED" = true ] && [ "$ALLOW_UNAPPROVED_PROFILE" = true ]; then
    echo -e "${YELLOW}⚠️  Compiled profile inspected; production_authority=false${NC}"
elif [ "$REQUIRE_BINARY" = true ]; then
    echo -e "${RED}❌ ACTIVE PROFILE NOT ATTESTED${NC}"
    VIOLATIONS=$((VIOLATIONS + 1))
else
    echo -e "${YELLOW}⚠️  Requires --require-binary with an attested release manifest${NC}"
    WARNINGS=$((WARNINGS + 1))
fi

echo -n "Checking shipped runtime graphs exclude Plonky3... "
if runtime_dependency_report=$(bash "$PROJECT_ROOT/scripts/check_native_runtime_dependencies.sh" 2>&1); then
    echo -e "${GREEN}✅ No Plonky3 runtime dependency${NC}"
else
    echo -e "${RED}❌ FOUND${NC}"
    printf '%s\n' "$runtime_dependency_report" | sed 's/^/  /'
    VIOLATIONS=$((VIOLATIONS + 1))
fi

echo ""

# ---------------------------------------------------------------------------
# Step 5: Check approved primitives are in use
# ---------------------------------------------------------------------------

echo "=== Step 5: Approved Primitives Verification ==="
echo ""

APPROVED_FOUND=0

echo -n "Blake3 (PoW, hashing)... "
if grep -q "blake3" "$PROJECT_ROOT/Cargo.lock" 2>/dev/null; then
    echo -e "${GREEN}✅ Present${NC}"
    APPROVED_FOUND=$((APPROVED_FOUND + 1))
else
    echo -e "${YELLOW}⚠️  Not found${NC}"
fi

echo -n "ML-KEM (FIPS 203, key exchange)... "
if grep -q "ml-kem" "$PROJECT_ROOT/Cargo.lock" 2>/dev/null; then
    echo -e "${GREEN}✅ Present${NC}"
    APPROVED_FOUND=$((APPROVED_FOUND + 1))
else
    echo -e "${YELLOW}⚠️  Not found${NC}"
fi

echo -n "ML-DSA (FIPS 204, signatures)... "
if grep -q "ml-dsa" "$PROJECT_ROOT/Cargo.lock" 2>/dev/null; then
    echo -e "${GREEN}✅ Present${NC}"
    APPROVED_FOUND=$((APPROVED_FOUND + 1))
else
    echo -e "${YELLOW}⚠️  Not found${NC}"
fi

echo -n "SLH-DSA/SPHINCS+ (FIPS 205, long-term)... "
if grep -q "slh-dsa\|sphincs" "$PROJECT_ROOT/Cargo.lock" 2>/dev/null; then
    echo -e "${GREEN}✅ Present${NC}"
    APPROVED_FOUND=$((APPROVED_FOUND + 1))
else
    echo -e "${YELLOW}⚠️  Not found (optional)${NC}"
fi

echo -n "Hegemon SmallWood (STARK/FRI proofs)... "
if grep -q "DEFAULT_TX_PROOF_BACKEND: TxProofBackend = TxProofBackend::SmallwoodCandidate" \
       "$PROJECT_ROOT/protocol/versioning/src/lib.rs" 2>/dev/null; then
    echo -e "${GREEN}✅ Present${NC}"
    APPROVED_FOUND=$((APPROVED_FOUND + 1))
else
    echo -e "${YELLOW}⚠️  Not found${NC}"
fi

echo ""
echo "Approved primitives found: $APPROVED_FOUND/5"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

echo ""
echo "========================================"
echo "           AUDIT SUMMARY"
echo "========================================"
echo ""

if [ $VIOLATIONS -eq 0 ]; then
    echo -e "${GREEN}✅ AUDIT PASSED${NC}"
    echo ""
    echo "No forbidden cryptographic primitives detected."
    echo "The codebase appears to be PQ-ONLY compliant."
    
    if [ $WARNINGS -gt 0 ]; then
        echo ""
        echo -e "${YELLOW}⚠️  $WARNINGS warning(s) - manual verification recommended${NC}"
    fi
    
    echo ""
    echo "Approved Primitives:"
    echo "  ✓ Blake3 (PoW, general hashing)"
    echo "  ✓ ML-KEM-1024 (P2P handshake and note encryption)"
    echo "  ✓ ML-DSA-65 (Signatures, identity)"
    echo "  ✓ SLH-DSA (Long-term trust roots)"
    echo "  ✓ Hegemon SmallWood STARK/FRI (Zero-knowledge proofs)"
    echo "  ✓ Poseidon (STARK-friendly hashing)"
    
    exit 0
else
    echo -e "${RED}❌ AUDIT FAILED${NC}"
    echo ""
    echo "Found $VIOLATIONS forbidden cryptographic primitive(s)!"
    echo ""
    echo "CRITICAL: This codebase must be PQ-ONLY."
    echo "Remove all elliptic curve, pairing, and Groth16 code."
    
    if [ "$FIX" = true ]; then
        echo ""
        echo "Suggested Fixes:"
        echo "  - Replace Ed25519 → ML-DSA-65"
        echo "  - Replace X25519 → ML-KEM-1024"
        echo "  - Replace Groth16 → Hegemon SmallWood STARK/FRI"
        echo "  - Replace ECDSA → ML-DSA-65"
        echo "  - Remove all *-dalek crates"
        echo "  - Remove all ark-* ECC crates"
    fi
    
    exit 1
fi
