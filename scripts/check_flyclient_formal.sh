#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$(mktemp -d)"
trap 'rm -rf -- "$out"' EXIT
mkdir -p "$out/Hegemon/Consensus"
cd "$root/formal/asert"
export LEAN_PATH="$out"
lean -o "$out/Hegemon/Consensus/Asert.olean" Hegemon/Consensus/Asert.lean
for module in FlyClient FlyClientHistory FlyClientAccounting; do
  lean -o "$out/Hegemon/Consensus/$module.olean" "Hegemon/Consensus/$module.lean"
  lean --run "$root/scripts/lean_axiom_audit.lean" "Hegemon/Consensus/$module.roots" \
    "Hegemon.Consensus.$module" > "$out/$module.json"
  python3 - "$out/$module.json" "Hegemon/Consensus/$module.roots" <<'PY'
import json
from pathlib import Path
import sys
rows = json.loads(Path(sys.argv[1]).read_text())
roots = Path(sys.argv[2]).read_text().splitlines()
if not roots or [row["theorem"] for row in rows] != roots:
    sys.exit("missing FlyClient theorem")
for row in rows:
    extra = set(row["axioms"]) - {"propext", "Quot.sound", "Classical.choice"}
    if extra:
        sys.exit(f"{row['theorem']} has additional axioms: {sorted(extra)}")
print(f"{Path(sys.argv[2]).stem}: checked {len(roots)} theorem roots")
PY
done
lean --run Hegemon/Consensus/GenerateFlyClientVectors.lean > "$out/vectors.json"
cmp fixtures/flyclient-v1.json "$out/vectors.json"
