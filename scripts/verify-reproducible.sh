#!/usr/bin/env bash
# Proves path-independent bit-identical wasm32-wasip2 builds by building all gates
# in two separate temporary directories with different path lengths and comparing SHA-256.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_BASE="$(mktemp -d "${TMPDIR:-/tmp}/agent-wasm-repro.XXXXXX")"
trap 'rm -rf "$TMP_BASE"' EXIT

DIR_A="$TMP_BASE/a"
DIR_B="$TMP_BASE/much-longer-second-checkout-path-for-repro-check"
mkdir -p "$DIR_A" "$DIR_B"

copy_clean_tree() {
  local dst="$1"
  cp -R "$ROOT/wit" "$ROOT/scripts" "$ROOT/fixtures" "$dst/"
  mkdir -p "$dst/gates"
  for gate in ipi-guard tool-schema-pin skill-intake-guard boundary-guard output-hygiene-guard; do
    mkdir -p "$dst/gates/$gate"
    cp "$ROOT/gates/$gate/Cargo.toml" "$ROOT/gates/$gate/Cargo.lock" "$ROOT/gates/$gate/manifest.toml" "$dst/gates/$gate/"
    cp -R "$ROOT/gates/$gate/src" "$dst/gates/$gate/"
  done
  mkdir -p "$dst/gates/ipi-guard-core"
  cp "$ROOT/gates/ipi-guard-core/Cargo.toml" "$ROOT/gates/ipi-guard-core/Cargo.lock" "$dst/gates/ipi-guard-core/"
  cp -R "$ROOT/gates/ipi-guard-core/src" "$dst/gates/ipi-guard-core/"
}

copy_clean_tree "$DIR_A"
copy_clean_tree "$DIR_B"

echo "=== Build A: $DIR_A ==="
bash "$DIR_A/scripts/build-gates.sh" >/dev/null
echo "=== Build B: $DIR_B ==="
bash "$DIR_B/scripts/build-gates.sh" >/dev/null

sha256_of() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    sha256sum "$1" | awk '{print $1}'
  fi
}

FAIL=0
for rel in \
  "gates/ipi-guard/naru_ipi_guard.wasm" \
  "gates/ipi-guard-core/naru_ipi_guard_core.wasm" \
  "gates/tool-schema-pin/naru_tool_schema_pin.wasm" \
  "gates/skill-intake-guard/naru_skill_intake_guard.wasm" \
  "gates/boundary-guard/yeoul_boundary_guard.wasm" \
  "gates/output-hygiene-guard/yeoul_output_hygiene_guard.wasm"; do
  HA="$(sha256_of "$DIR_A/$rel")"
  HB="$(sha256_of "$DIR_B/$rel")"
  if [ "$HA" = "$HB" ]; then
    echo "PASS BIT-IDENTICAL: $rel ($HA)"
  else
    echo "FAIL MISMATCH: $rel"
    echo "  A: $HA"
    echo "  B: $HB"
    FAIL=1
  fi
done

exit "$FAIL"
