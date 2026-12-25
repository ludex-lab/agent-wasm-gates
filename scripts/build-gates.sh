#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JOBS="${CARGO_BUILD_JOBS:-2}"
CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_EFF="${RUSTUP_HOME:-$HOME/.rustup}"

# Canonicalize paths where possible so --remap-path-prefix matches rustc's resolved paths.
canon_dir() {
  if [ -d "$1" ]; then
    (cd "$1" && pwd -P)
  else
    printf '%s\n' "$1"
  fi
}

ROOT_P="$(canon_dir "$ROOT")"
CARGO_P="$(canon_dir "$CARGO_HOME_EFF")"
RUSTUP_P="$(canon_dir "$RUSTUP_HOME_EFF")"
HOME_P="$(canon_dir "$HOME")"

# Deterministic, path-independent Rust flags for reproducible wasm32-wasip2 builds
# across macOS, Linux, and Windows (when compiled with the same rustc toolchain).
# NOTE: rustc evaluates `--remap-path-prefix` in REVERSE order (last matching prefix wins).
# Place the broadest fallback ($HOME=/home) FIRST and the most specific paths ($ROOT=/src,
# $CARGO_HOME=/cargo, $RUSTUP_HOME=/rustup) LAST so $HOME never shadows them!
REPRO_FLAGS=""
for pair in \
  "${HOME}=/home" \
  "${HOME_P}=/home" \
  "${RUSTUP_HOME_EFF}=/rustup" \
  "${RUSTUP_P}=/rustup" \
  "${CARGO_HOME_EFF}=/cargo" \
  "${CARGO_P}=/cargo" \
  "${ROOT}=/src" \
  "${ROOT_P}=/src"; do
  REPRO_FLAGS="${REPRO_FLAGS} --remap-path-prefix=${pair}"
done

# Strip any user-supplied RUSTFLAGS duplication while preserving intentional extras.
export CARGO_ENCODED_RUSTFLAGS=""
unset CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS="${REPRO_FLAGS}${RUSTFLAGS:+ ${RUSTFLAGS}}"
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"

sha256_cmd() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  else
    sha256sum "$@"
  fi
}

build_gate() {
  local dir="$1"
  local artifact="$2"
  echo "==> Building gate: $dir ($artifact) [reproducible remap-path-prefix]"
  (
    cd "$ROOT/gates/$dir"
    CARGO_BUILD_JOBS="$JOBS" cargo build --locked --target wasm32-wasip2 --release
    cp "target/wasm32-wasip2/release/$artifact" "./$artifact"
  )
}

build_core_gate() {
  local dir="$1"
  local artifact="$2"
  echo "==> Building import-0 core WASM gate: $dir ($artifact) [reproducible remap-path-prefix]"
  (
    cd "$ROOT/gates/$dir"
    CARGO_BUILD_JOBS="$JOBS" cargo build --locked --target wasm32-unknown-unknown --release
    cp "target/wasm32-unknown-unknown/release/$artifact" "./$artifact"
  )
}

build_gate "ipi-guard" "naru_ipi_guard.wasm"
build_core_gate "ipi-guard-core" "naru_ipi_guard_core.wasm"
build_gate "tool-schema-pin" "naru_tool_schema_pin.wasm"
build_gate "skill-intake-guard" "naru_skill_intake_guard.wasm"
build_gate "boundary-guard" "yeoul_boundary_guard.wasm"
build_gate "output-hygiene-guard" "yeoul_output_hygiene_guard.wasm"

echo "==> Built WASM SHA-256 (rustc: $(rustc --version)):"
(
  cd "$ROOT"
  sha256_cmd \
    gates/ipi-guard/naru_ipi_guard.wasm \
    gates/ipi-guard-core/naru_ipi_guard_core.wasm \
    gates/tool-schema-pin/naru_tool_schema_pin.wasm \
    gates/skill-intake-guard/naru_skill_intake_guard.wasm \
    gates/boundary-guard/yeoul_boundary_guard.wasm \
    gates/output-hygiene-guard/yeoul_output_hygiene_guard.wasm \
    fixtures/attack.md \
    fixtures/benign.md \
    fixtures/widened_arg.json \
    fixtures/private_path_read.json \
    fixtures/private_path_windows_bash.json \
    fixtures/outward_leak_response.txt \
    fixtures/benign_public_draft.md \
    fixtures/hygiene_leaked_response.txt \
    fixtures/hygiene_clean_korean.txt \
    fixtures/skill_attack_base64.md \
    fixtures/skill_benign.md \
    fixtures/core-vectors.tsv
)
