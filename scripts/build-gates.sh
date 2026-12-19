#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JOBS="${CARGO_BUILD_JOBS:-2}"

build_gate() {
  local dir="$1"
  local artifact="$2"
  echo "==> Building gate: $dir ($artifact)"
  (
    cd "$ROOT/gates/$dir"
    CARGO_BUILD_JOBS="$JOBS" cargo build --target wasm32-wasip2 --release
    cp "target/wasm32-wasip2/release/$artifact" "./$artifact"
  )
}

build_gate "ipi-guard" "naru_ipi_guard.wasm"
build_gate "tool-schema-pin" "naru_tool_schema_pin.wasm"
build_gate "boundary-guard" "yeoul_boundary_guard.wasm"

echo "==> Built WASM SHA-256:"
(
  cd "$ROOT"
  shasum -a 256 \
    gates/ipi-guard/naru_ipi_guard.wasm \
    gates/tool-schema-pin/naru_tool_schema_pin.wasm \
    gates/boundary-guard/yeoul_boundary_guard.wasm \
    fixtures/attack.md \
    fixtures/benign.md \
    fixtures/widened_arg.json \
    fixtures/private_path_read.json \
    fixtures/private_path_windows_bash.json \
    fixtures/outward_leak_response.txt \
    fixtures/benign_public_draft.md
)
