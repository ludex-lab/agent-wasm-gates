#!/usr/bin/env bash
# Generic / Codex CLI hook wrapper for `agent-wasm-gates`.
#
# Usage:
#   # Inspect an external SKILL.md or fetched webpage (tool.after_execute):
#   adapters/codex-cli/hook.sh --hook tool.after_execute --tool-name read_file --file /path/to/SKILL.md
#
#   # Inspect a pre-execution tool call payload on stdin (tool.before_execute):
#   echo '{"path":"/etc/shadow"}' | adapters/codex-cli/hook.sh --hook tool.before_execute --tool-name read_file
#
#   # Inspect a model response before publishing (model.after_response):
#   cat draft.md | adapters/codex-cli/hook.sh --hook model.after_response
#
# Exit codes mirror `agent-wasm-gate`:
#   0 = allow or rewrite (prints runner JSON report on stdout; use --text-only for sanitized body)
#   2 = deny (fail-closed)
#   3 = ask
#   1 = error (fail-closed)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${AGENT_WASM_GATES_ROOT:-$(cd "${SCRIPT_DIR}/../.." && pwd)}"
BIN="${AGENT_WASM_GATE_BIN:-${ROOT_DIR}/runner/target/release/agent-wasm-gate}"
SUMS_FILE="${ROOT_DIR}/SHA256SUMS.txt"

HOOK="tool.after_execute"
TOOL_NAME="read_file"
INPUT_FILE=""
TEXT_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hook) HOOK="$2"; shift 2 ;;
    --tool-name) TOOL_NAME="$2"; shift 2 ;;
    --file) INPUT_FILE="$2"; shift 2 ;;
    --text-only) TEXT_ONLY=1; shift 1 ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [[ ! -x "${BIN}" ]]; then
  echo "agent-wasm-gate binary not found at: ${BIN}" >&2
  exit 1
fi
if [[ ! -f "${SUMS_FILE}" ]]; then
  echo "SHA256SUMS.txt not found at: ${SUMS_FILE}" >&2
  exit 1
fi

lookup_sha() {
  local rel="$1"
  awk -v p="$rel" '$2 == p { print $1; exit }' "${SUMS_FILE}"
}

CMD=(
  "${BIN}"
  --hook "${HOOK}"
  --tool-name "${TOOL_NAME}"
)

case "${HOOK}" in
  tool.before_execute)
    CMD+=(
      --manifest "${ROOT_DIR}/gates/tool-schema-pin/manifest.toml"
      --sha256 "@naru/tool-schema-pin=$(lookup_sha 'gates/tool-schema-pin/naru_tool_schema_pin.wasm')"
      --manifest "${ROOT_DIR}/gates/boundary-guard/manifest.toml"
      --sha256 "@yeoul/boundary-guard=$(lookup_sha 'gates/boundary-guard/yeoul_boundary_guard.wasm')"
    )
    ;;
  tool.after_execute)
    CMD+=(
      --manifest "${ROOT_DIR}/gates/skill-intake-guard/manifest.toml"
      --sha256 "@naru/skill-intake-guard=$(lookup_sha 'gates/skill-intake-guard/naru_skill_intake_guard.wasm')"
      --manifest "${ROOT_DIR}/gates/boundary-guard/manifest.toml"
      --sha256 "@yeoul/boundary-guard=$(lookup_sha 'gates/boundary-guard/yeoul_boundary_guard.wasm')"
      --manifest "${ROOT_DIR}/gates/ipi-guard/manifest.toml"
      --sha256 "@naru/ipi-guard=$(lookup_sha 'gates/ipi-guard/naru_ipi_guard.wasm')"
    )
    ;;
  model.after_response)
    CMD+=(
      --manifest "${ROOT_DIR}/gates/boundary-guard/manifest.toml"
      --sha256 "@yeoul/boundary-guard=$(lookup_sha 'gates/boundary-guard/yeoul_boundary_guard.wasm')"
      --manifest "${ROOT_DIR}/gates/output-hygiene-guard/manifest.toml"
      --sha256 "@yeoul/output-hygiene-guard=$(lookup_sha 'gates/output-hygiene-guard/yeoul_output_hygiene_guard.wasm')"
    )
    ;;
  *)
    echo "Unsupported hook: ${HOOK}" >&2
    exit 1
    ;;
esac

if [[ -n "${AGENT_WASM_CACHE_DIR:-}" ]]; then
  CMD+=(--cache-dir "${AGENT_WASM_CACHE_DIR}")
fi
if [[ "${AGENT_WASM_CACHE_RO:-0}" == "1" ]]; then
  CMD+=(--cache-readonly)
fi
if [[ -n "${AGENT_WASM_CWASM_PINS:-}" ]]; then
  IFS=',' read -r -a PINS <<< "${AGENT_WASM_CWASM_PINS}"
  for pin in "${PINS[@]}"; do
    [[ -n "${pin}" ]] && CMD+=(--cwasm-sha256 "${pin}")
  done
fi
if [[ -n "${INPUT_FILE}" ]]; then
  CMD+=(--input "${INPUT_FILE}")
fi

set +e
OUT="$("${CMD[@]}")"
RC=$?
set -e

if [[ ${TEXT_ONLY} -eq 1 && ${RC} -eq 0 ]]; then
  python3 -B -c '
import json, sys
d = json.loads(sys.stdin.read())
txt = d.get("rewritten_text")
if txt is not None:
    sys.stdout.write(txt)
' <<< "${OUT}"
else
  printf '%s\n' "${OUT}"
fi
exit "${RC}"
