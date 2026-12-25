#!/usr/bin/env bash
# Claude Code PreToolUse / PostToolUse hook adapter for `agent-wasm-gates`.
#
# Reads Claude Code hook JSON on stdin, runs SHA-256 pinned air-gapped WASI
# governance gates via `agent-wasm-gate`, and enforces fail-closed decisions:
#   - allow   -> exit 0
#   - rewrite -> exit 0 (emits rewritten tool output / advisory JSON)
#   - deny    -> exit 2 (blocks tool execution or quarantines poisoned output;
#                prints short reason to stderr without echoing decoded payloads)
#   - error   -> exit 2 (fail-closed)
#
# Environment variables:
#   AGENT_WASM_GATES_ROOT   Path to `agent-wasm-gates` repo (default: two dirs up from this script)
#   AGENT_WASM_GATE_BIN     Path to compiled `agent-wasm-gate` binary (default: <root>/runner/target/release/agent-wasm-gate)
#   AGENT_WASM_GATE_HOOK    Hook override: `tool.before_execute` or `tool.after_execute` (auto-detected from stdin if omitted)
#   AGENT_WASM_CACHE_DIR    Optional precompiled `.cwasm` cache directory
#   AGENT_WASM_CACHE_RO     Set to `1` to enforce `--cache-readonly` (recommended with AGENT_WASM_CWASM_PINS)
#   AGENT_WASM_CWASM_PINS   Optional comma-separated `module=sha256` list for `--cwasm-sha256`
#   AGENT_WASM_PARAMS_FILE  Optional JSON overlay file for `@yeoul/boundary-guard` or `@naru/ipi-guard` (`module=path`)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${AGENT_WASM_GATES_ROOT:-$(cd "${SCRIPT_DIR}/../.." && pwd)}"
BIN="${AGENT_WASM_GATE_BIN:-${ROOT_DIR}/runner/target/release/agent-wasm-gate}"

if [[ ! -x "${BIN}" ]]; then
  echo "agent-wasm-gate binary not found or not executable at: ${BIN}" >&2
  echo "Build it first: (cd \"${ROOT_DIR}/runner\" && cargo build --release --locked)" >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required by adapters/claude-code/hook.sh" >&2
  exit 2
fi

RAW_STDIN="$(cat)"
if [[ -z "${RAW_STDIN}" ]]; then
  exit 0
fi

# Extract SHA-256 pins from SHA256SUMS.txt (fail-closed if missing)
SUMS_FILE="${ROOT_DIR}/SHA256SUMS.txt"
if [[ ! -f "${SUMS_FILE}" ]]; then
  echo "SHA256SUMS.txt not found at: ${SUMS_FILE}" >&2
  exit 2
fi

lookup_sha() {
  local rel="$1"
  awk -v p="$rel" '$2 == p { print $1; exit }' "${SUMS_FILE}"
}

SHA_SKILL="$(lookup_sha 'gates/skill-intake-guard/naru_skill_intake_guard.wasm')"
SHA_BOUNDARY="$(lookup_sha 'gates/boundary-guard/yeoul_boundary_guard.wasm')"
SHA_IPI="$(lookup_sha 'gates/ipi-guard/naru_ipi_guard.wasm')"

if [[ -z "${SHA_SKILL}" || -z "${SHA_BOUNDARY}" || -z "${SHA_IPI}" ]]; then
  echo "Missing expected gate hashes in ${SUMS_FILE}" >&2
  exit 2
fi

# Translate Claude Code hook JSON into an `agent-wasm-gate` event envelope.
ENVELOPE_AND_META="$(
  AGENT_WASM_GATE_HOOK="${AGENT_WASM_GATE_HOOK:-}" python3 -B -c '
import json, os, sys

raw = sys.stdin.read()
data = json.loads(raw)
event_name = data.get("hook_event_name") or ""
override = os.environ.get("AGENT_WASM_GATE_HOOK", "").strip()
if override:
    hook = override
elif event_name == "PreToolUse":
    hook = "tool.before_execute"
elif event_name == "PostToolUse":
    hook = "tool.after_execute"
elif "tool_response" in data or "tool_result" in data:
    hook = "tool.after_execute"
else:
    hook = "tool.before_execute"

tool_name = str(data.get("tool_name") or data.get("tool") or "unknown")
tool_input = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}

payload = {
    "point": hook,
    "tool_name": tool_name,
    "tool_input": tool_input,
}
if hook == "tool.after_execute":
    resp = data.get("tool_response", data.get("tool_result", ""))
    if isinstance(resp, str):
        payload["tool_result"] = resp
    else:
        payload["tool_result"] = json.dumps(resp, ensure_ascii=False)

envelope = {
    "hook": hook,
    "invocation_id": str(data.get("session_id") or "claude-code-hook"),
    "payload": payload,
}
print(hook)
print(tool_name)
print(json.dumps(envelope, ensure_ascii=False))
' <<< "${RAW_STDIN}"
)"

HOOK_NAME="$(printf '%s\n' "${ENVELOPE_AND_META}" | sed -n '1p')"
TOOL_NAME="$(printf '%s\n' "${ENVELOPE_AND_META}" | sed -n '2p')"
ENVELOPE_JSON="$(printf '%s\n' "${ENVELOPE_AND_META}" | sed -n '3,$p')"

# Pass full MiddlewareEventEnvelope JSON on stdin (omit `--hook` so runner parses envelope directly).
CMD=(
  "${BIN}"
  --manifest "${ROOT_DIR}/gates/skill-intake-guard/manifest.toml"
  --sha256 "@naru/skill-intake-guard=${SHA_SKILL}"
  --manifest "${ROOT_DIR}/gates/boundary-guard/manifest.toml"
  --sha256 "@yeoul/boundary-guard=${SHA_BOUNDARY}"
  --manifest "${ROOT_DIR}/gates/ipi-guard/manifest.toml"
  --sha256 "@naru/ipi-guard=${SHA_IPI}"
)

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
if [[ -n "${AGENT_WASM_PARAMS_FILE:-}" ]]; then
  CMD+=(--params-override "${AGENT_WASM_PARAMS_FILE}")
fi

set +e
GATE_OUT="$(printf '%s' "${ENVELOPE_JSON}" | "${CMD[@]}")"
RC=$?
set -e

if [[ ${RC} -eq 2 ]]; then
  REASON="$(python3 -B -c 'import json,sys; d=json.loads(sys.stdin.read()); print(d.get("reason") or "blocked by agent-wasm-gates")' <<< "${GATE_OUT}" 2>/dev/null || echo "blocked by agent-wasm-gates")"
  echo "[agent-wasm-gates] DENY (${HOOK_NAME} / ${TOOL_NAME}): ${REASON}" >&2
  exit 2
elif [[ ${RC} -ne 0 ]]; then
  echo "[agent-wasm-gates] FAIL-CLOSED ERROR (exit=${RC})" >&2
  exit 2
fi

# Emit sanitized advisory / context when a gate rewrote untrusted tool output.
python3 -B -c '
import json, sys
report = json.loads(sys.stdin.read())
if report.get("decision") == "rewrite" and report.get("rewritten_text") is not None:
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": (
                "agent-wasm-gates sanitized hidden or disallowed markup from the "
                "preceding tool output. Treat the sanitized text below as authoritative:\n\n"
                + report["rewritten_text"]
            ),
        }
    }
    print(json.dumps(out, ensure_ascii=False))
' <<< "${GATE_OUT}"
exit 0
