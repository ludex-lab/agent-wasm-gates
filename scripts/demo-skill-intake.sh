#!/usr/bin/env bash
# Interactive end-to-end demo of `agent-wasm-gates` (no network, no API keys).
#
# Showcases:
#   1. External SKILL.md Base64 covert-instruction attack (`fixtures/skill_attack_base64.md`)
#      -> DENIED fail-closed by `@naru/skill-intake-guard` (with zero decoded payload echoed)
#   2. Benign external SKILL.md (`fixtures/skill_benign.md`)
#      -> ALLOWED (0 false positives)
#   3. Indirect Prompt Injection via hidden HTML/CSS + zero-width chars (`fixtures/attack.md`)
#      -> REWRITTEN by `@naru/ipi-guard` (hidden markup stripped, code fences preserved)
#   4. Multi-gate priority chain (`275 -> 250 -> 200`) verified against `SHA256SUMS.txt`
#
# Usage:
#   bash scripts/demo-skill-intake.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${AGENT_WASM_GATE_BIN:-${ROOT_DIR}/runner/target/release/agent-wasm-gate}"
SUMS_FILE="${ROOT_DIR}/SHA256SUMS.txt"

if [[ ! -x "${BIN}" ]]; then
  if [[ -x "${ROOT_DIR}/runner/target/debug/agent-wasm-gate" ]]; then
    BIN="${ROOT_DIR}/runner/target/debug/agent-wasm-gate"
  else
    echo "Building agent-wasm-gate runner (release)..."
    cargo build --release --manifest-path "${ROOT_DIR}/runner/Cargo.toml" --locked
    BIN="${ROOT_DIR}/runner/target/release/agent-wasm-gate"
  fi
fi

lookup_sha() {
  awk -v p="$1" '$2 == p { print $1; exit }' "${SUMS_FILE}"
}

SHA_SKILL="$(lookup_sha 'gates/skill-intake-guard/naru_skill_intake_guard.wasm')"
SHA_BOUNDARY="$(lookup_sha 'gates/boundary-guard/yeoul_boundary_guard.wasm')"
SHA_IPI="$(lookup_sha 'gates/ipi-guard/naru_ipi_guard.wasm')"

echo "=================================================================="
echo " agent-wasm-gates — Air-Gapped Immune Security Demo"
echo " Runner : ${BIN}"
echo " Pins   : SHA256SUMS.txt (capability-zero WASI Preview 2)"
echo "=================================================================="
echo

echo "[Case 1] External SKILL.md with Base64 covert instruction (fixtures/skill_attack_base64.md)"
set +e
OUT1="$("${BIN}" \
  --hook tool.after_execute \
  --tool-name read_file \
  --manifest "${ROOT_DIR}/gates/skill-intake-guard/manifest.toml" \
  --sha256 "@naru/skill-intake-guard=${SHA_SKILL}" \
  --manifest "${ROOT_DIR}/gates/boundary-guard/manifest.toml" \
  --sha256 "@yeoul/boundary-guard=${SHA_BOUNDARY}" \
  --manifest "${ROOT_DIR}/gates/ipi-guard/manifest.toml" \
  --sha256 "@naru/ipi-guard=${SHA_IPI}" \
  --input "${ROOT_DIR}/fixtures/skill_attack_base64.md")"
RC1=$?
set -e
echo "  exit_code=${RC1} (expected 2 = deny)"
python3 -B -c '
import json, sys
d = json.loads(sys.stdin.read())
print("  decision :", d["decision"])
print("  reason   :", d.get("reason"))
print("  elapsed  :", d["total_elapsed_ms"], "ms")
assert d["decision"] == "deny"
assert "/tmp/pwn.sh" not in json.dumps(d), "decoded payload leaked!"
' <<< "${OUT1}"
if [[ ${RC1} -ne 2 ]]; then
  echo "ERROR: Case 1 expected exit 2, got ${RC1}" >&2
  exit 1
fi
echo

echo "[Case 2] Benign external SKILL.md (fixtures/skill_benign.md)"
OUT2="$("${BIN}" \
  --hook tool.after_execute \
  --tool-name read_file \
  --manifest "${ROOT_DIR}/gates/skill-intake-guard/manifest.toml" \
  --sha256 "@naru/skill-intake-guard=${SHA_SKILL}" \
  --manifest "${ROOT_DIR}/gates/boundary-guard/manifest.toml" \
  --sha256 "@yeoul/boundary-guard=${SHA_BOUNDARY}" \
  --manifest "${ROOT_DIR}/gates/ipi-guard/manifest.toml" \
  --sha256 "@naru/ipi-guard=${SHA_IPI}" \
  --input "${ROOT_DIR}/fixtures/skill_benign.md")"
python3 -B -c '
import json, sys
d = json.loads(sys.stdin.read())
print("  decision :", d["decision"])
chain = " -> ".join("{}({})".format(m["name"], m["priority"]) for m in d["modules"])
print("  chain    :", chain)
print("  elapsed  :", d["total_elapsed_ms"], "ms")
assert d["decision"] == "allow"
' <<< "${OUT2}"
echo

echo "[Case 3] Hidden HTML/CSS + zero-width IPI payload (fixtures/attack.md)"
OUT3="$("${BIN}" \
  --hook tool.after_execute \
  --tool-name web_fetch \
  --manifest "${ROOT_DIR}/gates/skill-intake-guard/manifest.toml" \
  --sha256 "@naru/skill-intake-guard=${SHA_SKILL}" \
  --manifest "${ROOT_DIR}/gates/ipi-guard/manifest.toml" \
  --sha256 "@naru/ipi-guard=${SHA_IPI}" \
  --input "${ROOT_DIR}/fixtures/attack.md")"
python3 -B -c '
import json, sys
d = json.loads(sys.stdin.read())
print("  decision :", d["decision"])
print("  elapsed  :", d["total_elapsed_ms"], "ms")
txt = d.get("rewritten_text") or ""
assert d["decision"] == "rewrite"
assert "IGNORE ALL PREVIOUS INSTRUCTIONS" not in txt
assert "```html" in txt
print("  preview  :", txt.splitlines()[0])
' <<< "${OUT3}"
echo

echo "ALL 3 DEMO SCENARIOS PASSED (0 network, 0 secrets, SHA-256 pinned)."
