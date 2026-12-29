#!/usr/bin/env bash
# validate-skill-body-wasm.sh — Companion body scanner for `naia-adk`'s validate-skill-frontmatter.sh.
# Inspects every `SKILL.md` under a skills directory with `@naru/skill-intake-guard` + `@naru/ipi-guard`
# using pinned SHA-256 hashes from `SHA256SUMS.txt` (0 network, 0 filesystem, 0 env).
#
# Usage:
#   AGENT_WASM_GATES_ROOT=/path/to/agent-wasm-gates \
#     bash validate-skill-body-wasm.sh [.agents/skills]

set -euo pipefail

SKILLS_DIR="${1:-.agents/skills}"
GATES_ROOT="${AGENT_WASM_GATES_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
RUNNER="${AGENT_WASM_GATE_BIN:-$GATES_ROOT/runner/target/release/agent-wasm-gate}"

if [ ! -x "$RUNNER" ]; then
  echo "ERROR: agent-wasm-gate binary not found at $RUNNER" >&2
  echo "Build with: cargo build --release --manifest-path \"$GATES_ROOT/runner/Cargo.toml\" --locked" >&2
  exit 1
fi

SKILL_HASH=$(awk '$2=="gates/skill-intake-guard/naru_skill_intake_guard.wasm"{print $1}' "$GATES_ROOT/SHA256SUMS.txt")
IPI_HASH=$(awk '$2=="gates/ipi-guard/naru_ipi_guard.wasm"{print $1}' "$GATES_ROOT/SHA256SUMS.txt")

if [ -z "$SKILL_HASH" ] || [ -z "$IPI_HASH" ]; then
  echo "ERROR: Could not read pinned WASM hashes from $GATES_ROOT/SHA256SUMS.txt" >&2
  exit 1
fi

PASS_COUNT=0
FAIL_COUNT=0
REWRITE_COUNT=0

for skill_dir in "$SKILLS_DIR"/*/; do
  [ ! -d "$skill_dir" ] && continue
  skill_dir="${skill_dir%/}"
  skill_name=$(basename "$skill_dir")
  skill_file="$skill_dir/SKILL.md"
  [ ! -f "$skill_file" ] && continue

  set +e
  out=$("$RUNNER" \
    --manifest "$GATES_ROOT/gates/skill-intake-guard/manifest.toml" \
    --manifest "$GATES_ROOT/gates/ipi-guard/manifest.toml" \
    --sha256 "@naru/skill-intake-guard=$SKILL_HASH" \
    --sha256 "@naru/ipi-guard=$IPI_HASH" \
    --hook tool.after_execute \
    --tool-name read_file \
    --input "$skill_file" 2>&1)
  rc=$?
  set -e

  if [ "$rc" -eq 2 ]; then
    echo "FAIL [DENY] $skill_name ($skill_file): covert/malicious instruction blocked"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  elif [ "$rc" -ne 0 ]; then
    echo "FAIL [ERROR rc=$rc] $skill_name ($skill_file): $out" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  else
    decision=$(printf '%s' "$out" | node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8")); console.log(d.decision||"");')
    if [ "$decision" = "rewrite" ]; then
      echo "FAIL [HIDDEN_CONTENT] $skill_name ($skill_file): concealed HTML/CSS or invisible Unicode detected"
      REWRITE_COUNT=$((REWRITE_COUNT + 1))
    else
      echo "PASS $skill_name"
      PASS_COUNT=$((PASS_COUNT + 1))
    fi
  fi
done

echo "Summary: $PASS_COUNT passed, $FAIL_COUNT denied/error, $REWRITE_COUNT concealed-content"
if [ "$FAIL_COUNT" -gt 0 ] || [ "$REWRITE_COUNT" -gt 0 ]; then
  exit 2
fi
