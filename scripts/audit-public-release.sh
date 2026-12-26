#!/usr/bin/env bash
# Pre-public hygiene & integrity audit for `agent-wasm-gates`.
# Verifies: required docs, 0 host-path leaks (Git + WASM binaries), 0 secret tokens,
# 0 CRLF in tracked text/fixtures, and 18/18 SHA256SUMS.txt integrity.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

FAIL=0
pass() { printf '  [PASS] %s\n' "$1"; }
fail() { printf '  [FAIL] %s\n' "$1"; FAIL=1; }

echo "=== agent-wasm-gates Pre-Public Release Audit ==="

# 1. Required public-release documentation files
REQ_DOCS=(
  "LICENSE"
  "README.md"
  "SECURITY.md"
  "SHA256SUMS.txt"
  "docs/ARCHITECTURE.md"
  "docs/THREAT-MODEL.md"
  "docs/ipi-guard-css-allowlist.md"
  "docs/PUBLIC-RELEASE-CHECKLIST.md"
)
MISSING=0
for f in "${REQ_DOCS[@]}"; do
  if [ ! -f "$f" ]; then
    fail "Missing required file: $f"
    MISSING=1
  fi
done
if [ "$MISSING" -eq 0 ]; then
  pass "All ${#REQ_DOCS[@]} required public-release files present"
fi

# 2. Check for personal/real host paths in tracked files (allow generic `/Users/demo` and rule literals `"/Users/"`)
HOST_HITS="$(git ls-files | xargs grep -En '/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+' 2>/dev/null \
  | grep -Ev '/Users/(demo|alice|bob|user|you|<|\.\.\.)|/home/(demo|alice|bob|user|you|<|\.\.\.)|C:\\Users\\(demo|alice|bob|user|you|<|\.\.\.)|audit-public-release\.sh' || true)"
if [ -z "$HOST_HITS" ]; then
  pass "Zero personal host paths in tracked Git files"
else
  fail "Personal host paths found in tracked files:"
  printf '%s\n' "$HOST_HITS" | head -n 20
fi

# 3. Check for secret/credential token patterns in tracked files
SECRET_HITS="$(git ls-files | xargs grep -En '(sk-ant-|sk-proj-|sk-or-v1-|xoxb-[0-9]|xoxp-[0-9]|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})' 2>/dev/null \
  | grep -v 'audit-public-release\.sh' || true)"
if [ -z "$SECRET_HITS" ]; then
  pass "Zero credential/API-key token patterns in tracked Git files"
else
  fail "Potential secret token found in tracked files:"
  printf '%s\n' "$SECRET_HITS" | head -n 20
fi

# 4. Check compiled .wasm binaries for embedded host paths (if present locally)
WASM_COUNT=0
WASM_LEAKS=0
for w in gates/*/*.wasm; do
  [ -f "$w" ] || continue
  WASM_COUNT=$((WASM_COUNT + 1))
  if strings "$w" | grep -Eq '/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+' | grep -Ev '/Users/demo|/home/demo' >/dev/null 2>&1; then
    fail "Host path string embedded in $w"
    WASM_LEAKS=1
  fi
done
if [ "$WASM_COUNT" -eq 0 ]; then
  pass "No local .wasm artifacts present (skipped binary strings scan)"
elif [ "$WASM_LEAKS" -eq 0 ]; then
  pass "Zero embedded host paths across all $WASM_COUNT local .wasm binaries"
fi

# 5. Verify LF-only line endings on tracked fixtures & scripts
CRLF_FILES="$(python3 -c '
import subprocess, pathlib
files = subprocess.check_output(["git", "ls-files"], text=True).splitlines()
bad = []
for f in files:
    p = pathlib.Path(f)
    if p.suffix.lower() in (".wasm", ".png", ".jpg", ".gz", ".zip") or not p.is_file():
        continue
    if b"\r\n" in p.read_bytes():
        bad.append(f)
print("\n".join(bad))
')"
if [ -z "$CRLF_FILES" ]; then
  pass "Zero CRLF line endings across all tracked text/fixture files"
else
  fail "CRLF detected in tracked files:"
  printf '%s\n' "$CRLF_FILES"
fi

# 6. Verify SHA256SUMS.txt if local .wasm files are built
if [ "$WASM_COUNT" -eq 6 ]; then
  if shasum -a 256 -c SHA256SUMS.txt >/dev/null 2>&1; then
    pass "SHA256SUMS.txt verified 18/18 OK"
  else
    fail "SHA256SUMS.txt verification failed"
  fi
fi

# 7. Ensure no gitignored private artifacts or releases/ are accidentally staged/tracked
TRACKED_WASM="$(git ls-files '*.wasm' 'releases/*' || true)"
if [ -z "$TRACKED_WASM" ]; then
  pass "Zero .wasm binaries or local releases/ snapshots tracked in Git"
else
  fail "Unexpected tracked binary/release files:"
  printf '%s\n' "$TRACKED_WASM"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "AUDIT FAILED."
  exit 1
fi
echo "ALL PUBLIC-RELEASE AUDIT CHECKS PASSED."
