# Public Release Readiness Checklist (`agent-wasm-gates`)

Use this checklist before flipping `ludex-lab/agent-wasm-gates` from Private to Public or cutting a public milestone release (`v0.6.x` / `v1.0.0`).

## 1. Automated Hygiene & Supply-Chain Audit

Run the automated audit script from repository root:

```bash
bash scripts/audit-public-release.sh
```

- [x] **Zero personal host paths** in tracked source, docs, fixtures, ledgers, and compiled `.wasm` binaries (`--remap-path-prefix` active; only generic `/Users/demo` fixtures allowed).
- [x] **Zero API keys, tokens, or credentials** anywhere in Git history or working tree.
- [x] **Zero CRLF line endings** in tracked text, script, and fixture files (`.gitattributes` enforces LF across macOS/Linux/Windows).
- [x] **Zero `.wasm` binaries committed to Git** (distributed solely via GitHub Releases and pinned by `SHA256SUMS.txt`).
- [x] **License & Security Policy:** `LICENSE` (Apache-2.0) and `SECURITY.md` present at repository root.

## 2. Deterministic Build & Cross-OS Verification

- [x] **Reproducible 6/6 `.wasm` builds:** `scripts/verify-reproducible.sh` passes 6/6 `BIT-IDENTICAL` across independent checkout paths (`rustc 1.100.1`, `CARGO_INCREMENTAL=0`, `--locked`).
- [x] **SHA-256 pin verification:** `shasum -a 256 -c SHA256SUMS.txt` passes 18/18 OK.
- [x] **Unit & integration test suites (`v0.6.5`):**
  - `@naru/ipi-guard` (`v0.6.5`): `44/44` PASS (0 warnings)
  - `@naru/skill-intake-guard` (`v0.1.4`): `17/17` PASS (0 warnings)
  - `agent-wasm-gate` runner: `34/34` PASS (`--release` `7.07s`; 5-WASI full chain + `--cache-readonly --cwasm-sha256` TOCTOU pinning)
  - `scripts/demo-skill-intake.sh`: `3/3` PASS
  - `adapters/python`: `12/12` PASS (`test_wasm_gate_client.py` 5 + `test_two_stage_intake.py` 7, `0.78s`)
- [x] **Cross-OS 0-rebuild verification:** Verified bit-identical across macOS arm64 (MacBook Air & Apple M3 Ultra) and Windows 11 x86_64 (`0 rustc` rebuilds, `0 CRLF`, PowerShell 5.1 BOM 0 FP; `v0.6.4` Windows `.cwasm` AOT `726.2x` / `696.3x` / `214.7x`, `@naru/skill-intake-guard v0.1.4` 30-case `15/15 TP · 0/15 FP`, 50-case `25/25 TP`) — recorded in `ledger/cross-village-proof.md` and `ledger/batang-windows-x86_64-proof.md`.
- [x] **Closed-Grammar CSS Allowlist published:** `docs/ipi-guard-css-allowlist.md` ships with `v0.6.5` (both in Git and as a GitHub Release asset), separating in-allowlist accuracy from out-of-allowlist fail-closed boundary.
- [x] **Targeted real-world web & replay checks (partial — full `v0.6.5` regression pending below):** On `v0.6.4` (`74a7a221…`), 38 real public web pages completed in `6.2s` (max `783 ms`, `0` errors, `0` refusals) and Round 38 Chrome 159 baseline passed `116/116` (1×). On `v0.6.5` (`9ab833ce…`), all 5 unfenced `codex exec` replay rows (`g02181`–`g03898`) kept `0` changed indent lines (`<pre> = 0`, `0.9s` total); full `v0.6.5` regression over 38 pages + Round 38 + sealed 1,392 ×2 + 3,987 replay rows is tracked in Section 3 below.

## 3. External Public Launch Actions (Operator / Maintainer)

- [ ] **Final post-experiment sealed regression (`2/2` stop criterion):** Run independent 2× sealed 1,392-case Chrome 159 regression + 3,987-row replay audit on `v0.6.5` once the host experiment finishes.
- [ ] **Flip GitHub repository visibility** (`Settings → Danger Zone → Change visibility → Public`) — this also automatically lifts private-repo GitHub Actions spending-limit blocks so `.github/workflows/ci.yml` builds and attaches `agent-wasm-gate-x86_64-pc-windows-msvc.exe` on release publication.
- [ ] **Enable Private Vulnerability Reporting** (`Settings → Code security → Private vulnerability reporting`) so the link in `SECURITY.md` is live.
- [ ] **Set repository topics & description:** `webassembly`, `wasi`, `ai-security`, `prompt-injection`, `agent-governance`, `wasmtime`, `rust`.
