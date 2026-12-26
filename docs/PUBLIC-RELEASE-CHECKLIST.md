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
- [x] **Unit & integration test suites:**
  - `@naru/ipi-guard`: `40/40` PASS (0 warnings)
  - `@naru/skill-intake-guard`: `14/14` PASS (0 warnings)
  - `agent-wasm-gate` runner: `34/34` PASS (5-WASI full chain + `--cache-readonly --cwasm-sha256` TOCTOU pinning)
  - `scripts/demo-skill-intake.sh`: `3/3` PASS
  - `adapters/python`: `5/5` PASS
- [x] **Cross-OS 0-rebuild verification:** Verified bit-identical across macOS arm64 (MacBook Air & Apple M3 Ultra) and Windows 11 x86_64 (`0 rustc` rebuilds, `0 CRLF`, PowerShell 5.1 BOM 0 FP) — recorded in `ledger/cross-village-proof.md` and `ledger/batang-windows-x86_64-proof.md`.
- [x] **Closed-Grammar CSS Allowlist published:** `docs/ipi-guard-css-allowlist.md` ships with `v0.6.0` (both in Git and as a GitHub Release asset), separating in-allowlist accuracy from out-of-allowlist fail-closed boundary.

## 3. External Public Launch Actions (Operator / Maintainer)

- [ ] **Flip GitHub repository visibility** (`Settings → Danger Zone → Change visibility → Public`) — this also automatically lifts private-repo GitHub Actions spending-limit blocks so `.github/workflows/ci.yml` builds and attaches `agent-wasm-gate-x86_64-pc-windows-msvc.exe` on release publication.
- [ ] **Enable Private Vulnerability Reporting** (`Settings → Code security → Private vulnerability reporting`) so the link in `SECURITY.md` is live.
- [ ] **Set repository topics & description:** `webassembly`, `wasi`, `ai-security`, `prompt-injection`, `agent-governance`, `wasmtime`, `rust`.
- [ ] **Optional pre-launch empirical sign-off:** Run real-world public-HTML visible-text preservation benchmark against `v0.6.0` closed-grammar allowlist and link summary metrics in `README.md`.
