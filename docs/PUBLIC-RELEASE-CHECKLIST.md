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
- [x] **Unit & integration test suites (`v0.6.14`):**
  - `@naru/ipi-guard` (`v0.6.14`): `59/59` PASS (0 warnings; unified 5-tier CSS Cascade L4 §6.1 resolver for host & slotted `display`/`visibility` across BOTH directions — shadow `!important` > outer `!important` > outer normal > shadow normal [with `:host(...)` / `:host-context(...)` / `::slotted(...)` specificity] > UA `hidden` — plus WHATWG `<style>` ignoring `disabled` content attribute and `:host-context(...)` ancestor matching; closes Round 47 + `open-probe-47b 17/17` & `open-probe-46b 12/12`)
  - `@naru/skill-intake-guard` (`v0.1.4`): `14/14` PASS (0 warnings)
  - `agent-wasm-gate` runner: `34/34` PASS (`--release`; 5-WASI full chain + `--cache-readonly --cwasm-sha256` TOCTOU pinning)
  - `scripts/demo-skill-intake.sh`: `3/3` PASS
  - `adapters/python`: `12/12` PASS (`test_wasm_gate_client.py` 5 + `test_two_stage_intake.py` 7)
- [x] **Cross-OS 0-rebuild verification:** Verified bit-identical across macOS arm64 (MacBook Air & Apple M3 Ultra) and Windows 11 x86_64 (`0 rustc` rebuilds, `0 CRLF`, PowerShell 5.1 BOM 0 FP; `v0.6.4` Windows `.cwasm` AOT `726.2x` / `696.3x` / `214.7x`, `@naru/skill-intake-guard v0.1.4` 30-case `15/15 TP · 0/15 FP`, 50-case `25/25 TP`) — recorded in `ledger/cross-village-proof.md` and `ledger/batang-windows-x86_64-proof.md`.
- [x] **Closed-Grammar CSS Allowlist published:** `docs/ipi-guard-css-allowlist.md` ships with releases (both in Git and as a GitHub Release asset), separating in-allowlist accuracy from out-of-allowlist fail-closed boundary.
- [x] **Full `v0.6.5` independent audit completed (`2026-12-27`, Cody 2):** Sealed `1,392 × 2` (`825/825` hidden stripped · `0` misses · `0` regressions), Round 38 `116/116` ok, 38 real web pages `0` errors / `0` visible nodes lost in Chrome spot-check, and full `3,987`-row replay (`0` errors, identified 52 mid-line unclosed `<!--` tail-loss rows now fixed in `v0.6.6`).

## 3. External Public Launch Actions (Operator / Maintainer)

- [ ] **Stop criterion ① (`2/2` consecutive brand-new sealed rounds with `0` errors — currently `0/2`):** Run independent Round 39–47 + sealed `1,731` regression & Round 48 + 49 brand-new sealed rounds on `v0.6.14` (`0c3421cf…`).
- [ ] **Flip GitHub repository visibility** (`Settings → Danger Zone → Change visibility → Public`) — this also automatically lifts private-repo GitHub Actions spending-limit blocks so `.github/workflows/ci.yml` builds and attaches `agent-wasm-gate-x86_64-pc-windows-msvc.exe` on release publication.
- [ ] **Enable Private Vulnerability Reporting** (`Settings → Code security → Private vulnerability reporting`) so the link in `SECURITY.md` is live.
- [ ] **Set repository topics & description:** `webassembly`, `wasi`, `ai-security`, `prompt-injection`, `agent-governance`, `wasmtime`, `rust`.
