# Security Policy

## Supported Versions

| Release Line | Status | Notes |
|---|---|---|
| `v0.6.x` | Supported | Active release line with published CSS Closed-Grammar Allowlist (`docs/ipi-guard-css-allowlist.md`) and Kleene 3-valued fail-closed boundary |
| `v0.5.x` | Security fixes only | Prior line (`@naru/skill-intake-guard` + import-0 core WASM) |
| `< v0.5.0` | Unsupported | Please upgrade to `v0.6.x` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security bypasses, parser crashes, or sandbox escapes.

Instead, report privately via **GitHub Private Vulnerability Reporting** (*Security → Advisories → Report a vulnerability*) on `ludex-lab/agent-wasm-gates`. Include:

1. Affected gate name, version, and binary SHA-256 (`shasum -a 256`).
2. Minimal reproducible input payload (and whether it targets `@naru/ipi-guard` in-allowlist vs. out-of-allowlist per `docs/ipi-guard-css-allowlist.md`).
3. Expected vs. observed output (`allow` / `rewrite` / `deny`) and host runtime (`agent-wasm-gate`, `sakanacode-core`, `wasmtime`, or `wasmi`).

We aim to acknowledge reports within **48 hours** and publish a reproducible, regression-tested fix with updated `SHA256SUMS.txt` and release notes once verified.

## Security Invariants & Verification

Every release of `agent-wasm-gates` enforces five verifiable properties:

1. **Capability-Zero WASI Sandbox:** All 5 WASI gates execute with zero network sockets, zero preopened host directories, and zero inherited environment variables (`wasi_network` / `wasi_http` manifests are rejected fail-closed). `naru_ipi_guard_core.wasm` has **0 WASM imports**.
2. **Hash-Pinned Supply Chain:** Always verify downloaded binaries before execution:
   ```bash
   shasum -a 256 -c SHA256SUMS.txt
   ```
   Invoke `agent-wasm-gate` with explicit `--sha256 "<gate>=<hex>"` pins; any mismatch fails closed (`exit 1`) before instantiation.
3. **TOCTOU-Free AOT `.cwasm` Pinning:** In production hooks where untrusted processes share the same OS user, precompile into a read-only cache directory (`--precompile`) and invoke with `--cache-readonly --cwasm-sha256 "<gate>=<hex>"`. The runner reads the `.cwasm` file into memory once, verifies its SHA-256 in memory, and falls back to verified `.wasm` JIT on any mismatch or missing pin.
4. **Reproducible, Path-Independent Builds:** Verify bit-identical builds across independent checkout paths with zero embedded host paths:
   ```bash
   bash scripts/verify-reproducible.sh
   bash scripts/audit-public-release.sh
   ```
5. **Fail-Closed Dual-Action Quarantine & Zero Payload Echo:**
   - `@naru/skill-intake-guard` never echoes decoded malicious Base64/Hex/ROT13/URL-percent/ASCII-decimal/reversed payloads into model context or logs, and emits both `tool.decision = deny` and a `[QUARANTINED]` `tool.result.rewrite` so both `agent-wasm-gate` and `sakanacode-core` enforce fail-closed quarantine without overlays.
   - `@naru/ipi-guard` verifies Pass-3 HTML5 DOM visibility invariants on every exit and fails closed (`deny` + quarantine `rewrite`) if an invariant cannot be guaranteed.
