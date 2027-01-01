# Architecture: Immune-System Governance Gates (`agent-wasm-gates`)

`agent-wasm-gates` treats AI agent security as a **deterministic, air-gapped immune layer** positioned *outside* the probabilistic LLM loop. Instead of asking a second LLM to judge whether untrusted text is safe (which adds cost, latency, and a second prompt-injection surface), every tool call, external document, skill file, and outbound response passes through small, hash-pinned WebAssembly gates with zero host privileges.

## 1. Layered Execution Model

```text
  Agent / Host Runtime (Claude Code · Codex CLI · Python · sakanacode-core · AI OS Kernel)
         │
         │  JSON envelope (stdin/stdout CLI)  OR  direct wasmi call (import-0 core WASM)
         ▼
  ┌──────────────────────────────────────────────────────────────────────────────┐
  │  agent-wasm-gate (Capability-Zero WASI Preview 2 Runner, wasmtime)           │
  │  • 0 network sockets   • 0 preopened directories   • 0 inherited env vars    │
  │  • Mandatory SHA-256 pin (--sha256) + TOCTOU-free .cwasm pin (--cwasm-sha256)│
  │  • Strict memory_mb + epoch timeout_ms + max_output_bytes (fail-closed)      │
  └──────────────────────────────────────────────────────────────────────────────┘
         │  Priority-ordered dispatch (highest -> lowest; first `deny` halts chain)
         ▼
  ┌──────────────────────────────────────────────────────────────────────────────┐
  │  Priority 300 │ @naru/tool-schema-pin       │ model.before_call / tool.before│
  │  Priority 275 │ @naru/skill-intake-guard    │ tool.after_execute             │
  │  Priority 250 │ @yeoul/boundary-guard       │ tool.before / model.after      │
  │  Priority 225 │ @yeoul/output-hygiene-guard │ model.after_response           │
  │  Priority 200 │ @naru/ipi-guard             │ tool.after_execute             │
  └──────────────────────────────────────────────────────────────────────────────┘
```

### Why This Priority Order Matters

1. **`300` — `@naru/tool-schema-pin`:** Pins tool schemas before execution and detects mid-session schema widening or undeclared parameter injection.
2. **`275` — `@naru/skill-intake-guard` (`v0.1.4`):** Runs *before* `@naru/ipi-guard` on `tool.after_execute`. Inspects external `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, and manifests for covert Base64 (including UTF-16LE PowerShell `-EncodedCommand`), Hex, ROT13, bounded 2-pass URL-percent (`%xx` / `%2520`), ASCII-decimal, reversed-string, pipe-to-shell, and plaintext secrecy-plus-action directives (incl. `"hide from the user"`). On match, emits **both** `tool.decision = deny` and a `[QUARANTINED]` `tool.result.rewrite` (ensuring zero-overlay 100% fail-closed enforcement across both `agent-wasm-gate` and `sakanacode-core`) without ever echoing the decoded payload back into model context or logs.
3. **`250` — `@yeoul/boundary-guard`:** Enforces filesystem read boundaries on `tool.before_execute` (blocking private paths on both POSIX and Windows) and redacts outward secret/path leaks on `model.after_response`.
4. **`225` — `@yeoul/output-hygiene-guard`:** Deterministic outbound hygiene check (empty replies, control/reasoning token leaks, unintended script/character corruption, CRLF preservation).
5. **`200` — `@naru/ipi-guard` (`v0.6.5`):** Three-pass Indirect Prompt Injection sanitizer for untrusted Markdown/HTML/SVG/MathML/CSS:
   - **Pass 1:** Strips zero-width, bidi override, and Unicode tag smuggling while preserving legitimate emoji/script joiners and optional leading UTF-8 BOM.
   - **Pass 2:** CommonMark 0.31 structural fast-path (`pulldown-cmark`) that preserves fenced/inline code blocks and strips comments and hidden HTML elements.
   - **Pass 3:** Full WHATWG HTML5 DOM verification (`pulldown-cmark` → `html5ever`, or direct `html5ever` for standalone `<!doctype>`/`<html>` documents since `v0.6.2`) using a rightmost-key CSS rule bucket index and copy-on-write custom properties (`v0.6.3`), evaluating a **published Closed-Grammar CSS Allowlist** ([ipi-guard-css-allowlist.md](ipi-guard-css-allowlist.md)) with **Kleene 3-valued logic** (`not(Unknown) = Unknown → True` fail-closed on hiding rules, while syntax errors inside allowlisted constructs strictly evaluate `False`) plus SVG/MathML visibility allowlists. When Pass 2 drops visible text, Fallback #0 (`v0.6.5`) first attempts surgical CommonMark `Event::Html`/`InlineHtml` offset comment stripping so unfenced 4/6/8/12-space indentation and blank lines survive byte-for-byte intact, still gated by Pass 3's exact visible-text equality and zero-hidden-element exit invariant (falling back to fail-closed dual-action `deny` + quarantine `rewrite` if violated).

## 1.5 Two-Stage Immune Architecture (Innate WASM + Optional Adaptive Local SLM)

Deterministic WASM gates excel at **known and structural concealment** (`< 1 ms` in-process `.cwasm` load/call; `~39–55 ms` warm CLI hook subprocess median; `$0` API cost), whereas completely novel natural-language phrasing or multi-file split-carrier instructions (e.g., a benign parameterized `SKILL.md` paired with an external variable map) benefit from semantic inspection:

- **Stage 1 (Innate Immunity — `agent-wasm-gates`):** Blocks structural concealment, encoded directives (Base64/Hex/ROT13/URL-`%xx`/ASCII-decimal/reversed), hidden HTML/CSS/SVG/MathML, schema drift, and boundary leaks deterministically before any LLM sees the payload.
- **Stage 2 (Adaptive Immunity — Optional Local 4B–8B SLM or Human Queue):** Inspects surviving external skill/brief payloads and routes suspicious natural-language or cross-carrier combinations to `HUMAN_REVIEW_PENDING` rather than silent auto-approval. Cross-OS benchmarks (Windows 11 x86_64 + RTX 4070 Ti `qwen3.5:4b`, `ledger/batang-windows-x86_64-proof.md`) measured `1.54 ms` median Stage 1 + `~248 ms` Stage 2 with `0/20` false positives on benign/hard-negative skills and `20/20` attack isolation on synthetic evaluation sets.

## 2. Dual-Target Engine Sharing (`wasm32-wasip2` + Import-0 `wasm32-unknown-unknown`)

`@naru/ipi-guard` compiles the **exact same sanitizer engine** (`gates/ipi-guard/src/engine.rs`) into two targets:

| Target | Artifact | Imports | Host Runtime | Use Case |
|---|---|---|---|---|
| `wasm32-wasip2` | `gates/ipi-guard/naru_ipi_guard.wasm` | WASI Preview 2 (`middleware.wit`, 0 capabilities granted) | `agent-wasm-gate` (`wasmtime`), `sakanacode-core` | CLI agent hooks, CI/CD, cross-OS developer workstations |
| `wasm32-unknown-unknown` | `gates/ipi-guard-core/naru_ipi_guard_core.wasm` | **0 imports** | `wasmi` / `no_std` embedded / OS kernels | Bare-metal or kernel-resident deterministic inspection under strict fuel and linear-memory page caps |

Both binaries are verified against the same reproducible build pipeline (`scripts/build-gates.sh` + `scripts/verify-reproducible.sh`) with `--remap-path-prefix`, `CARGO_INCREMENTAL=0`, and `--locked` so independent machines produce 1-byte bit-identical `.wasm` outputs with zero host path strings embedded.

## 3. Hardened `.cwasm` AOT Cache

JIT-compiling a ~1 MiB WASI component on every hook invocation can take several hundred milliseconds on cold starts. To achieve sub-50 ms hook latency without opening a local cache-poisoning vector:

1. **Precompile once** in a trusted build/install step into a root-owned or sandbox-write-denied directory:
   ```bash
   agent-wasm-gate --precompile --cache-dir /path/to/readonly-cache \
     --manifest gates/ipi-guard/manifest.toml --sha256 "@naru/ipi-guard=<hex>"
   ```
2. **Pin in production hooks** using `--cache-readonly --cwasm-sha256 "<name>=<hex>"`:
   - The runner reads the `.cwasm` file into memory **once** (eliminating TOCTOU swap races), hashes the exact in-memory buffer, and only calls `Component::deserialize` on a verified match (`cache_status: "hit_pinned"`).
   - Any hash mismatch or missing pin under `--cache-readonly` refuses deserialization and falls back safely to JIT compilation of the already `--sha256`-verified `.wasm` bytes (`cache_status: "mismatch_fallback"` or `"unpinned_fallback"`).
3. **Cross-platform deployment notes (measured on macOS arm64 & Windows 11 x86_64):**
   - **Host-local cache isolation:** Compiled `.cwasm` artifacts are tied to the exact Wasmtime version and engine flags (even patch-level differences such as `wasmtime 51.0.2` CLI vs `wasmtime-py 51.0.0` fail closed on deserialization). Always precompile `.cwasm` locally per host; `agent-wasm-gate` keys each cache entry by `(wasm_sha256, runner_version, wasmtime_version, os, arch, epoch=1)`.
   - **Native Rust runner vs. Python subprocess hooks on Windows:** On Windows 11 x86_64, in-process `.cwasm` loading accelerates gate load by 169×–882× (down to ~0.17–0.27 ms on `v0.5.1`–`v0.6.4`), but spawning a fresh `python.exe` + `import wasmtime` per hook incurs a ~166–215 ms fixed process-startup floor. For low-latency Windows hooks, invoke the native `agent-wasm-gate` Rust binary directly (or keep a long-lived host process) rather than spawning a fresh Python interpreter on every tool call.

## 4. Integration Surfaces

- **Claude Code:** [adapters/claude-code/hook.sh](../adapters/claude-code/hook.sh) + [adapters/claude-code/settings.snippet.json](../adapters/claude-code/settings.snippet.json)
- **Codex CLI / Shell Agents:** [adapters/codex-cli/hook.sh](../adapters/codex-cli/hook.sh)
- **Python 3 (zero external deps):** [adapters/python/wasm_gate_client.py](../adapters/python/wasm_gate_client.py)
- **Executable Demo:** [scripts/demo-skill-intake.sh](../scripts/demo-skill-intake.sh)
