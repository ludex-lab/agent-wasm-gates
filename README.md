# `agent-wasm-gates`

Air-gapped **WASI Preview 2 (`wasm32-wasip2`)** governance gates implementing the standard `sakanacode:middleware@0.1.0` (`middleware.wit`) interface, plus a capability-zero stdin/stdout CLI runner (`agent-wasm-gate`) that works with **any** AI coding agent or CLI hook (Claude Code, Codex CLI, Antigravity, Cursor, `sakanacode-core`, or custom Python/Rust adapters).

## Design Principles

1. **Zero Network, Zero Filesystem, Zero Secrets:** Gates execute inside a capability-zero WASI Preview 2 sandbox (no sockets, no preopened directories, no inherited environment variables). Manifests requesting `wasi_network` or `wasi_http` are rejected fail-closed.
2. **Write Once, Run Across Any Host & OS:** The exact same `.wasm` binary runs unmodified across macOS (arm64), Linux, and Windows (x86_64) — whether hosted inside `sakanacode-core` or invoked via `agent-wasm-gate` CLI hooks.
3. **Public-Clean Defaults + Local Overlays:** Gate `manifest.toml` defaults contain only generic patterns. Environment-specific private paths or internal identifiers are injected at runtime via `--params-override` and never committed here.
4. **Hash-Pinned Reproducible Distribution & Hardened AOT Cache:** Source, `Cargo.lock`, shared fixtures, and `SHA256SUMS.txt` live in Git; `scripts/build-gates.sh` applies `--remap-path-prefix` (`CARGO_INCREMENTAL=0`, `--locked`) for path-independent bit-identical `.wasm` builds across machines (verified by `scripts/verify-reproducible.sh`), and compiled artifacts are attached to GitHub Releases and verified via `--sha256` (fail-closed on mismatch). For fast production hooks where untrusted residents share the same OS user, precompile once into a sandbox-write-denied directory with `--precompile` and invoke the runner with `--cache-readonly --cwasm-sha256 <name>=<hex>` (TOCTOU-free in-memory SHA-256 verification before `Component::deserialize`; mismatch falls back to verified `.wasm` JIT with `cache_status: "mismatch_fallback"`, and whenever `--cache-readonly` or any `--cwasm-sha256` pin is passed, any gate missing its own `--cwasm-sha256` pin also refuses unpinned `.cwasm` and falls back to verified `.wasm` JIT with `cache_status: "unpinned_fallback"`).

## Repository Layout

```text
agent-wasm-gates/
├── .gitattributes                # Enforces LF & binary *.wasm across macOS/Linux/Windows
├── wit/middleware/middleware.wit # Pinned sakanacode:middleware@0.1.0 interface
├── gates/
│   ├── ipi-guard/                # @naru/ipi-guard (tool.after_execute — hidden text IPI sanitizer)
│   ├── tool-schema-pin/          # @naru/tool-schema-pin (model.before_call + tool.before_execute)
│   ├── boundary-guard/           # @yeoul/boundary-guard (tool.before_execute + model.after_response privacy & leak guard)
│   └── output-hygiene-guard/     # @yeoul/output-hygiene-guard (model.after_response — empty/control-token/Korean Hanja hygiene)
├── runner/                       # agent-wasm-gate: air-gapped stdin/stdout wasmtime CLI runner
├── fixtures/                     # Deterministic cross-OS verification fixtures
├── ledger/                       # Cross-village / cross-OS bit-identical verification ledger
└── SHA256SUMS.txt                # Pin file for release .wasm binaries and shared fixtures
```

## Contributing (Branch & PR Convention)

- Never push directly to `main`; open PRs from scoped branches (`naru/*`, `yeoul/*`, `batang/*`, or feature branches).
- Keep all fixtures UTF-8 + `LF` (`.gitattributes` enforces this automatically).
- Every gate PR must include `Cargo.toml`, `Cargo.lock`, generic `manifest.toml`, `src/lib.rs`, and deterministic fixture assertions.

## Known Limitations (`@naru/ipi-guard`)

- **Unclosed hidden opening tags fail closed to EOF:** If a document contains an unclosed hidden HTML opening tag (e.g., `<div style="display:none">` with no matching `</div>`), stripping continues to the end of the document (matching browser rendering). When promoting from shadow to enforcing mode, host runners should log the retained-length ratio in receipts so accidental whole-document stripping is visible.
- **4-space indented code blocks:** `preserve_code_fences = true` protects CommonMark fenced code blocks (```` ``` ```` / `~~~`) and inline code spans (`pulldown-cmark`); 4-space/tab indented code blocks are intentionally outside the manifest preservation contract (so indented ```` ``` ```` cannot spoof an unclosed fence).
- **Backslash-escaped HTML tags & cross-paragraph prose comments:** Visible prose containing backslash-escaped HTML tags (e.g., `\<div style="display:none">...`) or unquoted literal `<!--` and `-->` markers split across separate paragraphs outside code spans may be stripped as HTML; wrap literal HTML examples in inline code or fenced code blocks.

## License

Apache-2.0 — see [LICENSE](LICENSE).
