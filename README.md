# `agent-wasm-gates`

Air-gapped **WASI Preview 2 (`wasm32-wasip2`)** governance gates implementing the standard `sakanacode:middleware@0.1.0` (`middleware.wit`) interface, plus a capability-zero stdin/stdout CLI runner (`agent-wasm-gate`) that works with **any** AI coding agent or CLI hook (Claude Code, Codex CLI, Antigravity, Cursor, `sakanacode-core`, or custom Python/Rust adapters).

## Design Principles

1. **Zero Network, Zero Filesystem, Zero Secrets:** Gates execute inside a capability-zero WASI Preview 2 sandbox (no sockets, no preopened directories, no inherited environment variables). Manifests requesting `wasi_network` or `wasi_http` are rejected fail-closed.
2. **Write Once, Run Across Any Host & OS:** The exact same `.wasm` binary runs unmodified across macOS (arm64), Linux, and Windows (x86_64) — whether hosted inside `sakanacode-core` or invoked via `agent-wasm-gate` CLI hooks.
3. **Public-Clean Defaults + Local Overlays:** Gate `manifest.toml` defaults contain only generic patterns. Environment-specific private paths or internal identifiers are injected at runtime via `--params-override` and never committed here.
4. **Hash-Pinned Reproducible Distribution & Hardened AOT Cache:** Source, `Cargo.lock`, shared fixtures, and `SHA256SUMS.txt` live in Git; `scripts/build-gates.sh` applies `--remap-path-prefix` (`CARGO_INCREMENTAL=0`, `--locked`) for path-independent bit-identical `.wasm` builds across machines (verified by `scripts/verify-reproducible.sh`), and compiled artifacts are attached to GitHub Releases and verified via `--sha256` (fail-closed on mismatch). For fast production hooks where untrusted residents share the same OS user, precompile once into a sandbox-write-denied directory with `--precompile` and invoke the runner with `--cache-readonly --cwasm-sha256 <name>=<hex>` (TOCTOU-free in-memory SHA-256 verification before `Component::deserialize`; mismatch falls back to verified `.wasm` JIT with `cache_status: "mismatch_fallback"`, and whenever `--cache-readonly` or any `--cwasm-sha256` pin is passed, any gate missing its own `--cwasm-sha256` pin also refuses unpinned `.cwasm` and falls back to verified `.wasm` JIT with `cache_status: "unpinned_fallback"`). In production receipts, seeing `cache_status: "hit_unpinned"` indicates a misconfigured hook invocation (missing `--cache-readonly` / `--cwasm-sha256`).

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

## Contract Scope & Known Limitations (`@naru/ipi-guard` v0.4.4)

- **Default stripping contract + Whitespace-Collapsed WHATWG HTML5 DOM Invariant, CSS Cascade & Full-Pipeline Exit Verification (v0.4.4):** HTML comments (`<!-- ... -->`, `<!-->`, `<!--->`, and HTML5 bogus comments such as `</ ... >`), CSS-hidden HTML elements following inline CSS cascade (`display:none`, `visibility:hidden|collapse`, zero `font-size`, respecting later valid overrides, ignoring invalid values, honoring `!important`, and honoring author `display` overriding HTML `hidden` while still stripping `hidden="until-found"`), HTML5 `hidden` boolean attributes (`strip_hidden_attr = true`), Markdown reference-definition comments (`[//]: # (...)`, `[//]: <> (...)`, `[comment]: # (...)`, `[#]: # (...)`; `strip_markdown_ref_comments = true`), comments inside closed `<script>`/`<style>` blocks (`/* ... */`, `<!-- ... -->`, JS `// ...`; `strip_script_style_comments = true`), and invisible/bidi/Unicode-tag characters outside valid emoji/script joiners and optional leading UTF-8 BOM. On any document containing `<` (no keyword heuristic bypass), Pass 3 renders both original and Pass-2 output through `pulldown-cmark` → `html5ever` (Servo's WHATWG HTML5 tree builder) and enforces a **single exact whitespace-collapsed visible string invariant** (`orig.visible_text == out.visible_text` with zero remaining hidden elements or HTML/bogus comments). Whenever recovery fires, only leading top-level Markdown blocks that are **both** byte-identical to Pass-2 output and free of DOM hidden/comment nodes are preserved verbatim; affected blocks are serialized from the pruned `html5ever` DOM with HTML/Markdown text escaping (`&lt;`, `&gt;`, `&amp;`, `\*`, `` \` ``), re-processed through Pass 1 so decoded entities (`&#x200b;`, `&#x202e;`, `&#xE0053;`, `&zwnj;`) can never emit raw invisible/tag characters, and verified on **every** exit against both the DOM invariant and zero-invisible invariant (failing closed to `deny` if ever unsatisfied). Latency envelope (warm `.cwasm` AOT): `< 200 ms` on quiet hosts up to 1 MB (median ~39–50 ms, p95 ~42–65 ms, 1 MB `P11` ~124–160 ms); scales linearly under heavy host load up to ~0.6–0.9 s at 1 MB (full HTML5 DOM verification is never bypassed up to `max_output_bytes`).
- **Explicitly outside default contract (non-rendered content not stripped):** Non-comment executable/data bodies of `<script>` (including `<script type="text/plain">`), `<style>`, `<template>`, `<title>`, `<iframe>` fallback, `<noembed>`, `<noframes>`, and unused standard Markdown link definitions (`[label]: https://... "title"`). Callers sanitizing untrusted full-HTML scrapes should pair `@naru/ipi-guard` with an HTML-to-text extractor.
- **Unclosed hidden opening tags & fail-closed ancestor backstop:** HTML5 optional-close elements (`<p>`, `<li>`, `<td>`, `<th>`, `<tr>`, `<dt>`, `<dd>`, `<option>`) close at their HTML5 in-scope / list-item-scope / table-scope boundaries and CommonMark container boundaries (`BlockQuote`, `Item`). As a fail-closed backstop against broken HTML or adoption-agency mismatches (`<div><p style="display:none">a</div>tail</p>`), if an **unmatched** explicit closing tag (`</p>`, `</li>`, etc.) appears later in the same HTML block after an ancestor close tag, `@naru/ipi-guard` intentionally continues stripping through that explicit closing tag (zero impact on well-formed HTML where subsequent `<p>...</p>` tags are paired). Other unclosed hidden tags (e.g., `<div style="display:none">` with no matching `</div>`) fail closed to EOF. Host runners promoting to enforcing mode should log retained-length ratio in receipts.
- **4-space indented code blocks:** `preserve_code_fences = true` protects CommonMark fenced code blocks (```` ``` ```` / `~~~`) and inline code spans (`pulldown-cmark`); 4-space/tab indented code blocks are intentionally outside the preservation contract.
- **Backslash-escaped HTML tags & cross-paragraph prose comments:** Visible prose containing backslash-escaped HTML tags (e.g., `\<div style="display:none">...`) or unquoted literal `<!--` and `-->` markers split across paragraphs outside code spans may be stripped as HTML; wrap literal HTML examples in inline code or fenced code blocks.

## License

Apache-2.0 — see [LICENSE](LICENSE).
