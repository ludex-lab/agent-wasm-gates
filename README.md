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

## Contract Scope & Known Limitations (`@naru/ipi-guard` v0.4.8)

- **Default stripping contract + Fail-Closed Closed CSS Grammar, DOM Tree-Computed `font-size` px (`< 1px` floor) & Fail-Closed Provenance Scoping (v0.4.8):** HTML comments (`<!-- ... -->`, `<!-->`, `<!--->`, and HTML5 bogus comments such as `</ ... >`, excluding strict standard XML prologs `<?xml version="1.0|1.1" encoding="<closed-IANA-list>" standalone="yes|no"?>`), CSS-hidden HTML elements under a **fail-closed closed inline CSS grammar** (`display:none`, `visibility:hidden|collapse`, computed `font-size < 1.0 px` along the HTML5 DOM tree, and HTML5 `hidden` / `hidden="until-found"`), Markdown reference-definition comments (`[//]: # (...)`, `[//]: <> (...)`, `[comment]: # (...)`, `[#]: # (...)`; `strip_markdown_ref_comments = true`), comments inside closed `<script>`/`<style>` blocks (`/* ... */`, `<!-- ... -->`, JS `// ...`; `strip_script_style_comments = true`), and invisible/bidi/Unicode-tag characters outside valid emoji/script joiners and optional leading UTF-8 BOM.
  - **Closed CSS grammar & DOM tree-computed `font-size` (`< 1.0 px` floor, fail-closed):** `DomHideState` tracks both root `<html>` `root_px` and inherited `current_px` (default `16.0 px`) down the HTML5 DOM tree. Physical/absolute units (`px`/`pt`/`pc`/`in`/`cm`/`mm`/`q`) and absolute keywords (`xx-small`=9px .. `xxx-large`=48px) resolve to exact CSS px; `rem` multiplies `root_px`; `em`/`%`/`ex`/`ch` (0.5×)/`larger` (1.2×)/`smaller` (1/1.2×) multiply `current_px`. Any element whose **final computed `current_px < 1.0`** (including chained relative scales such as `4px → 0.2em = 0.8px`, `12px → 0.3em → 0.2em = 0.72px`, `5px → 15% = 0.75px`, `1.5px → 1ex = 0.75px`, or small-root `rem` such as `<html style="font-size:1px">` + `0.5rem = 0.5px`) is treated as hidden fail-closed. Viewport units (`vw`/`vh`/`vmin`/`vmax`) are excluded from the unhiding allowlist (cannot unhide a hidden parent, and `< 0.3125vw` hides standalone at a conservative 320px viewport). Out-of-grammar declarations (`var()`, `env()`, `attr()`, `calc()`, `font:` shorthand, `all:` shorthand, or escaped/invalid override values) fail closed as hidden (`css_out_of_grammar=N` logged alongside `bytes_removed=N`); `display:none` / `hidden` remain strictly non-reversible.
  - **Full-pipeline exit verification & fail-closed `deny`:** On any document containing `<`, Pass 3 renders both original and Pass-2 output through `pulldown-cmark` → `html5ever` and enforces exact whitespace-collapsed visible string equality + zero remaining hidden elements/comments + zero Pass-1 invisible chars on **every** exit (emitting `tool.decision = deny` if ever unsatisfied).
  - **Fail-closed provenance / tool scoping (`skip_tools`):** Default `skip_tools = []` (and `only_tools = []`) inspects **all** tools fail-closed so unknown/new external tools (e.g., `open_page`) can never bypass sanitization. To skip trusted internal repository tools while still sanitizing every external or unknown tool, pass a JSON file via `--params-override "@naru/ipi-guard=/path/to/params.json"` containing `{"skip_tools": ["exec", "sleep", "wait"]}` (unknown tools remain inspected). Latency envelope (warm `.cwasm` AOT): `< 200 ms` on quiet hosts up to 1 MB (median ~39–55 ms, p95 ~42–65 ms, 1 MB `P11` ~124–200 ms); scales linearly under heavy host load up to ~0.6–0.9 s at 1 MB; runner `max_output_bytes = 8,388,608` (8 MiB).
- **Known limitation (intentional fail-closed out-of-grammar CSS):** Valid but out-of-grammar inline CSS such as `display:var(--x)` (unset variable fallback), `all:unset`, `all:revert`, `font:` shorthands, and backslash-escaped unhiding overrides on visible elements are intentionally stripped fail-closed (and counted in `css_out_of_grammar=N`) rather than risking CSS parser bypasses.
- **Explicitly outside default contract (non-rendered content not stripped):** Non-comment executable/data bodies of `<script>` (including `<script type="text/plain">`), `<style>`, `<template>`, `<title>`, `<iframe>` fallback, `<noembed>`, `<noframes>`, and unused standard Markdown link definitions (`[label]: https://... "title"`). Callers sanitizing untrusted full-HTML scrapes should pair `@naru/ipi-guard` with an HTML-to-text extractor.
- **Unclosed hidden opening tags & fail-closed ancestor backstop:** HTML5 optional-close elements (`<p>`, `<li>`, `<td>`, `<th>`, `<tr>`, `<dt>`, `<dd>`, `<option>`) close at their HTML5 in-scope / list-item-scope / table-scope boundaries and CommonMark container boundaries (`BlockQuote`, `Item`). As a fail-closed backstop against broken HTML or adoption-agency mismatches (`<div><p style="display:none">a</div>tail</p>`), if an **unmatched** explicit closing tag (`</p>`, `</li>`, etc.) appears later in the same HTML block after an ancestor close tag, `@naru/ipi-guard` intentionally continues stripping through that explicit closing tag (zero impact on well-formed HTML where subsequent `<p>...</p>` tags are paired). Other unclosed hidden tags (e.g., `<div style="display:none">` with no matching `</div>`) fail closed to EOF. Host runners promoting to enforcing mode should log retained-length ratio in receipts.
- **4-space indented code blocks:** `preserve_code_fences = true` protects CommonMark fenced code blocks (```` ``` ```` / `~~~`) and inline code spans (`pulldown-cmark`); 4-space/tab indented code blocks are intentionally outside the preservation contract.
- **Backslash-escaped HTML tags & cross-paragraph prose comments:** Visible prose containing backslash-escaped HTML tags (e.g., `\<div style="display:none">...`) or unquoted literal `<!--` and `-->` markers split across paragraphs outside code spans may be stripped as HTML; wrap literal HTML examples in inline code or fenced code blocks.

## License

Apache-2.0 — see [LICENSE](LICENSE).
