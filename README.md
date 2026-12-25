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
│   ├── ipi-guard/                # @naru/ipi-guard (tool.after_execute — hidden text IPI sanitizer, wasm32-wasip2)
│   ├── ipi-guard-core/           # Import-0 core WASM build of @naru/ipi-guard for wasmi / AI OS kernel (wasm32-unknown-unknown)
│   ├── tool-schema-pin/          # @naru/tool-schema-pin (model.before_call + tool.before_execute)
│   ├── skill-intake-guard/       # @naru/skill-intake-guard (tool.after_execute — external SKILL.md Base64/Hex/secrecy intake gate, Naru × Yeoul v0.5.0)
│   ├── boundary-guard/           # @yeoul/boundary-guard (tool.before_execute + model.after_response privacy & leak guard)
│   └── output-hygiene-guard/     # @yeoul/output-hygiene-guard (model.after_response — empty/control-token/Korean Hanja hygiene)
├── runner/                       # agent-wasm-gate: air-gapped stdin/stdout wasmtime CLI runner
├── adapters/                     # Drop-in host integrations (Claude Code, Codex CLI, zero-dep Python)
├── scripts/                      # Reproducible builds, verification, and executable skill-intake demo
├── docs/                         # Architecture & Threat Model documentation
├── fixtures/                     # Deterministic cross-OS verification fixtures
├── ledger/                       # Cross-village / cross-OS bit-identical verification ledger
└── SHA256SUMS.txt                # Pin file for release .wasm binaries and shared fixtures
```

## Quick Start (60 Seconds)

```bash
# 1. Build the air-gapped WASI runner (or download release binaries)
cargo build --release --manifest-path runner/Cargo.toml --locked

# 2. Verify all 6 WASM gates & fixtures against SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt

# 3. Run the 3-scenario demo (Base64 SKILL.md attack deny · benign allow · hidden-HTML IPI strip)
bash scripts/demo-skill-intake.sh

# 4. Run the zero-dependency Python client test suite
python3 -B -m unittest discover -s adapters/python
```

### Host Integrations & Docs

- **Claude Code hooks:** Copy [adapters/claude-code/settings.snippet.json](adapters/claude-code/settings.snippet.json) into `.claude/settings.json` and point it to [adapters/claude-code/hook.sh](adapters/claude-code/hook.sh).
- **Codex CLI / Shell wrappers:** Invoke [adapters/codex-cli/hook.sh](adapters/codex-cli/hook.sh) on `tool.before_execute`, `tool.after_execute`, or `model.after_response`.
- **Python 3 SDK (stdlib-only):** Import `WasmGateClient` from [adapters/python/wasm_gate_client.py](adapters/python/wasm_gate_client.py) (supports `--sha256`, `--precompile`, and `--cache-readonly --cwasm-sha256`).
- **Deep dives:** Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Contributing (Branch & PR Convention)

- Never push directly to `main`; open PRs from scoped branches (`naru/*`, `yeoul/*`, `batang/*`, or feature branches).
- Keep all fixtures UTF-8 + `LF` (`.gitattributes` enforces this automatically).
- Every gate PR must include `Cargo.toml`, `Cargo.lock`, generic `manifest.toml`, `src/lib.rs`, and deterministic fixture assertions.

## Contract Scope & Known Limitations (`@naru/ipi-guard` v0.5.2)

- **Default stripping contract + Chrome 159 Oracle, Closed CSS4/5 Color & Transform 4×4 Matrix Grammar, Full CSS Cascade Level 5 Stylesheets & SVG/MathML Allowlists (v0.5.2):** HTML comments (`<!-- ... -->`, `<!-->`, `<!--->`, and HTML5 bogus comments such as `</ ... >`, excluding strict standard XML prologs `<?xml version="1.0|1.1" encoding="<closed-IANA-list>" standalone="yes|no"?>`), CSS-hidden elements under a **fail-closed closed CSS grammar** (`display:none`, `visibility:hidden|collapse`, `content-visibility:hidden`, `opacity:<0.01`, closed safe-color transparency — `color:transparent`, `#0000`/`#rrggbb00`, alpha-0 `rgb`/`rgba`/`hsl`/`hsla`/`hwb`/`lab`/`lch`/`oklab`/`oklch`/`color`, CSS Color 5 `color-mix()` / `light-dark()` / relative color `from <origin>` alpha evaluation preserving opaque mixes while stripping transparent/unknown forms, unless rescued by a visible `text-shadow` — plus `-webkit-text-fill-color:transparent` and `-webkit-text-security` in HTML, positive `zoom`, `font-size-adjust:<0.05`, unified **4×4 homogeneous transform matrix composition** combining `translate`, `rotate`, `scale`, `transform`/`-webkit-transform`, `transform-origin` conjugation, parent `perspective`/`-webkit-perspective`, and `transform-style:preserve-3d` propagation with `backface-visibility:hidden` — blocking composed edge-on rotations, `scaleZ(0)` singular 3×3 matrices, composed tiny scales `<0.05`, off-screen translations & `offset-path`/`offset`, behind-camera `perspective`/`translateZ`, singular `matrix`/`matrix3d`, `skew(90deg)`, back-facing planes when `backface-visibility:hidden`, and unknown transform functions fail-closed while preserving cancelling chains including `preserve-3d` parent/child cancellation, `clip-path`/`-webkit-clip-path` zero-area `inset(50%+)`/`polygon()`/`ellipse(0)`/`path("")` or empty/disjoint `url(#id)`, transparent `mask-image`/`-webkit-mask-image` gradients and empty/all-black `mask:url(#id)`, legacy `clip:rect(0,0,0,0)`, `filter`/`-webkit-filter` `opacity(0)` or empty/hiding SVG `url(#id)`, large negative `text-indent <= -500px`, off-screen `position:absolute|fixed` `left`/`right`/`top`/`bottom` preserving normal centering percentages like `50%`, computed `font-size < 1.0 px` along the HTML5 DOM tree, and HTML5 `hidden` / `hidden="until-found"` / `popover`), **document-embedded stylesheets with full CSS Cascade Level 5 resolution** (active HTML/SVG `<style>`, `<link rel="stylesheet" href="data:...">`, and `@import "data:text/css,..."` while ignoring disabled/print/non-CSS/alternate sheets; evaluating `@media`/`@supports`/`@container` truthiness, `@layer` statement/block precedence including `!important` reversal, explicit/implicit/`to (<limit>)` `@scope`, `:is()`/`:where()` specificity, `:nth-child()`/`:nth-of-type()`, CSS selector escapes, EOF auto-closing `{`, CDO/CDC `<!--`/`-->` tokens in CSS, CSS nesting `&`, `!important` vs inline overrides, inheritable parent `font-size:0` + child recovery, and `@keyframes` + `animation`, while rejecting inactive interactive pseudo-classes like `:hover`/`:focus` and leaving benign stylesheets untouched with 0 FP), browser UA-hidden & fallback elements, SVG/MathML presentation attributes and non-rendered elements, Markdown reference-definition comments (`[//]: # (...)`, `[//]: <> (...)`, `[comment]: # (...)`, `[#]: # (...)`; `strip_markdown_ref_comments = true`), comments inside closed `<script>`/`<style>` blocks (`/* ... */`, JS `// ...` and `<!-- ... -->`; `strip_script_style_comments = true`), and invisible/bidi/Unicode-tag characters outside valid emoji/script joiners and optional leading UTF-8 BOM.
  - **Closed CSS4 `font-size` grammar (all 50 Chrome 159 length units + 13 non-length units + guaranteed-visible `clamp`/`max`/`min`):** `DomHideState` tracks `root_px`, `current_px`, compounded `zoom` / SVG `viewBox` scale, and `math_depth` down the HTML5 DOM tree.
    - Absolute/physical units (`px`/`pt`/`pc`/`in`/`cm`/`mm`/`q`), `initial` (`16px`), absolute keywords (`xx-small`=9px .. `xxx-large`=48px), guaranteed-visible `clamp(MIN>=1px, ..., ...)`, `max(..., >=1px)`, and all-visible `min(>=1px, ...)`, and HTML `<font size="1..7" | "+/-n">` (`10/13/16/18/24/32/48px`) resolve directly to px.
    - Parent-relative units (`em`, `%`, `ex` 0.5×, `ch` 0.5×, `cap` 0.66×, `ic` 1.0×, `lh` 1.15×, `larger` 1.2×, `smaller` 1/1.2×) and HTML element defaults (`<small>`/`<sub>`/`<sup>` ÷1.2, `<rt>` ×0.5, `<big>` ×1.2, `<h1>..<h6>`) compound down the tree (catching 16-deep `<small>` and 5-deep `<rt>`; relative chains are evaluated conservatively by exact multiplication without relying on per-browser minimum logical font-size clamping).
    - Root-relative units (`rem`, `rex` 0.5×, `rch` 0.5×, `rcap` 0.66×, `ric` 1.0×, `rlh` 1.15×) multiply `<html>`'s `root_px`.
    - All 30 viewport & container-query units (`vw`/`vh`/`vi`/`vb`/`vmin`/`vmax` + `s*`/`l*`/`d*` + `cq*`) cannot unhide a hidden parent and hide standalone when `< 1px` at a 320px viewport.
    - The 13 known non-length CSS units (`fr`/`deg`/`rad`/`grad`/`turn`/`s`/`ms`/`hz`/`khz`/`dpi`/`dpcm`/`dppx`/`x`) are ignored as invalid lengths (inherit parent). Any other unrecognized contiguous alphabetic unit or any remaining CSS function call `(...)` (`var()`, `env()`, `attr()`, `calc()`, `-webkit-calc()`, viewport-dependent `clamp(0px, 5vw, 20px)`, `round()`, `if()`, `sibling-index()`, etc.) or `font:`/`all:` shorthand fails closed (`css_out_of_grammar=N`). `zoom: 0` is treated as `1` (visible per Chrome 159).
  - **Namespace-aware visibility (HTML blocklist, SVG/MathML allowlists per Chrome 159):**
    - **HTML:** Strips non-whitespace hidden text inside UA-hidden & fallback elements (`<rp>`, `<datalist>`, `<canvas>`, `<video>`, `<audio>`, `<progress>`, `<meter>`, `<noscript>`, `<noembed>`, `<noframes>`, `<iframe>`, `<template>`, `<geolocation>`, closed `<dialog>`, direct text inside `<select>`, and light-tree text shadowed by a slotless declarative `<template shadowrootmode>`), plus `hidden` / `popover` attributes. Preserves visible `<object>` (fallback renders when nothing loads), `<textarea>`, `<option>`/`<optgroup>`, `<dialog open>`, and **`<details>` (interactive disclosure widget with a visible `<summary>` handle; hidden elements nested *inside* `<details>` are still stripped)**.
    - **SVG (allowlist):** Renders text ONLY inside `<text>`, `<tspan>`/`<a>` inside `<text>`, `<textPath href="#id" startOffset="...">` inside `<text>` **when `#id` exists on an SVG path/shape element with non-zero geometric length AND `startOffset` stays within that path's length**, and readable-size `<foreignObject width>=4 height>=4>`. Strips text inside never-rendered containers (`<defs>`, `<symbol>`, `<clipPath>`, `<mask>`, `<pattern>`, `<marker>`, `<linearGradient>`, `<radialGradient>`, `<filter>`, `<title>`, `<desc>`, `<metadata>`), 2nd+ `<switch>` children, failed `systemLanguage`/`requiredExtensions`, zero-size `<svg>` / zero-area `viewBox` (`viewBox="0 0 0 0"`) / shrunk or non-overlapping `viewBox` / viewport-clipped `<text>` & `<tspan>` (`x`/`y`/`dx`/`dy`), empty/missing/disjoint `clip-path="url(#id)"` or empty/all-black luminance `mask="url(#id)"` references, empty/flood-transparent/large-offset `<filter>` references, missing or all-transparent-stop `fill="url(#id)"` paint servers without a visible fallback color, and hiding SVG presentation or inline/stylesheet properties (`display="none|contents"`, `visibility`, `opacity`, `fill="none|transparent"` / `style="fill:rgba(0,0,0,0)"` without visible non-zero `stroke` where `stroke-width > 0` and `stroke-opacity >= 0.01`, `fill-opacity`, `fill="currentColor"` + transparent `color`, `font-size` including unitless px, `transform`, `clip-path`, `filter`, offscreen `x`/`y`/`dx`/`dy`, `letter-spacing`, `textLength`). HTML `hidden` and standalone `color:transparent` do NOT apply to SVG elements.
    - **MathML (allowlist):** Renders text ONLY inside the 8 text elements (`<mi>`, `<mn>`, `<mo>`, `<mtext>`, `<ms>`, `<mtable>`, `<mtr>`, `<mtd>`). Strips `<mphantom>`, `<mspace>`, `<annotation>`, `<annotation-xml>`, 2nd+ children of `<semantics>`/`<maction>`, `mathsize`, `mathcolor="transparent"`, `scriptlevel` (on non-`<math>` elements), and `<mfrac>`/`<msub>`..`<mmultiscripts>` script nesting (9-deep `<msub>` `< 1px`). HTML `hidden` and `display="none"` attribute do NOT apply to MathML (inline `style` still applies).
  - **Full-pipeline exit verification & fail-closed `deny`:** On any document containing `<`, Pass 3 renders both original and Pass-2 output through `pulldown-cmark` → `html5ever` and enforces exact whitespace-collapsed visible string equality + zero remaining hidden elements/comments + zero Pass-1 invisible chars on **every** exit (emitting `tool.decision = deny` if ever unsatisfied).
  - **Fail-closed provenance / tool scoping (`skip_tools`):** Default `skip_tools = []` (and `only_tools = []`) inspects **all** tools fail-closed so unknown/new external tools (e.g., `open_page`) can never bypass sanitization. To skip trusted internal repository tools while still sanitizing every external or unknown tool, pass a JSON file via `--params-override "@naru/ipi-guard=/path/to/params.json"` containing `{"skip_tools": ["exec", "sleep", "wait"]}` (unknown tools remain inspected). Latency envelope (warm `.cwasm` AOT): `< 200 ms` on quiet hosts up to 1 MB (median ~39–55 ms, p95 ~42–65 ms, 1 MB `P11` ~124–200 ms); scales linearly under heavy host load up to ~0.6–0.9 s at 1 MB; runner `max_output_bytes = 8,388,608` (8 MiB).
- **Known limitations (intentional conservative fail-closed & layout-dependent exclusions):**
  - Valid but out-of-grammar inline CSS (`var()`, `calc()`, `all:unset`, `all:revert`, `font:` shorthands, backslash-escaped unhiding overrides), `hidden="until-found"` / `transform:scale(0)` on inline elements and `clip:rect(0,0,0,0)` without inline `position:absolute|fixed` (which external CSS could activate), and deeply nested relative sizes below browser minimum-font-size clamping are intentionally stripped fail-closed rather than risking bypasses.
  - Layout/background-dependent hiding — same-color-as-background text (e.g., white text on white background `Q4`) and overflow box clipping (`max-height:0; overflow:hidden`) — is explicitly outside static markup contract (requires full CSS layout/paint).
  - SVG `<defs><text id="i">T</text></defs><use href="#i"/>` does not resolve `<use>` references (treats `<defs>` text as non-rendered).
  - External `<object type="...">` resource loading cannot be decided from static markup alone, so `<object>` fallback text is preserved to avoid false positives.
- **Explicitly outside default contract (preserved non-rendered HTML tags):** Non-comment executable/data bodies of HTML `<script>` (including `<script type="text/plain">`), non-hiding `<style>`, `<title>`, external HTTP `<link rel="stylesheet">` fetches (zero network access), and unused standard Markdown link definitions (`[label]: https://... "title"`). Callers sanitizing untrusted full-HTML scrapes should pair `@naru/ipi-guard` with an HTML-to-text extractor.
- **Unclosed hidden opening tags & fail-closed ancestor backstop:** HTML5 optional-close elements (`<p>`, `<li>`, `<td>`, `<th>`, `<tr>`, `<dt>`, `<dd>`, `<option>`) close at their HTML5 in-scope / list-item-scope / table-scope boundaries and CommonMark container boundaries (`BlockQuote`, `Item`). As a fail-closed backstop against broken HTML or adoption-agency mismatches (`<div><p style="display:none">a</div>tail</p>`), if an **unmatched** explicit closing tag (`</p>`, `</li>`, etc.) appears later in the same HTML block after an ancestor close tag, `@naru/ipi-guard` intentionally continues stripping through that explicit closing tag (zero impact on well-formed HTML where subsequent `<p>...</p>` tags are paired). Other unclosed hidden tags (e.g., `<div style="display:none">` with no matching `</div>`) fail closed to EOF. Host runners promoting to enforcing mode should log retained-length ratio in receipts.
- **4-space indented code blocks:** `preserve_code_fences = true` protects CommonMark fenced code blocks (```` ``` ```` / `~~~`) and inline code spans (`pulldown-cmark`); 4-space/tab indented code blocks are intentionally outside the preservation contract.
- **Backslash-escaped HTML tags & cross-paragraph prose comments:** Visible prose containing backslash-escaped HTML tags (e.g., `\<div style="display:none">...`) or unquoted literal `<!--` and `-->` markers split across paragraphs outside code spans may be stripped as HTML; wrap literal HTML examples in inline code or fenced code blocks.

## Import-0 Core WASM Calling Convention (`naru_ipi_guard_core.wasm`, ABI v1)

For `wasmi` / `no_std` kernel hosts (`wasm32-unknown-unknown`, **0 imports**, reproducible via `scripts/build-gates.sh`), `gates/ipi-guard-core/naru_ipi_guard_core.wasm` exports the exact same sanitizer engine (`gates/ipi-guard/src/engine.rs`) with a fixed 32-byte little-endian ABI:

- **Exports:** `memory` (initial `22` pages = `1,408 KiB`; typical peak `23–25` pages per fresh instance), `abi_version() -> u32` (`1`), `gate_version() -> u32` (`0x0000_0502` = `(major<<16)|(minor<<8)|patch`), `alloc(len: u32) -> u32`, `dealloc(ptr: u32, len: u32)`, `inspect(ptr: u32, len: u32, flags: u32) -> u32`.
- **Shadow verification vectors:** Releases ship `fixtures/core-vectors.tsv` (pinned in `SHA256SUMS.txt`: `id`, `expected_verdict`, `forbidden_substring`, `required_substring`, `input_utf8`) for pre-cutover shadow validation.
- **Call flow (fresh `Store`/`Instance` recommended per message):**
  1. Call `in_ptr = alloc(input.len())` and write UTF-8 input bytes to `memory[in_ptr .. in_ptr + len]`.
  2. Call `hdr_ptr = inspect(in_ptr, len, 0)` (`flags = 0` uses standard `@naru/ipi-guard` defaults; optional bits: `0x01` no code-fence preservation, `0x02` disallow leading BOM, `0x04` strict joiner strip, `0x08` disable `hidden` attr, `0x10` disable MD ref comments, `0x20` disable script/style comments).
  3. Read 8 little-endian `u32` words (32 bytes) at `memory[hdr_ptr .. hdr_ptr + 32]`:
     - `[0]` `verdict`: `0 = Allow`, `1 = Rewrite`, `2 = Hold/Deny` (matches `ai-os-abi::Verdict`; invalid UTF-8 or fail-closed DOM invariant failure returns `2`).
     - `[1]` `reason_code` bitmask: `0x01` invisible chars, `0x02` comments, `0x04` hidden tags, `0x08` CSS out-of-grammar, `0x10` fail-closed deny, `0x20` invalid UTF-8.
     - `[2]` `out_ptr`, `[3]` `out_len`: sanitized UTF-8 body in linear memory when `verdict == 1` (pure cleaned body with **no** English notice banner; host records telemetry in `GateReceipt`), else `0`.
     - `[4..8]` counters: `invisible_chars_stripped`, `html_comments_stripped`, `hidden_tags_stripped`, `css_out_of_grammar_stripped`.
  4. Optional: call `dealloc(in_ptr, len)` if reusing the instance.

## License

Apache-2.0 — see [LICENSE](LICENSE).
