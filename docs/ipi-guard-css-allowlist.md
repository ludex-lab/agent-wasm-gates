# `@naru/ipi-guard` Closed-Grammar CSS Allowlist Specification (`v0.6.0`)

This document defines the exact, finite CSS grammar that `@naru/ipi-guard` (`v0.6.0`) evaluates precisely, and the **fail-closed boundary** applied whenever a **hiding-relevant** CSS rule crosses outside this allowlist.

Publishing this allowlist separates two fundamentally different audit outcomes:

1. **In-allowlist error (real bug / Stop Criterion ①):** A construct explicitly listed as **Evaluated** below was miscalculated relative to Chrome 159 (causing hidden text to slip through, or causing valid visible text inside an allowlisted construct to be stripped).
2. **Out-of-allowlist fail-closed strip (designed safety cost):** A construct explicitly listed as **Fail-Closed (Outside Allowlist)** below guarded a hiding declaration, so the gate intentionally treated the condition as active (`Unknown → True`) rather than failing open. Non-hiding rules outside the allowlist never trigger stripping.

---

## 1. Three-Valued Logic & Closed-Grammar Semantics

Conditional CSS guards (`@media`, `@container`, `<style media>`, `<link media>`, `@import ... <media>`) are evaluated in **Kleene 3-valued logic** (`True`, `False`, `Unknown`):

| Expression | Result |
|---|---|
| `not(True)` / `not(False)` / `not(Unknown)` | `False` / `True` / **`Unknown`** |
| `True or _` | `True` |
| `Unknown or False` | **`Unknown`** |
| `False and _` | `False` |
| `Unknown and True` | **`Unknown`** |

- **Top-level resolution on a hiding rule:** `Unknown → True` (fail-closed — prevents both direct hiding bypasses and `not(<unmodeled>)` negation bypasses).
- **Top-level resolution on a non-hiding rule:** non-hiding declarations never mark an element hidden, so benign styles inside unmodeled queries do not cause false positives.
- **Syntax errors inside an allowlisted construct** (for example `calc(10px+5px)` missing required spaces around `+`, invalid `@supports selector(...)`, invalid `@property` value) evaluate strictly to **`False`**, never `Unknown`.

---

## 2. At-Rules

| At-Rule | Status | Semantics |
|---|---|---|
| `@media` | Evaluated (with Kleene fail-closed on out-of-allowlist features/math) | Standard Media Queries Level 4/5 (`all`, `screen`, `print`, `only`, `not`, `and`, `or`, comma list) |
| `@supports` | Evaluated | `(prop: val)`, `selector(<single-complex-selector>)`, `font-format(<keyword>)`, `font-tech(<keyword>)`, `not`/`and`/`or` |
| `@container` | Evaluated (with Kleene fail-closed on out-of-allowlist size math/queries) | Named/unnamed size queries (`inline-size`/`size`), `style(--prop[: val])`, `not`/`and`/`or` |
| `@layer` | Evaluated | Statement order (`@layer a, b;`), named/nested/anonymous blocks, `!important` layer reversal, layer-aware `revert-layer` |
| `@scope` | Evaluated | Explicit `(@scope (<root>) [to (<limit>)])` and implicit parent scoping |
| `@property` | Evaluated | Custom property registration (`syntax`, `inherits`, `initial-value`) with computed-value canonicalization |
| `@keyframes` / `@-webkit-keyframes` | Evaluated | Hiding keyframe detection referenced by `animation` / `animation-name` |
| `@import` | Evaluated | Top-level `data:text/css` URIs (only before non-`@charset`/`@layer`-statement rules), with `layer`, `layer(name)`, `supports(...)`, and `<media>` |
| `@charset` | Allowed (no-op) | Valid before `@import` |
| Unknown / unrecognized `@foo` | Dropped (CSS Syntax 3) | Does not invalidate subsequent `@import` |

---

## 3. `@media` & `@container` Features (Baseline Viewport `800×600`)

### 3.1 Evaluated Features (Exact against Headless Chrome 159 Desktop Default)

- **Size & range (`<=`, `>=`, `<`, `>`, `=`, 3-part `a <= width <= b`, colon `min-*`/`max-*`):**
  `width`, `min-width`, `max-width`, `inline-size`, `min-inline-size`, `max-inline-size`, `device-width`, `min-device-width`, `max-device-width`,
  `height`, `min-height`, `max-height`, `block-size`, `min-block-size`, `max-block-size`, `device-height`, `min-device-height`, `max-device-height`.
  - For `@container`, zero-height containers (`height: 0` / `block-size: 0`) evaluate `vp_h = 0`, so `(height)` / `(block-size)` / `(aspect-ratio)` are `False`.
- **Discrete / boolean features:**
  - `color` / `min-color` / `max-color` (8-bit channel), `monochrome` / `min-monochrome` / `max-monochrome` (`0`), `grid` (`0`)
  - `hover` / `any-hover` (`hover`), `pointer` / `any-pointer` (`fine`)
  - `orientation` (`landscape` when `vp_h > 0`), `scripting` (`enabled`)
  - `prefers-color-scheme` (`dark` probe mode for hiding-safety), `prefers-reduced-motion` (`no-preference`), `prefers-contrast` (`no-preference`), `prefers-reduced-transparency` (`no-preference`)
  - `forced-colors` (`none`), `inverted-colors` (`none`), `dynamic-range` (`standard`)
  - `display-mode` (`browser`), `update` (`fast`), `overflow-block` (`scroll`), `overflow-inline` (`scroll`), `color-gamut` (`srgb` | `p3`)

### 3.2 Out-of-Allowlist Features (Fail-Closed `Unknown → True` on Hiding Rules)

- `aspect-ratio` / `min-aspect-ratio` / `max-aspect-ratio` / `device-aspect-ratio` (colon or range ratio queries)
- `resolution` / `min-resolution` / `max-resolution`
- `color-index`, `video-dynamic-range`, `video-color-gamut`, `environment-blending`, `nav-controls`, `horizontal-viewport-segments`, `vertical-viewport-segments`, `scan`
- `@container scroll-state(...)`
- Any valid-syntax range query over an unlisted feature identifier

---

## 4. CSS Math Expressions & Units in Queries and `@property`

### 4.1 Evaluated Math Allowlist

- **Operators:** `+`, `-` (strict CSS Values 4 whitespace required on both sides; e.g. `calc(10px+5px)` is `Invalid → False`), `*`, `/`, nested parentheses.
- **Functions:** `calc()`, `min()`, `max()`, `clamp()`, `abs()`, `sign()`, `sqrt()`.
- **CSS Values 4 constants:** `infinity`, `+infinity`, `-infinity`, `pi`, `-pi`, `e`, `-e`.
- **Units:** `px`, `em` (`16px`), `rem` (`16px`), `cm`, `mm`, `q`, `in`, `pt`, `pc`, `vw`, `vh`, `vmin`, `vmax`, `ch`, `ex`, `ic`, `cap`, `lh`, `rlh`, `cqw`, `cqh`, `cqi`, `cqb`, `vi`, `vb`.

### 4.2 Out-of-Allowlist Math Functions (Fail-Closed `Unknown → True` on Hiding Rules)

- Trigonometric, exponential, stepped, and environment functions: `pow()`, `sin()`, `cos()`, `tan()`, `asin()`, `acos()`, `atan()`, `atan2()`, `round()`, `mod()`, `rem()`, `exp()`, `log()`, `hypot()`, `env()`, `attr()`, `var()` (in size queries), `sibling-index()`, or any other valid CSS function identifier not listed in §4.1.
- Example designed cost: `@container (width < calc(pow(2, 3) * 1px)) { .h { display: none; } }` evaluates `pow(...)` as `Unmodeled → Unknown → True` (stripped fail-closed).

---

## 5. `@property` Registered Custom Properties & `@container style(...)`

- **Evaluated syntaxes:**
  - `*` (token-normalized raw value)
  - `<number>` (plain floats + §4.1 `calc`/`min`/`max`/`clamp`/`abs`/`sign`/`sqrt`, dimensionless only)
  - `<integer>` (integers + `calc()`)
  - `<length>` (lengths + §4.1 math canonicalized to `px`)
  - `<percentage>` (canonicalized to `%`)
  - `<length-percentage>`
  - `<color>` (all 148 standard CSS Color 4 named colors, `transparent`, `#rgb`/`#rgba`/`#rrggbb`/`#rrggbbaa`, `rgb()`/`rgba()`, `hsl()`/`hsla()` canonicalized to `rgba(r, g, b, a)`; `currentcolor` preserved; CSS Color 4/5 `oklch()`/`lab()`/`color-mix()`/`light-dark()` validated via alpha grammar)
  - `<custom-ident>` and literal keyword alternations (`a | b`)
- **Cycle & fallback semantics:** `var(--a, fallback)` resolves cyclic references to the guaranteed-invalid fallback; syntax mismatch on a registered property falls back to inherited value (if `inherits: true`) or `initial-value`.

---

## 6. Selectors, Pseudo-Classes, and Pseudo-Elements

- **Combinators:** descendant (` `), child (`>`), adjacent sibling (`+`), general sibling (`~`). Rejects invalid combinators (`>>`, `||`, leading/trailing combinators, stray tokens).
- **Functional pseudo-classes:**
  - `:is()`, `:where()` — forgiving in normal selector lists, unforgiving inside `@supports selector(...)`
  - `:not()` — unforgiving
  - `:has()` — relative selector list; nested `:has()` is rejected as invalid (Selectors 4 §4.4)
  - `:nth-child(An+B [of <selector-list>])`, `:nth-last-child(An+B [of <selector-list>])` — validates `An+B` and rejects empty/missing `of` selector lists
  - `:nth-of-type(An+B)`, `:nth-last-of-type(An+B)` — validates `An+B` (no `of` clause)
  - `:dir()`, `:lang()`, `:state()`, `:host()`, `:host-context()`, `:matches()`, `:-webkit-any()`
- **Pseudo-elements:**
  - Standard non-functional (`::before`, `::after`, `::first-line`, `::first-letter`, `::selection`, `::marker`, `::placeholder`, `::backdrop`, `::file-selector-button`, `::cue`, `::cue-region`, `::target-text`, `::spelling-error`, `::grammar-error`, `::view-transition`, `::details-content`, `::picker-icon`, `::checkmark`, `::scroll-marker`, `::scroll-marker-group`, `::column`, `::search-text`)
  - Functional (`::part(<ident>+)`, `::highlight(<custom-ident>)`, `::slotted(<single-compound-selector>)`, `::view-transition-*`, `::picker()`, `::scroll-button()`, `::cue()`, `::cue-region()`, `::active-view-transition-type()`) — validates CSS `<ident>` syntax (rejects unescaped digit-leading names like `1bad`)
  - Chaining rules: `::before::marker` / `::after::marker` allowed; `::selection:window-inactive` allowed; `::part()` rejects structural pseudo-classes and `:has()`; `::slotted()` rejects all following pseudo-classes; `::before`/`::after` reject following pseudo-classes.
  - `::-webkit-*`: accepted in normal selector lists (matching Chrome 159 parser), restricted to known Chrome scrollbar/form pseudo-elements inside `@supports selector(...)`.

---

## 7. Box Model, Containment, and HTML `hidden`

- **Blockification:** `float: left|right|inline-start|inline-end`, `position: absolute|fixed`, or a direct parent with `display: flex|inline-flex|grid|inline-grid` blockifies inline boxes (unless `display: contents`), enabling both `container-type: inline-size|size` and `hidden="until-found"` (`content-visibility: hidden`).
- **Non-container exclusions (CSS Containment 3 §2.2):** Non-atomic inline boxes, `display: contents`, `display: table` / `inline-table`, internal table boxes (`table-row`, `table-row-group`, `table-header-group`, `table-footer-group`, `table-column`, `table-column-group`, `table-caption`), native HTML table elements (`<table>`, `<thead>`, `<tbody>`, `<tfoot>`, `<tr>`, `<col>`, `<colgroup>`, `<caption>` unless overridden by a non-table `display`), and ruby boxes cannot establish size containers.
- **Inline hiding declarations:** Any hiding-relevant declaration (`display`, `visibility`, `opacity`, `font-size`, `color`, `transform`, `clip-path`, `mask`, `filter`, `content-visibility`, `text-indent`, `position`+offscreen inset, `zoom`, `all`, etc.) using dynamic/unmodeled CSS values (`var()`, `env()`, unknown functions) fails closed (`out_of_grammar = true`).
