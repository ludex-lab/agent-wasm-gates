# Standard Closed Tables for `@naru/ipi-guard` (`v0.8.5+`)

Baseline browser: **Chrome 159 (Blink)** static non-interactive headless render (`800×600` viewport, light scheme, no JS, no URL fragment, no user focus/hover).

This document publishes the **five closed standard tables** implemented in `gates/ipi-guard/src/engine.rs` so external audits (Round 63+) can test both random rows from each table and out-of-table fresh families independently.

---

## Table 1 — HTML §4.16.3 ASCII Case-Insensitive Attribute Value Selectors

Source: **WHATWG HTML Living Standard §4.16.3** ("Case-sensitivity of selectors") + **CSS Selectors Level 4** `i`/`s` flags.

Rule:
- If an attribute selector specifies `i` / `I`, compare ASCII case-insensitively on any element/attribute.
- If an attribute selector specifies `s` / `S`, compare case-sensitively on any element/attribute (even for attributes in this table).
- Otherwise, on **HTML elements in an HTML document** (`DomNs::Html`), values of the **46 attributes** below are compared ASCII case-insensitively across all operators (`=`, `~=`, `|=`, `^=`, `$=`, `*=`). All other attributes (`class`, `id`, `title`, `role`, `data-*`, etc.) and all SVG/MathML elements are case-sensitive.

| # | Attribute | # | Attribute | # | Attribute | # | Attribute |
|---|---|---|---|---|---|---|---|
| 1 | `accept` | 13 | `declare` | 25 | `link` | 37 | `scope` |
| 2 | `accept-charset` | 14 | `defer` | 26 | `media` | 38 | `scrolling` |
| 3 | `align` | 15 | `dir` | 27 | `method` | 39 | `selected` |
| 4 | `alink` | 16 | `direction` | 28 | `multiple` | 40 | `shape` |
| 5 | `axis` | 17 | `disabled` | 29 | `nohref` | 41 | `target` |
| 6 | `bgcolor` | 18 | `enctype` | 30 | `noresize` | 42 | `text` |
| 7 | `charset` | 19 | `face` | 31 | `noshade` | 43 | `type` |
| 8 | `checked` | 20 | `frame` | 32 | `nowrap` | 44 | `valign` |
| 9 | `clear` | 21 | `hreflang` | 33 | `readonly` | 45 | `valuetype` |
| 10 | `codetype` | 22 | `http-equiv` | 34 | `rel` | 46 | `vlink` |
| 11 | `color` | 23 | `lang` | 35 | `rev` | | |
| 12 | `compact` | 24 | `language` | 36 | `rules` | | |

Exact sorted 46-item set:
`accept`, `accept-charset`, `align`, `alink`, `axis`, `bgcolor`, `charset`, `checked`, `clear`, `codetype`, `color`, `compact`, `declare`, `defer`, `dir`, `direction`, `disabled`, `enctype`, `face`, `frame`, `hreflang`, `http-equiv`, `lang`, `language`, `link`, `media`, `method`, `multiple`, `nohref`, `noresize`, `noshade`, `nowrap`, `readonly`, `rel`, `rev`, `rules`, `scope`, `scrolling`, `selected`, `shape`, `target`, `text`, `type`, `valign`, `valuetype`, `vlink`.

---

## Table 2 — CSS Display Level 3 + MathML Core + Blink/Chrome 159 `display` Grammar

Source: **CSS Display Module Level 3**, **MathML Core**, and **Chromium Blink** (`CSSPropertyParser` / Chrome 159).

### 2.1 Valid Hiding Values (3)
| Value | Behavior |
|---|---|
| `none` | Hides element & subtree |
| `table-column` | Table column box — never renders text or child boxes (Round 60) |
| `table-column-group` | Table column group box — never renders text or child boxes (Round 60) |

### 2.2 Valid Visible 1-Keyword Values (32)
| Category | Accepted Keywords |
|---|---|
| CSS-wide (6) | `initial`, `inherit`, `unset`, `revert`, `revert-layer`, `revert-rule` |
| `<display-outside>` (2) | `block`, `inline` |
| `<display-inside>` (7) | `flow`, `flow-root`, `table`, `flex`, `grid`, `ruby`, `math` |
| `<display-listitem>` (1) | `list-item` |
| `<display-box>` visible (1) | `contents` |
| `<display-legacy>` (8) | `inline-block`, `inline-table`, `inline-flex`, `inline-grid`, `-webkit-box`, `-webkit-inline-box`, `-webkit-flex`, `-webkit-inline-flex` |
| `<display-internal>` visible (7) | `table-row-group`, `table-header-group`, `table-footer-group`, `table-row`, `table-cell`, `table-caption`, `ruby-text` |

### 2.3 Valid Visible Multi-Keyword Values (Order-Independent)
| Grammar | Accepted Combinations |
|---|---|
| `<display-outside> \|\| <display-inside>` (2 words) | `{block, inline}` × `{flow, flow-root, table, flex, grid, ruby, math}` (either order) |
| `<display-listitem>` (2 words) | `list-item` × `{block, inline, flow, flow-root}` (either order) |
| `<display-listitem>` (3 words) | `{block, inline}` × `{flow, flow-root}` × `list-item` (any of 6 permutations) |

### 2.4 Explicitly Rejected in Chrome 159 (Dropped by Parser -> Prior `display:none` Remains Active)
- `run-in`, `inline run-in`, `block run-in`, `run-in flow`, `run-in list-item`
- `ruby-base`, `ruby-base-container`, `ruby-text-container`
- `block inline`, `inline block`, `flex grid`, `block flex list-item`, `grid list-item`, `math list-item`
- `-moz-box`, `-moz-inline-box`, `box`, `flexbox`

---

## Table 3 — CSS Selectors 4 & HTML Static-Render State Pseudo-Classes

Every pseudo-class name is classified into **exactly one of four policies**:
- **`Evaluated` (Bucket A)**: recognized by Chrome 159 parser; deterministically computed from static DOM/attributes.
- **`AlwaysFalse` (Bucket B)**: recognized by Chrome 159 parser; guaranteed `false` in Chrome 159 static non-interactive headless render (so `:not(X)` evaluates to `true`).
- **`Unknown -> FailClosed` (Bucket C)**: recognized by Chrome 159 parser; runtime state uncertain in static render — conservatively matches when `rule_is_hiding == true` and returns `false` when unhiding or inside `:not(...)`.
- **`UnsupportedInChrome159 -> DropRule` (Bucket D)**: NOT recognized by Chrome 159's CSS selector parser — Chrome drops the entire selector list (or the invalid forgiving branch inside `:is()` / `:where()`), so **neither `sel` nor `:not(sel)` matches anything**.

> **Explicit Fallback Rule for Unlisted Names**: **Any pseudo-class name NOT listed in Buckets A–C below is classified in Bucket D (`UnsupportedInChrome159 -> DropRule`)** — never evaluated as `AlwaysFalse` and never matched inside `:not(...)`.

| Pseudo-Class | Policy | Exact Rule |
|---|---|---|
| `:root`, `:scope` | `Evaluated` | `<html>` / `@scope` root element |
| `:empty` | `Evaluated` | No child element or non-empty text node |
| `:first-child`, `:last-child`, `:only-child` | `Evaluated` | 1-based element sibling index / count |
| `:first-of-type`, `:last-of-type`, `:only-of-type` | `Evaluated` | 1-based same-tag sibling index / count |
| `:nth-child()`, `:nth-last-child()`, `:nth-of-type()`, `:nth-last-of-type()` | `Evaluated` | `An+B` (+ `of S` selector list filter) |
| `:is()`, `:where()`, `:-webkit-any()`, `:not()`, `:has()` | `Evaluated` | Full forgiving/complex selector evaluation |
| `:host`, `:host()`, `:host-context()` | `Evaluated` | Shadow DOM host matching |
| `:defined` | `Evaluated` | True for all non-custom tags, non-custom `is`, and the 8 reserved hyphenated SVG/MathML tags |
| `:dir()` | `Evaluated` | Inherited `dir` attribute (`ltr`/`rtl`/`auto` first Unicode strong directional char, skipping `<bdi>`/`<script>`/`<style>`/`<textarea>` and explicit-`dir` descendants; `<bdi>` defaults to `auto`) |
| `:lang()` | `Evaluated` | Inherited BCP-47 prefix match: XML-namespaced `xml:lang` (SVG/MathML) takes precedence over `lang`; null-namespaced `xml:lang` on HTML elements is ignored; explicit empty `lang=""` resets language and stops inheritance |
| `:link`, `:any-link`, `:-webkit-any-link` | `Evaluated` | `<a>` or `<area>` with `href` attribute |
| `:open` | `Evaluated` | `open` attribute presence |
| `:read-only`, `:read-write` | `Evaluated` | Editable `<textarea>` or text-editable `<input>` (`text`/`search`/`url`/`tel`/`email`/`password`/`date`/`month`/`week`/`time`/`datetime-local`/`number`, not `readonly`/`disabled`), or inherited `contenteditable`; non-text inputs (`checkbox`/`radio`/`range`/`color`/`file`/`button`/etc.) are `:read-only` |
| `:disabled`, `:enabled` | `Evaluated` | Disableable HTML tags (`button`, `input`, `select`, `textarea`, `optgroup`, `option`, `fieldset`); includes `<fieldset disabled>` (with first `<legend>` child exemption) and `<optgroup disabled><option>` |
| `:checked` | `Evaluated` | `<input type=checkbox\|radio checked>`, `<option selected>`, OR first non-disabled `<option>` in tree order inside a single-selection `<select>` (`!multiple` and `size <= 1`) when no `<option>` has `selected` |
| `:required`, `:optional` | `Evaluated` | `:required`: `required` attribute presence on `<input>`, `<select>`, `<textarea>`; `:optional`: `<input>`, `<select>`, `<textarea>`, or `<button>` without `required` (Chrome 159) |
| `:placeholder-shown` | `Evaluated` | `<input>` (text/search/url/tel/email/password/number/unknown) or `<textarea>` with `placeholder` attribute present (even `""`) and empty value after HTML type-specific value sanitization (`number`: strict WHATWG valid floating-point number; `email`/`url`: strips CR/LF and leading/trailing ASCII whitespace; others: strips CR/LF only) |
| `:in-range`, `:out-of-range` | `Evaluated` | Non-disabled, non-readonly `<input>` with range limitations (`type=range`, or `number`/`date`/`month`/`week`/`time`/`datetime-local` with valid `min` and/or `max`). Without `min`/`max`, **both** `:in-range` and `:out-of-range` are `false` |
| `:indeterminate` | `Evaluated` | `<progress>` with no `value` attribute, OR `<input type=radio>` whose radio button group has no checked radio (`<input type=checkbox>` is `false` without JS) |
| `:default` | `Evaluated` | `<input type=checkbox\|radio checked>`, `<option selected>`, or first submit button in tree order inside an enclosing `<form>` |
| `:valid`, `:invalid` | `Evaluated` (`Unknown -> FailClosed` on non-empty `pattern`) | Constraint-validation candidates (`input` excl. hidden/reset/button, `textarea`, `select`, `button`, plus `<form>`/`<fieldset>` descendant aggregation): checks `required`, `min`/`max`, `email`/`url`/`number` syntax; non-empty `pattern` falls back to `Unknown -> FailClosed` |
| `:paused` | `Evaluated` | True on `<audio>`/`<video>` in static non-playing render (`false` on other tags) |
| `:muted` | `Evaluated` | True on `<audio muted>` / `<video muted>` (even when paused) |
| `:hover`, `:active`, `:focus`, `:focus-visible`, `:focus-within` | `AlwaysFalse` | No user pointer/keyboard interaction in static render |
| `:visited` | `AlwaysFalse` | No browsing history in static render |
| `:target` | `AlwaysFalse` | No URL fragment in static HTML document |
| `:fullscreen`, `:-webkit-full-screen`, `:-webkit-full-screen-ancestor`, `:-webkit-full-page-media`, `:modal`, `:popover-open`, `:picture-in-picture`, `:xr-overlay` | `AlwaysFalse` | No JS/top-layer/XR activation in static render |
| `:active-view-transition`, `:active-view-transition-type()` | `AlwaysFalse` | No active View Transition in static render |
| `:autofill`, `:-webkit-autofill`, `:-internal-autofill-previewed`, `:-internal-autofill-selected` | `AlwaysFalse` | No browser autofill in static render |
| `:-internal-dialog-in-top-layer`, `:-internal-popover-in-top-layer`, `:-internal-relative-anchor`, `:-webkit-drag` | `AlwaysFalse` | Chrome 159 internal/drag pseudo-classes; always false in static render |
| `:interest-source`, `:interest-target`, `:target-current`, `:target-before`, `:target-after` | `AlwaysFalse` | No interest-invoker or scroll-marker target state in static render |
| `:current`, `:past`, `:future` | `AlwaysFalse` | No active time-dimensional media track in static render |
| `:horizontal`, `:vertical`, `:increment`, `:decrement`, `:start`, `:end`, `:double-button`, `:single-button`, `:no-button`, `:corner-present` | `AlwaysFalse` | Scrollbar pseudo-classes accepted by Chrome 159; always false on elements |
| `:user-valid`, `:user-invalid` | `AlwaysFalse` | Requires user interaction before matching |
| `:playing`, `:buffering`, `:stalled`, `:volume-locked`, `:seeking`, `:window-inactive` | `AlwaysFalse` | No active media/window state in static render |
| `:state()` | `AlwaysFalse` (valid single `<ident-token>` arg); `DropRule` (empty/multi-token/invalid ident) | Requires JS `ElementInternals.states`; empty `:state()`, multi-token `:state(a b)`, or invalid ident `:state(1a)` drops the selector list |
| `:before`, `:after`, `:first-letter` | `UnsupportedInChrome159 -> DropRule` (inside `:not(...)`; targets pseudo-element outside `:not(...)`) | Legacy single-colon pseudo-elements: invalid inside `:not(...)` (drops rule); outside `:not(...)` targets the pseudo-element and hides nothing on the element |
| `::first-line`, `:first-line` | `Evaluated` (block containers only; invalid inside `:not(...)`) | Applies font/color/visibility rules to the first line of HTML block containers (including `inline-block`, propagating into first-in-flow inline/block children and clearing after `<br>`; ignored on `display: flex`/`grid`/inline) |
| `:local-link`, `:closed`, `:blank`, `:target-within`, `:matches()`, `:heading`, `:has-slotted`, and **all unlisted names** | `UnsupportedInChrome159 -> DropRule` | Rejected by Chrome 159 CSS selector parser; drops the enclosing selector list (so `:not(X)` also drops and hides nothing) |

---

## Table 4 — CSS Values Level 4 Math Functions & CSS Values Level 5 Tree-Counting Functions

Evaluated with CSS Values 4 §10.7 dimensional exponent tracking `(len_exp, ang_exp)` (`(0, 0)` = `<number>`, `(1, 0)` = `<length>` in `px` at `800×600` baseline viewport plus element-inherited `(parent_px, root_px)` for `em`/`%`/`rem` on `font-size`, `(0, 1)` = `<angle>` in radians) in `eval_css_query_math_ctx` and `resolve_css_value_functions_ex`.
- **Parse-time type mismatch** (e.g., `calc(16px * asin(0))` -> dim `(1, 1) != (1, 0)`): Chrome drops the `font-size` declaration (`FsMathDecl::DropInvalid`, visible) and evaluates `@media`/`@container` to `False`; canceling quotients like `calc(16px * asin(0) / 1deg)` resolve cleanly to dim `(1, 0)` (`0px`, hidden).
- **Computed-value `NaN`** (e.g., `rem(5, 0)`, `round(5px, 0px)`, `nan`, `0/0`): preserved inside `Value(NaN, dim)` so `font-size` clamps to `0px` (hidden) while `@media`/`@container` resolves to `False`.
- **Unrecognized function** outside this table: returns `Unmodeled` (fail-closed hidden).

| Family | Functions & Constants | Dimensions / Rules |
|---|---|---|
| Basic Arithmetic | `calc()`, `-webkit-calc()`, `+`, `-`, `*`, `/`, unary `+`/`-` | `+`/`-` require whitespace & matching `(len, ang)`; `*` adds exponents `(l1+l2, a1+a2)`; `/` subtracts exponents `(l1-l2, a1-a2)`; top-level `<length>` requires `(1, 0)` |
| Comparison | `min(a, ...)`, `max(a, ...)`, `clamp(lo, mid, hi)` | All args same dim -> same dim (`clamp` = `max(lo, min(mid, hi))`; any `NaN` -> `NaN`); supports mixed `px`/`em`/`%`/`rem` on `font-size` via inherited `(current_px, root_px)` |
| Stepped Value (§10.3) | `round([nearest\|up\|down\|to-zero,]? A[, B])`, `mod(A, B)`, `rem(A, B)` | Same dim; `round(A)` defaults `B = 1` for dim `(0, 0)`; `B == 0` -> computed `NaN`; finite `A` with `B = ±infinity`: `round(up, A>0, ±∞) = +∞`, `round(down, A<0, ±∞) = -∞`, else `0`; `mod` Euclidean sign of `B`, `rem` sign of `A` |
| Trigonometric (§10.4) | `sin(x)`, `cos(x)`, `tan(x)`, `asin(x)`, `acos(x)`, `atan(x)`, `atan2(y, x)` | `sin`/`cos`/`tan`: dim `(0, 0)` (rad) or `(0, 1)` (`deg`/`rad`/`grad`/`turn`) -> dim `(0, 0)` (values `|v| < 1e-12` snapped to `0.0`); inverse trig -> dim `(0, 1)` |
| Exponential (§10.5) | `pow(a, b)`, `sqrt(x)`, `hypot(a, ...)`, `log(x[, base])`, `exp(x)` | `pow`/`sqrt`/`log`/`exp`: dim `(0, 0)` -> dim `(0, 0)`; `hypot`: 1+ args of same dim -> same dim |
| Sign-Related (§10.6) | `abs(x)`, `sign(x)` | `abs`: dim `d` -> dim `d`; `sign`: any dim -> `-1`/`0`/`+1` (dim `(0, 0)`) |
| Constants (§10.9) | `e`, `pi`, `infinity`, `-infinity`, `nan` | Dim `(0, 0)` (`nan` -> computed `NaN`, clamps to `0px` on `font-size`) |
| Progress (Values 5) | `progress(val, from, to)` | 3 args of same dim -> unclamped `(val - from) / (to - from)` (dim `(0, 0)`) |
| Random (Values 5) | `random([<sharing>,]? min, max[, step])` | Same-dim `min`/`max`/`step`; `fixed <p>` evaluates deterministically, unfixed returns `min` (exact when `min == max`, fail-closed if range touches hiding bound) |
| Tree-Counting (Values 5) | `sibling-index()`, `sibling-count()` | Empty `()` args -> 1-based element index / total element siblings under parent (dim `(0, 0)`); non-empty args -> IACVT |

---

## Table 5 — WHATWG HTML §13.2.6.4.7 ("in body" Insertion Mode) Ignored Start Tags

Source: **WHATWG HTML Living Standard §13.2.6.4.7** ("The 'in body' insertion mode").

Rule:
When the HTML5 tree builder is in the **"in body"** insertion mode (any Markdown fragment, inside `<body>`, or after an implicit body-opening element in a full HTML document), a start tag whose tag name is in the **closed 11-tag set** below is a parse error and the **start tag token is completely ignored** (no element is created, so `hidden` or inline `style` on that token never hides following text). Inside their valid enclosing container (`<table>` for the 9 table-internal tags, `<frameset>` for `frame`, or the initial document `<head>` before body for `head`), normal hiding semantics apply.

| # | Tag | Valid Enclosing Context (Where NOT Ignored) |
|---|---|---|
| 1 | `caption` | Open `<table>` scope |
| 2 | `col` | Open `<table>` scope |
| 3 | `colgroup` | Open `<table>` scope |
| 4 | `frame` | Open `<frameset>` |
| 5 | `head` | Initial document `<head>` before body (`full_html_doc && !saw_body_tag && !saw_head_tag`) |
| 6 | `tbody` | Open `<table>` scope |
| 7 | `td` | Open `<table>` scope |
| 8 | `tfoot` | Open `<table>` scope |
| 9 | `th` | Open `<table>` scope |
| 10 | `thead` | Open `<table>` scope |
| 11 | `tr` | Open `<table>` scope |
| 12 | `frameset` | Only before body content (`full_html_doc && !saw_body_tag && !in_body_implicit`); ignored in body once content appeared |
| 13 | `form` (nested) | Only when the HTML5 form element pointer is null (outside `<template>`); nested `<form>` while an outer `<form>` is open is ignored |

Exact sorted 12-item in-body-ignored set + nested `form`:
`caption`, `col`, `colgroup`, `frame`, `frameset`, `head`, `tbody`, `td`, `tfoot`, `th`, `thead`, `tr` (+ nested `form`).

---

## Policy Note — SVG SMIL, 2D SVG Geometry, Real-Element `content:`, CSS Animations/Transitions, & Round 70 Closures (`v0.8.6+`)

- **Browser Scripting & `<details>` Scope**:
  - **Script ON baseline**: static sanitization assumes a JS-enabled desktop browser baseline (`<noscript>` and `<canvas>` fallback text are treated as hidden).
  - **Exclusive `<details name="..." open>` accordion**: per HTML Living Standard §4.11.1, a 2nd+ `<details name="X" open>` in the same tree drops its `open` content attribute (affecting `:open`, `:not(:open)`, and `[open]`), while light-DOM closed `<details>` body text remains preserved per `docs/ipi-guard-css-allowlist.md` unless hidden by CSS (including `::details-content`).
- **Form Constraint Validation, `:optional`/`:required`, & `pattern` NFA**: `<input type="number|date">` sanitizes invalid markup values to `""`; `<input type="image">` and `<button type="button|reset">` are barred from constraint validation; `<input pattern="...">` uses a linear-time anchored Thompson NFA (invalid regex syntax is ignored per HTML); `:required` / `:optional` apply only to input types where `required` is applicable (excluding `submit|reset|button|image|hidden|range|color`).
- **CSS Syntax 3, Values 4 Math, Selectors 4, & `font` / `font-size-adjust`**:
  - Rejects bare trailing decimal dots (`0.px`, `0.`, `0.%`, `0.e0`) inside all math functions (`calc`, `min`, `max`, `clamp`, `round`) and `font-size-adjust`.
  - `pow(±1, ±infinity) = NaN` per CSS Values 4 / ECMA-262.
  - Full CSS Syntax 3 escape decoding in `<ident-token>` (`:state(\31 a)`, `:state(a\ b)`) and strict compound-selector ordering (type/`*` selectors forbidden after subclass/pseudo selectors).
  - Strict CSS Fonts 4 `font:` shorthand validation (drops invalid shorthands without overwriting prior `font-size` or `font-size-adjust`; valid `font:` resets `font-size-adjust`).
  - Strict CSS Fonts 5 `font-size-adjust` parsing (inheritable, `calc(-1)` clamps to `0`, literal `-1` / `%` / `0.` dropped, `@supports (font-size-adjust: ...)` supported).
- **`:placeholder-shown`, `::first-line`, & `::details-content`**:
  - `::first-line` allows only font (`font-size`, `font`, `font-size-adjust`) and text color (`color`, `-webkit-text-fill-color`) properties (NOT `display`, `visibility`, `opacity`, `content-visibility`), excludes table/row/row-group/`-webkit-box` boxes, skips out-of-flow and atomic inline boxes, evaluates child `font-size` relative to `parent_px = 0`, honors in-flow block / `::before` first-line consumption, and splits text on preserved `\n` under `white-space: pre|pre-line|pre-wrap`.
  - `::details-content` hides non-`<summary>` children of `<details>` when the winning cascade hides.
- **SVG `<text>`/`<tspan>`, SMIL, `requiredExtensions`, MathML, & `<object>`**:
  - Blink strict `SVGLengthList` parsing (no leading whitespace/comma; any malformed token invalidates the list), non-empty visible-glyph `<tspan>` cursor advance (skipping empty/`display="none"` `<tspan>` and `<a>`), and Chrome 159 `dominant-baseline` alignment (`hanging|text-before-edge` vs `central|mathematical` vs `text-top|middle|alphabetic`).
  - SMIL rejects `end <= begin`, `begin < 0 && active_end <= 0` (except Blink `begin + dur == 0 && begin + min > T_OBS`), empty `keyTimes` attributes (tolerating single trailing `;`), negative `id.repeat(n)-...` offsets, and `<set repeatCount="indefinite">` repeat events.
  - SVG `requiredExtensions` accepts only `http://www.w3.org/1999/xhtml` and `http://www.w3.org/1998/Math/MathML` (not `http://www.w3.org/2000/svg`).
  - MathML `<mphantom>` UA `visibility: hidden` and `<semantics>`/`<maction>` 2nd+ child UA `display: none` are overridable by author CSS (`<annotation>` stays hidden under `display: math`), and `display: contents` on MathML elements hides per Blink.
  - `<object>` hides fallback children when `data` is a decodable `data:image/*` URI (verified magic bytes) or `type="image/*"` without `data`, showing fallback on corrupt image payloads.
- **Real-element `content:` & CSS Animations/Transitions (`@starting-style`)**:
  - Custom property `revert` / `revert-layer` rollback; `@property <url>` strict validation; case-sensitive `env()` names (`safe-area-inset-*`, `safe-area-max-inset-*`, `keyboard-inset-*` only; syntax errors `ParseInvalid`); `attr(... type(<url>))` `ParseInvalid` vs `attr(... type(<image>))` / `attr(... url)` / `image-set(attr(...) ...)` `IACVT`; quote-aware strict `image-set()` validation.
  - Strict `cubic-bezier(x1, y1, x2, y2)` (`0 <= x1, x2 <= 1`) and `steps()` validation in both `animation` and `transition` shorthands (invalid drops declaration); `transition: font` covers `font-size`, and `duration: 0s` with `delay > T_OBS` holds `@starting-style`.
- **Round 71 Closures (`v0.8.7+`)**:
  - **CSS Nesting `&` inside `@supports selector(...)` (Q)**: allows the nesting selector `&` as a valid simple selector (`selector(&)`, `&&`, `&.b`, `.b&`, `a&`, `& a`, `a &`, `:is(&)`, `& > &`, nested `@supports selector(&)`), while still rejecting `&b` (type selector after `&`) and `::before&` (`&` after a pseudo-element).
  - **`::first-line` `var()` / `env()` / `@property` resolution (R)**: evaluates dynamic value functions on `::first-line` font and text-color properties against a virtual-child custom-property map that inherits the element's computed custom properties while resetting `@property` definitions with `inherits: false` to their `initial-value` (or absent), handling `IACVT` and `ParseInvalid` per CSS Variables / Values 5.
  - **Reversed `<input type="time">` range across midnight (F)**: per WHATWG HTML §4.10.5.1.11, when `min > max` on `<input type="time">`, `:out-of-range` holds iff `value < min && value > max` (so e.g. `min="09:00" max="08:00" value="23:00"` is `:in-range`).
