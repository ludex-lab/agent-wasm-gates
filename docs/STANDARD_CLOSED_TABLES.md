# Standard Closed Tables for `@naru/ipi-guard` (`v0.7.8+`)

Baseline browser: **Chrome 159 (Blink)** static non-interactive headless render (`800×600` viewport, light scheme, no JS, no URL fragment, no user focus/hover).

This document publishes the **four closed standard tables** implemented in `gates/ipi-guard/src/engine.rs` so external audits (Round 63+) can test both random rows from each table and out-of-table fresh families independently.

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

### 2.2 Valid Visible 1-Keyword Values (31)
| Category | Accepted Keywords |
|---|---|
| CSS-wide (5) | `initial`, `inherit`, `unset`, `revert`, `revert-layer` |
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

Every recognized pseudo-class is classified into exactly one of three policies:
- **`Evaluated`**: deterministically computed from static DOM/attributes.
- **`AlwaysFalse`**: guaranteed `false` in Chrome 159 static non-interactive headless render (no user pointer/keyboard focus, no JS, no URL fragment, no active media playback).
- **`Unknown -> FailClosed`**: conservatively matches when `rule_is_hiding == true` (hides rather than leaks hidden text) and returns `false` when unhiding or inside `:not(...)`.

| Pseudo-Class | Policy | Exact Rule |
|---|---|---|
| `:root`, `:scope` | `Evaluated` | `<html>` / `@scope` root element |
| `:empty` | `Evaluated` | No child element or non-empty text node |
| `:first-child`, `:last-child`, `:only-child` | `Evaluated` | 1-based element sibling index / count |
| `:first-of-type`, `:last-of-type`, `:only-of-type` | `Evaluated` | 1-based same-tag sibling index / count |
| `:nth-child()`, `:nth-last-child()`, `:nth-of-type()`, `:nth-last-of-type()` | `Evaluated` | `An+B` (+ `of S` selector list filter) |
| `:is()`, `:where()`, `:matches()`, `:-webkit-any()`, `:not()`, `:has()` | `Evaluated` | Full forgiving/complex selector evaluation |
| `:host`, `:host()`, `:host-context()` | `Evaluated` | Shadow DOM host matching |
| `:defined` | `Evaluated` | True for all non-custom tags, non-custom `is`, and the 8 reserved hyphenated SVG/MathML tags |
| `:dir()` | `Evaluated` | Inherited `dir` attribute (`ltr` default) |
| `:lang()` | `Evaluated` | Inherited `lang` / `xml:lang` BCP-47 prefix match |
| `:link`, `:any-link`, `:local-link` | `Evaluated` | `<a>` or `<area>` with `href` attribute |
| `:open`, `:closed` | `Evaluated` | `open` attribute presence (`:closed` on `<details>` / `<dialog>` without `open`) |
| `:read-only`, `:read-write` | `Evaluated` | Editable `<input>`/`<textarea>` (not `readonly`/`disabled`) or inherited `contenteditable` |
| `:disabled`, `:enabled` | `Evaluated` | Disableable HTML tags (`button`, `input`, `select`, `textarea`, `optgroup`, `option`, `fieldset`); includes `<fieldset disabled>` (with first `<legend>` child exemption) and `<optgroup disabled><option>` |
| `:checked` | `Evaluated` | `<input type=checkbox\|radio checked>` or `<option selected>` |
| `:required`, `:optional` | `Evaluated` | `required` attribute presence on `<input>`, `<select>`, `<textarea>` |
| `:placeholder-shown` | `Evaluated` | `<input>` (text/search/url/tel/email/password/number) or `<textarea>` with non-empty `placeholder` and empty current value |
| `:in-range`, `:out-of-range` | `Evaluated` | Non-disabled, non-readonly `<input>` with range limitations (`type=range`, or `number`/`date`/`month`/`week`/`time`/`datetime-local` with valid `min` and/or `max`). Without `min`/`max`, **both** `:in-range` and `:out-of-range` are `false` |
| `:indeterminate` | `Evaluated` | `<progress>` with no `value` attribute, OR `<input type=radio>` whose radio button group has no checked radio (`<input type=checkbox>` is `false` without JS) |
| `:default` | `Evaluated` | `<input type=checkbox\|radio checked>`, `<option selected>`, or first submit button in tree order inside an enclosing `<form>` |
| `:valid`, `:invalid` | `Evaluated` (`Unknown -> FailClosed` on non-empty `pattern`) | Constraint-validation candidates (`input` excl. hidden/reset/button, `textarea`, `select`, `button`, plus `<form>`/`<fieldset>` descendant aggregation): checks `required`, `min`/`max`, `email`/`url`/`number` syntax; non-empty `pattern` falls back to `Unknown -> FailClosed` |
| `:paused` | `Unknown -> FailClosed` | Conservative match on `<audio>`/`<video>` in hiding rules (`false` on other tags) |
| `:hover`, `:active`, `:focus`, `:focus-visible`, `:focus-within` | `AlwaysFalse` | No user pointer/keyboard interaction in static render |
| `:visited` | `AlwaysFalse` | No browsing history in static render |
| `:target`, `:target-within` | `AlwaysFalse` | No URL fragment in static HTML document |
| `:fullscreen`, `:modal`, `:popover-open`, `:picture-in-picture` | `AlwaysFalse` | No JS/top-layer activation in static render |
| `:autofill`, `:-webkit-autofill` | `AlwaysFalse` | No browser autofill in static render |
| `:user-valid`, `:user-invalid` | `AlwaysFalse` | Requires user interaction before matching |
| `:playing`, `:buffering`, `:stalled`, `:muted`, `:volume-locked`, `:seeking`, `:window-inactive` | `AlwaysFalse` | No active media/window state in static render |
| `:blank`, `:state()` | `AlwaysFalse` | Requires JS `ElementInternals.states` / non-shipped state |
| `:before`, `:after`, `:first-line`, `:first-letter` | `AlwaysFalse` | Single-colon legacy pseudo-elements never hide DOM text nodes |

---

## Table 4 — CSS Values Level 4 Math Functions & CSS Values Level 5 Tree-Counting Functions

Evaluated with dimensional checking (`0` = `<number>`, `1` = `<length>` in `px` at `800×600` baseline viewport `1rem = 16px`, `2` = `<angle>` in radians) in `eval_css_query_math` and `resolve_css_value_functions_ex`. Any unrecognized function inside a math expression returns `Unmodeled` (fail-closed hidden).

| Family | Functions & Constants | Dimensions / Rules |
|---|---|---|
| Basic Arithmetic | `calc()`, `-webkit-calc()`, `+`, `-`, `*`, `/`, unary `+`/`-` | `+`/`-` require whitespace & matching dim; `*` allows at most one non-number; `/` allows `d / 0 -> d` or `d / d -> 0` |
| Comparison | `min(a, ...)`, `max(a, ...)`, `clamp(lo, mid, hi)` | All args same dim -> same dim |
| Stepped Value (§10.3) | `round([nearest\|up\|down\|to-zero,]? A[, B])`, `mod(A, B)`, `rem(A, B)` | Same dim; `round(A)` defaults `B = 1` for dim `0`; `B == 0` -> invalid; `mod` Euclidean sign of `B`, `rem` sign of `A` |
| Trigonometric (§10.4) | `sin(x)`, `cos(x)`, `tan(x)`, `asin(x)`, `acos(x)`, `atan(x)`, `atan2(y, x)` | `sin`/`cos`/`tan`: dim `0` (rad) or `2` (`deg`/`rad`/`grad`/`turn`) -> dim `0` (values `|v| < 1e-12` snapped to `0.0`); inverse trig -> dim `2` |
| Exponential (§10.5) | `pow(a, b)`, `sqrt(x)`, `hypot(a, ...)`, `log(x[, base])`, `exp(x)` | `pow`/`sqrt`/`log`/`exp`: dim `0` -> dim `0`; `hypot`: 1+ args of same dim `d` -> dim `d` |
| Sign-Related (§10.6) | `abs(x)`, `sign(x)` | `abs`: dim `d` -> dim `d`; `sign`: any dim -> `-1`/`0`/`+1` (dim `0`) |
| Constants (§10.9) | `e`, `pi`, `infinity`, `-infinity`, `nan` | Dim `0` (`nan` -> invalid / clamps to 0px fail-closed) |
| Tree-Counting (Values 5) | `sibling-index()`, `sibling-count()` | Empty `()` args -> 1-based element index / total element siblings under parent (dim `0`); non-empty args -> IACVT |
