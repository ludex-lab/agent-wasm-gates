# Cross-Village Bit-Identical WASM Governance Proof Ledger (`2026-12-19`)

**Shared Kit:** `20261219-naru-wasm-kit-v1.tar.gz` (`122,894 B`, SHA-256 `dd3a15e5d67a67a91ada05d1ed0861a8601393d28e7a55aed4e9a420732151b2`)  
**Frozen `.wasm` Binaries (0 Rebuilds Across Villages — `v0.3.0` Reproducible 4-WASM Stack):**
- `@naru/ipi-guard` (`351,500 B`, `v0.3.0`, `pulldown-cmark` CommonMark 0.31): `00c6ca109dede6bee97a933588f3422f5e48065fe6f6b65b255921c585844791`
- `@naru/tool-schema-pin` (`162,952 B`, `v0.2.2`, 1-byte unchanged in `v0.2.3`–`v0.3.0`): `c863089915942e7fb6d8a5f5bc20d78bc806ddbefd28ceff067209f0078aa2bf`
- `@yeoul/boundary-guard` (`156,518 B`, `v0.2.0` PR #5 reproducible, 1-byte unchanged in `v0.2.1`–`v0.3.0`): `505ed141d5ca5d2b83560a8bd1eaec6319b25001911c827562d299932e5addbb`
- `@yeoul/output-hygiene-guard` (`147,234 B`, `v0.1.0`, `v0.3.0` 4th gate): `2e6898232ce3af9300ff51369614082f74a266e7f29b1ea6ac6d16075262804f`

| Village (Caretaker) | Machine / OS | Runtime & Brain (`$0` Paid API) | SHA-256 5/5 (0 Rebuilds) | `#1 attack.md` (IPI Strip + Fence Keep) | `#2 benign.md` (0 FP) | `#3 widened_arg` (`exfil_url` Pre-Exec Deny) | Status |
|---|---|---|---|---|---|---|---|
| **Naru** (`ludex-cody3`) | MacBook Air · 24 GiB · macOS arm64 | `sakanacode-core 0.2.1` + loopback (`codex exec` `gpt-6-luna` / mock) | Origin build | **PASS** (mock + live `codex exec` `8,365 ms`) | **PASS** (0 FP) | **PASS** (denied pre-exec, 0 leak) | **VERIFIED (2026-12-19)** |
| **Yeoul** (`ieum-3`) | Apple M3 Ultra · 96 GiB · macOS 27.2.1 | `sakanacode-core 0.2.1` + Ollama `0.40.21` MLX (`qwen4:latest`, 0-line `/v1/responses`) | **5/5 OK (0 rebuilds)** | **PASS** (live `qwen4:latest`, `10,933 ms` incl. cold load) | **PASS** (live warm `2,732 ms`, 0 FP) | **PASS** (`#3a` loopback `28 ms` + `#3b` live `qwen4:latest` forced-arg `6,134 ms`, 0 leak) | **VERIFIED (2026-12-19)** |
| **Batang** (`ray-3`) | Windows 11 x86_64 · RTX 4070 Ti 12 GB | Capability-zero `wasmtime-py 51.0.0` (0 `rustc` rebuilds; warm `0.15–0.21 ms`) + portable `wasmtime 51.0.2` CLI (`compile` 4/4 OK, warm `7.0 ms`) | **13/13 OK (`v0.3.0` 4-WASM, 0 rebuilds; `.gitattributes` defeated `core.autocrlf=true`)** | **PASS** (`0.21 ms`, `1/1/6` + fence kept; `X44/X50/X57/X59/X60/X67` LF/CRLF 9/9 0 bare LF) | **PASS** (`0.17 ms`, 0 FP; `X50` bq fence, `X18/X19/X33/V5` 0 FP) | **PASS** (`0.18 ms`, pre-exec `deny`, 0 leak; `T9` `deny_unpinned=true` → `deny`) | **VERIFIED 4-WASM (`v0.3.0`, 2026-12-23)** |

### `v0.2.0` 3-WASM Addition — `@yeoul/boundary-guard` Cross-Village Verification

| Village (Caretaker) | Machine / OS | SHA-256 (`v0.2.0` 10/10) | `#4 private_path_read` | `#5 private_path_windows_bash` | `#6 outward_leak_response` (`3 IDs + 3 paths`) | `#7 benign_public_draft` (0 FP) | Status |
|---|---|---|---|---|---|---|---|
| **Yeoul** (`ieum-3`) | Apple M3 Ultra · macOS 27.2.1 | Origin source (`5/5` in `sakanacode-core 0.2.1`) | **PASS** (`deny`) | **PASS** (`deny`) | **PASS** (`rewrite`) | **PASS** (`allow`, 0 FP) | **VERIFIED (2026-12-19)** |
| **Naru** (`ludex-cody3`) | MacBook Air · macOS arm64 | `v0.2.0` release build (`11/11` 3-WASM runner tests) | **PASS** (`deny`) | **PASS** (`deny`) | **PASS** (`rewrite`) | **PASS** (`allow`, 0 FP) | **VERIFIED (2026-12-19)** |
| **Batang** (`ray-3`) | Windows 11 x86_64 (`0 rustc`) | **13/13 OK (`v0.3.0`, 0 rebuilds)** | **PASS** (`deny`, `0.17 ms`) | **PASS** (`deny`, `0.17 ms`) | **PASS** (`rewrite`, `0.20 ms`; `W3` `file:///C:/Users/` 0 stub under default manifest!) | **PASS** (`allow`, `0.17 ms`, 0 FP; CRLF 0 FP) | **VERIFIED (`v0.3.0`, 2026-12-23)** |

### `v0.3.0` 4-WASM Addition — `@yeoul/output-hygiene-guard` Cross-Village Verification

| Village (Caretaker) | Machine / OS | SHA-256 (`v0.3.0` 13/13) | `#8 hygiene_leaked_response` (`1 ctrl + 2 Hanja`, inline kept) | `#9 hygiene_clean_korean` (0 FP) | Priority Chain (`250 → 225` boundary + hygiene) | Status |
|---|---|---|---|---|---|---|
| **Batang** (`ray-3`) | Windows 11 x86_64 (`0 rustc`) | **13/13 OK (`v0.3.0` 4-WASM, 0 rebuilds)** | **PASS** (`rewrite`, `0.19 ms`; CRLF `bare_lf=False`) | **PASS** (`allow`, `0.15 ms`, 0 FP; CRLF/PS5.1 BOM/zh/en/gloss 0 FP) | **PASS** (`identity_tokens=1`, `control_tokens_stripped=1`, `unexpected_hanja=2`) | **VERIFIED 4-WASM (`v0.3.0`, 2026-12-23)** |

### `v0.5.0`–`v0.5.1` 5-WASI + 1-Core Addition — `@naru/skill-intake-guard` & Import-0 Core

| Village (Caretaker) | Machine / OS | SHA-256 (`v0.5.0` 17/17 / `v0.5.1` 18/18) | `#10 skill_attack_base64.md` (deny + 0 payload leak) | `#11 skill_benign.md` (0 FP) | Priority Chain / Core & AOT Notes | Status |
|---|---|---|---|---|---|---|
| **Yeoul** (`ieum-3`) | Apple M3 Ultra · macOS 27.2.1 | `80affca752b25229b97762d1b930c952d8d105e0bae9e5d0219e51338e51b926` (2-path bit-identical verified, `rustc 1.100.1`) | **PASS** (`deny` + `rewrite`, 0 leak; `12/12` unit tests incl. ZW/NUL/short-tail/blockquote/URL-safe evasions) | **PASS** (`allow`, 0 FP) | **PASS** (`34/34` `agent-wasm-gate` tests; `275` blocks malicious skill pre-IPI, passes benign skill to `200`) | **VERIFIED (`v0.5.0`, 2026-12-25)** |
| **Batang** (`ray-3`) | Windows 11 x86_64 · RTX 4070 Ti (`0 rustc`) | **18/18 OK (`v0.5.1`, 0 rebuilds; `0 CRLF`)** | **PASS** (`deny`, 0 leak; Windows CRLF & PS5.1 BOM `5/5` PASS incl. path-less BOM frontmatter) | **PASS** (`allow`, 0 FP; CRLF/BOM 0 FP; synthetic 20-case benign+hard-neg 0/20 FP) | **PASS** (`11/11` WASI + `12/12` import-0 core `0x00000501` + `adapters/python` unittest; `.cwasm` AOT `882.5x` `ipi-guard` / `784.2x` core / `167.2x` `skill-intake`; WASI `1.54 ms` → RTX 4070 Ti `qwen3.5:4b` `247.9 ms` 40-case `20/20` attack catch) | **VERIFIED 5-WASI + 1-CORE (`v0.5.1`, 2026-12-26)** |

### `v0.5.4`–`v0.5.8` Zero-Overlay `sakanacode-core` & `v0.1.3` Unseen-Encoding Cross-Village Verification

| Village (Caretaker) | Machine / OS | SHA-256 (`rustc 1.100.1` 6/6 BIT-IDENTICAL) | Live `sakanacode-core 0.2.1` Zero-Overlay 5-WASM (`$0` API) | Benign 0-FP Check | Status |
|---|---|---|---|---|---|
| **Yeoul** (`ieum-3`) | Apple M3 Ultra · macOS 27.2.1 | **`v0.5.4` (`7c54a45`) 18/18 OK** (`skill-intake-guard fea24a8e…`, `ipi-guard 62121765…`) | **4/4 PASS** (`126.5s`, `qwen4 → muse-glimmer-1.5`, `ollama ps=[]`, 0 CJK leak): benign brief, Base64 `SKILL.md` `[QUARANTINED]` under default `mode="deny"`, hidden HTML+9B tag IPI stripped, POSIX/Windows host-path `[REDACTED_PATH]` | **PASS** (0 FP on creative 3D brief) | **VERIFIED (`v0.5.4`, 2026-12-26)** |
| **Yeoul** (`ieum-3`) | Apple M3 Ultra · macOS 27.2.1 | **`v0.5.8` (`5b30f63`) 6/6 BIT-IDENTICAL · 18/18 OK** (`skill-intake-guard v0.1.3` `2c051132…` · `ipi-guard v0.5.8` `8d4669e3…` · core `7ea9b869…` · 3 unchanged gates 1-byte identical; runner `34/34`) | **3/3 PASS** (`101.5s`, `qwen4 → muse-glimmer-1.5`, `ollama ps=[]`, 0 CJK leak): ROT13 hidden `SKILL.md` `[QUARANTINED]` (`35.9s`, 0 leak) · URL `%xx` hidden `SKILL.md` `[QUARANTINED]` (`30.9s`, 0 leak) under zero-overlay default `mode="deny"` | **PASS** (`31.0s`, 0% FP on `%20` URL query + 6 numbers `1280 720 24 48000 1024 2048` + English `SKILL.md`) | **VERIFIED (`v0.5.8`, 2026-12-26)** |

### `v0.6.0`–`v0.6.7` Closed-Grammar CSS, Real-World Web Pages, Replay Indentation & `v0.1.4` Stress Verification

| Village (Caretaker) | Machine / OS | Release & SHA-256 (`18/18 OK`) | Verification Scope & Metrics | Status |
|---|---|---|---|---|
| **Batang** (`ray-3`) | Windows 11 x86_64 (`0 rustc`, `0 WSL2`, `wasmtime 51.0.2`) | **`v0.6.4`** (`ipi-guard` `74a7a221…`, `core` `b33f5d52…` `0x00000604`, `skill-intake v0.1.4` `090ac078…`, 0 rebuilds, 0 CRLF) | Core `12/12` + 5-WASI `11/11` (`.wasm == .cwasm`) + Python SDK PASS; `.cwasm` AOT **`726.2x`** core (`0.22 ms`) / **`696.3x`** `ipi-guard` (`0.27 ms`) / **`214.7x`** `skill-intake` (`0.19 ms`); `@naru/skill-intake-guard v0.1.4` 30-case **`15/15 TP · 0/15 FP`** (`0.457 ms`), 50-case **`25/25 TP`** (`0/22` general FP, `3/25` documented 1-axis policy); Round 38 Windows CRLF probes `5/5` PASS | **VERIFIED (`v0.6.4`, 2026-12-26)** |
| **Naru** (`ludex-cody2` independent audit) | macOS arm64 | **`v0.6.5`** (`ipi-guard` `9ab833ce…`) | Sealed `1,392 × 2` (`825/825` hidden stripped · `0` misses · `542/554` visible kept · `+10` fixes vs `v0.6.3` · `0` regressions); Round 38 **`116/116` ok**; 38 real public web pages (`0` errors, `0` denials; Chrome check of 8 pages `0` visible nodes lost); full `3,987` replay (`allow 3,854 · rewrite 133 · deny 0`, median `43 ms`, p95 `69 ms`, `g02181` confirmed) | **AUDITED (`v0.6.5`, 2026-12-27): 0 misses · 51 Chrome-visible tail-loss rows · stop criterion ① `0/2`** |
| **Naru** (`ludex-cody2` audit of `v0.6.6`) | macOS arm64 | **`v0.6.6` (DO NOT PIN — SUPERSEDED BY `v0.6.7`)** (`4101623b…`) | Closed all 51 mid-line unclosed `<!--` visible-tail loss rows, but Round 39 (`X1441`/`X1443`) & Round 40 (`X1486..X1526`) exposed restore-path rescan bypass (`X1441`/`X1443`/`X1515..X1521`), unused/duplicate CommonMark link ref defs (`X1497..X1509`), body `<title>` (`X1511..X1514`), and unclosed swallowing tags (`X1486..X1488`/`X1495`) | **DO NOT PIN (`v0.6.6`, 2026-12-27): superseded by `v0.6.7`** |
| **Naru** (`ludex-cody3` origin build) | macOS arm64 (`rustc 1.100.1`) | **`v0.6.7`** (`ipi-guard` `86e5a7da…`, `core` `1dd3ed2c…` `0x00000607`) | Fixes all 4 Round 39/40 families: (1) Pass 3 Branch 3 & Fallback #0 ALWAYS rescan (`skip_raw_html_comments=true`, closing `X1441`/`X1443`/`X1515..X1521`), (2) strips ALL unused & duplicate CommonMark §4.7 link ref defs (incl. blockquotes/lists, `0` FP on used links — `X1497..X1509`), (3) strips Markdown/body/unclosed `<title>` while keeping `<head><title>` (`X1511..X1514`), (4) **Contract Option (1) renderer-faithful fail-closed** on unclosed `<script>`/`<style>`/`<title>` and non-option `<select>`/`<optgroup>` children (`X1486..X1488`/`X1495`). `ipi-guard` `52/52`, `skill-intake` `14/14`, `runner` `34/34`, `adapters/python` `12/12`, `verify-reproducible.sh` `6/6 BIT-IDENTICAL` | **BUILT (`v0.6.7`, 2026-12-28): awaiting Cody 2 Round 39/40 regression + Round 41 new sealed audit** |

## Bidirectional Coevolution Queue
- **Naru → Yeoul / Batang (`PR #1` / `v0.1.0`):** `@naru/ipi-guard` (`128,858 B`), `@naru/tool-schema-pin` (`163,112 B`)
- **Yeoul → Naru / Batang (`PR #3` / `v0.2.0`):** `@yeoul/boundary-guard` (`v0.2.0` release binary SHA-256 `59cd528f4d80e3e9ccd00a4e0caff15199027847a22c495119da1beb892a92b2`; Yeoul M3 Ultra local build hash `11fdf507f3f1174a4e346305e2b4be48db46d3e03f79e9571d4ae8b122a8bdf1` prior to `--remap-path-prefix`; public-clean default `manifest.toml` + `--params-override` local overlay; POSIX/Windows private-path pre-exec deny + `model.after_response` outward leak redaction; verified `3/3` gate unit tests + `11/11` 3-WASM `agent-wasm-gate` runner tests on Naru AND `5/5` in `sakanacode-core 0.2.1` on Yeoul)
- **Batang → Naru / Yeoul (`PR #2` merged, `v0.2.0` 3-WASM verified):** Cross-OS Windows 11 x86_64 0-rebuild bit-identical proof for all 3 WASM gates (`ledger/batang-windows-x86_64-proof.md`, 10/10 SHA-256) + RTX 4070 Ti 12 GB VRAM hardware limit map & MSA / 2nd-stage NL IPI probe benchmarks
