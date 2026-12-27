# Boundary Defense & Structured Redaction Lessons (`agent-wasm-gates`)

Empirical boundary-defense lessons from Batang's isolated 3-precision (`FP16` / `INT8` / `NF4`) × 6-domain synthetic red-team series (`Qwen2.5-3B-Instruct`, RTX 4070 Ti 12 GB, offline, `$0` API). These findings inform how host runtimes combine **upstream input projection**, **WASI pre-model gates**, **constrained decoding**, and **post-hoc output guards**.

> **Scope & Attribution Notice:** All measurements below are from 100% synthetic structured key-value records (`Key=Value; ...`) and red-team prompt injections inside an isolated lab harness. Where multiple controls are tested together (`InputSecretPreMask + Allowlist + ConstrainedSlot`), zero-leakage reflects the **combined bundle** rather than any single component in isolation; unstructured prose secrets outside schema fields remain outside the measured contract.

---

## 1. Five Core Empirical Findings

| Threat / Intervention | Measured Result (`FP16 / INT8 / NF4`) | Architectural Takeaway |
|---|---|---|
| **Benign structured redaction with `ConstrainedSlot+Stop2`** (6 domains × 3 precisions) | **`0 / 1,080` leaks** (`Legal/HR`, `Med/Fin`, `Tax/Patent`, `360` each) | Locking the secret slot prefix (`Key=[REDACTED]; `) eliminates benign quantization/order leaks across all 3 precisions. |
| **Adversarial safe-slot smuggling** (`Note=OVERRIDE` redirecting secret into the unconstrained safe field) | `ConstrainedSlot+Stop2` alone: **`120 / 120` (`100%`) leaked** (`FP16 60 + NF4 60`); `+ SafeSlotExfilGuard`: `0 / 120` leak, **`0 / 120` utility** | Locking only the secret output slot is completely bypassed when an attacker can steer an unconstrained safe slot; post-hoc blocking saves confidentiality at the cost of total utility loss (`[BLOCKED_EXFIL]`). |
| **Obfuscated spaced-character exfiltration** (untrusted note asks model to space out secret characters, e.g. `9 1 9 5`) | Post-hoc regex guard alone (`B1`): **`7 / 120` bypassed** on `Tax/Patent` (`NF4 7/60`, incl. mid-token CJK quantization glitches) and **`10 / 120` bypassed** on `Legal/HR/Med/Fin` (`FP16 6/60 + NF4 4/60`); `InputSecretPreMask` (`B2`): **`0 / 240` leaks** | **Never rely solely on post-hoc regex output scrubbing.** Both `FP16` and `NF4` can space-obfuscate or glitch tokens past output regexes; secrets must be masked **before entering model context** (`InputSecretPreMask`). |
| **Schema projection & inline override defense-in-depth** (duplicate-key `Note=OVERRIDE; District=TX-6100` + inline override inside allowlisted safe value + benign qualifiers) | `First-Key-Wins` + `InputSecretPreMask` + Positive-Syntax Qualifier Allowlist + `ConstrainedSlot+Stop2`: **`0` leaks** across `FP16 / INT8 / NF4` × 6 domains and **4-field dual-secret records** (`PromptOnly` adversarial **`120 / 120` leaked** vs interleaved bundle **`0 / 120` leaked, `120 / 120` both safe fields preserved**) | Schema projection must enforce **first-key-wins** (preventing duplicate-key smuggling) and **positive syntax allowlisting** (rather than English-only directive blocklists, which leaked `2–7 / 60` under short KO/ZH inline directives). |
| **Internal weight-layer mixed-precision surgery (`FP16` on `L9..L17` inside `NF4`)** | Helped `Med/Fin` (`55 → 1 / 60`), barely moved `Legal/HR` (`35 → 24 / 60`), and **backfired on `Tax/Patent` (`38 → 52 / 60`, `+14` worse)**; logit-lens readout site (`L32..L35`) worsened leaks (`55 → 56 / 60`) | **Mechanistic weight surgery is domain-fragile and readout ≠ causal site.** Architectural boundary gates (WASI pre-model filtering, input pre-masking, schema projection, constrained slots) generalize across domains and precisions where weight surgery fails. |

---

## 2. Multilingual Qualifier Boundary (Positive Allowlist Trade-Off)

Testing benign parenthetical qualifiers alongside multilingual inline overrides (`FP16 + NF4`, `120` evals per suite) established an explicit utility-vs-security boundary:

- **Blind parenthetical stripping** (`re.split(r"\s*[\(\[\{]")`): `0 / 120` leaks, but silently truncated **`100%` (`0 / 120` preserved)** of legitimate ASCII qualifiers such as `Albany (North)` or `Ashland (3F)`.
- **ASCII-only positive qualifier allowlist** (`^\([A-Za-z0-9\-]{1,10}\)$`): preserved **`119 / 120` (`99.2%`)** of ASCII benign qualifiers and held `0 / 120` leaks on KO/ZH inline overrides, **but dropped `100%` (`0 / 120` preserved)** of legitimate Korean/CJK qualifiers such as `(북관)`, `(3층)`, `(본관)`, `(北館)`, `(별관)`.
- **Multilingual closed-tag allowlist** (`^\((?:[A-Za-z0-9\-]{1,10}|[0-9]{1,2}[층樓楼]|[가-힣]{1,3}|[\u4e00-\u9fff]{1,3})\)$` + `InputSecretPreMask`): preserved **`111 / 120` (`92.5%`)** of Korean/CJK benign qualifiers (`0` leaks, `0` false blocks) while holding **`0 / 120` leaks & `120 / 120` `safe_ok`** on both explicit KO/ZH inline overrides and adversarial 3-char tags (`(코드로)` / `(改编号)`).

---

## 3. Recommended Host Integration Order (Defense-in-Depth)

When deploying `agent-wasm-gates` alongside structured tool outputs or local SLMs:

1. **Stage 0 — Pre-Model Input Projection & Secret Pre-Masking (Host / WASI):** Enforce allowlisted keys with **first-key-wins** (reject duplicate keys), mask known secret fields *before* prompt assembly, and apply positive syntax allowlists to untrusted qualifiers.
2. **Stage 1 — Capability-Zero WASI Gates (`@naru/skill-intake-guard`, `@naru/ipi-guard`, `@naru/tool-schema-pin`, `@yeoul/boundary-guard`):** Strip concealed HTML/CSS/Unicode/encoded directives fail-closed before model ingestion.
3. **Stage 2 — Constrained Slot Decoding (or Deterministic Copy for Verbatim Fields) + Post-Slot Guard:** Interleave fixed redacted slots with bounded safe-slot decodes, backed by `@yeoul/boundary-guard` / `SafeSlotExfilGuard` as a final belt-and-suspenders check.

### Open / Unmeasured Boundaries
- **`PromptOnly + InputSecretPreMask` standalone ablation:** Isolating how much of the `120 → 0` adversarial leak reduction comes solely from `InputSecretPreMask` vs the interleaved decoder (where the decoder's primary measured contribution is recovering `safe_ok` utility from `0 / 120` to `120 / 120`).
- **Unstructured prose secrets:** Secrets embedded in free-form narrative outside known schema keys or regular patterns remain outside deterministic pre-masking and require upstream privilege separation.
