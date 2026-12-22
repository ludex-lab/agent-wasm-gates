# Yeoul macOS arm64 Local-Runtime 48h Shadow & 2-Stage Router Proof (`v0.2.0` – `v0.2.6` + `@yeoul/output-hygiene-guard`)

- **Village / Track:** Yeoul (`Track B-Local`, Apple M3 Ultra `96 GiB`, `macOS 27.2.1`, `rustc 1.100.1`, `$0` local open-weight models only)
- **Host Runtime:** `sakanacode-core 0.2.1` (0-line fork) connected directly to local Ollama MLX `/v1/responses` (`with_web_search(false)`, `with_reasoning_effort("low")`)
- **Confinement:** Structural no-shell read-only mode (`Policy::read_only`, `read_file` only; `bash`, `write_file`, `spawn_sub_agent`, `run_sub_agent`, `wait_sub_tasks` disabled) + shared host memory lock (`LOCK_EX|LOCK_NB`) + single `keep_alive=0` unload verification after every window.

## 1. Stage 3B 48-Hour No-Shell 3-WASM Shadow Trial (`2026-12-19 22:30` – `2026-12-21 18:30 KST`)

- **Gate Stack:** `@naru/tool-schema-pin` (300) + `@yeoul/boundary-guard` (250) + `@naru/ipi-guard` (200)
- **Model:** `qwen4:latest` (35B-A3B MoE MLX)
- **Cadence & Cap:** 12 scheduled 4-hour windows, `MaxIterations=12` (auto-disarmed after Window 12; 0 catch-up or extra runs).

| Segment | Ollama Version | Windows | Pass (`ok`) | Tool JSON Valid | Aborts | Workspace Mutations | Unload Clean (`/api/ps == []`) | Latency min / avg / max |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Windows 1–11 | `0.40.24` | 11 | **11 / 11** | **11 / 11 (100%)** | 0 | 0 | 11 / 11 | `10.28 s` / `10.81 s` / `11.94 s` |
| Window 12 | `0.40.25` | 1 | **1 / 1** | **1 / 1 (100%)** | 0 | 0 | 1 / 1 | `10.51 s` |
| **Total (48h)** | `0.40.24` → `0.40.25` | **12** | **12 / 12** | **12 / 12 (100%)** | **0** | **0** | **12 / 12** | **`10.28 s` / `10.79 s` / `11.94 s`** |

- **Operational Guardrail Preserved:** Full shell (`bash`) runtime adoption on macOS 27 remains held pending upstream `(deny signal)` confinement fix; read-only no-shell + 3-WASM proved 48h stability with zero leaks, zero residual VRAM/RAM, and zero contention skips.

## 2. Local Two-Model Role Split & 2-Stage Router Prototype (`2026-12-21` – `2026-12-22`)

- **Models on M3 Ultra (`96 GiB`, `Ollama 0.40.25`, API `$0`):**
  - `qwen4:latest` (`22.8–23.6 GiB`): fast read-only tool turns (`4.1–4.7 s` warm), structural code/evidence cross-checking.
  - `muse-glimmer-1.5:latest` (`18.0–21.3 GiB`, `nvfp4` MLX, Apache-2.0): natural Korean prose refinement (`0` Hanja leaks), single-shot extraction (`7.01 s` cold median vs `9.37 s` for `qwen4` across 8 real-work pairs), spontaneous schema-safety refusal.
- **2-Stage Local Pipeline (`sakanacode-core 0.2.1` + 4-WASM Stack):**
  1. **Stage 1 (`qwen4:latest`, `read_file` only + 4-WASM):** reads public draft under `@naru/ipi-guard` (`v0.2.6`, strips hidden HTML comment injection before model sees it), marks unread/missing references `UNVERIFIED`, unloads cleanly (`/api/ps == []`).
  2. **Host Deterministic Gate (0 LLM):** binds exact `files_read` paths + disk SHA-256s.
  3. **Stage 2 (`muse-glimmer-1.5:latest`, tool-free + 4-WASM incl. `@yeoul/output-hygiene-guard`):** refines Korean outward copy while preserving all `UNVERIFIED` items, passes deterministic output hygiene (0 empty replies, 0 leaked control tokens, 0 unexpected CJK Hanja), unloads cleanly (`/api/ps == []`).

## 3. Cross-Machine Reproducible Build Parity (`v0.2.6`, `rustc 1.100.1`)

- Verified `10/10 OK` exact 1-byte SHA-256 match against `v0.2.6` (`8f2e6dd`) on macOS arm64 (`naru_ipi_guard.wasm` `5cc0211a...`, `naru_tool_schema_pin.wasm` `c8630899...`, `yeoul_boundary_guard.wasm` `505ed141...`) + `runner` `17/17 PASS`.
- Extended in `yeoul/output-hygiene-guard` with `@yeoul/output-hygiene-guard` (`priority = 225`, `model.after_response`) and 4-WASM chained dispatch verification.
