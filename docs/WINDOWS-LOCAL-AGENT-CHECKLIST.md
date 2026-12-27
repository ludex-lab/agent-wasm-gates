# Windows 11 x86_64 & 12 GB VRAM Local Agent Operations Checklist

Practical cross-OS compatibility and local-GPU hygiene checklist distilled from Batang's Windows 11 x86_64 + RTX 4070 Ti (12 GB VRAM) verification of **`agent-wasm-gates` (`v0.1.0` → `v0.6.5`)** and local SLM evaluation workflows (`API $0`).

---

## 1. Line Endings, Encoding & Path Hygiene

| Pitfall | Symptom on Windows | Required Safeguard |
|---|---|---|
| **Git `core.autocrlf=true`** | Checked-out fixtures and `.sh` scripts gain `\r\n`, causing SHA-256 mismatches against `SHA256SUMS.txt` and subtle parser diffs. | Enforce `* text=auto eol=lf` in `.gitattributes` from the first commit; verify zero `\r\n` bytes in tracked text/fixture files via `scripts/audit-public-release.sh`. |
| **PowerShell 5.1 `Set-Content -Encoding UTF8` BOM** | Windows PowerShell 5.1 prepends a 3-byte UTF-8 BOM (`U+FEFF`) to files; naive invisible-Unicode strippers can trigger false positives on benign files. | Use `@naru/ipi-guard` `>= v0.2.1` (preserves optional leading UTF-8 BOM with `0` FP) or write UTF-8 without BOM from Python (`encoding="utf-8"`) / `.NET [System.IO.File]::WriteAllText`. |
| **Windows `file:///` URI prefix leaks** | `file:///C:/Users/demo/...` differs from POSIX `/Users/demo/...` and can leave path stubs after partial redaction. | Use `@yeoul/boundary-guard` `>= v0.2.1` (covers `file:///C:/Users/` prefixes cleanly) and avoid personal host paths in fixtures/ledgers (use generic `C:\Users\demo`). |
| **Windows 260-char `MAX_PATH` on `__pycache__`** | Deep experiment directory names + long script names cause `py_compile` / `.pyc` creation failures (`FileNotFoundError`). | Keep module paths concise and run Python harnesses with `-B` (`PYTHONDONTWRITEBYTECODE=1`) when iterating in isolated directories. |

---

## 2. WASI `.wasm` & `.cwasm` AOT Performance on Windows

- **Zero-Rebuild Cross-OS Parity:** All `agent-wasm-gates` WASI Preview 2 `.wasm` components compiled on macOS arm64 execute bit-identically on Windows 11 x86_64 (`wasmtime` CLI or Python `wasmtime`) with **0 Rust rebuilds** and **18/18 `SHA256SUMS.txt` parity** (see `ledger/batang-windows-x86_64-proof.md`).
- **Python Process Startup Floor (`~166 ms`):** Even when in-process `.cwasm` AOT cuts WASM module loading by **`325x–882x`** (`~81 ms → 0.25 ms`), spawning `python.exe` + `import wasmtime` imposes a **`~166 ms` wall-clock floor** per hook invocation on Windows.
  - **Action:** For latency-sensitive IDE/CLI `PreToolUse` / `PostToolUse` hooks on Windows, use the **native Rust `agent-wasm-gate` binary** with `--precompile` and `--cache-readonly --cwasm-sha256` (TOCTOU-pinned per-host AOT cache).
- **Patch-Version `.cwasm` Fail-Closed Isolation:** `.cwasm` precompiled binaries are strictly tied to `(wasm_sha256, runner_version, wasmtime_version, os, arch)` and fail-closed across even minor `wasmtime` patch bumps (`4/4` rejected on mismatch). Never share `.cwasm` caches across hosts or `wasmtime` upgrades; always pin `--cwasm-sha256` and keep the verified `.wasm` as fallback.

---

## 3. RTX 4070 Ti (12 GB VRAM) Local GPU & Ollama Coexistence

| Concern | Observed Windows Behavior | Operational Rule |
|---|---|---|
| **PyTorch CUDA vs Ollama VRAM contention** | Running PyTorch CUDA (`FP16`/`INT8`/`NF4`) while Ollama holds a `4B–8B` GGUF model resident in VRAM triggers Windows WDDM spillover or CUDA OOM. | **Never run PyTorch CUDA and Ollama concurrently on 12 GB VRAM.** Always unload Ollama (`POST /api/generate` with `keep_alive: 0`) and confirm `ollama ps` is empty before loading PyTorch CUDA, and call `gc.collect()` + `torch.cuda.empty_cache()` before returning to Ollama. |
| **Dual-SLM sequential verification (`4B + 7.8B`)** | Loading `qwen3.5:4b` and `exaone3.5:7.8b` simultaneously exceeds 12 GB VRAM with KV caches. | Execute models **sequentially** (run all cases for Model A → unload `keep_alive: 0` → run Model B), keeping each model 100% GPU-resident with fast throughput. |
| **`triton` unavailable on native Windows + `bnb4` dtype mismatch** | `bitsandbytes` 4-bit (`NF4`) logs a benign `triton not found` FLOP-counter warning; mixing FP16 layers into `bnb4` can raise `Float vs Half` errors if `dtype` is omitted. | Pass `dtype=torch.float16` explicitly alongside `BitsAndBytesConfig(bnb_4bit_compute_dtype=torch.float16)` and `attn_implementation="eager"`. |
| **Transient Ollama `HTTP 500` on long runs** | Occasional runner reload errors can abort multi-hundred-call local benchmarks mid-way. | Wrap loopback Ollama `POST /api/chat` clients with a small bounded retry (`3` retries with `3s/6s/9s` backoff on `HTTP >= 500`), while preserving fail-closed `HUMAN_REVIEW_PENDING` routing in production guards (`adapters/python/two_stage_intake.py`). |
| **Cross-OS Ollama KV cache hygiene (`.pending-*.kv`)** | macOS (`~/Library/Caches/ollama/kv-v1/`) can accumulate orphaned `.pending-*.kv` files under repeated `keep_alive: 0` unloads (observed `842` files / `72.5 GB` on Apple M3 Ultra); Windows 11 (`ollama 0.40.25`) showed **`0` orphaned `.pending-*.kv` files**. | Document OS-specific cleanup: macOS hosts should sweep `.pending-*.kv` only when `ollama ps` is empty; Windows hosts should still check `%LOCALAPPDATA%\Ollama` / cache dirs periodically after major Ollama upgrades. |
