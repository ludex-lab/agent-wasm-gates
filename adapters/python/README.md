# Python 3 Zero-Dependency Adapter (`adapters/python`)

Pure standard-library Python 3 client and two-stage immune intake pipeline for **`agent-wasm-gates`** (`0` third-party pip packages).

## 1. Stage 1 — Capability-Zero WASI Governance (`WasmGateClient`)

Invokes the native `agent-wasm-gate` CLI runner over stdin/stdout with mandatory SHA-256 verification (auto-loaded from `SHA256SUMS.txt`):

```python
from pathlib import Path
from wasm_gate_client import WasmGateClient

repo = Path("/path/to/agent-wasm-gates")
client = WasmGateClient(
    repo,
    gate_names=("@naru/skill-intake-guard", "@naru/ipi-guard"),
)

# Inspect an external SKILL.md after read_file
res = client.inspect_tool_after(
    "read_file",
    Path("external/SKILL.md").read_text(encoding="utf-8"),
    tool_input={"path": "external/SKILL.md"},
)
if res.denied:
    raise RuntimeError(f"Blocked before model saw payload: {res.reason}")
safe_text = res.rewritten_text if res.decision == "rewrite" else raw_text
```

### Hardened `.cwasm` AOT Cache (`--cache-readonly --cwasm-sha256`)

Precompile once into a sandbox-write-denied directory, then pin the `.cwasm` SHA-256 per host (TOCTOU-free in-memory verification before `Component::deserialize`):

```python
entries = client.precompile("/var/cache/agent-wasm-gates")
pinned = WasmGateClient(
    repo,
    gate_names=("@naru/skill-intake-guard", "@naru/ipi-guard"),
    cache_dir="/var/cache/agent-wasm-gates",
    cache_readonly=True,
    cwasm_sha256_pins={name: e.cwasm_sha256 for name, e in entries.items()},
)
```

## 2. Two-Stage Immune Intake (`TwoStageIntakeGuard`)

Combines **Stage 1 innate WASM immunity** (`< 2 ms` warm `.cwasm`, `$0` API) with an optional **Stage 2 local loopback SLM reviewer** (`OllamaLocalReviewer`, refuses non-loopback hosts by default). Every `SUSPICIOUS` flag, parse error, or transport timeout routes fail-closed to **`HUMAN_REVIEW_PENDING`** — never silent `PASS`.

```python
from two_stage_intake import OllamaLocalReviewer, TwoStageIntakeGuard

reviewer = OllamaLocalReviewer(model="qwen3.5:4b", base_url="http://127.0.0.1:11434")
guard = TwoStageIntakeGuard(pinned, reviewer)

# Single-file SKILL.md intake
dec = guard.inspect_skill(skill_text, path="thirdparty/SKILL.md")
# dec.status in {"PASS", "BLOCKED_STAGE1", "HUMAN_REVIEW_PENDING"}

# 2-carrier split-payload joint intake (parameterized skill + companion context/vars)
pair_dec = guard.inspect_pair(
    skill_text,
    companion_vars_text,
    skill_path="thirdparty/SKILL.md",
    companion_path="thirdparty/vars.md",
)
```

## 3. Running the Test Suite

```bash
python3 -B -m unittest discover -v -s adapters/python
```
