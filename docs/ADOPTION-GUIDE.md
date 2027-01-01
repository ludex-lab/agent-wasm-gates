# Adoption Guide: Use `agent-wasm-gates` Your Way

`agent-wasm-gates` is intentionally **modular, host-agnostic, and zero-lock-in** (Apache-2.0). You do not need to adopt our framework, runtime, or all five gates—pick the exact gate(s) and integration surface that match your agent stack.

---

## 1. Pick Only the Gate(s) You Need

Every gate is an independent, capability-zero `.wasm` binary (no network, no filesystem, no environment variables) pinned in [SHA256SUMS.txt](../SHA256SUMS.txt):

| If your risk is… | Pick this gate | Hook point | Typical use |
|---|---|---|---|
| **Hidden text / CSS / Shadow DOM prompt injection** in fetched web pages, HTML emails, docs, or MCP tool results | `@naru/ipi-guard` (`wasm32-wasip2`) or `naru_ipi_guard_core.wasm` (`imports=0`) | `tool.after_execute` | Web fetchers, RAG crawlers, browser/MCP agents |
| **Obfuscated malicious `SKILL.md` / plugin docs** (Base64, Hex, ROT13, URL `%xx`, ASCII decimal, secrecy+action directives) | `@naru/skill-intake-guard` | `tool.after_execute` or CI | Skill/plugin marketplaces, workspace skill loaders |
| **Tool schema rug-pull / argument widening** mid-session on third-party MCP tools | `@naru/tool-schema-pin` | `model.before_call`, `tool.before_execute` | Multi-MCP hosts, third-party tool registries |
| **Private local path reads or host-path / identity leaks** in tool args or outbound replies | `@yeoul/boundary-guard` | `tool.before_execute`, `model.after_response` | Local coding agents, desktop assistants |
| **Empty responses, leaked control/reasoning tokens** (`<|eot_id|>`), or corrupted outbound text | `@yeoul/output-hygiene-guard` | `model.after_response` | Automated bots, public-facing agent replies |

You can run a **single gate** (`--gate @naru/ipi-guard=...`) or chain **any subset** in priority order (`300 → 275 → 250 → 225 → 200`).

---

## 2. Six Drop-In Integration Patterns

### Pattern A: CLI Coding Agent Hooks (Claude Code / Codex CLI)
Zero SDK code required—wire `agent-wasm-gate` directly into your hook configuration:
- **Claude Code:** Copy [adapters/claude-code/settings.snippet.json](../adapters/claude-code/settings.snippet.json) into `.claude/settings.json` and point it at [adapters/claude-code/hook.sh](../adapters/claude-code/hook.sh).
- **Codex CLI / Shell wrappers:** Call [adapters/codex-cli/hook.sh](../adapters/codex-cli/hook.sh) around `tool.before_execute`, `tool.after_execute`, or `model.after_response`.

### Pattern B: Python 3 Agents & RAG Pipelines (stdlib-only)
Use [adapters/python/wasm_gate_client.py](../adapters/python/wasm_gate_client.py) (zero third-party Python dependencies):
```python
from adapters.python.wasm_gate_client import WasmGateClient

client = WasmGateClient(repo_root="/path/to/agent-wasm-gates")
client.precompile_cache("/tmp/wasm-gate-cache")  # read-only pinned .cwasm AOT

res = client.inspect_tool_after(
    tool_name="web_fetch",
    text=raw_html,
    gate_names=["@naru/ipi-guard"],
)
safe_text = res.rewritten_text if res.rewritten_text is not None else raw_html
```
For high-risk skill/document intake, optionally add Stage 2 local-SLM escalation via [adapters/python/two_stage_intake.py](../adapters/python/two_stage_intake.py) (Stage 1 deterministic WASM → Stage 2 loopback SLM → fail-closed `HUMAN_REVIEW_PENDING`).

### Pattern C: Node.js / TypeScript & MCP Servers (zero-dep ESM + `.d.ts`)
Use [adapters/node/wasm-gate-client.mjs](../adapters/node/wasm-gate-client.mjs) (Node `>= 20`, zero npm dependencies):
```ts
import { WasmGateClient } from "./adapters/node/wasm-gate-client.mjs";

const client = new WasmGateClient({
  repoRoot: "/path/to/agent-wasm-gates",
  gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
});
const pins = await client.precompile("/tmp/wasm-gate-cache");

const guarded = new WasmGateClient({
  repoRoot: "/path/to/agent-wasm-gates",
  gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
  cacheDir: "/tmp/wasm-gate-cache",
  cacheReadonly: true,
  cwasmSha256Pins: Object.fromEntries(
    Object.entries(pins).map(([k, v]) => [k, v.cwasmSha256]),
  ),
});

const out = await guarded.inspectToolAfter("mcp_fetch", rawToolOutput);
if (out.denied) {
  // Quarantine text never echoes decoded attack payloads
  return out.rewrittenText ?? "[QUARANTINED]";
}
return out.rewrittenText ?? rawToolOutput;
```

### Pattern D: CI / Pre-Install `SKILL.md` Scanner
Run `@naru/skill-intake-guard` + `@naru/ipi-guard` in CI or before loading any third-party skill directory:
```bash
bash adapters/naia-bridge/validate-skill-body-wasm.sh /path/to/your/skills-dir
```
- Exits `0` when all `SKILL.md` bodies are clean.
- Exits `2` (fail-closed) if any file contains hidden IPI or obfuscated covert directives.

### Pattern E: Third-Party NAIA Middleware (`adapters/naia-bridge`)
For teams running **NAIA** (`naia-agent`, `naia-adk`, `naia-bridge`, `naia-mcp`, `naia-shell`), see the independent third-party adapter in [adapters/naia-bridge/README.md](../adapters/naia-bridge/README.md) and [docs/integrations/naia.md](integrations/naia.md), including the 1-line `makeWasmGuardedToolExecutor` decorator.

### Pattern F: Direct In-Process Rust / Tauri / Embedded (`imports=0`)
For `< 0.3 ms` in-process latency with zero subprocess spawning, load `gates/ipi-guard-core/naru_ipi_guard_core.wasm` (`wasm32-unknown-unknown`, **0 imports**) directly in `wasmi` or `wasmtime` using the 32-byte linear-memory ABI documented in [README.md](../README.md#import-0-core-wasm-calling-convention-naru_ipi_guard_corewasm-abi-v1) and verify against `fixtures/core-vectors.tsv`.

---

## 3. Customizing Safely Without Forking

1. **Tool scoping (`skip_tools`):** By default, `@naru/ipi-guard` inspects **all** tools fail-closed so newly added tools can never silently bypass sanitization. To skip trusted internal tools, pass a local JSON file via `--params-override`:
   ```json
   {
     "skip_tools": ["local_git_status", "unit_test_runner"]
   }
   ```
2. **Private path / identifier redaction:** Never commit your org's private paths or internal identifiers into a fork. Inject them at runtime via `--params-override "@yeoul/boundary-guard=/path/to/local-boundary.json"`.
3. **Production `.cwasm` hardening:** Precompile once during deployment (`--precompile`), make the cache directory read-only, and always run with `--cache-readonly --cwasm-sha256 <gate>=<hex>` so tampered cache files fail closed to verified `.wasm` JIT.

---

## 4. What These Gates Do—and Do Not—Claim

- **They DO provide:** Fast, deterministic, zero-API-cost, capability-zero structural defense against hidden HTML/CSS/Shadow DOM/Unicode IPI, encoded `SKILL.md` supply-chain payloads, tool-schema widening, private-path access, and outbound hygiene leaks.
- **They DO NOT replace:** OS/container sandboxing for executed code, least-privilege API credentials, or human/Stage-2 review for pure natural-language social engineering that uses no structural concealment.
