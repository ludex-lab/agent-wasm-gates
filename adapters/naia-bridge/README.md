# `@ludex/agent-wasm-gates-naia-bridge` (Third-Party NAIA Security Middleware)

Independent **third-party**, zero-dependency Node.js (`>= 20`) ESM + TypeScript middleware package connecting `agent-wasm-gates` (`v0.7.1`, Apache-2.0) to **NAIA** (`naia-agent`, `naia-bridge`, `naia-mcp`, `naia-adk`, `naia-shell`).

- **Zero changes to NAIA core required** — wraps existing `ToolExecutorPort` (`makeCompositeToolExecutor`) or runs alongside `validate-skill-frontmatter.sh`.
- **Capability-zero WASM sandbox** — 0 network, 0 filesystem, 0 env vars, `$0` API cost, SHA-256 + read-only `.cwasm` AOT pinning.

## 1. 1-Line `naia-agent` `ToolExecutorPort` Decorator

Preserves `naia-agent`'s `ToolExecutorPort` contract (`no-throw`, rejects only on `AbortSignal`) while enforcing pre-execution private-path checks, `SKILL.md` covert-payload quarantine (0-byte decoded echo), and external HTML/CSS/Shadow DOM IPI stripping:

```ts
import { createNaiaWasmGate } from "./adapters/naia-bridge/naia-wasm-gate.mjs";
import { makeWasmGuardedToolExecutor } from "./adapters/naia-bridge/naia-tool-executor-guard.mjs";

const wasmGate = await createNaiaWasmGate({
  repoRoot: "/path/to/agent-wasm-gates",
  cacheDir: "/tmp/naia-wasm-cache", // precompiles + pins readonly .cwasm AOT cache
});

const guardedTools = makeWasmGuardedToolExecutor(
  makeCompositeToolExecutor([builtinExec, adkSkillExec, mcpExec, appExec]),
  wasmGate,
);
```

## 2. Companion `naia-adk` `SKILL.md` Body Scanner (CI / Registration)

Pairs directly with `validate-skill-frontmatter.sh` to scan `skills/*/SKILL.md` bodies deterministically (exits `2` fail-closed on hidden IPI or Base64/Hex/ROT13/URL/ASCII covert directives):

```bash
bash adapters/naia-bridge/validate-skill-body-wasm.sh /path/to/naia-adk/skills
```

## 3. Direct Boundary Helpers (`naia-bridge` / `naia-mcp`)

```ts
// External web / doc / app tool results
const safeTool = await wasmGate.sanitizeExternalToolOutput("web_fetch", rawHtml, { url });

// Synchronous SKILL.md ingestion check
wasmGate.checkSkillMarkdownSync("skills/example/SKILL.md", skillMarkdown);

// Pre-execution tool call boundary guard
const pre = await wasmGate.guardToolCall("read_file", { path: requestedPath });
if (pre.denied) throw new Error(pre.reason ?? "blocked");

// Outbound memory_save / naia-app:response privacy & hygiene guard
const safeReply = await wasmGate.sanitizeOutboundResponse(candidateReply);
```

## Run End-to-End Tests (`7/7` PASS)

```bash
node --test adapters/naia-bridge/naia-wasm-gate.test.mjs adapters/naia-bridge/wasm-guarded-tool-executor.test.mjs
```

See [docs/integrations/naia.md](../../docs/integrations/naia.md) for the full NAIA architecture mapping and the optional `naia-shell` Tauri/Rust `naru_ipi_guard_core.wasm` (`imports=0`) embedding path.
