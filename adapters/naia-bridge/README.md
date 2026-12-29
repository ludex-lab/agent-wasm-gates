# `@ludex/agent-wasm-gates-naia-bridge`

Zero-dependency Node.js (`>= 20`) ESM + TypeScript middleware wrapper connecting `agent-wasm-gates` to **NAIA** (`naia-bridge`, `naia-mcp`, `naia-adk`, `naia-agent`).

## Quick Usage

```ts
import { createNaiaWasmGate } from "./adapters/naia-bridge/naia-wasm-gate.mjs";

const gate = await createNaiaWasmGate({
  repoRoot: "/path/to/agent-wasm-gates",
  cacheDir: "/tmp/naia-wasm-cache", // precompiles + pins readonly .cwasm AOT cache
});

// 1. External web / doc / app tool results (naia-bridge / naia-agent)
const safeTool = await gate.sanitizeExternalToolOutput("web_fetch", rawHtml, { url });

// 2. Workspace / third-party SKILL.md ingestion (naia-adk / adk-skill-loader.ts)
gate.checkSkillMarkdownSync("skills/example/SKILL.md", skillMarkdown);

// 3. Pre-execution tool call boundary guard (naia-bridge / naia-mcp)
const pre = await gate.guardToolCall("read_file", { path: requestedPath });
if (pre.denied) throw new Error(pre.reason ?? "blocked");

// 4. Outbound memory_save / naia-app:response privacy & hygiene guard
const safeReply = await gate.sanitizeOutboundResponse(candidateReply);
```

## Run E2E Tests

```bash
node --test adapters/naia-bridge/naia-wasm-gate.test.mjs
```

See [docs/integrations/naia.md](../../docs/integrations/naia.md) for the full NAIA architecture mapping and Tauri/Rust `naru_ipi_guard_core.wasm` embedding option.
