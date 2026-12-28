# Node.js / TypeScript Adapter (`adapters/node`)

Zero-dependency ESM + TypeScript (`.d.ts`) wrapper around the air-gapped `agent-wasm-gate` CLI runner (`Node >= 20`).

- **Mandatory SHA-256 pinning:** Automatically loads release hashes from `SHA256SUMS.txt` (or accepts explicit `sha256Pins`) and fails closed (`GateRunnerError`) on any mismatch.
- **Hardened `.cwasm` AOT cache:** Supports `precompile(cacheDir)` + `{ cacheDir, cacheReadonly: true, cwasmSha256Pins }` for TOCTOU-free, sub-millisecond in-runner execution (`cache_status: "hit_pinned"`).
- **Async & Sync APIs:** Non-blocking `Promise` methods for Fastify/Express/Next.js/MCP servers (`inspectToolBefore`, `inspectToolAfter`, `inspectModelResponse`) plus `*Sync` equivalents for lightweight CLI PreToolUse/PostToolUse hooks.
- **Zero shell invocation:** Spawns `agent-wasm-gate` directly with an explicit argv array (never `shell: true`).

## Quick Start

```ts
import { WasmGateClient } from "./adapters/node/wasm-gate-client.mjs";

const base = new WasmGateClient({
  repoRoot: "/path/to/agent-wasm-gates",
  gateNames: [
    "@naru/skill-intake-guard",
    "@yeoul/boundary-guard",
    "@yeoul/output-hygiene-guard",
    "@naru/ipi-guard",
  ],
});

// Precompile once at startup into a read-only cache directory
const entries = await base.precompile("/var/cache/agent-wasm-gates");
const gate = new WasmGateClient({
  repoRoot: "/path/to/agent-wasm-gates",
  gateNames: base.gateNames,
  cacheDir: "/var/cache/agent-wasm-gates",
  cacheReadonly: true,
  cwasmSha256Pins: Object.fromEntries(
    Object.entries(entries).map(([k, v]) => [k, v.cwasmSha256]),
  ),
});

// Sanitize untrusted web/file/app tool results before sending to the LLM
const res = await gate.inspectToolAfter("web_fetch", rawHtmlOrMarkdown);
if (res.denied) {
  throw new Error(`Blocked by WASM gate: ${res.reason}`);
}
const safeText = res.rewrittenText ?? rawHtmlOrMarkdown;
```

## Run Tests

```bash
node --test adapters/node/wasm-gate-client.test.mjs
```
