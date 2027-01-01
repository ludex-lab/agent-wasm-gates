# Third-Party NAIA Integration: `agent-wasm-gates` (`v0.7.1`)

`agent-wasm-gates` is an **independent third-party**, host-agnostic, capability-zero (`imports=0` / WASI Preview 2) deterministic security boundary licensed under Apache-2.0. Because NAIA separates **Brain (`naia-agent`) · Body (`naia-shell`) · Environment (`naia-bridge`, `naia-mcp`, sidecars) · Workspace (`naia-adk`)** over TypeScript/Node 22 and Tauri Rust, `agent-wasm-gates` drops in cleanly as an optional third-party middleware layer **without modifying NAIA core, LLM prompts, or adding network calls**.

### Quickest Third-Party Entrypoints (`adapters/naia-bridge`)

1. **1-Line `naia-agent` `ToolExecutorPort` Decorator (`makeWasmGuardedToolExecutor`):**
   ```ts
   import { createNaiaWasmGate } from "./adapters/naia-bridge/naia-wasm-gate.mjs";
   import { makeWasmGuardedToolExecutor } from "./adapters/naia-bridge/naia-tool-executor-guard.mjs";

   const wasmGate = await createNaiaWasmGate({
     repoRoot: "/path/to/agent-wasm-gates",
     cacheDir: "/tmp/naia-wasm-cache",
   });
   const guardedTools = makeWasmGuardedToolExecutor(
     makeCompositeToolExecutor([builtinExec, adkSkillExec, mcpExec, appExec]),
     wasmGate,
   );
   ```
   Preserves `ToolExecutorPort`'s `no-throw` / `AbortSignal` contract while guarding pre-execution paths, `SKILL.md` covert payloads, and external tool HTML/CSS/Shadow DOM outputs (`7/7` E2E verified).
2. **Companion `naia-adk` `SKILL.md` Body Scanner (`validate-skill-body-wasm.sh`):**
   Pairs with `validate-skill-frontmatter.sh` to deterministically scan `skills/*/SKILL.md` bodies in CI or registration (`exit 2` fail-closed on hidden IPI or Base64/Hex/ROT13/URL/ASCII payloads):
   ```bash
   bash adapters/naia-bridge/validate-skill-body-wasm.sh /path/to/naia-adk/skills
   ```

---

## 1. Where Each Gate Fits in the NAIA Stack

| NAIA Surface | Concrete Touchpoint | Gate(s) | Threat Closed |
|---|---|---|---|
| **External web / doc / app tool output** | `naia-bridge/src/web-tools.ts`, `naia-agent/src/main/app/chat-turn-handler.ts`, `app-tool-executor.ts` | `@naru/ipi-guard` (`tool.after_execute`) | Concealed HTML/CSS, Shadow DOM, SVG/MathML, comment, and invisible Unicode IPI injected before LLM context assembly (beyond newline/control-char stripping in `sanitizeLabel`) |
| **Workspace & third-party `SKILL.md` loading** | `naia-adk` `skills/` catalog loader, `naia-agent/src/main/adapters/adk-skill-loader.ts` | `@naru/skill-intake-guard` (`tool.after_execute`) | Covert Base64, Hex, ROT13, single/double URL-`%xx`, ASCII decimal, and reversed instruction payloads hidden inside imported `SKILL.md` files (matches `naia-adk`'s fail-closed catalog policy) |
| **Memory recall / KB / outbound privacy boundary** | `naia-mcp/src/protocol.ts` (`memory_save`, `kb_search`, `kb_compile`), `naia-agent/src/main/adapters/memory-skill.ts` | `@yeoul/boundary-guard` + `@yeoul/output-hygiene-guard` (`tool.before_execute`, `model.after_response`) | Local POSIX/Windows host-path & identity leaks, malformed/control-token responses, and defense-in-depth on the app-prompt ↔ memory boundary noted in `naia-shell/docs/app-store-protocol.md` |
| **MCP / third-party app tool schemas** | `naia-mcp/src/protocol.ts`, `naia-bridge/src/server.ts`, `naia-agent/src/main/adapters/mcp-skills.ts` | `@naru/tool-schema-pin` (`model.before_call`, `tool.before_execute`) | Mid-session tool-schema widening or rug-pull mutation on third-party MCP/app tools |

---

## 2. Drop-In TypeScript Middleware (`adapters/naia-bridge`)

A ready-to-run, zero-dependency ESM + TypeScript adapter lives in [adapters/naia-bridge/naia-wasm-gate.mjs](../../adapters/naia-bridge/naia-wasm-gate.mjs) (tested end-to-end against pinned `.cwasm` AOT artifacts via `node --test adapters/naia-bridge/naia-wasm-gate.test.mjs`). It wraps [adapters/node/wasm-gate-client.mjs](../../adapters/node/wasm-gate-client.mjs) and enforces `--cache-readonly --cwasm-sha256` fail-closed verification automatically:

```ts
import { createNaiaWasmGate } from "./adapters/naia-bridge/naia-wasm-gate.mjs";

const gate = await createNaiaWasmGate({
  repoRoot: "/path/to/agent-wasm-gates",
  cacheDir: "/tmp/naia-wasm-cache",
});

// 1. External web / doc / app tool output (naia-bridge / naia-agent)
const safeTool = await gate.sanitizeExternalToolOutput("web_fetch", rawHtml, { url });

// 2. Fail-closed SKILL.md ingestion (naia-adk / adk-skill-loader.ts)
gate.checkSkillMarkdownSync("skills/third-party/SKILL.md", markdown);

// 3. Pre-execution tool call boundary guard (naia-bridge / naia-mcp)
const pre = await gate.guardToolCall("read_file", { path: requestedPath });
if (pre.denied) throw new Error(pre.reason ?? "blocked");

// 4. Outbound memory_save / naia-app:response privacy & hygiene guard
const safeOutbound = await gate.sanitizeOutboundResponse(candidateText);
```

### Lower-Level Pattern (Direct `adapters/node` Client)

Use the zero-dependency Node/TypeScript client ([adapters/node/wasm-gate-client.mjs](../../adapters/node/wasm-gate-client.mjs)) with a precompiled, read-only `.cwasm` AOT cache so every check stays deterministic and fails closed on hash mismatch:

```ts
import path from "node:path";
import { WasmGateClient } from "./adapters/node/wasm-gate-client.mjs";

export async function createNaiaWasmGate(
  gatesRepoRoot: string,
  cacheDir: string,
) {
  const gateNames = [
    "@naru/skill-intake-guard",
    "@yeoul/boundary-guard",
    "@yeoul/output-hygiene-guard",
    "@naru/ipi-guard",
  ] as const;

  const bootstrap = new WasmGateClient({
    repoRoot: gatesRepoRoot,
    gateNames,
  });
  const entries = await bootstrap.precompile(cacheDir);

  return new WasmGateClient({
    repoRoot: gatesRepoRoot,
    gateNames,
    cacheDir,
    cacheReadonly: true,
    cwasmSha256Pins: Object.fromEntries(
      Object.entries(entries).map(([name, info]) => [name, info.cwasmSha256]),
    ),
    // Optional: skip trusted internal-only tools while inspecting all external/unknown tools fail-closed
    paramsOverrides: {
      "@naru/ipi-guard": path.join(gatesRepoRoot, "local-ipi-params.json"),
    },
  });
}
```

### A. Guarding Untrusted Tool Results (`naia-bridge` / `naia-agent`)

```ts
export async function sanitizeExternalToolOutput(
  gate: WasmGateClient,
  toolName: string,
  rawOutput: string,
  toolInput?: Record<string, unknown>,
): Promise<{ blocked: boolean; text: string; reason: string | null }> {
  const res = await gate.inspectToolAfter(toolName, rawOutput, {
    toolInput,
    gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
  });

  if (res.denied) {
    // Dual-action fail-closed: quarantine text never echoes decoded attack payloads
    return {
      blocked: true,
      text: res.rewrittenText ?? "[QUARANTINED by agent-wasm-gates]",
      reason: res.reason,
    };
  }

  return {
    blocked: false,
    text: res.rewrittenText ?? rawOutput,
    reason: null,
  };
}
```

### B. Guarding `naia-adk` Fail-Closed Skill Catalog Ingestion

When `naia-adk` scans `skills/*/SKILL.md` (or when `naia-agent` loads a workspace skill via `adk-skill-loader.ts`), run `@naru/skill-intake-guard` before admitting the skill into the catalog:

```ts
export function checkSkillMarkdownSync(
  gate: WasmGateClient,
  skillPath: string,
  markdown: string,
): void {
  const res = gate.inspectToolAfterSync("read_file", markdown, {
    toolInput: { path: skillPath },
    gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
  });
  if (res.denied) {
    throw new Error(`Skill intake rejected (${skillPath}): ${res.reason ?? "blocked"}`);
  }
}
```

### C. Guarding Outbound App / MCP Responses (`@yeoul/boundary-guard` + `@yeoul/output-hygiene-guard`)

Before persisting into `naia-mcp`'s `memory_save` or returning a `naia-app:response` to a sandboxed third-party iframe app, run `inspectModelResponse`:

```ts
const outbound = await gate.inspectModelResponse(candidateText, {
  gateNames: ["@yeoul/boundary-guard", "@yeoul/output-hygiene-guard"],
});
if (outbound.denied) {
  throw new Error(`Outbound response blocked: ${outbound.reason ?? "policy violation"}`);
}
const safeOutbound = outbound.rewrittenText ?? candidateText;
```

---

## 3. Native Rust / Tauri Embedding Option (`packages/shell/src-tauri`)

For zero-subprocess overhead inside `naia-shell`'s Rust backend (Tauri) or a future browser WASM guest runtime (`Vivari`), you can embed `naru_ipi_guard_core.wasm` directly via `wasmi` or `wasmtime`:

- **0 imports (`wasm32-unknown-unknown`)**: No WASI host bindings, no filesystem, no sockets, no clock.
- **Sub-millisecond `.cwasm` AOT**: Verified at `0.17–0.30 ms` in-process across macOS arm64, Linux x86_64, and Windows 11 x86_64.
- **32-byte ABI v1**: See the `Import-0 Core WASM Calling Convention` section in [README.md](../../README.md) and the pinned shadow test vectors in `fixtures/core-vectors.tsv`.

---

## 4. Operational Guarantees Matching NAIA's Threat Model

1. **Zero network / zero secrets (`imports=0` / capability-zero WASI):** Gates cannot exfiltrate workspace files, ADK settings, or `key.age` contents even if fed adversarial inputs.
2. **Fail-closed on hash or runtime errors:** Any `--sha256` mismatch, runner error, or timeout throws `GateRunnerError` rather than silently passing untrusted content.
3. **Zero payload echo on quarantine:** Blocked `SKILL.md` payloads are replaced with `[QUARANTINED]` without echoing decoded malicious strings into logs or model context.
4. **Reproducible 3-OS supply chain:** Every release `.wasm` binary is bit-identical across Linux, macOS, and Windows and pinned in `SHA256SUMS.txt`.
