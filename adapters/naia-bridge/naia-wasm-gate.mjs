/**
 * Zero-dependency NAIA (naia-bridge / naia-mcp / naia-adk / naia-agent)
 * middleware wrapper around `WasmGateClient`.
 *
 * Enforces deterministic, capability-zero WASI Preview 2 security gates across
 * four concrete NAIA trust boundaries:
 *   1. External tool / web / app outputs  (`@naru/skill-intake-guard`, `@naru/ipi-guard`)
 *   2. Workspace / third-party `SKILL.md` (`@naru/skill-intake-guard`, `@naru/ipi-guard`)
 *   3. Pre-execution tool calls           (`@yeoul/boundary-guard`, optional `@naru/tool-schema-pin`)
 *   4. Outbound memory / app responses    (`@yeoul/boundary-guard`, `@yeoul/output-hygiene-guard`)
 */

import { GateRunnerError, WasmGateClient } from "../node/wasm-gate-client.mjs";

export { GateRunnerError };

/** @type {readonly string[]} */
export const NAIA_DEFAULT_GATES = Object.freeze([
  "@naru/skill-intake-guard",
  "@yeoul/boundary-guard",
  "@yeoul/output-hygiene-guard",
  "@naru/ipi-guard",
]);

export class SkillIntakeDeniedError extends Error {
  /**
   * @param {string} skillPath
   * @param {string | null} reason
   * @param {string} quarantineText
   */
  constructor(skillPath, reason, quarantineText) {
    super(`Skill intake rejected (${skillPath}): ${reason ?? "blocked"}`);
    this.name = "SkillIntakeDeniedError";
    this.skillPath = skillPath;
    this.reason = reason;
    this.quarantineText = quarantineText;
  }
}

export class NaiaWasmGate {
  /**
   * @param {WasmGateClient} client
   * @param {{ precompiled?: Readonly<Record<string, import("../node/wasm-gate-client.mjs").PrecompileEntry>>; includeToolSchemaPin?: boolean }} [meta]
   */
  constructor(client, meta = {}) {
    this.client = client;
    this.precompiled = meta.precompiled ?? {};
    this.includeToolSchemaPin = Boolean(meta.includeToolSchemaPin);
  }

  /**
   * Guard untrusted tool results (`naia-bridge` web/file/app tools, `naia-agent`
   * `chat-turn-handler.ts` / `app-tool-executor.ts`) before model context assembly.
   *
   * @param {string} toolName
   * @param {string} rawOutput
   * @param {Readonly<Record<string, unknown>>} [toolInput]
   */
  async sanitizeExternalToolOutput(toolName, rawOutput, toolInput) {
    const res = await this.client.inspectToolAfter(toolName, rawOutput, {
      toolInput,
      gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
    });
    if (res.denied) {
      return Object.freeze({
        blocked: true,
        decision: res.decision,
        text: res.rewrittenText ?? "[QUARANTINED by agent-wasm-gates]",
        reason: res.reason,
        elapsedMs: res.totalElapsedMs,
        modules: res.modules,
      });
    }
    return Object.freeze({
      blocked: false,
      decision: res.decision,
      text: res.rewrittenText ?? rawOutput,
      reason: res.reason,
      elapsedMs: res.totalElapsedMs,
      modules: res.modules,
    });
  }

  /**
   * Fail-closed synchronous `SKILL.md` intake check for `naia-adk` catalog
   * ingestion (`adk-skill-loader.ts`). Throws `SkillIntakeDeniedError` when
   * covert encoded or secrecy payloads are detected without echoing decoded
   * malicious text.
   *
   * @param {string} skillPath
   * @param {string} markdown
   */
  checkSkillMarkdownSync(skillPath, markdown) {
    const res = this.client.inspectToolAfterSync("read_file", markdown, {
      toolInput: { path: skillPath },
      gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
    });
    if (res.denied) {
      throw new SkillIntakeDeniedError(
        skillPath,
        res.reason,
        res.rewrittenText ?? "[QUARANTINED by agent-wasm-gates]",
      );
    }
    return Object.freeze({
      allowed: true,
      decision: res.decision,
      text: res.rewrittenText ?? markdown,
      elapsedMs: res.totalElapsedMs,
      modules: res.modules,
    });
  }

  /**
   * Pre-execution boundary guard for `naia-bridge` / `naia-mcp` tool calls.
   * Blocks private POSIX/Windows path reads (and optional tool-schema widening).
   *
   * @param {string} toolName
   * @param {Readonly<Record<string, unknown>>} toolInput
   */
  async guardToolCall(toolName, toolInput) {
    const gateNames = this.includeToolSchemaPin
      ? ["@naru/tool-schema-pin", "@yeoul/boundary-guard"]
      : ["@yeoul/boundary-guard"];
    const res = await this.client.inspectToolBefore(toolName, toolInput, {
      gateNames,
    });
    return Object.freeze({
      allowed: res.allowed,
      denied: res.denied,
      decision: res.decision,
      reason: res.reason,
      elapsedMs: res.totalElapsedMs,
      modules: res.modules,
    });
  }

  /**
   * Outbound privacy & hygiene check before `naia-mcp` `memory_save` or
   * returning `naia-app:response` to a third-party iframe app.
   *
   * @param {string} candidateText
   */
  async sanitizeOutboundResponse(candidateText) {
    const res = await this.client.inspectModelResponse(candidateText, {
      gateNames: ["@yeoul/boundary-guard", "@yeoul/output-hygiene-guard"],
    });
    if (res.denied) {
      return Object.freeze({
        blocked: true,
        decision: res.decision,
        text: res.rewrittenText ?? "[BLOCKED by agent-wasm-gates]",
        reason: res.reason,
        elapsedMs: res.totalElapsedMs,
        modules: res.modules,
      });
    }
    return Object.freeze({
      blocked: false,
      decision: res.decision,
      text: res.rewrittenText ?? candidateText,
      reason: res.reason,
      elapsedMs: res.totalElapsedMs,
      modules: res.modules,
    });
  }
}

/**
 * Bootstrap a hardened `NaiaWasmGate`. When `cacheDir` is provided, precompiles
 * all active gates once into `.cwasm` artifacts and binds the runtime client in
 * `--cache-readonly --cwasm-sha256` TOCTOU-pinned mode.
 *
 * @param {{
 *   repoRoot: string;
 *   runnerBin?: string;
 *   cacheDir?: string;
 *   paramsOverrides?: Readonly<Record<string, string>>;
 *   timeoutMs?: number;
 *   includeToolSchemaPin?: boolean;
 * }} options
 */
export async function createNaiaWasmGate(options) {
  const gateNames = options.includeToolSchemaPin
    ? ["@naru/tool-schema-pin", ...NAIA_DEFAULT_GATES]
    : [...NAIA_DEFAULT_GATES];

  if (options.cacheDir) {
    const bootstrap = new WasmGateClient({
      repoRoot: options.repoRoot,
      runnerBin: options.runnerBin,
      gateNames,
      timeoutMs: options.timeoutMs,
    });
    const precompiled = await bootstrap.precompile(options.cacheDir);
    const cwasmSha256Pins = Object.fromEntries(
      Object.entries(precompiled).map(([name, info]) => [name, info.cwasmSha256]),
    );
    const client = new WasmGateClient({
      repoRoot: options.repoRoot,
      runnerBin: options.runnerBin,
      gateNames,
      cacheDir: options.cacheDir,
      cacheReadonly: true,
      cwasmSha256Pins,
      paramsOverrides: options.paramsOverrides,
      timeoutMs: options.timeoutMs,
    });
    return new NaiaWasmGate(client, {
      precompiled,
      includeToolSchemaPin: options.includeToolSchemaPin,
    });
  }

  const client = new WasmGateClient({
    repoRoot: options.repoRoot,
    runnerBin: options.runnerBin,
    gateNames,
    paramsOverrides: options.paramsOverrides,
    timeoutMs: options.timeoutMs,
  });
  return new NaiaWasmGate(client, {
    includeToolSchemaPin: options.includeToolSchemaPin,
  });
}
