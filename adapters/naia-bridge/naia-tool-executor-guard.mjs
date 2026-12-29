/**
 * Drop-in `ToolExecutorPort` decorator for `nextain/naia-agent`
 * (wraps `makeCompositeToolExecutor(...)` in 1 line without modifying individual skills).
 *
 * Matches `nextain/naia-agent/src/main/ports/uc1.ts`:
 *   - `specs(): readonly ToolSpec[]`
 *   - `execute(call: ToolCall, opts?: { signal?: AbortSignal; ... }): Promise<{ output: string; isError?: boolean }>`
 *   - Strict no-throw contract: gate denials and fail-closed errors return
 *     `{ output, isError: true }`; only `AbortSignal` aborts reject.
 */

const DEFAULT_PRE_EXEC_GATES = ["@yeoul/boundary-guard"];
const DEFAULT_SKILL_PREFIX = "skill_";

function isAbortError(err, signal) {
  if (signal?.aborted) return true;
  return Boolean(err && (err.name === "AbortError" || err.code === "ABORT_ERR"));
}

function makeAbortError(signal) {
  if (signal?.reason instanceof Error) return signal.reason;
  const err = new Error("Tool execution aborted");
  err.name = "AbortError";
  return err;
}

function normalizeArgsObject(args) {
  if (args && typeof args === "object" && !Array.isArray(args)) {
    return args;
  }
  return { value: args };
}

/**
 * Wrap any `naia-agent` `ToolExecutorPort` (e.g. `makeCompositeToolExecutor(...)`)
 * with deterministic capability-zero WASM pre-exec and post-exec guards.
 *
 * @param {object} inner - Target `ToolExecutorPort` (`{ specs(), execute(call, opts) }`)
 * @param {import('./naia-wasm-gate.mjs').NaiaWasmGate} gate - Initialized `NaiaWasmGate`
 * @param {object} [options]
 * @param {string[]} [options.preExecGates] - Pre-execution gate names (default `['@yeoul/boundary-guard']`)
 * @param {string} [options.skillToolPrefix] - Prefix identifying `adk-skill-loader` tools (default `'skill_'`)
 * @param {Set<string>|string[]} [options.trustedInternalTools] - Tool names exempt from post-exec IPI scanning
 * @param {boolean} [options.failClosed] - Block tool call / output if runner fails (default `true`)
 */
export function makeWasmGuardedToolExecutor(inner, gate, options = {}) {
  const preExecGates = options.preExecGates ?? DEFAULT_PRE_EXEC_GATES;
  const skillPrefix = options.skillToolPrefix ?? DEFAULT_SKILL_PREFIX;
  const trusted = new Set(options.trustedInternalTools ?? []);
  const failClosed = options.failClosed !== false;

  return {
    specs() {
      return inner.specs();
    },

    async execute(call, opts = {}) {
      if (opts?.signal?.aborted) {
        throw makeAbortError(opts.signal);
      }

      const toolName = String(call?.name ?? "");
      const argsObj = normalizeArgsObject(call?.args);

      // 1. Pre-execution boundary guard (blocks private host paths before inner.execute runs)
      if (preExecGates.length > 0) {
        try {
          const pre = await gate.guardToolCall(toolName, argsObj, {
            gateNames: preExecGates,
          });
          if (pre.denied) {
            return {
              output: `[BLOCKED pre-execution by agent-wasm-gates] ${pre.reason ?? "policy violation"}`,
              isError: true,
            };
          }
        } catch (err) {
          if (isAbortError(err, opts?.signal)) throw err;
          if (failClosed) {
            return {
              output: `[BLOCKED fail-closed by agent-wasm-gates] ${err instanceof Error ? err.message : String(err)}`,
              isError: true,
            };
          }
        }
      }

      if (opts?.signal?.aborted) {
        throw makeAbortError(opts.signal);
      }

      // 2. Delegate to inner ToolExecutorPort (preserving no-throw / abort-only-reject contract)
      const res = await inner.execute(call, opts);
      if (opts?.signal?.aborted) {
        throw makeAbortError(opts.signal);
      }

      const rawOutput = typeof res?.output === "string" ? res.output : String(res?.output ?? "");
      if (trusted.has(toolName) || rawOutput.length === 0) {
        return res;
      }

      // 3. Post-execution intake & IPI guard
      //    - `skill_*` (`adk-skill-loader.ts` HIGH3 boundary): run skill-intake-guard + ipi-guard
      //      with virtual `SKILL.md` path hint so covert Base64/Hex/ROT13/URL/ASCII directives are quarantined
      //    - all other tools (`web_fetch`, `mcp_*`, `app_*`, etc.): run skill-intake-guard + ipi-guard
      const isAdkSkill = toolName.startsWith(skillPrefix);
      const inspectToolName = isAdkSkill ? "read_file" : toolName;
      const inspectInput = isAdkSkill
        ? { path: `skills/${toolName.slice(skillPrefix.length)}/SKILL.md`, originalTool: toolName }
        : argsObj;

      try {
        const post = await gate.sanitizeExternalToolOutput(
          inspectToolName,
          rawOutput,
          inspectInput,
        );
        if (post.blocked) {
          // Quarantine with zero-byte decoded payload echo (fail-closed)
          return {
            output: post.text,
            isError: true,
          };
        }
        return {
          ...res,
          output: post.text,
        };
      } catch (err) {
        if (isAbortError(err, opts?.signal)) throw err;
        if (failClosed) {
          return {
            output: `[QUARANTINED fail-closed by agent-wasm-gates] ${err instanceof Error ? err.message : String(err)}`,
            isError: true,
          };
        }
        return res;
      }
    },
  };
}
