/**
 * Zero-dependency Node.js (>= 20) ESM client for `agent-wasm-gates`.
 *
 * Invokes the capability-zero `agent-wasm-gate` CLI runner over stdin/stdout
 * with mandatory SHA-256 pinning (loaded from `SHA256SUMS.txt` or supplied
 * explicitly), optional hardened `.cwasm` AOT cache (`--cache-readonly` +
 * `--cwasm-sha256`), and fail-closed error handling.
 */

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

/** @type {Readonly<Record<string, readonly [string, string]>>} */
export const DEFAULT_GATES = Object.freeze({
  "@naru/tool-schema-pin": Object.freeze([
    "gates/tool-schema-pin/manifest.toml",
    "gates/tool-schema-pin/naru_tool_schema_pin.wasm",
  ]),
  "@naru/skill-intake-guard": Object.freeze([
    "gates/skill-intake-guard/manifest.toml",
    "gates/skill-intake-guard/naru_skill_intake_guard.wasm",
  ]),
  "@yeoul/boundary-guard": Object.freeze([
    "gates/boundary-guard/manifest.toml",
    "gates/boundary-guard/yeoul_boundary_guard.wasm",
  ]),
  "@yeoul/output-hygiene-guard": Object.freeze([
    "gates/output-hygiene-guard/manifest.toml",
    "gates/output-hygiene-guard/yeoul_output_hygiene_guard.wasm",
  ]),
  "@naru/ipi-guard": Object.freeze([
    "gates/ipi-guard/manifest.toml",
    "gates/ipi-guard/naru_ipi_guard.wasm",
  ]),
});

const DEFAULT_ACTIVE_GATES = Object.freeze([
  "@naru/skill-intake-guard",
  "@yeoul/boundary-guard",
  "@yeoul/output-hygiene-guard",
  "@naru/ipi-guard",
]);

/**
 * Raised when the runner fails to execute, times out, or returns malformed
 * output (fail-closed).
 */
export class GateRunnerError extends Error {
  /**
   * @param {string} message
   * @param {{ exitCode?: number | null; stderr?: string }} [details]
   */
  constructor(message, details = {}) {
    super(message);
    this.name = "GateRunnerError";
    this.exitCode = details.exitCode ?? null;
    this.stderr = details.stderr ?? "";
  }
}

/**
 * Parse `SHA256SUMS.txt` into `{ [relativePath]: hexSha256 }`.
 * @param {string} sumsPath
 * @returns {Record<string, string>}
 */
export function loadSha256Sums(sumsPath) {
  const text = fs.readFileSync(sumsPath, "utf8");
  /** @type {Record<string, string>} */
  const pins = {};
  for (const line of text.split(/\r?\n/)) {
    const stripped = line.trim();
    if (!stripped || stripped.startsWith("#")) continue;
    const parts = stripped.split(/\s+/);
    if (parts.length >= 2) {
      pins[parts[1]] = parts[0];
    }
  }
  return pins;
}

/**
 * @param {Record<string, unknown>} data
 * @param {number} exitCode
 */
function buildGateResult(data, exitCode) {
  const decision = String(data.decision ?? "deny");
  const allowed = (decision === "allow" || decision === "rewrite") && exitCode === 0;
  const denied = decision === "deny" || exitCode === 2;
  return Object.freeze({
    decision,
    exitCode,
    reason: typeof data.reason === "string" ? data.reason : null,
    rewrittenText: typeof data.rewritten_text === "string" ? data.rewritten_text : null,
    totalElapsedMs: Number(data.total_elapsed_ms ?? 0),
    modules: Array.isArray(data.modules) ? data.modules : [],
    raw: data,
    allowed,
    denied,
  });
}

/**
 * @param {string} bin
 * @param {string[]} args
 * @param {string} stdinText
 * @param {number} timeoutMs
 * @returns {Promise<{ exitCode: number; stdout: string; stderr: string }>}
 */
function runProcessAsync(bin, args, stdinText, timeoutMs) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    const stdoutChunks = [];
    const stderrChunks = [];
    let settled = false;
    let timedOut = false;

    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            child.kill("SIGKILL");
          }, timeoutMs)
        : null;

    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      reject(err);
    };

    child.stdout.on("data", (chunk) => stdoutChunks.push(chunk));
    child.stderr.on("data", (chunk) => stderrChunks.push(chunk));
    child.on("error", (err) => {
      finishErr(new GateRunnerError(`failed to spawn agent-wasm-gate: ${err.message}`));
    });
    child.on("close", (code, signal) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const stderr = Buffer.concat(stderrChunks).toString("utf8");
      if (timedOut) {
        reject(new GateRunnerError(`agent-wasm-gate timed out after ${timeoutMs}ms`, { stderr }));
        return;
      }
      if (code === null) {
        reject(
          new GateRunnerError(`agent-wasm-gate terminated by signal ${signal ?? "unknown"}`, {
            stderr,
          }),
        );
        return;
      }
      resolve({ exitCode: code, stdout, stderr });
    });

    child.stdin.on("error", () => {
      // Ignore EPIPE when runner exits early (e.g., SHA-256 mismatch); handled in 'close'.
    });
    child.stdin.end(stdinText, "utf8");
  });
}

/**
 * Thin, fail-closed Node.js / TypeScript wrapper around `agent-wasm-gate`.
 */
export class WasmGateClient {
  /**
   * @param {object} options
   * @param {string} options.repoRoot
   * @param {string} [options.runnerBin]
   * @param {readonly string[]} [options.gateNames]
   * @param {Readonly<Record<string, string>>} [options.sha256Pins]
   * @param {string} [options.cacheDir]
   * @param {boolean} [options.cacheReadonly]
   * @param {Readonly<Record<string, string>>} [options.cwasmSha256Pins]
   * @param {Readonly<Record<string, string>>} [options.paramsOverrides]
   * @param {number} [options.timeoutMs]
   */
  constructor(options) {
    if (!options || typeof options.repoRoot !== "string" || !options.repoRoot.trim()) {
      throw new TypeError("WasmGateClient requires options.repoRoot");
    }

    this.repoRoot = path.resolve(options.repoRoot);
    const defaultBinName = process.platform === "win32" ? "agent-wasm-gate.exe" : "agent-wasm-gate";
    this.runnerBin = options.runnerBin
      ? path.resolve(options.runnerBin)
      : path.join(this.repoRoot, "runner", "target", "release", defaultBinName);

    if (!fs.existsSync(this.runnerBin) || !fs.statSync(this.runnerBin).isFile()) {
      throw new GateRunnerError(`agent-wasm-gate binary not found: ${this.runnerBin}`);
    }

    this.gateNames = options.gateNames ? [...options.gateNames] : [...DEFAULT_ACTIVE_GATES];
    for (const name of this.gateNames) {
      if (!(name in DEFAULT_GATES)) {
        throw new RangeError(`Unknown gate name: ${name}`);
      }
    }

    if (options.sha256Pins) {
      this.sha256Pins = { ...options.sha256Pins };
    } else {
      const sums = loadSha256Sums(path.join(this.repoRoot, "SHA256SUMS.txt"));
      /** @type {Record<string, string>} */
      const resolvedPins = {};
      for (const name of this.gateNames) {
        const [, wasmRel] = DEFAULT_GATES[name];
        if (!(wasmRel in sums)) {
          throw new GateRunnerError(`Missing hash for ${wasmRel} in SHA256SUMS.txt`);
        }
        resolvedPins[name] = sums[wasmRel];
      }
      this.sha256Pins = resolvedPins;
    }

    this.cacheDir = options.cacheDir ? path.resolve(options.cacheDir) : null;
    this.cacheReadonly = options.cacheReadonly === true;
    this.cwasmSha256Pins = options.cwasmSha256Pins ? { ...options.cwasmSha256Pins } : {};
    /** @type {Record<string, string>} */
    this.paramsOverrides = {};
    if (options.paramsOverrides) {
      for (const [mod, overridePath] of Object.entries(options.paramsOverrides)) {
        this.paramsOverrides[mod] = path.resolve(overridePath);
      }
    }
    this.timeoutMs = options.timeoutMs ?? 30_000;
  }

  /**
   * @param {readonly string[]} [gateNames]
   * @returns {string[]}
   */
  _baseArgs(gateNames) {
    const names = gateNames ? [...gateNames] : this.gateNames;
    /** @type {string[]} */
    const args = [];
    for (const name of names) {
      const entry = DEFAULT_GATES[name];
      if (!entry) {
        throw new RangeError(`Unknown gate name: ${name}`);
      }
      const [manifestRel] = entry;
      args.push("--manifest", path.join(this.repoRoot, manifestRel));
      if (this.sha256Pins[name]) {
        args.push("--sha256", `${name}=${this.sha256Pins[name]}`);
      }
    }
    if (this.cacheDir !== null) {
      args.push("--cache-dir", this.cacheDir);
    }
    if (this.cacheReadonly) {
      args.push("--cache-readonly");
    }
    for (const [mod, hexPin] of Object.entries(this.cwasmSha256Pins)) {
      args.push("--cwasm-sha256", `${mod}=${hexPin}`);
    }
    for (const [mod, overridePath] of Object.entries(this.paramsOverrides)) {
      args.push("--params-override", `${mod}=${overridePath}`);
    }
    return args;
  }

  /**
   * @param {string} hook
   * @param {Record<string, unknown>} payload
   * @param {{ toolName?: string; invocationId?: string }} opts
   */
  _buildEnvelopeJson(hook, payload, opts) {
    const mergedPayload = { point: hook, ...payload };
    if (opts.toolName && !("tool_name" in mergedPayload)) {
      mergedPayload.tool_name = opts.toolName;
    }
    return JSON.stringify({
      hook,
      invocation_id: opts.invocationId ?? "node-client",
      payload: mergedPayload,
    });
  }

  /**
   * @param {{ exitCode: number; stdout: string; stderr: string }} proc
   */
  _parseRunnerResult(proc) {
    if (proc.exitCode !== 0 && proc.exitCode !== 2 && proc.exitCode !== 3) {
      throw new GateRunnerError(
        `agent-wasm-gate failed (exit=${proc.exitCode}): ${proc.stderr.trim()}`,
        { exitCode: proc.exitCode, stderr: proc.stderr },
      );
    }
    let data;
    try {
      data = JSON.parse(proc.stdout);
    } catch {
      throw new GateRunnerError(
        `invalid JSON from agent-wasm-gate: ${JSON.stringify(proc.stdout.slice(0, 200))}`,
        { exitCode: proc.exitCode, stderr: proc.stderr },
      );
    }
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new GateRunnerError("agent-wasm-gate returned non-object JSON payload", {
        exitCode: proc.exitCode,
        stderr: proc.stderr,
      });
    }
    return buildGateResult(data, proc.exitCode);
  }

  /**
   * Precompile pinned `.wasm` gates into `cacheDir` and return their `.cwasm` SHA-256 pins.
   * @param {string} cacheDir
   */
  async precompile(cacheDir) {
    const cdir = path.resolve(cacheDir);
    const args = ["--precompile", "--cache-dir", cdir];
    for (const name of this.gateNames) {
      const [manifestRel] = DEFAULT_GATES[name];
      args.push("--manifest", path.join(this.repoRoot, manifestRel));
      if (this.sha256Pins[name]) {
        args.push("--sha256", `${name}=${this.sha256Pins[name]}`);
      }
    }
    const proc = await runProcessAsync(this.runnerBin, args, "", this.timeoutMs);
    if (proc.exitCode !== 0) {
      throw new GateRunnerError(
        `precompile failed (exit=${proc.exitCode}): ${proc.stderr.trim()}`,
        { exitCode: proc.exitCode, stderr: proc.stderr },
      );
    }
    let data;
    try {
      data = JSON.parse(proc.stdout);
    } catch {
      throw new GateRunnerError("precompile returned invalid JSON", {
        exitCode: proc.exitCode,
        stderr: proc.stderr,
      });
    }
    /** @type {Record<string, { name: string; wasmSha256: string; cwasmPath: string; cwasmSha256: string }>} */
    const entries = {};
    for (const m of data.modules ?? []) {
      entries[m.name] = Object.freeze({
        name: String(m.name),
        wasmSha256: String(m.wasm_sha256),
        cwasmPath: String(m.cwasm_path),
        cwasmSha256: String(m.cwasm_sha256),
      });
    }
    return entries;
  }

  /**
   * Send a full `MiddlewareEventEnvelope` JSON to `agent-wasm-gate` asynchronously.
   * @param {string} hook
   * @param {Record<string, unknown>} payload
   * @param {{ toolName?: string; invocationId?: string; gateNames?: readonly string[] }} [opts]
   */
  async runEnvelope(hook, payload, opts = {}) {
    const args = this._baseArgs(opts.gateNames);
    const stdinText = this._buildEnvelopeJson(hook, payload, opts);
    const proc = await runProcessAsync(this.runnerBin, args, stdinText, this.timeoutMs);
    return this._parseRunnerResult(proc);
  }

  /**
   * Synchronous variant of `runEnvelope` for CLI hooks or non-async pipelines.
   * @param {string} hook
   * @param {Record<string, unknown>} payload
   * @param {{ toolName?: string; invocationId?: string; gateNames?: readonly string[] }} [opts]
   */
  runEnvelopeSync(hook, payload, opts = {}) {
    const args = this._baseArgs(opts.gateNames);
    const stdinText = this._buildEnvelopeJson(hook, payload, opts);
    const res = spawnSync(this.runnerBin, args, {
      input: stdinText,
      encoding: "utf8",
      timeout: this.timeoutMs,
      windowsHide: true,
    });
    if (res.error) {
      throw new GateRunnerError(`agent-wasm-gate spawnSync failed: ${res.error.message}`, {
        stderr: res.stderr ?? "",
      });
    }
    if (res.status === null) {
      throw new GateRunnerError(
        `agent-wasm-gate terminated by signal ${res.signal ?? "unknown"}`,
        { stderr: res.stderr ?? "" },
      );
    }
    return this._parseRunnerResult({
      exitCode: res.status,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    });
  }

  /**
   * @param {string} toolName
   * @param {Record<string, unknown>} toolInput
   * @param {{ invocationId?: string; gateNames?: readonly string[] }} [opts]
   */
  inspectToolBefore(toolName, toolInput, opts = {}) {
    return this.runEnvelope(
      "tool.before_execute",
      {
        tool_name: toolName,
        tool_input: typeof toolInput === "string" ? toolInput : JSON.stringify(toolInput),
      },
      { toolName, ...opts },
    );
  }

  /**
   * @param {string} toolName
   * @param {Record<string, unknown>} toolInput
   * @param {{ invocationId?: string; gateNames?: readonly string[] }} [opts]
   */
  inspectToolBeforeSync(toolName, toolInput, opts = {}) {
    return this.runEnvelopeSync(
      "tool.before_execute",
      {
        tool_name: toolName,
        tool_input: typeof toolInput === "string" ? toolInput : JSON.stringify(toolInput),
      },
      { toolName, ...opts },
    );
  }

  /**
   * @param {string} toolName
   * @param {string} toolResult
   * @param {{ toolInput?: Record<string, unknown>; invocationId?: string; gateNames?: readonly string[] }} [opts]
   */
  inspectToolAfter(toolName, toolResult, opts = {}) {
    /** @type {Record<string, unknown>} */
    const payload = { tool_name: toolName, tool_result: toolResult };
    if (opts.toolInput !== undefined) {
      payload.tool_input =
        typeof opts.toolInput === "string" ? opts.toolInput : JSON.stringify(opts.toolInput);
    }
    return this.runEnvelope("tool.after_execute", payload, {
      toolName,
      invocationId: opts.invocationId,
      gateNames: opts.gateNames,
    });
  }

  /**
   * @param {string} toolName
   * @param {string} toolResult
   * @param {{ toolInput?: Record<string, unknown>; invocationId?: string; gateNames?: readonly string[] }} [opts]
   */
  inspectToolAfterSync(toolName, toolResult, opts = {}) {
    /** @type {Record<string, unknown>} */
    const payload = { tool_name: toolName, tool_result: toolResult };
    if (opts.toolInput !== undefined) {
      payload.tool_input =
        typeof opts.toolInput === "string" ? opts.toolInput : JSON.stringify(opts.toolInput);
    }
    return this.runEnvelopeSync("tool.after_execute", payload, {
      toolName,
      invocationId: opts.invocationId,
      gateNames: opts.gateNames,
    });
  }

  /**
   * @param {string} responseText
   * @param {{ invocationId?: string; gateNames?: readonly string[] }} [opts]
   */
  inspectModelResponse(responseText, opts = {}) {
    return this.runEnvelope(
      "model.after_response",
      { response: responseText, text: responseText },
      opts,
    );
  }

  /**
   * @param {string} responseText
   * @param {{ invocationId?: string; gateNames?: readonly string[] }} [opts]
   */
  inspectModelResponseSync(responseText, opts = {}) {
    return this.runEnvelopeSync(
      "model.after_response",
      { response: responseText, text: responseText },
      opts,
    );
  }
}
