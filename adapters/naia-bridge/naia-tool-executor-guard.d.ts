import type { NaiaWasmGate } from "./naia-wasm-gate.js";

/** Mirrors `nextain/naia-agent/src/main/domain/chat.ts` (`ToolSpec`, `ToolCall`). */
export interface NaiaToolSpec {
  readonly name: string;
  readonly description: string;
  readonly parameters: unknown;
  readonly tier?: string;
}

export interface NaiaToolCall {
  readonly id: string;
  readonly name: string;
  readonly args: unknown;
}

export interface NaiaToolExecuteOpts {
  readonly signal?: AbortSignal;
  readonly requestId?: string;
  readonly [key: string]: unknown;
}

export interface NaiaToolExecutionResult {
  readonly output: string;
  readonly isError?: boolean;
}

/** Mirrors `nextain/naia-agent/src/main/ports/uc1.ts` (`ToolExecutorPort`). */
export interface NaiaToolExecutorPort {
  specs(): readonly NaiaToolSpec[];
  execute(
    call: NaiaToolCall,
    opts?: NaiaToolExecuteOpts,
  ): Promise<NaiaToolExecutionResult>;
}

export interface WasmGuardedToolExecutorOptions {
  preExecGates?: string[];
  skillToolPrefix?: string;
  trustedInternalTools?: Iterable<string>;
  failClosed?: boolean;
}

export function makeWasmGuardedToolExecutor(
  inner: NaiaToolExecutorPort,
  gate: NaiaWasmGate,
  options?: WasmGuardedToolExecutorOptions,
): NaiaToolExecutorPort;
