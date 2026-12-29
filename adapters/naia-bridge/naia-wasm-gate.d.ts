import type {
  GateDecision,
  GateModuleReceipt,
  GateName,
  GateRunnerError,
  PrecompileEntry,
  WasmGateClient,
} from "../node/wasm-gate-client.d.ts";

export { GateRunnerError };

export declare const NAIA_DEFAULT_GATES: readonly GateName[];

export interface CreateNaiaWasmGateOptions {
  readonly repoRoot: string;
  readonly runnerBin?: string;
  readonly cacheDir?: string;
  readonly paramsOverrides?: Readonly<Record<string, string>>;
  readonly timeoutMs?: number;
  readonly includeToolSchemaPin?: boolean;
}

export interface SanitizedTextResult {
  readonly blocked: boolean;
  readonly decision: GateDecision;
  readonly text: string;
  readonly reason: string | null;
  readonly elapsedMs: number;
  readonly modules: readonly GateModuleReceipt[];
}

export interface SkillCheckResult {
  readonly allowed: true;
  readonly decision: GateDecision;
  readonly text: string;
  readonly elapsedMs: number;
  readonly modules: readonly GateModuleReceipt[];
}

export interface ToolCallGuardResult {
  readonly allowed: boolean;
  readonly denied: boolean;
  readonly decision: GateDecision;
  readonly reason: string | null;
  readonly elapsedMs: number;
  readonly modules: readonly GateModuleReceipt[];
}

export declare class SkillIntakeDeniedError extends Error {
  readonly skillPath: string;
  readonly reason: string | null;
  readonly quarantineText: string;
  constructor(skillPath: string, reason: string | null, quarantineText: string);
}

export declare class NaiaWasmGate {
  readonly client: WasmGateClient;
  readonly precompiled: Readonly<Record<string, PrecompileEntry>>;
  readonly includeToolSchemaPin: boolean;

  constructor(
    client: WasmGateClient,
    meta?: {
      precompiled?: Readonly<Record<string, PrecompileEntry>>;
      includeToolSchemaPin?: boolean;
    },
  );

  sanitizeExternalToolOutput(
    toolName: string,
    rawOutput: string,
    toolInput?: Readonly<Record<string, unknown>>,
  ): Promise<SanitizedTextResult>;

  checkSkillMarkdownSync(skillPath: string, markdown: string): SkillCheckResult;

  guardToolCall(
    toolName: string,
    toolInput: Readonly<Record<string, unknown>>,
  ): Promise<ToolCallGuardResult>;

  sanitizeOutboundResponse(candidateText: string): Promise<SanitizedTextResult>;
}

export declare function createNaiaWasmGate(
  options: CreateNaiaWasmGateOptions,
): Promise<NaiaWasmGate>;
