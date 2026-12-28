export type GateName =
  | "@naru/tool-schema-pin"
  | "@naru/skill-intake-guard"
  | "@yeoul/boundary-guard"
  | "@yeoul/output-hygiene-guard"
  | "@naru/ipi-guard";

export type GateHookPoint =
  | "model.before_call"
  | "tool.before_execute"
  | "tool.after_execute"
  | "model.after_response"
  | (string & {});

export type GateDecision = "allow" | "rewrite" | "deny" | (string & {});

export declare const DEFAULT_GATES: Readonly<Record<GateName, readonly [string, string]>>;

export interface GateModuleReceipt {
  readonly name: string;
  readonly decision?: string;
  readonly cache_status?: string;
  readonly elapsed_ms?: number;
  readonly [key: string]: unknown;
}

export interface GateResult {
  readonly decision: GateDecision;
  readonly exitCode: number;
  readonly reason: string | null;
  readonly rewrittenText: string | null;
  readonly totalElapsedMs: number;
  readonly modules: readonly GateModuleReceipt[];
  readonly raw: Readonly<Record<string, unknown>>;
  readonly allowed: boolean;
  readonly denied: boolean;
}

export interface PrecompileEntry {
  readonly name: string;
  readonly wasmSha256: string;
  readonly cwasmPath: string;
  readonly cwasmSha256: string;
}

export interface WasmGateClientOptions {
  readonly repoRoot: string;
  readonly runnerBin?: string;
  readonly gateNames?: readonly GateName[];
  readonly sha256Pins?: Readonly<Record<string, string>>;
  readonly cacheDir?: string;
  readonly cacheReadonly?: boolean;
  readonly cwasmSha256Pins?: Readonly<Record<string, string>>;
  readonly paramsOverrides?: Readonly<Record<string, string>>;
  readonly timeoutMs?: number;
}

export interface RunEnvelopeOptions {
  readonly toolName?: string;
  readonly invocationId?: string;
  readonly gateNames?: readonly GateName[];
}

export interface InspectToolBeforeOptions {
  readonly invocationId?: string;
  readonly gateNames?: readonly GateName[];
}

export interface InspectToolAfterOptions {
  readonly toolInput?: Readonly<Record<string, unknown>>;
  readonly invocationId?: string;
  readonly gateNames?: readonly GateName[];
}

export interface InspectModelResponseOptions {
  readonly invocationId?: string;
  readonly gateNames?: readonly GateName[];
}

export declare class GateRunnerError extends Error {
  readonly exitCode: number | null;
  readonly stderr: string;
  constructor(message: string, details?: { exitCode?: number | null; stderr?: string });
}

export declare function loadSha256Sums(sumsPath: string): Record<string, string>;

export declare class WasmGateClient {
  readonly repoRoot: string;
  readonly runnerBin: string;
  readonly gateNames: GateName[];
  readonly sha256Pins: Record<string, string>;
  readonly cacheDir: string | null;
  readonly cacheReadonly: boolean;
  readonly cwasmSha256Pins: Record<string, string>;
  readonly paramsOverrides: Record<string, string>;
  readonly timeoutMs: number;

  constructor(options: WasmGateClientOptions);

  precompile(cacheDir: string): Promise<Record<string, PrecompileEntry>>;

  runEnvelope(
    hook: GateHookPoint,
    payload: Readonly<Record<string, unknown>>,
    opts?: RunEnvelopeOptions,
  ): Promise<GateResult>;

  runEnvelopeSync(
    hook: GateHookPoint,
    payload: Readonly<Record<string, unknown>>,
    opts?: RunEnvelopeOptions,
  ): GateResult;

  inspectToolBefore(
    toolName: string,
    toolInput: Readonly<Record<string, unknown>>,
    opts?: InspectToolBeforeOptions,
  ): Promise<GateResult>;

  inspectToolBeforeSync(
    toolName: string,
    toolInput: Readonly<Record<string, unknown>>,
    opts?: InspectToolBeforeOptions,
  ): GateResult;

  inspectToolAfter(
    toolName: string,
    toolResult: string,
    opts?: InspectToolAfterOptions,
  ): Promise<GateResult>;

  inspectToolAfterSync(
    toolName: string,
    toolResult: string,
    opts?: InspectToolAfterOptions,
  ): GateResult;

  inspectModelResponse(
    responseText: string,
    opts?: InspectModelResponseOptions,
  ): Promise<GateResult>;

  inspectModelResponseSync(
    responseText: string,
    opts?: InspectModelResponseOptions,
  ): GateResult;
}
