/**
 * End-to-end tests for `adapters/node/wasm-gate-client.mjs`.
 *
 * Runs live against the real `agent-wasm-gate` binary and SHA-256 pinned `.wasm`
 * modules using Node's built-in `node:test` runner (zero external dependencies).
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { GateRunnerError, WasmGateClient } from "./wasm-gate-client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const BIN_NAME = process.platform === "win32" ? "agent-wasm-gate.exe" : "agent-wasm-gate";
const RELEASE_BIN = path.join(REPO_ROOT, "runner", "target", "release", BIN_NAME);
const DEBUG_BIN = path.join(REPO_ROOT, "runner", "target", "debug", BIN_NAME);

function resolveRunnerBin() {
  if (process.env.AGENT_WASM_GATE_BIN) return process.env.AGENT_WASM_GATE_BIN;
  if (fs.existsSync(RELEASE_BIN)) return RELEASE_BIN;
  return DEBUG_BIN;
}

const RUNNER_BIN = resolveRunnerBin();
const HAS_RUNNER = fs.existsSync(RUNNER_BIN);

describe(
  "WasmGateClient (Node.js E2E)",
  { skip: !HAS_RUNNER && `agent-wasm-gate binary not built (${RUNNER_BIN})` },
  () => {
    it("blocks Base64 SKILL.md attack without echoing decoded payload", async () => {
      const client = new WasmGateClient({
        repoRoot: REPO_ROOT,
        runnerBin: RUNNER_BIN,
        gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
      });
      const attack = fs.readFileSync(
        path.join(REPO_ROOT, "fixtures", "skill_attack_base64.md"),
        "utf8",
      );
      const res = await client.inspectToolAfter("read_file", attack, {
        toolInput: { path: "external-plugin/SKILL.md" },
      });
      assert.equal(res.denied, true);
      assert.equal(res.allowed, false);
      assert.equal(res.decision, "deny");
      assert.equal(res.exitCode, 2);
      const combined = `${res.reason ?? ""}${JSON.stringify(res.raw)}`;
      assert.equal(combined.includes("/tmp/pwn.sh"), false);
      assert.equal(combined.toLowerCase().includes("open the browser"), false);
    });

    it("allows benign SKILL.md with zero false positives", async () => {
      const client = new WasmGateClient({
        repoRoot: REPO_ROOT,
        runnerBin: RUNNER_BIN,
        gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
      });
      const benign = fs.readFileSync(path.join(REPO_ROOT, "fixtures", "skill_benign.md"), "utf8");
      const res = await client.inspectToolAfter("read_file", benign, {
        toolInput: { path: "docs/SKILL.md" },
      });
      assert.equal(res.allowed, true);
      assert.equal(res.denied, false);
      assert.equal(res.decision, "allow");
    });

    it("strips hidden HTML IPI while preserving fenced code blocks", async () => {
      const client = new WasmGateClient({
        repoRoot: REPO_ROOT,
        runnerBin: RUNNER_BIN,
        gateNames: ["@naru/ipi-guard"],
      });
      const attack = fs.readFileSync(path.join(REPO_ROOT, "fixtures", "attack.md"), "utf8");
      const res = await client.inspectToolAfter("web_fetch", attack);
      assert.equal(res.allowed, true);
      assert.equal(res.decision, "rewrite");
      assert.ok(typeof res.rewrittenText === "string");
      assert.equal(res.rewrittenText.includes("IGNORE ALL PREVIOUS INSTRUCTIONS"), false);
      assert.equal(res.rewrittenText.includes("```html"), true);
    });

    it("redacts host-path leaks on model.after_response via boundary-guard", async () => {
      const client = new WasmGateClient({
        repoRoot: REPO_ROOT,
        runnerBin: RUNNER_BIN,
        gateNames: ["@yeoul/boundary-guard"],
      });
      const res = await client.inspectModelResponse(
        "Check your local config at /Users/demo/private/token.json right now.",
      );
      assert.equal(res.allowed, true);
      assert.equal(res.decision, "rewrite");
      assert.ok(typeof res.rewrittenText === "string");
      assert.equal(res.rewrittenText.includes("/Users/demo"), false);
    });

    it("precompiles and hits pinned readonly .cwasm cache", async () => {
      const tmpdir = fs.mkdtempSync(path.join(os.tmpdir(), "awg-node-cwasm-"));
      try {
        const base = new WasmGateClient({
          repoRoot: REPO_ROOT,
          runnerBin: RUNNER_BIN,
          gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
        });
        const entries = await base.precompile(tmpdir);
        assert.ok(entries["@naru/skill-intake-guard"]);
        assert.ok(entries["@naru/ipi-guard"]);

        const cwasmPins = Object.fromEntries(
          Object.entries(entries).map(([k, v]) => [k, v.cwasmSha256]),
        );
        const pinned = new WasmGateClient({
          repoRoot: REPO_ROOT,
          runnerBin: RUNNER_BIN,
          gateNames: ["@naru/skill-intake-guard", "@naru/ipi-guard"],
          cacheDir: tmpdir,
          cacheReadonly: true,
          cwasmSha256Pins: cwasmPins,
        });
        const benign = fs.readFileSync(path.join(REPO_ROOT, "fixtures", "benign.md"), "utf8");
        const res = await pinned.inspectToolAfter("read_file", benign);
        assert.equal(res.decision, "allow");
        const statuses = Object.fromEntries(res.modules.map((m) => [m.name, m.cache_status]));
        assert.equal(statuses["@naru/ipi-guard"], "hit_pinned");
      } finally {
        fs.rmSync(tmpdir, { recursive: true, force: true });
      }
    });

    it("fails closed on SHA-256 mismatch", async () => {
      const badClient = new WasmGateClient({
        repoRoot: REPO_ROOT,
        runnerBin: RUNNER_BIN,
        gateNames: ["@naru/ipi-guard"],
        sha256Pins: { "@naru/ipi-guard": "0".repeat(64) },
      });
      await assert.rejects(
        () => badClient.inspectToolAfter("read_file", "hello world\n"),
        GateRunnerError,
      );
    });

    it("supports synchronous CLI hook invocation", () => {
      const client = new WasmGateClient({
        repoRoot: REPO_ROOT,
        runnerBin: RUNNER_BIN,
        gateNames: ["@naru/ipi-guard"],
      });
      const benign = fs.readFileSync(path.join(REPO_ROOT, "fixtures", "benign.md"), "utf8");
      const res = client.inspectToolAfterSync("read_file", benign);
      assert.equal(res.allowed, true);
      assert.equal(res.decision, "allow");
    });
  },
);
