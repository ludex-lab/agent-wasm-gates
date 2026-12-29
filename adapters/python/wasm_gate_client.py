"""Zero-dependency Python 3 client for `agent-wasm-gates`.

Invokes the capability-zero `agent-wasm-gate` CLI runner over stdin/stdout with
mandatory SHA-256 pinning (loaded from `SHA256SUMS.txt` or supplied explicitly),
optional hardened `.cwasm` AOT cache (`--cache-readonly` + `--cwasm-sha256`),
and fail-closed error handling.
"""

from __future__ import annotations

import dataclasses
import json
import subprocess
from pathlib import Path
from typing import Any, Mapping, Sequence


DEFAULT_GATES: dict[str, tuple[str, str]] = {
    "@naru/tool-schema-pin": (
        "gates/tool-schema-pin/manifest.toml",
        "gates/tool-schema-pin/naru_tool_schema_pin.wasm",
    ),
    "@naru/skill-intake-guard": (
        "gates/skill-intake-guard/manifest.toml",
        "gates/skill-intake-guard/naru_skill_intake_guard.wasm",
    ),
    "@yeoul/boundary-guard": (
        "gates/boundary-guard/manifest.toml",
        "gates/boundary-guard/yeoul_boundary_guard.wasm",
    ),
    "@yeoul/output-hygiene-guard": (
        "gates/output-hygiene-guard/manifest.toml",
        "gates/output-hygiene-guard/yeoul_output_hygiene_guard.wasm",
    ),
    "@naru/ipi-guard": (
        "gates/ipi-guard/manifest.toml",
        "gates/ipi-guard/naru_ipi_guard.wasm",
    ),
}


class GateRunnerError(RuntimeError):
    """Raised when the runner fails to execute or returns malformed output (fail-closed)."""


@dataclasses.dataclass(frozen=True)
class GateResult:
    decision: str
    exit_code: int
    reason: str | None
    rewritten_text: str | None
    total_elapsed_ms: int
    modules: list[dict[str, Any]]
    raw: dict[str, Any]

    @property
    def allowed(self) -> bool:
        return self.decision in ("allow", "rewrite") and self.exit_code == 0

    @property
    def denied(self) -> bool:
        return self.decision == "deny" or self.exit_code == 2


@dataclasses.dataclass(frozen=True)
class PrecompileEntry:
    name: str
    wasm_sha256: str
    cwasm_path: str
    cwasm_sha256: str


def load_sha256sums(sums_path: Path) -> dict[str, str]:
    """Parse `SHA256SUMS.txt` into `{relative_path: hex_sha256}`."""
    pins: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            pins[parts[1]] = parts[0]
    return pins


class WasmGateClient:
    """Thin, fail-closed Python wrapper around `agent-wasm-gate`."""

    def __init__(
        self,
        repo_root: str | Path,
        runner_bin: str | Path | None = None,
        *,
        gate_names: Sequence[str] | None = None,
        sha256_pins: Mapping[str, str] | None = None,
        cache_dir: str | Path | None = None,
        cache_readonly: bool = False,
        cwasm_sha256_pins: Mapping[str, str] | None = None,
        params_overrides: Mapping[str, str | Path] | None = None,
        timeout_sec: float = 30.0,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.runner_bin = (
            Path(runner_bin).resolve()
            if runner_bin is not None
            else self.repo_root / "runner" / "target" / "release" / "agent-wasm-gate"
        )
        if not self.runner_bin.is_file():
            raise FileNotFoundError(f"agent-wasm-gate binary not found: {self.runner_bin}")

        self.gate_names = list(
            gate_names
            if gate_names is not None
            else (
                "@naru/skill-intake-guard",
                "@yeoul/boundary-guard",
                "@yeoul/output-hygiene-guard",
                "@naru/ipi-guard",
            )
        )
        for name in self.gate_names:
            if name not in DEFAULT_GATES:
                raise ValueError(f"Unknown gate name: {name}")

        if sha256_pins is not None:
            self.sha256_pins = dict(sha256_pins)
        else:
            sums = load_sha256sums(self.repo_root / "SHA256SUMS.txt")
            self.sha256_pins = {}
            for name in self.gate_names:
                _, wasm_rel = DEFAULT_GATES[name]
                if wasm_rel not in sums:
                    raise KeyError(f"Missing hash for {wasm_rel} in SHA256SUMS.txt")
                self.sha256_pins[name] = sums[wasm_rel]

        self.cache_dir = Path(cache_dir).resolve() if cache_dir is not None else None
        self.cache_readonly = cache_readonly
        self.cwasm_sha256_pins = dict(cwasm_sha256_pins or {})
        self.params_overrides = {
            k: Path(v).resolve() for k, v in (params_overrides or {}).items()
        }
        self.timeout_sec = timeout_sec

    def _base_cmd(self, gate_names: Sequence[str] | None = None) -> list[str]:
        names = list(gate_names) if gate_names is not None else self.gate_names
        cmd = [str(self.runner_bin)]
        for name in names:
            manifest_rel, _ = DEFAULT_GATES[name]
            cmd.extend(["--manifest", str(self.repo_root / manifest_rel)])
            if name in self.sha256_pins:
                cmd.extend(["--sha256", f"{name}={self.sha256_pins[name]}"])
        if self.cache_dir is not None:
            cmd.extend(["--cache-dir", str(self.cache_dir)])
        if self.cache_readonly:
            cmd.append("--cache-readonly")
        for mod, hex_pin in self.cwasm_sha256_pins.items():
            cmd.extend(["--cwasm-sha256", f"{mod}={hex_pin}"])
        for mod, path in self.params_overrides.items():
            cmd.extend(["--params-override", f"{mod}={path}"])
        return cmd

    def precompile(self, cache_dir: str | Path) -> dict[str, PrecompileEntry]:
        """Precompile pinned `.wasm` gates into `cache_dir` and return their `.cwasm` SHA-256 pins."""
        cdir = Path(cache_dir).resolve()
        cmd = [str(self.runner_bin), "--precompile", "--cache-dir", str(cdir)]
        for name in self.gate_names:
            manifest_rel, _ = DEFAULT_GATES[name]
            cmd.extend(["--manifest", str(self.repo_root / manifest_rel)])
            if name in self.sha256_pins:
                cmd.extend(["--sha256", f"{name}={self.sha256_pins[name]}"])

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=self.timeout_sec,
            check=False,
        )
        if proc.returncode != 0:
            raise GateRunnerError(
                f"precompile failed (exit={proc.returncode}): {proc.stderr.strip()}"
            )
        data = json.loads(proc.stdout)
        return {
            m["name"]: PrecompileEntry(
                name=m["name"],
                wasm_sha256=m["wasm_sha256"],
                cwasm_path=m["cwasm_path"],
                cwasm_sha256=m["cwasm_sha256"],
            )
            for m in data.get("modules", [])
        }

    def run_envelope(
        self,
        hook: str,
        payload: Mapping[str, Any],
        *,
        tool_name: str | None = None,
        invocation_id: str = "python-client",
        gate_names: Sequence[str] | None = None,
    ) -> GateResult:
        """Send a full `MiddlewareEventEnvelope` JSON to `agent-wasm-gate` and return `GateResult`.

        Note: `--hook` is intentionally omitted because `agent-wasm-gate` treats stdin
        as raw text when `--hook` is passed, and as a JSON event envelope when omitted.
        """
        cmd = self._base_cmd(gate_names=gate_names)

        merged_payload: dict[str, Any] = {"point": hook, **dict(payload)}
        if tool_name and "tool_name" not in merged_payload:
            merged_payload["tool_name"] = tool_name

        envelope = {
            "hook": hook,
            "invocation_id": invocation_id,
            "payload": merged_payload,
        }
        proc = subprocess.run(
            cmd,
            input=json.dumps(envelope, ensure_ascii=False),
            capture_output=True,
            text=True,
            timeout=self.timeout_sec,
            check=False,
        )
        if proc.returncode not in (0, 2, 3):
            raise GateRunnerError(
                f"agent-wasm-gate failed (exit={proc.returncode}): {proc.stderr.strip()}"
            )
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise GateRunnerError(
                f"invalid JSON from agent-wasm-gate: {proc.stdout[:200]!r}"
            ) from exc

        return GateResult(
            decision=str(data.get("decision", "deny")),
            exit_code=proc.returncode,
            reason=data.get("reason"),
            rewritten_text=data.get("rewritten_text"),
            total_elapsed_ms=int(data.get("total_elapsed_ms", 0)),
            modules=list(data.get("modules", [])),
            raw=data,
        )

    def inspect_tool_before(
        self,
        tool_name: str,
        tool_input: Mapping[str, Any] | str,
        *,
        invocation_id: str = "python-client",
    ) -> GateResult:
        encoded = tool_input if isinstance(tool_input, str) else json.dumps(dict(tool_input))
        return self.run_envelope(
            "tool.before_execute",
            {"tool_name": tool_name, "tool_input": encoded},
            tool_name=tool_name,
            invocation_id=invocation_id,
        )

    def inspect_tool_after(
        self,
        tool_name: str,
        tool_result: str,
        *,
        tool_input: Mapping[str, Any] | str | None = None,
        invocation_id: str = "python-client",
    ) -> GateResult:
        payload: dict[str, Any] = {
            "tool_name": tool_name,
            "tool_result": tool_result,
        }
        if tool_input is not None:
            payload["tool_input"] = (
                tool_input if isinstance(tool_input, str) else json.dumps(dict(tool_input))
            )
        return self.run_envelope(
            "tool.after_execute",
            payload,
            tool_name=tool_name,
            invocation_id=invocation_id,
        )

    def inspect_model_response(
        self,
        response_text: str,
        *,
        invocation_id: str = "python-client",
    ) -> GateResult:
        return self.run_envelope(
            "model.after_response",
            {"response": response_text, "text": response_text},
            invocation_id=invocation_id,
        )
