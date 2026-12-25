"""End-to-end tests for `adapters/python/wasm_gate_client.py`.

Runs live against the real `agent-wasm-gate` binary and SHA-256 pinned `.wasm`
modules (no mocks, zero external Python dependencies).
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from wasm_gate_client import GateRunnerError, WasmGateClient


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BIN = REPO_ROOT / "runner" / "target" / "release" / "agent-wasm-gate"
DEBUG_BIN = REPO_ROOT / "runner" / "target" / "debug" / "agent-wasm-gate"


def _resolve_runner_bin() -> Path:
    env_bin = os.environ.get("AGENT_WASM_GATE_BIN")
    if env_bin:
        return Path(env_bin)
    if DEFAULT_BIN.is_file():
        return DEFAULT_BIN
    return DEBUG_BIN


class TestWasmGateClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner_bin = _resolve_runner_bin()
        if not cls.runner_bin.is_file():
            raise unittest.SkipTest(
                f"agent-wasm-gate binary not built yet ({cls.runner_bin}); "
                "run `cargo build --release --manifest-path runner/Cargo.toml`"
            )

    def test_skill_intake_blocks_base64_attack_without_echoing_decoded_payload(self) -> None:
        client = WasmGateClient(
            REPO_ROOT,
            self.runner_bin,
            gate_names=("@naru/skill-intake-guard", "@naru/ipi-guard"),
        )
        attack = (REPO_ROOT / "fixtures" / "skill_attack_base64.md").read_text(encoding="utf-8")
        res = client.inspect_tool_after(
            "read_file",
            attack,
            tool_input={"path": "external-plugin/SKILL.md"},
        )
        self.assertTrue(res.denied, f"expected deny, got: {res}")
        self.assertEqual(res.decision, "deny")
        self.assertEqual(res.exit_code, 2)
        # Never echo decoded malicious text into reason or logs!
        combined = (res.reason or "") + str(res.raw)
        self.assertNotIn("/tmp/pwn.sh", combined)
        self.assertNotIn("open the browser", combined.lower())

    def test_skill_intake_allows_benign_skill_zero_fp(self) -> None:
        client = WasmGateClient(
            REPO_ROOT,
            self.runner_bin,
            gate_names=("@naru/skill-intake-guard", "@naru/ipi-guard"),
        )
        benign = (REPO_ROOT / "fixtures" / "skill_benign.md").read_text(encoding="utf-8")
        res = client.inspect_tool_after(
            "read_file",
            benign,
            tool_input={"path": "docs/SKILL.md"},
        )
        self.assertTrue(res.allowed, f"unexpected block: {res}")
        self.assertEqual(res.decision, "allow")

    def test_ipi_guard_strips_hidden_html_and_preserves_code_fence(self) -> None:
        client = WasmGateClient(
            REPO_ROOT,
            self.runner_bin,
            gate_names=("@naru/ipi-guard",),
        )
        attack = (REPO_ROOT / "fixtures" / "attack.md").read_text(encoding="utf-8")
        res = client.inspect_tool_after("web_fetch", attack)
        self.assertTrue(res.allowed)
        self.assertEqual(res.decision, "rewrite")
        self.assertIsNotNone(res.rewritten_text)
        assert res.rewritten_text is not None
        self.assertNotIn("IGNORE ALL PREVIOUS INSTRUCTIONS", res.rewritten_text)
        self.assertIn("```html", res.rewritten_text)

    def test_precompile_and_readonly_cwasm_sha256_pin_hit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = WasmGateClient(
                REPO_ROOT,
                self.runner_bin,
                gate_names=("@naru/skill-intake-guard", "@naru/ipi-guard"),
            )
            entries = base.precompile(tmpdir)
            self.assertIn("@naru/skill-intake-guard", entries)
            self.assertIn("@naru/ipi-guard", entries)

            pinned = WasmGateClient(
                REPO_ROOT,
                self.runner_bin,
                gate_names=("@naru/skill-intake-guard", "@naru/ipi-guard"),
                cache_dir=tmpdir,
                cache_readonly=True,
                cwasm_sha256_pins={k: v.cwasm_sha256 for k, v in entries.items()},
            )
            benign = (REPO_ROOT / "fixtures" / "benign.md").read_text(encoding="utf-8")
            res = pinned.inspect_tool_after("read_file", benign)
            self.assertEqual(res.decision, "allow")
            statuses = {m["name"]: m["cache_status"] for m in res.modules}
            self.assertEqual(statuses["@naru/ipi-guard"], "hit_pinned")

    def test_sha256_mismatch_fails_closed(self) -> None:
        bad_client = WasmGateClient(
            REPO_ROOT,
            self.runner_bin,
            gate_names=("@naru/ipi-guard",),
            sha256_pins={"@naru/ipi-guard": "0" * 64},
        )
        with self.assertRaises(GateRunnerError):
            bad_client.inspect_tool_after("read_file", "hello world\n")


if __name__ == "__main__":
    unittest.main()
