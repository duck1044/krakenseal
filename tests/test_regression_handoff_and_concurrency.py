"""Adversarial regression suite for multi-handoff transcript metering, blocked MCP session bypass, Claude hook matcher, and state concurrency."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, cli, gate_ui, hook_guard, security, state


class TestRegressionHandoffAndConcurrency(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "concurrency_proj"
        self.project.mkdir()
        (self.project / "src").mkdir()
        (self.project / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                brand.env_var("HOME"): str(self.base / "home"),
                brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
                brand.env_var("NO_BROWSER"): "1",
                "PYTHONUTF8": "1",
            },
        )
        self.env_patch.start()
        state.init_project_state(self.project)

    def tearDown(self) -> None:
        gate_ui.stop_ui_server(self.project)
        self.env_patch.stop()
        self._tmp.cleanup()

    def test_multi_shift_new_transcript_files_reset_baseline_chars_cleanly(self) -> None:
        plan = state.build_plan_record(
            goal="Multi-shift test",
            summary="Test A -> B -> C transcripts",
            allowed_paths=["src/"],
            verify_commands=[],
        )
        apr = security.save_signed_approval(
            self.project,
            {
                "kind": "plan",
                "decision": "approved",
                "plan_sha256": plan["plan_sha256"],
                "allowed_paths": ["src/"],
                "verify_commands": [],
            },
        )
        st = state.load_state(self.project)
        st["active_plan"] = plan
        st["active_approval_id"] = apr["payload"]["approval_id"]
        st["phase"] = "implementing"
        state.save_state(self.project, st)

        # Transcript A hits >40% (~240,000 chars)
        trans_a = self.base / "trans_a.jsonl"
        trans_a.write_text(json.dumps({"content": "A" * 240_000}) + "\n", encoding="utf-8")
        _, ok_a, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-A",
                "transcriptPath": str(trans_a),
                "modelName": "auto",
                "toolCall": {"name": "write_file", "args": {"Path": str(self.project / "src" / "app.py")}},
            }
        )
        self.assertFalse(ok_a)

        # Handoff from A -> Shift #2
        state.record_handoff(
            self.project,
            {
                "summary": "Shift 1 done",
                "files_touched": ["src/app.py"],
                "next_role": "implementer",
                "remaining_steps": ["Continue"],
                "known_issues": [],
            },
            conversation_id="conv-A",
        )

        # Transcript B is a brand-new file that ALSO grows to 240,000 chars (>40%!)
        # BUG BEFORE FIX: shift_start_chars inherited 240,000 from trans_a, making delta_chars == 0!
        trans_b = self.base / "trans_b.jsonl"
        trans_b.write_text(json.dumps({"content": "B" * 240_000}) + "\n", encoding="utf-8")
        _, ok_b, reason_b = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-B",
                "transcriptPath": str(trans_b),
                "modelName": "auto",
                "toolCall": {"name": "write_file", "args": {"Path": str(self.project / "src" / "app.py")}},
            }
        )
        self.assertFalse(
            ok_b,
            f"Shift #2 with a new 240k-char transcript MUST trigger 40% cap (shift_start_chars must reset on new transcript path)! Got allow={ok_b} ({reason_b})",
        )

    def test_blocked_conversation_cannot_invoke_mutating_mcp_tools_and_claude_matches_mcp(self) -> None:
        st = state.load_state(self.project)
        st["blocked_conversation_ids"] = ["conv-blocked-99"]
        state.save_state(self.project, st)

        # Blocked session MUST be denied on start_task / finalize_delivery / propose_plan!
        for denied_mcp in (
            f"mcp__{brand.MCP_SERVER_NAME}__start_task",
            f"mcp__{brand.MCP_SERVER_NAME}__finalize_delivery",
            f"mcp__{brand.MCP_SERVER_NAME}__propose_plan",
        ):
            _, allow_mcp, _ = hook_guard.evaluate_hook(
                {
                    "tool_name": denied_mcp,
                    "cwd": str(self.project),
                    "session_id": "conv-blocked-99",
                    "tool_input": {},
                }
            )
            self.assertFalse(allow_mcp, f"Blocked session must NOT bypass hook_guard on {denied_mcp}!")

        # Read-only status & handoff remain allowed so agent can inspect status cleanly
        _, allow_status, _ = hook_guard.evaluate_hook(
            {
                "tool_name": f"mcp__{brand.MCP_SERVER_NAME}__get_status",
                "cwd": str(self.project),
                "session_id": "conv-blocked-99",
                "tool_input": {},
            }
        )
        self.assertTrue(allow_status)

        # Claude Code init MUST configure PreToolUse matcher so mcp__* tools are actually intercepted!
        cli_proj = self.base / "claude_mcp_hook_proj"
        cli_proj.mkdir()
        rc = cli.main(["init", "--target", "claude", "--project", str(cli_proj)])
        self.assertEqual(rc, 0)
        settings = json.loads((cli_proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
        matcher = settings["hooks"]["PreToolUse"][0].get("matcher", "")
        import re

        sample_mcp = f"mcp__{brand.MCP_SERVER_NAME}__start_task"
        matches = (matcher in ("*", ".*", "")) or bool(re.search(matcher, sample_mcp))
        self.assertTrue(matches, f"Claude PreToolUse matcher '{matcher}' failed to match '{sample_mcp}'!")

    def test_concurrent_state_mutations_lose_zero_updates(self) -> None:
        self.assertTrue(hasattr(state, "mutate_state"), "state.mutate_state helper must exist")
        barrier = threading.Barrier(20)
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                barrier.wait(timeout=5)

                def _apply(s: dict) -> None:
                    items = list(s.get("concurrent_items") or [])
                    items.append(f"item-{idx}")
                    s["concurrent_items"] = items

                state.mutate_state(self.project, _apply)  # type: ignore[attr-defined]
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        final_state = state.load_state(self.project)
        self.assertEqual(len(final_state.get("concurrent_items") or []), 20)


if __name__ == "__main__":
    unittest.main()
