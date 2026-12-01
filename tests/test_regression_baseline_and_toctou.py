"""Adversarial regression suite for baseline snapshot pinning, TOCTOU set equality, deliverables, fake pass output, quick_fix gate, and MCP protocol negotiation."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, court, gate_ui, hook_guard, mcp_server, security, state


class TestRegressionBaselineAndToctou(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "reg_proj"
        self.project.mkdir()
        (self.project / "src").mkdir()
        (self.project / "tests").mkdir()
        (self.project / "src" / "existing.py").write_text("VALUE = 1\n", encoding="utf-8")
        (self.project / "src" / "keep_me.py").write_text("KEEP = True\n", encoding="utf-8")
        (self.project / "src" / "obsolete.py").write_text("OLD = True\n", encoding="utf-8")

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

    def test_mcp_protocol_negotiation_and_empty_resource_prompt_lists(self) -> None:
        """Protect pre-existing uncommitted MCP protocol negotiation & list handlers."""
        disp = mcp_server.MCPDispatcher(default_root=self.project)
        for ver in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"):
            resp = disp.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": ver}}
            )
            self.assertIsNotNone(resp)
            self.assertEqual(resp["result"]["protocolVersion"], ver)

        fallback = disp.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}
        )
        self.assertEqual(fallback["result"]["protocolVersion"], mcp_server.PROTOCOL_VERSION)

        res_list = disp.handle_jsonrpc({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}})
        self.assertEqual(res_list["result"], {"resources": []})

        prm_list = disp.handle_jsonrpc({"jsonrpc": "2.0", "id": 4, "method": "prompts/list", "params": {}})
        self.assertEqual(prm_list["result"], {"prompts": []})

    def test_repeated_start_task_never_overwrites_baseline_or_resets_implementer_isolation(self) -> None:
        disp = mcp_server.MCPDispatcher(default_root=self.project)
        disp.call_tool(
            "propose_plan",
            {
                "goal": "Pin baseline snapshot across repeated start_task",
                "summary": "Only src/existing.py is allowed",
                "allowed_paths": ["src/existing.py"],
                "preset": "balanced",
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")

        s1 = disp.call_tool("start_task", {"role": "implementer"})
        self.assertTrue(s1["ok"])
        baseline_id = s1.get("plan_baseline_snapshot_id") or s1["task_snapshot_id"]

        # Record implementer session conv-impl-1 via hook_guard
        _, ok_w, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-impl-1",
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": str(self.project / "src" / "existing.py")},
                },
            }
        )
        self.assertTrue(ok_w)

        # Sneaky out-of-scope file created before calling start_task(implementer) a second time!
        (self.project / "sneaky_outside.txt").write_text("exfiltrated\n", encoding="utf-8")

        s2 = disp.call_tool("start_task", {"role": "implementer"})
        self.assertTrue(s2["ok"])
        self.assertEqual(s2.get("plan_baseline_snapshot_id"), baseline_id)
        self.assertEqual(s2["task_snapshot_id"], baseline_id)

        # Court MUST still see sneaky_outside.txt from the original plan baseline!
        c_res = court.run_evidence_court(self.project)
        self.assertEqual(c_res["verdict"], "FAIL")
        scope_files = [f["file"] for f in c_res["findings"] if f["code"] == "SCOPE_CREEP"]
        self.assertIn("sneaky_outside.txt", scope_files)

        # Fixer isolation MUST still reject conv-impl-1 even after repeated start_task(implementer)!
        disp.call_tool("start_task", {"role": "fixer"})
        _, allow_same_fixer, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-impl-1",
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": str(self.project / "src" / "existing.py")},
                },
            }
        )
        self.assertFalse(allow_same_fixer, "Repeated start_task(implementer) must NOT clear Fixer session isolation!")

    def test_missing_deliverables_post_court_delete_and_restore_fail_closed(self) -> None:
        disp = mcp_server.MCPDispatcher(default_root=self.project)
        disp.call_tool(
            "propose_plan",
            {
                "goal": "Deliverable & TOCTOU check",
                "summary": "Create src/feature.py and remove src/obsolete.py",
                "allowed_paths": ["src/"],
                "deliverables": ["src/feature.py"],
                "preset": "quick_fix",
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")
        disp.call_tool("start_task", {"role": "implementer"})

        # 1. Missing deliverable -> FAIL with MISSING_DELIVERABLE
        (self.project / "src" / "existing.py").write_text("VALUE = 2\n", encoding="utf-8")
        c_missing = court.run_evidence_court(self.project)
        self.assertEqual(c_missing["verdict"], "FAIL")
        codes = {f["code"] for f in c_missing["findings"]}
        self.assertIn("MISSING_DELIVERABLE", codes)

        # 2. Create deliverable AND delete src/obsolete.py -> Court SYNTAX_ONLY
        (self.project / "src" / "feature.py").write_text("def feat():\n    return 42\n", encoding="utf-8")
        (self.project / "src" / "obsolete.py").unlink()
        c_ok = court.run_evidence_court(self.project)
        self.assertEqual(c_ok["verdict"], "SYNTAX_ONLY", c_ok)

        # 3. Post-court deletion of an untouched existing file (src/keep_me.py) -> TOCTOU MUST FAIL!
        (self.project / "src" / "keep_me.py").unlink()
        ok_del, msg_del, _ = court.verify_toctou(self.project)
        self.assertFalse(ok_del)
        self.assertIn("TOCTOU", msg_del)

        # Restore keep_me.py, then test post-court restoration of deleted file (src/obsolete.py) -> TOCTOU MUST FAIL!
        (self.project / "src" / "keep_me.py").write_text("KEEP = True\n", encoding="utf-8")
        self.assertTrue(court.verify_toctou(self.project)[0])

        (self.project / "src" / "obsolete.py").write_text("OLD = True\n", encoding="utf-8")
        ok_rest, msg_rest, _ = court.verify_toctou(self.project)
        self.assertFalse(ok_rest, "Restoring a deleted file after run_court must fail TOCTOU set equality!")
        self.assertIn("TOCTOU", msg_rest)

    def test_fake_1_passed_script_and_syntax_only_quick_fix_cannot_auto_deliver(self) -> None:
        fake_runner = self.project / "fake_check.py"
        fake_runner.write_text('print("1 passed in 0.01s")\n', encoding="utf-8")

        disp = mcp_server.MCPDispatcher(default_root=self.project)
        disp.call_tool(
            "propose_plan",
            {
                "goal": "Block fake stdout pass & SYNTAX_ONLY auto-delivery",
                "summary": "Update src/existing.py",
                "allowed_paths": ["src/existing.py", "fake_check.py"],
                "verify_commands": [f'"{sys.executable}" fake_check.py'],
                "preset": "quick_fix",
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")
        disp.call_tool("start_task", {"role": "implementer"})
        (self.project / "src" / "existing.py").write_text("VALUE = 99\n", encoding="utf-8")

        c_res = court.run_evidence_court(self.project)
        # Custom script printing '1 passed' MUST NOT count as automated tests or verdict PASS!
        self.assertEqual(c_res["tests_detected"], 0)
        self.assertNotEqual(c_res["verdict"], "PASS")

        fin = disp.call_tool("finalize_delivery")
        self.assertTrue(fin["ok"], fin)
        self.assertFalse(fin.get("auto_delivered", False), "SYNTAX_ONLY / custom cmd must NEVER auto-deliver!")
        self.assertEqual(fin["phase"], "awaiting_delivery_approval")


if __name__ == "__main__":
    unittest.main()
