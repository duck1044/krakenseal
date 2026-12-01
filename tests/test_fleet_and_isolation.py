"""Comprehensive tests for Hook Call Tickets, parallel per-conversation permission isolation, Whale Shark review -> Blue Shark -> Orca chain, 3-Consultant board, 2-of-3 Ancient Whale quorum, White Dolphin auto-lessons, and Blue Whale DAG validation."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, court, gate_ui, hook_guard, mcp_server, state


class TestFleetAndIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "fleet_proj"
        self.project.mkdir()
        (self.project / "src").mkdir()
        (self.project / "tests").mkdir()
        (self.project / "src" / "app.py").write_text("def calc(x):\n    return x\n", encoding="utf-8")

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
        self.disp = mcp_server.MCPDispatcher(default_root=self.project)

    def tearDown(self) -> None:
        gate_ui.stop_ui_server(self.project)
        self.env_patch.stop()
        self._tmp.cleanup()

    def _call_mcp_with_hook(self, conv_id: str, tool_name: str, args: dict | None = None) -> dict:
        """Simulate real host execution: PreToolUse hook fires first, then MCP server executes."""
        payload = {
            "hookEventName": "PreToolUse",
            "cwd": str(self.project),
            "conversationId": conv_id,
            "toolCall": {
                "name": f"mcp_{brand.MCP_SERVER_NAME}_{tool_name}",
                "args": dict(args or {}),
            },
        }
        _, allowed, reason = hook_guard.evaluate_hook(payload)
        if not allowed:
            return {"ok": False, "hook_denied": True, "error": reason}
        return self.disp.call_tool(tool_name, args or {})

    def test_parallel_per_conversation_isolation_and_disjoint_write_scopes(self) -> None:
        p = self._call_mcp_with_hook(
            "conv-kraken",
            "propose_plan",
            {
                "goal": "Parallel Sharks + Research Dolphin",
                "summary": "Sharks write src/a.py while Dolphin researches read-only or writes src/b.py",
                "allowed_paths": ["src/"],
                "preset": "custom",
                "custom_roles": ["kraken", "sharks", "dolphin", "whale_shark"],
                "agent_limit": 4,
            },
        )
        self.assertTrue(p["ok"], p)
        gate_ui._apply_human_action(self.project, "approve_plan")

        # 1. Sharks enters scoped write on src/a.py in conv-shark-1
        s_shark = self._call_mcp_with_hook(
            "conv-shark-1",
            "start_task",
            {"role": "sharks", "scoped_paths": ["src/a.py"]},
        )
        self.assertTrue(s_shark["ok"], s_shark)

        # 2. Overlapping parallel writer in conv-dolphin-bad MUST be rejected with PARALLEL_WRITE_CONFLICT!
        s_conflict = self._call_mcp_with_hook(
            "conv-dolphin-bad",
            "start_task",
            {"role": "dolphin", "mode": "task", "scoped_paths": ["src/a.py"]},
        )
        self.assertFalse(s_conflict["ok"])
        self.assertIn("PARALLEL_WRITE_CONFLICT", s_conflict["error"])

        # 3. Disjoint parallel writer on src/b.py succeeds!
        s_disjoint = self._call_mcp_with_hook(
            "conv-dolphin-task",
            "start_task",
            {"role": "dolphin", "mode": "task", "scoped_paths": ["src/b.py"]},
        )
        self.assertTrue(s_disjoint["ok"], s_disjoint)

        # 4. Read-only Research Dolphin enters concurrently in conv-dolphin-ro
        s_ro = self._call_mcp_with_hook(
            "conv-dolphin-ro",
            "start_task",
            {"role": "dolphin", "mode": "research"},
        )
        self.assertTrue(s_ro["ok"], s_ro)
        self.assertTrue(s_ro["read_only"])

        # Even though global phase is now 'reviewing' from s_ro, conv-shark-1 STILL writes src/a.py,
        # cannot write src/b.py, AND conv-dolphin-ro CANNOT write anything!
        _, ok_shark_a, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-shark-1",
                "toolCall": {"name": "write_file", "args": {"Path": str(self.project / "src" / "a.py")}},
            }
        )
        self.assertTrue(ok_shark_a, "conv-shark-1 must retain write permission on src/a.py despite concurrent read-only Dolphin!")

        _, ok_shark_b, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-shark-1",
                "toolCall": {"name": "write_file", "args": {"Path": str(self.project / "src" / "b.py")}},
            }
        )
        self.assertFalse(ok_shark_b, "conv-shark-1 must be blocked from writing outside its narrowed scoped_paths!")

        _, ok_ro_write, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-dolphin-ro",
                "toolCall": {"name": "write_file", "args": {"Path": str(self.project / "src" / "a.py")}},
            }
        )
        self.assertFalse(ok_ro_write, "Read-only research Dolphin must NEVER be allowed to edit files!")

    def test_consultants_blind_board_and_blue_whale_dag_validation(self) -> None:
        # Propose plan with Consultants -> enters awaiting_plan_audit (no premature Gate UI!)
        p = self._call_mcp_with_hook(
            "conv-kraken",
            "propose_plan",
            {
                "goal": "Full Ocean Audited Feature",
                "summary": "Build feature with 3-advisor plan audit",
                "allowed_paths": ["src/", "tests/"],
                "preset": "custom",
                "custom_roles": ["kraken", "consultants", "blue_whale", "sharks"],
            },
        )
        self.assertTrue(p["ok"], p)
        self.assertEqual(p["phase"], "awaiting_plan_audit")

        # Consultant 1 submits -> blind response (no peer scores leaked)
        c1 = self._call_mcp_with_hook(
            "conv-cons-1",
            "submit_plan_audit",
            {"score": 8, "verdict": "APPROVE", "summary": "Solid scope", "risks": ["Edge case 0"]},
        )
        self.assertTrue(c1["ok"], c1)
        self.assertFalse(c1["board_completed"])
        self.assertNotIn("average_score", c1)

        # Duplicate vote from conv-cons-1 MUST be rejected!
        c1_dup = self._call_mcp_with_hook(
            "conv-cons-1",
            "submit_plan_audit",
            {"score": 10, "verdict": "APPROVE", "summary": "Sybil attack"},
        )
        self.assertFalse(c1_dup["ok"])

        # Status during blind collection MUST hide peer scores/entries!
        st_mid = self._call_mcp_with_hook("conv-cons-2", "get_status")
        self.assertEqual(st_mid["role_outputs"]["consultants"]["status"], "collecting_blind")
        self.assertNotIn("entries", st_mid["role_outputs"]["consultants"])

        # Consultants 2 & 3 complete the board -> transitions automatically to awaiting_approval!
        c2 = self._call_mcp_with_hook(
            "conv-cons-2",
            "submit_plan_audit",
            {"score": 9, "verdict": "APPROVE", "summary": "Good tests", "gaps": ["Add negative input test"]},
        )
        self.assertFalse(c2["board_completed"])
        c3 = self._call_mcp_with_hook(
            "conv-cons-3",
            "submit_plan_audit",
            {"score": 7, "verdict": "APPROVE", "summary": "Clean"},
        )
        self.assertTrue(c3["board_completed"])
        self.assertEqual(c3["average_score"], 8.0)
        self.assertEqual(c3["board_verdict"], "APPROVE")
        self.assertEqual(state.load_state(self.project)["phase"], "awaiting_approval")

        gate_ui._apply_human_action(self.project, "approve_plan")

        # Blue Whale DAG validator: rejects cycles & overlapping parallel writes, accepts valid DAG!
        bad_cycle = self._call_mcp_with_hook(
            "conv-bw",
            "submit_execution_map",
            {
                "tasks": [
                    {"id": "t1", "depends_on": ["t2"], "write_paths": ["src/a.py"]},
                    {"id": "t2", "depends_on": ["t1"], "write_paths": ["src/b.py"]},
                ]
            },
        )
        self.assertFalse(bad_cycle["ok"])
        self.assertIn("DEPENDENCY_CYCLE", bad_cycle["error"])

        bad_overlap = self._call_mcp_with_hook(
            "conv-bw",
            "submit_execution_map",
            {
                "tasks": [
                    {"id": "t1", "depends_on": [], "write_paths": ["src/shared.py"]},
                    {"id": "t2", "depends_on": [], "write_paths": ["src/shared.py"]},
                ]
            },
        )
        self.assertFalse(bad_overlap["ok"])
        self.assertIn("PARALLEL_WRITE_CONFLICT", bad_overlap["error"])

        good_dag = self._call_mcp_with_hook(
            "conv-bw",
            "submit_execution_map",
            {
                "tasks": [
                    {"id": "t1", "depends_on": [], "write_paths": ["src/shared.py"]},
                    {"id": "t2", "depends_on": ["t1"], "write_paths": ["src/shared.py"]},
                    {"id": "t3", "depends_on": [], "write_paths": ["tests/test_shared.py"]},
                ]
            },
        )
        self.assertTrue(good_dag["ok"], good_dag)

    def test_reviewer_fixer_3_strike_orca_escalation_and_ancient_whale_quorum(self) -> None:
        self._call_mcp_with_hook(
            "conv-kraken",
            "propose_plan",
            {
                "goal": "Build verified calc",
                "summary": "Implement calc + tests",
                "allowed_paths": ["src/", "tests/"],
                "verify_commands": [f'"{sys.executable}" -m unittest discover -s tests'],
                "preset": "balanced",
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")

        # Sharks implements in conv-impl-1
        self._call_mcp_with_hook("conv-impl-1", "start_task", {"role": "sharks"})
        (self.project / "src" / "app.py").write_text("def calc(x):\n    return x * 2\n", encoding="utf-8")
        (self.project / "tests" / "test_app.py").write_text(
            "import unittest\nfrom src.app import calc\n"
            "class T(unittest.TestCase):\n"
            "    def test_c(self):\n"
            "        self.assertEqual(calc(3), 6)\n",
            encoding="utf-8",
        )
        c_res = self._call_mcp_with_hook("conv-impl-1", "run_court")
        self.assertEqual(c_res["verdict"], "PASS")

        # Attack 1: Calling start_task(role="reviewer") alone MUST NOT satisfy delivery!
        self._call_mcp_with_hook("conv-rev-1", "start_task", {"role": "reviewer"})
        fin_no_report = self._call_mcp_with_hook("conv-kraken", "finalize_delivery")
        self.assertFalse(fin_no_report["ok"])

        # Attack 2: Calling submit_review from implementer session conv-impl-1 MUST BE REJECTED!
        self_rev = self._call_mcp_with_hook(
            "conv-impl-1",
            "submit_review",
            {"verdict": "APPROVE", "summary": "Self-review attempt"},
        )
        self.assertFalse(self_rev["ok"])
        self.assertIn("isolation", self_rev["error"].lower())

        # Attack 3: Calling submit_review WITHOUT Hook Ticket when hook_seen==True MUST FAIL CLOSED!
        raw_bypass = self.disp.call_tool("submit_review", {"verdict": "APPROVE", "summary": "No hook ticket"})
        self.assertFalse(raw_bypass["ok"])
        self.assertIn("Hook Ticket", raw_bypass["error"])

        # 3 consecutive Reviewer CHANGES_REQUIRED rejections MUST trip halted_3_strikes -> Orca even when Court passed!
        for attempt in (1, 2, 3):
            r_chg = self._call_mcp_with_hook(
                f"conv-rev-{attempt}",
                "submit_review",
                {
                    "verdict": "CHANGES_REQUIRED",
                    "summary": f"Edge case missing #{attempt}",
                    "findings": [f"src/app.py:1 handle None input (attempt {attempt})"],
                },
            )
            self.assertTrue(r_chg["ok"], r_chg)
            self.assertEqual(r_chg["fixer_attempts"], attempt)
            if attempt < 3:
                self.assertFalse(r_chg["halted_3_strikes"])
                self._call_mcp_with_hook(f"conv-fixer-{attempt}", "start_task", {"role": "fixer"})
                self._call_mcp_with_hook(f"conv-fixer-{attempt}", "run_court")
            else:
                self.assertTrue(r_chg["halted_3_strikes"])

        self.assertEqual(state.load_state(self.project)["phase"], "halted_3_strikes")
        self.assertEqual(state.load_state(self.project)["escalation_recommended"], "orca")

        # Human escalates to Orca -> Orca resolves in fresh session -> White Dolphin auto-captures lesson!
        gate_ui._apply_human_action(self.project, "reset_strikes")
        s_orca = self._call_mcp_with_hook("conv-orca-fresh", "start_task", {"role": "orca"})
        self.assertTrue(s_orca["ok"], s_orca)

        (self.project / "src" / "app.py").write_text(
            "def calc(x):\n    return 0 if x is None else x * 2\n",
            encoding="utf-8",
        )
        res_orca = self._call_mcp_with_hook(
            "conv-orca-fresh",
            "submit_orca_resolution",
            {
                "root_cause": "Missing None guard in calc()",
                "fix_summary": "Added None check returning 0",
            },
        )
        self.assertTrue(res_orca["ok"], res_orca)

        c_after = self._call_mcp_with_hook("conv-orca-fresh", "run_court")
        self.assertEqual(c_after["verdict"], "PASS")
        # White Dolphin MUST have automatically recorded the resolved failure lesson!
        lessons = state.load_lessons(self.project)
        self.assertGreaterEqual(len(lessons), 1)

        # Open Ancient Whale contradiction claim -> blocks finalize_delivery until 2-of-3 quorum clears it!
        clm = self._call_mcp_with_hook(
            "conv-rev-final",
            "open_contradiction_claim",
            {"claim_id": "clm-none", "claim_summary": "Verify None return contract"},
        )
        self.assertTrue(clm["ok"])
        self._call_mcp_with_hook(
            "conv-rev-final",
            "submit_review",
            {"verdict": "APPROVE", "summary": "Clean fix verified"},
        )

        fin_blocked_claim = self._call_mcp_with_hook("conv-kraken", "finalize_delivery")
        self.assertFalse(fin_blocked_claim["ok"])
        self.assertIn("clm-none", fin_blocked_claim["error"])

        # Duplicate vote from same session rejected; 2 NO_CONTRADICTION + 1 CONTRADICTION_CONFIRMED -> cleared!
        v1 = self._call_mcp_with_hook(
            "conv-whale-1",
            "submit_quorum_vote",
            {"claim_id": "clm-none", "vote": "NO_CONTRADICTION", "evidence": "src/app.py:2 returns 0"},
        )
        self.assertTrue(v1["ok"])
        self.assertFalse(v1["quorum_completed"])

        v_dup = self._call_mcp_with_hook(
            "conv-whale-1",
            "submit_quorum_vote",
            {"claim_id": "clm-none", "vote": "NO_CONTRADICTION", "evidence": "dup"},
        )
        self.assertFalse(v_dup["ok"])

        v2 = self._call_mcp_with_hook(
            "conv-whale-2",
            "submit_quorum_vote",
            {"claim_id": "clm-none", "vote": "CONTRADICTION_CONFIRMED", "evidence": "Expected ValueError"},
        )
        self.assertFalse(v2["quorum_completed"])

        v3 = self._call_mcp_with_hook(
            "conv-whale-3",
            "submit_quorum_vote",
            {"claim_id": "clm-none", "vote": "NO_CONTRADICTION", "evidence": "Matches spec"},
        )
        self.assertTrue(v3["quorum_completed"])
        self.assertEqual(v3["status"], "cleared")
        self.assertEqual(v3["quorum_decision"], "NO_CONTRADICTION")

        # Now finalize_delivery succeeds cleanly!
        fin_ok = self._call_mcp_with_hook("conv-kraken", "finalize_delivery")
        self.assertTrue(fin_ok["ok"], fin_ok)
        self.assertEqual(fin_ok["phase"], "awaiting_delivery_approval")

    def test_delegation_seat_limit_and_strict_terminal_mode_enforced(self) -> None:
        self._call_mcp_with_hook(
            "conv-kraken",
            "propose_plan",
            {
                "goal": "Strict terminal & seat limit",
                "summary": "Limit seats to 2 and lock terminal",
                "allowed_paths": ["src/"],
                "verify_commands": [f'"{sys.executable}" -m unittest discover -s tests'],
                "preset": "quick_fix",
                "agent_limit": 2,
                "strict_terminal_mode": True,
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")
        self._call_mcp_with_hook("conv-impl", "start_task", {"role": "implementer"})

        # Strict terminal mode blocks arbitrary non-readonly commands, allows git status & approved verify_commands!
        _, ok_ro_cmd, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-impl",
                "toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}},
            }
        )
        self.assertTrue(ok_ro_cmd)

        _, ok_arb_cmd, msg_arb = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-impl",
                "toolCall": {"name": "run_command", "args": {"CommandLine": "pip list"}},
            }
        )
        self.assertFalse(ok_arb_cmd)
        self.assertIn("strict_terminal_mode", msg_arb)

        # Delegation seat limit = 2: first 2 subagent delegations pass, 3rd concurrent delegation is denied!
        for seat in (1, 2):
            _, ok_del, _ = hook_guard.evaluate_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(self.project),
                    "conversationId": "conv-kraken",
                    "toolCall": {"name": "invoke_subagent", "args": {"TypeName": "research", "Prompt": f"Task {seat}"}},
                }
            )
            self.assertTrue(ok_del)

        _, ok_del_3, msg_del_3 = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-kraken",
                "toolCall": {"name": "invoke_subagent", "args": {"TypeName": "research", "Prompt": "Task 3 overflow"}},
            }
        )
        self.assertFalse(ok_del_3)
        self.assertIn("agent_limit", msg_del_3)

    def test_hermes_audit_regressions_stale_court_auto_lessons_and_cross_cwd_binding(self) -> None:
        outside_cwd = self.base / "outside_home"
        outside_cwd.mkdir(parents=True, exist_ok=True)

        # 1. Plan 1 runs court, then Plan 2 propose_plan MUST clear state["last_court"] & last_court.json!
        self._call_mcp_with_hook(
            "conv-p1",
            "propose_plan",
            {
                "goal": "Plan 1",
                "summary": "Initial",
                "allowed_paths": ["src/"],
                "verify_commands": [],
                "preset": "quick_fix",
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")
        self._call_mcp_with_hook("conv-p1", "start_task", {"role": "implementer"})
        (self.project / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")
        self._call_mcp_with_hook("conv-p1", "run_court")
        self.assertTrue(court.last_court_path(self.project).is_file())
        self.assertIsNotNone(state.load_state(self.project)["last_court"])

        self._call_mcp_with_hook(
            "conv-p2",
            "propose_plan",
            {
                "goal": "Plan 2",
                "summary": "With unit tests & strict terminal",
                "allowed_paths": ["src/", "tests/"],
                "deliverables": ["src/app.py", "tests/test_app.py"],
                "verify_commands": [f'"{sys.executable}" -m unittest discover -s tests -p test_*.py'],
                "preset": "balanced",
                "strict_terminal_mode": True,
            },
        )
        self.assertIsNone(state.load_state(self.project)["last_court"])
        self.assertFalse(court.last_court_path(self.project).exists())

        gate_ui._apply_human_action(self.project, "approve_plan")
        self._call_mcp_with_hook("conv-impl-p2", "start_task", {"role": "implementer"})

        # 2. Bound session running shell command from OUTSIDE cwd (`outside_cwd`) MUST still enforce strict_terminal_mode!
        _, ok_escape, msg_escape = hook_guard.evaluate_hook(
            {
                "hook_event_name": "pre_tool_call",
                "cwd": str(outside_cwd),
                "session_id": "conv-impl-p2",
                "tool_name": "terminal",
                "tool_input": {"command": "python --version"},
            }
        )
        self.assertFalse(ok_escape, "Changing cwd outside workspace must NOT bypass strict_terminal_mode for bound session!")
        self.assertIn("strict_terminal_mode", msg_escape)

        # Unrelated session in `outside_cwd` MUST remain unaffected (fails open outside workspace)
        _, ok_unrelated, _ = hook_guard.evaluate_hook(
            {
                "hook_event_name": "pre_tool_call",
                "cwd": str(outside_cwd),
                "session_id": "conv-completely-unrelated",
                "tool_name": "terminal",
                "tool_input": {"command": "python --version"},
            }
        )
        self.assertTrue(ok_unrelated)

        # 3. White Dolphin auto-lesson waits for real PASS (not SYNTAX_ONLY) when verify_commands exist!
        (self.project / "src" / "app.py").write_text("def add(a, b):\n    pass\n", encoding="utf-8")
        fail_court = self._call_mcp_with_hook("conv-impl-p2", "run_court")
        self.assertEqual(fail_court["verdict"], "FAIL")
        self.assertEqual(len(state.load_lessons(self.project)), 0)

        # Fix stub, write empty test file -> 0 tests -> SYNTAX_ONLY -> lesson MUST NOT fire prematurely!
        (self.project / "src" / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (self.project / "tests" / "test_app.py").write_text("import unittest\n", encoding="utf-8")
        syn_court = self._call_mcp_with_hook("conv-impl-p2", "run_court")
        self.assertEqual(syn_court["verdict"], "SYNTAX_ONLY")
        self.assertEqual(len(state.load_lessons(self.project)), 0)

        # Add real test -> PASS -> lesson fires with '(PASS)'!
        (self.project / "tests" / "test_app.py").write_text(
            "import unittest\nfrom src.app import add\n"
            "class T(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(add(2, 3), 5)\n",
            encoding="utf-8",
        )
        pass_court = self._call_mcp_with_hook("conv-impl-p2", "run_court")
        self.assertEqual(pass_court["verdict"], "PASS")
        lessons = state.load_lessons(self.project)
        self.assertEqual(len(lessons), 1)
        self.assertIn("(PASS)", lessons[0]["resolution_summary"])

        # 4. Brand-new Reviewer subagent starting in `outside_cwd` WITHOUT project_root in args gets Hook Ticket!
        _, ok_rev_hook, _ = hook_guard.evaluate_hook(
            {
                "hook_event_name": "pre_tool_call",
                "cwd": str(outside_cwd),
                "session_id": "conv-fresh-reviewer-hermes",
                "tool_name": f"mcp_{brand.MCP_SERVER_NAME}_submit_review",
                "tool_input": {"verdict": "APPROVE", "summary": "Verified from outside cwd"},
            }
        )
        self.assertTrue(ok_rev_hook)
        rev_res = self.disp.call_tool(
            "submit_review",
            {"verdict": "APPROVE", "summary": "Verified from outside cwd"},
        )
        self.assertTrue(rev_res["ok"], rev_res)
        self.assertTrue(rev_res["verified_by_hook"])
        self.assertIsNotNone(state.load_state(self.project)["review_completed_court_ts"])


if __name__ == "__main__":
    unittest.main()
