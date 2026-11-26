"""Tests for all 11 Oceanic Crew roles, aliases, read-only/fresh-context enforcement, Orca 3-strike escalation, and Gate UI crew picker."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from krakenseal import brand, cli, court, gate_ui, hook_guard, mcp_server, security, state


class TestOceanCrewRoles(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "ocean_crew_proj"
        self.project.mkdir()
        (self.project / "src").mkdir()
        (self.project / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                brand.env_var("HOME"): str(self.base / "home"),
                brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
                brand.env_var("NO_BROWSER"): "1",
            },
        )
        self.env_patch.start()
        state.init_project_state(self.project)

    def tearDown(self) -> None:
        gate_ui.stop_ui_server(self.project)
        self.env_patch.stop()
        self._tmp.cleanup()

    def test_all_11_oceanic_roles_metadata_aliases_and_cli_templates(self) -> None:
        self.assertEqual(len(state.ROLES_REGISTRY), 11)
        expected_ocean_ids = {
            "kraken",
            "blue_whale",
            "orca",
            "sharks",
            "whale_shark",
            "blue_shark",
            "dolphin",
            "white_dolphin",
            "shrimp",
            "ancient_whale",
            "consultants",
        }
        actual_ocean_ids = {spec["ocean_id"] for spec in state.ROLES_REGISTRY.values()}
        self.assertEqual(actual_ocean_ids, expected_ocean_ids)

        # Every role has bilingual Simple + Technical names/descriptions
        for key, spec in state.ROLES_REGISTRY.items():
            for field in ("name_ar", "name_en", "simple_desc_ar", "simple_desc_en", "tech_desc_ar", "tech_desc_en"):
                self.assertTrue(spec.get(field), f"Role '{key}' missing '{field}'")

        # Ancient Whale has 2-of-3 quorum; Consultants has 3-advisor board; Blue Shark escalates to Orca after 3
        self.assertEqual(state.ROLES_REGISTRY["ancient_whale"]["quorum_required"], 2)
        self.assertEqual(state.ROLES_REGISTRY["ancient_whale"]["default_count"], 3)
        self.assertEqual(state.ROLES_REGISTRY["consultants"]["default_count"], 3)
        self.assertEqual(state.ROLES_REGISTRY["fixer"]["escalates_to"], "orca")
        self.assertEqual(state.ROLES_REGISTRY["fixer"]["max_attempts"], 3)

        # CLI init creates all 10 subagent templates for both Claude Code and Antigravity
        rc = cli.main(["init", "--target", "all", "--project", str(self.project)])
        self.assertEqual(rc, 0)
        for role in cli.SUBAGENT_ROLES:
            self.assertTrue((self.project / ".claude" / "agents" / f"{role}.md").is_file())
            self.assertTrue((self.project / ".agents" / "plugins" / brand.APP_NAME / "agents" / f"{role}.md").is_file())

    def test_read_only_and_fresh_context_enforcement_across_all_oceanic_roles(self) -> None:
        disp = mcp_server.MCPDispatcher(default_root=self.project)
        disp.call_tool(
            "propose_plan",
            {
                "goal": "Full Ocean Crew mission",
                "summary": "Build and verify src/app.py",
                "allowed_paths": ["src/"],
                "preset": "full_ocean",
                "agent_limit": 5,
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")

        target = str(self.project / "src" / "app.py")

        # 1. Sharks (alias for implementer) can write inside src/
        r_sharks = disp.call_tool("start_task", {"role": "sharks"})
        self.assertTrue(r_sharks["ok"])
        self.assertEqual(r_sharks["phase"], "implementing")
        self.assertEqual(r_sharks["ocean_id"], "sharks")

        _, ok_shark_write, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-sharks-1",
                "toolCall": {"name": "write_file", "args": {"Path": target}},
            }
        )
        self.assertTrue(ok_shark_write)

        # 2. ALL read-only Oceanic roles MUST be hard-blocked from writing by hook_guard!
        for ro_role in ("blue_whale", "whale_shark", "white_dolphin", "shrimp", "ancient_whale", "consultants"):
            r_ro = disp.call_tool("start_task", {"role": ro_role})
            self.assertTrue(r_ro["ok"], f"Failed entering {ro_role}: {r_ro}")
            self.assertEqual(r_ro["phase"], "reviewing")
            self.assertTrue(r_ro["read_only"])

            _, allow_write, _ = hook_guard.evaluate_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(self.project),
                    "conversationId": f"conv-{ro_role}",
                    "toolCall": {"name": "edit_file", "args": {"Path": target}},
                }
            )
            self.assertFalse(allow_write, f"Read-only role '{ro_role}' MUST NOT be allowed to edit files!")

        # 3. Blue Shark & Orca MUST enforce fresh-context isolation (cannot reuse Sharks' conv-sharks-1!)
        for fresh_role in ("blue_shark", "orca"):
            r_fr = disp.call_tool("start_task", {"role": fresh_role})
            self.assertTrue(r_fr["ok"], r_fr)
            self.assertEqual(r_fr["phase"], "fixing")
            self.assertTrue(r_fr["fresh_context_required"])

            _, allow_polluted, _ = hook_guard.evaluate_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(self.project),
                    "conversationId": "conv-sharks-1",
                    "toolCall": {"name": "edit_file", "args": {"Path": target}},
                }
            )
            self.assertFalse(allow_polluted, f"Fresh-context role '{fresh_role}' must reject Sharks' conversation!")

            _, allow_fresh, _ = hook_guard.evaluate_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(self.project),
                    "conversationId": f"conv-fresh-{fresh_role}",
                    "toolCall": {"name": "edit_file", "args": {"Path": target}},
                }
            )
            self.assertTrue(allow_fresh)

        # 4. Dolphin can perform scoped writes inside allowed_paths
        r_dol = disp.call_tool("start_task", {"role": "dolphin"})
        self.assertTrue(r_dol["ok"])
        self.assertEqual(r_dol["phase"], "implementing")

    def test_three_strike_escalation_to_orca_and_gate_ui_collapsible_crew_picker(self) -> None:
        disp = mcp_server.MCPDispatcher(default_root=self.project)
        plan_res = disp.call_tool(
            "propose_plan",
            {
                "goal": "Interactive Crew Picker Test",
                "summary": "Let founder pick Oceanic roles & agent limit in Gate UI",
                "allowed_paths": ["src/"],
                "preset": "balanced",
                "agent_limit": 2,
            },
        )
        token = security.issue_nonce(self.project, purpose="plan", payload_hash=plan_res["plan_sha256"])

        httpd = gate_ui.GateHTTPServer(self.project, idle_timeout=30)
        port = int(httpd.server_address[1])
        t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            # 1. Rendered Gate UI includes the collapsible crew drawer and all Oceanic names
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/?token={token}", timeout=3) as resp:
                html_page = resp.read().decode("utf-8")
                self.assertIn("crew-drawer", html_page)
                self.assertIn("كراكن", html_page)
                self.assertIn("الحوت الأزرق", html_page)
                self.assertIn("حوت الأوركا", html_page)
                self.assertIn("الحوت القديم", html_page)
                self.assertIn("الاستشاريون", html_page)

            # 2. Founder customizes roles + agent_limit inside Gate UI and clicks Approve
            chosen_roles = ["kraken", "blue_whale", "sharks", "whale_shark", "blue_shark", "dolphin", "consultants"]
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/action",
                data=json.dumps(
                    {
                        "token": token,
                        "action": "approve_plan",
                        "expected_plan_sha256": plan_res["plan_sha256"],
                        "selected_roles": chosen_roles,
                        "agent_limit": 7,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp2:
                res2 = json.loads(resp2.read().decode("utf-8"))
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["agent_limit"], 7)
            self.assertEqual(res2["preset"], "custom")
            self.assertIn("blue_whale", res2["roles"])
            self.assertIn("consultants", res2["roles"])

            # Verify signed approval envelope cryptographically records the founder's chosen crew & agent limit!
            st = state.load_state(self.project)
            apr = security.load_approval(self.project, st["active_approval_id"])
            self.assertEqual(apr["payload"]["agent_limit"], 7)
            self.assertIn("dolphin", apr["payload"]["roles"])

            # 3. Trigger 3 consecutive court failures -> recommends Orca -> human reset_strikes launches Orca!
            disp.call_tool("start_task", {"role": "sharks"})
            (self.project / "src" / "app.py").write_text("def broken():\n    pass\n", encoding="utf-8")
            for _ in range(3):
                court.run_evidence_court(self.project)
            st_halted = state.load_state(self.project)
            self.assertEqual(st_halted["phase"], "halted_3_strikes")
            self.assertEqual(st_halted["escalation_recommended"], "orca")

            res_esc = gate_ui._apply_human_action(self.project, "reset_strikes")
            self.assertTrue(res_esc["ok"])
            self.assertEqual(res_esc["active_role"], "orca")
            st_after = state.load_state(self.project)
            self.assertEqual(st_after["active_role"], "orca")
            self.assertIn("orca", st_after["roles"])
            self.assertEqual(st_after["phase"], "fixing")
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
