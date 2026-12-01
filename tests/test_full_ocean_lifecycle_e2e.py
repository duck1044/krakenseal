"""Full end-to-end lifecycle tests for `full_ocean`, Gate UI CSP/Host/Origin hardening, Consultant REVISE override protection, and Claude subagent MCP tool access."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from krakenseal import brand, cli, gate_ui, hook_guard, mcp_server, security, state


class TestFullOceanLifecycleE2E(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "full_ocean_e2e"
        self.project.mkdir()
        (self.project / "src").mkdir()
        (self.project / "tests").mkdir()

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

    def _mcp(self, conv_id: str, tool_name: str, args: dict | None = None) -> dict:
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

    def test_full_ocean_lifecycle_clean_path_without_wasting_conditional_sessions(self) -> None:
        # 1. Kraken proposes full_ocean plan -> enters awaiting_plan_audit
        p = self._mcp(
            "conv-kraken",
            "propose_plan",
            {
                "goal": "Build authenticated greeting service",
                "summary": "Create src/service.py and tests/test_service.py",
                "allowed_paths": ["src/", "tests/"],
                "deliverables": ["src/service.py", "tests/test_service.py"],
                "verify_commands": [f'"{sys.executable}" -m unittest discover -s tests'],
                "preset": "full_ocean",
                "agent_limit": 5,
            },
        )
        self.assertTrue(p["ok"], p)
        self.assertEqual(p["phase"], "awaiting_plan_audit")

        # 2. 3 independent Consultants score plan -> board recommends REVISE on >=2 REVISE votes -> test override rule!
        self._mcp("conv-c1", "submit_plan_audit", {"score": 5, "verdict": "REVISE", "summary": "Add empty name check", "gaps": ["Empty name"]})
        self._mcp("conv-c2", "submit_plan_audit", {"score": 5, "verdict": "REVISE", "summary": "Validate input", "risks": ["Blank user"]})
        c3 = self._mcp("conv-c3", "submit_plan_audit", {"score": 8, "verdict": "APPROVE", "summary": "Good structure"})
        self.assertTrue(c3["board_completed"])
        self.assertEqual(c3["board_verdict"], "REVISE")

        # Silent approval without note MUST be blocked when Consultant Board advised REVISE!
        silent_apr = gate_ui._apply_human_action(self.project, "approve_plan", note="")
        self.assertFalse(silent_apr["ok"])
        self.assertIn("REVISE", silent_apr["error"])

        # Explicit human override note stamps approval cleanly!
        noted_apr = gate_ui._apply_human_action(
            self.project,
            "approve_plan",
            note="Approved with condition: include empty-name guard.",
        )
        self.assertTrue(noted_apr["ok"], noted_apr)

        # 3. Dolphin submits verified research brief (read-only)
        self._mcp("conv-dolphin", "start_task", {"role": "dolphin", "mode": "research"})
        rb = self._mcp(
            "conv-dolphin",
            "submit_research_brief",
            {
                "topic": "Service greeting edge cases",
                "findings": ["Strip whitespace and default to Guest when empty"],
                "sources": ["src/ (new module spec)"],
            },
        )
        self.assertTrue(rb["ok"], rb)

        # 4. Sharks implements code + tests (receives Dolphin brief in start_task!)
        s_sharks = self._mcp("conv-sharks", "start_task", {"role": "sharks"})
        self.assertTrue(s_sharks["ok"], s_sharks)
        self.assertEqual(len(s_sharks["dolphin_research_briefs"]), 1)

        (self.project / "src" / "service.py").write_text(
            "def greet_user(name: str) -> str:\n"
            "    clean = (name or '').strip() or 'Guest'\n"
            "    return f'Welcome, {clean}!'\n",
            encoding="utf-8",
        )
        (self.project / "tests" / "test_service.py").write_text(
            "import unittest\nfrom src.service import greet_user\n\n"
            "class TService(unittest.TestCase):\n"
            "    def test_named_and_blank(self):\n"
            "        self.assertEqual(greet_user('Ahmed'), 'Welcome, Ahmed!')\n"
            "        self.assertEqual(greet_user('   '), 'Welcome, Guest!')\n",
            encoding="utf-8",
        )

        # 5. Evidence Court -> PASS via structured unittest runner
        court_res = self._mcp("conv-sharks", "run_court")
        self.assertEqual(court_res["verdict"], "PASS", court_res)
        self.assertEqual(court_res["tests_detected"], 1)

        # 6. Whale Shark submits independent review -> APPROVE
        rev_res = self._mcp(
            "conv-whale-shark",
            "submit_review",
            {"verdict": "APPROVE", "summary": "Both named and blank edge cases verified."},
        )
        self.assertTrue(rev_res["ok"], rev_res)

        # 7. Finalize delivery succeeds WITHOUT forcing conditional Fixer, Orca, or Ancient Whale sessions!
        fin = self._mcp("conv-kraken", "finalize_delivery")
        self.assertTrue(fin["ok"], fin)
        self.assertEqual(fin["phase"], "awaiting_delivery_approval")

        # Post-finalize file deletion is STILL caught inside human accept_delivery!
        (self.project / "src" / "service.py").unlink()
        tampered_accept = gate_ui._apply_human_action(self.project, "accept_delivery")
        self.assertFalse(tampered_accept["ok"])
        self.assertIn("MISSING_DELIVERABLE", tampered_accept["error"])

        # Restore exact verified content -> human accept_delivery succeeds!
        (self.project / "src" / "service.py").write_text(
            "def greet_user(name: str) -> str:\n"
            "    clean = (name or '').strip() or 'Guest'\n"
            "    return f'Welcome, {clean}!'\n",
            encoding="utf-8",
        )
        clean_accept = gate_ui._apply_human_action(self.project, "accept_delivery")
        self.assertTrue(clean_accept["ok"], clean_accept)
        self.assertEqual(state.load_state(self.project)["phase"], "delivered")

    def test_gate_ui_csp_host_dns_rebinding_origin_guard_and_claude_subagent_mcp_access(self) -> None:
        # 1. Verify Claude Code generated read-only subagent templates do NOT strip MCP tools via `tools: Read, Grep, Glob`!
        rc = cli.main(["init", "--target", "claude", "--project", str(self.project)])
        self.assertEqual(rc, 0)
        for ro_agent in ("reviewer", "consultants", "ancient_whale", "blue_whale", "white_dolphin", "shrimp"):
            txt = (self.project / ".claude" / "agents" / f"{ro_agent}.md").read_text(encoding="utf-8")
            self.assertNotIn("tools: Read, Grep, Glob", txt, f"{ro_agent}.md must not strip MCP tools via tools allowlist!")
            self.assertIn("disallowedTools: Write, Edit", txt)

        # 2. Verify GateHTTPServer enforces CSP, Host header check, and Origin check!
        p = self.disp.call_tool(
            "propose_plan",
            {"goal": "UI security test", "summary": "Check CSP/Origin/Host", "allowed_paths": ["src/"]},
        )
        token = security.issue_nonce(self.project, purpose="plan", payload_hash=p["plan_sha256"])

        httpd = gate_ui.GateHTTPServer(self.project, idle_timeout=30)
        port = int(httpd.server_address[1])
        t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            # Valid GET includes strict Content-Security-Policy and honest role badges!
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/?token={token}", timeout=3) as resp:
                csp = resp.headers.get("Content-Security-Policy", "")
                self.assertIn("default-src 'none'", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                html_body = resp.read().decode("utf-8")
                self.assertIn("مفروض بالكود", html_body)
                self.assertIn("دور تنسيقي بالبرومبت", html_body)

            # DNS rebinding Host attack -> 403 Forbidden!
            req_evil_host = urllib.request.Request(
                f"http://127.0.0.1:{port}/health",
                headers={"Host": "evil-rebind.attacker.com"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_host:
                urllib.request.urlopen(req_evil_host, timeout=3)
            self.assertEqual(ctx_host.exception.code, 403)

            # Cross-origin POST attack -> 403 Forbidden WITHOUT consuming valid nonce!
            req_evil_origin = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/action",
                data=json.dumps({"token": token, "action": "approve_plan"}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Origin": "https://evil.example.com",
                },
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_orig:
                urllib.request.urlopen(req_evil_origin, timeout=3)
            self.assertEqual(ctx_orig.exception.code, 403)

            # Legitimate loopback Origin succeeds!
            req_good_origin = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/action",
                data=json.dumps(
                    {
                        "token": token,
                        "action": "approve_plan",
                        "expected_plan_sha256": p["plan_sha256"],
                        "strict_terminal_mode": True,
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Origin": f"http://127.0.0.1:{port}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req_good_origin, timeout=3) as r_ok:
                out_ok = json.loads(r_ok.read().decode("utf-8"))
                self.assertTrue(out_ok["ok"])
                self.assertTrue(out_ok["strict_terminal_mode"])
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
