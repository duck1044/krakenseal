"""End-to-end tests: Live stdio MCP handshake (Arabic UTF-8), self-approval attacks, and Gate UI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from krakenseal import brand, gate_ui, hook_guard, mcp_server, security, state


class TestMCPAndGateE2E(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "e2e_project"
        self.project.mkdir()
        (self.project / "src").mkdir()
        (self.project / "tests").mkdir()

        self.env = {
            **os.environ,
            brand.env_var("HOME"): str(self.base / "home"),
            brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
            brand.env_var("NO_BROWSER"): "1",
            "PYTHONUTF8": "1",
        }
        self.env_patch = mock.patch.dict(os.environ, self.env)
        self.env_patch.start()
        state.init_project_state(self.project)

    def tearDown(self) -> None:
        gate_ui.stop_ui_server(self.project)
        self.env_patch.stop()
        self._tmp.cleanup()

    def test_live_stdio_mcp_handshake_with_arabic_text_and_zero_nonce_leak(self) -> None:
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "اختبار"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "propose_plan",
                    "arguments": {
                        "goal": "بناء حاسبة بسيطة باللغة العربية",
                        "summary": "إضافة دالة جمع مع اختبارات حقيقية",
                        "allowed_paths": ["src/", "tests/"],
                        "verify_commands": [f'"{sys.executable}" -m unittest discover -s tests'],
                        "preset": "balanced",
                    },
                },
            },
        ]
        stdin_text = "\n".join(json.dumps(m, ensure_ascii=False) for m in messages) + "\n"
        proc = subprocess.run(
            [
                sys.executable,
                "-X",
                "utf8",
                "-m",
                f"{brand.PACKAGE_NAME}.mcp_server",
                "--project",
                str(self.project),
            ],
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=self.env,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(responses), 4)  # notification returns no response
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], brand.MCP_SERVER_NAME)
        self.assertEqual(len(responses[2]["result"]["tools"]), len(mcp_server.TOOLS_SPEC))

        plan_payload = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertTrue(plan_payload["ok"])
        self.assertEqual(plan_payload["phase"], "awaiting_approval")

        # Verify ZERO plaintext nonce exists on disk OR in MCP output!
        secret_record = json.loads(security.get_secret_file_path(self.project).read_text(encoding="utf-8"))
        self.assertNotIn("latest_nonce", secret_record)
        self.assertNotIn("nonces", secret_record)
        nonce_hashes = secret_record.get("nonce_hashes") or {}
        self.assertGreaterEqual(len(nonce_hashes), 1)
        for digest in nonce_hashes:
            self.assertEqual(len(digest), 64)
            self.assertNotIn(digest, proc.stdout)
            self.assertNotIn(digest, proc.stderr)

    def test_self_approval_attack_blocked_and_full_human_delivery_lifecycle(self) -> None:
        dispatcher = mcp_server.MCPDispatcher(default_root=self.project)
        plan_res = dispatcher.call_tool(
            "propose_plan",
            {
                "goal": "إضافة دالة ضرب",
                "summary": "إنشاء ملف src/mul.py واختبار tests/test_mul.py",
                "allowed_paths": ["src/", "tests/"],
                "verify_commands": [f'"{sys.executable}" -m unittest discover -s tests'],
                "preset": "balanced",
            },
        )
        self.assertTrue(plan_res["ok"])

        # Start an in-process GateHTTPServer on 127.0.0.1:0 for deterministic testing
        httpd = gate_ui.GateHTTPServer(self.project, idle_timeout=60)
        port = int(httpd.server_address[1])
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()

        try:
            # Attack 1: GET / without token -> 403 Forbidden
            with self.assertRaises(urllib.error.HTTPError) as ctx1:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3)
            self.assertEqual(ctx1.exception.code, 403)

            # Attack 2: POST /api/action with forged token -> 403 Forbidden
            req_forged = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/action",
                data=json.dumps({"token": "forged_token", "action": "approve_plan"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(req_forged, timeout=3)
            self.assertEqual(ctx2.exception.code, 403)

            # Attack 3: Agent directly edits state.json to fake implementing + fake approval_id!
            st = state.load_state(self.project)
            st["phase"] = "implementing"
            st["active_approval_id"] = "apr-forged"
            state.save_state(self.project, st)
            _, allow_forged, msg_forged = hook_guard.evaluate_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(self.project),
                    "toolCall": {"name": "write_file", "args": {"Path": str(self.project / "src" / "mul.py")}},
                }
            )
            self.assertFalse(allow_forged)
            self.assertIn("approval", msg_forged.lower())

            # Restore legitimate awaiting_approval state and approve via real human nonce!
            st["phase"] = "awaiting_approval"
            st["active_approval_id"] = None
            state.save_state(self.project, st)

            real_token = security.get_or_refresh_active_nonce(
                self.project, "plan", plan_res["plan_sha256"]
            )
            # Human loads bilingual UI page and verifies both toggles exist
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/?token={real_token}", timeout=3) as r_html:
                page = r_html.read().decode("utf-8")
                self.assertIn("setDetailMode('simple')", page)
                self.assertIn("setDetailMode('technical')", page)
                self.assertIn("setLang('ar')", page)
                self.assertIn("setLang('en')", page)

            # Human clicks Approve
            req_ok = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/action",
                data=json.dumps({"token": real_token, "action": "approve_plan", "note": "توكل على الله"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_ok, timeout=3) as r_ok:
                data_ok = json.loads(r_ok.read().decode("utf-8"))
                self.assertTrue(data_ok["ok"])

            # Single-use CSRF: reusing the same token MUST fail with 403!
            with self.assertRaises(urllib.error.HTTPError) as ctx3:
                urllib.request.urlopen(req_ok, timeout=3)
            self.assertEqual(ctx3.exception.code, 403)

            # Start task -> implement -> run_court PASS -> finalize_delivery -> human accept!
            start_res = dispatcher.call_tool("start_task", {"role": "implementer"})
            self.assertTrue(start_res["ok"])
            self.assertEqual(start_res["phase"], "implementing")

            (self.project / "src" / "mul.py").write_text("def mul(a, b):\n    return a * b\n", encoding="utf-8")
            (self.project / "tests" / "test_mul.py").write_text(
                "import unittest\nfrom src.mul import mul\n"
                "class TMul(unittest.TestCase):\n"
                "    def test_mul(self):\n"
                "        self.assertEqual(mul(3, 4), 12)\n",
                encoding="utf-8",
            )

            court_res = dispatcher.call_tool("run_court")
            self.assertEqual(court_res["verdict"], "PASS", court_res)

            # Balanced preset enforces signed Whale Shark submit_review before finalize_delivery!
            fin_early = dispatcher.call_tool("finalize_delivery")
            self.assertFalse(fin_early["ok"])
            self.assertIn("review", fin_early["error"].lower())

            rev_res = dispatcher.call_tool("start_task", {"role": "reviewer"})
            self.assertTrue(rev_res["ok"], rev_res)
            self.assertEqual(rev_res["phase"], "reviewing")

            # Bare start_task(role="reviewer") MUST NOT unlock delivery without submit_review!
            fin_still_blocked = dispatcher.call_tool("finalize_delivery")
            self.assertFalse(fin_still_blocked["ok"])

            sub_rev = dispatcher.call_tool(
                "submit_review",
                {"verdict": "APPROVE", "summary": "Verified mul() and unit test."},
            )
            self.assertTrue(sub_rev["ok"], sub_rev)

            fin_res = dispatcher.call_tool("finalize_delivery")
            self.assertTrue(fin_res["ok"], fin_res)
            self.assertEqual(fin_res["phase"], "awaiting_delivery_approval")

            deliv_token = security.get_or_refresh_active_nonce(
                self.project, "delivery", plan_res["plan_sha256"]
            )
            req_deliv = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/action",
                data=json.dumps({"token": deliv_token, "action": "accept_delivery"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_deliv, timeout=3) as r_d:
                self.assertTrue(json.loads(r_d.read().decode("utf-8"))["ok"])
            self.assertEqual(state.load_state(self.project)["phase"], "delivered")
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
