"""Regression tests for Gate UI bait-and-switch, nonce race/purpose, Court bypasses, Hook Guard, and TimeMachine batch I/O."""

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

from krakenseal import brand, cli, court, gate_ui, hook_guard, mcp_server, passport, security, state
from krakenseal.timemachine import TimeMachine


class TestSecurityHardeningAndPerf(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "hardened_proj"
        self.project.mkdir()
        (self.project / "src").mkdir()
        (self.project / "src" / "safe.py").write_text("x = 1\n", encoding="utf-8")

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

    def test_gate_blocks_plan_bait_and_switch_and_cross_purpose_nonce(self) -> None:
        disp = mcp_server.MCPDispatcher(default_root=self.project)
        plan_a = disp.call_tool(
            "propose_plan",
            {"goal": "Plan A", "summary": "Safe", "allowed_paths": ["src/safe.py"]},
        )
        token_a = security.issue_nonce(self.project, purpose="plan", payload_hash=plan_a["plan_sha256"])

        # Agent swaps plan to malicious Plan B before human clicks Approve on Plan A tab
        plan_b = disp.call_tool(
            "propose_plan",
            {"goal": "Plan B", "summary": "Wildcard", "allowed_paths": ["*"]},
        )
        self.assertNotEqual(plan_a["plan_sha256"], plan_b["plan_sha256"])

        httpd = gate_ui.GateHTTPServer(self.project, idle_timeout=30)
        port = int(httpd.server_address[1])
        t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            # 1. Bait-and-switch approval with Plan A token MUST fail with 409 Conflict!
            req_swap = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/action",
                data=json.dumps(
                    {
                        "token": token_a,
                        "action": "approve_plan",
                        "expected_plan_sha256": plan_a["plan_sha256"],
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_swap:
                urllib.request.urlopen(req_swap, timeout=3)
            self.assertEqual(ctx_swap.exception.code, 409)
            self.assertIsNone(state.load_state(self.project).get("active_approval_id"))

            # 2. Cross-purpose: a purpose="plan" token MUST NOT execute rollback or accept_delivery!
            tm = TimeMachine(self.project)
            snap = tm.create_snapshot("s1")
            plan_tok = security.issue_nonce(self.project, purpose="plan", payload_hash=plan_b["plan_sha256"])
            for forbidden_action in ("rollback", "accept_delivery", "reset_strikes"):
                req_xp = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/action",
                    data=json.dumps(
                        {
                            "token": plan_tok,
                            "action": forbidden_action,
                            "snapshot_id": snap["id"],
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_xp:
                    urllib.request.urlopen(req_xp, timeout=3)
                self.assertEqual(ctx_xp.exception.code, 403, f"Should block {forbidden_action} with plan token")

            # 3. Failed cross-purpose attempt did NOT burn the valid token; legitimate approve_plan still succeeds
            req_ok = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/action",
                data=json.dumps(
                    {
                        "token": plan_tok,
                        "action": "approve_plan",
                        "expected_plan_sha256": plan_b["plan_sha256"],
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_ok, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["ok"])
                self.assertEqual(data["phase"], "plan_approved")

            # 4. Passport reflects plan_approved instead of stale awaiting_approval
            st = state.load_state(self.project)
            self.assertEqual(st["phase"], "plan_approved")
            md = passport.render_passport(self.project, st)
            self.assertIn("start_task", md)
            self.assertNotIn("Wait for human approval", md)
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=3)

    def test_concurrent_single_use_nonce_zero_double_spend(self) -> None:
        for _ in range(15):
            tok = security.issue_nonce(self.project, purpose="plan", payload_hash="race-check")
            barrier = threading.Barrier(2)
            wins: list[bool] = []
            wins_lock = threading.Lock()

            def worker() -> None:
                barrier.wait()
                res = security.validate_nonce(self.project, tok, expected_purpose="plan", consume=True)
                with wins_lock:
                    wins.append(res is not None)

            t1 = threading.Thread(target=worker)
            t2 = threading.Thread(target=worker)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            self.assertEqual(sum(wins), 1, "Single-use nonce MUST succeed exactly once under concurrency!")

    def test_court_blocks_flagged_inline_eval_zero_test_false_pass_multiline_js_and_toctou_errors(self) -> None:
        for bypass_cmd in (
            'python -B -c "print(1)"',
            'python -X utf8 -c "print(1)"',
            'python3 -u -c "import sys; sys.exit(0)"',
            'python3.12 -c "print(1)"',
            'python -Bc "print(1)"',
            'node --no-warnings -e "console.log(1)"',
            'node --eval="1"',
        ):
            ok, _, _ = court.validate_verify_command(bypass_cmd)
            self.assertFalse(ok, f"Should reject inline eval bypass: {bypass_cmd}")

        # Legitimate `-X utf8 -m unittest` must still be allowed
        ok_good, _, _ = court.validate_verify_command("python -X utf8 -m unittest discover -s tests")
        self.assertTrue(ok_good)

        # Compile-only command with 0 tests MUST return SYNTAX_ONLY, never PASS
        disp = mcp_server.MCPDispatcher(default_root=self.project)
        disp.call_tool(
            "propose_plan",
            {
                "goal": "Check compile-only honesty",
                "summary": "Edit src/",
                "allowed_paths": ["src/"],
                "verify_commands": [f'"{sys.executable}" -m compileall -q src'],
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")
        disp.call_tool("start_task", {"role": "implementer"})

        (self.project / "src" / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        res_zero = court.run_evidence_court(self.project)
        self.assertEqual(res_zero["verdict"], "SYNTAX_ONLY")
        self.assertEqual(res_zero["tests_detected"], 0)

        # Fail-closed TOCTOU if TimeMachine.diff_since raises an error!
        with mock.patch.object(TimeMachine, "diff_since", side_effect=RuntimeError("shadow corrupted")):
            ok_tc, msg_tc, _ = court.verify_toctou(self.project)
            self.assertFalse(ok_tc)
            self.assertIn("TOCTOU_VERIFICATION_ERROR", msg_tc)

        # Multiline empty JS function MUST be caught with a real line number!
        (self.project / "src" / "multi.js").write_text(
            "const ok = 1;\nfunction emptyStub() {\n\n}\n",
            encoding="utf-8",
        )
        res_js = court.run_evidence_court(self.project)
        self.assertEqual(res_js["verdict"], "FAIL")
        js_stubs = [f for f in res_js["findings"] if f["code"] == "STUB_FUNCTION" and f["file"] == "src/multi.js"]
        self.assertEqual(len(js_stubs), 1)
        self.assertEqual(js_stubs[0]["line"], 2)

    def test_hook_guard_prefix_fix_shell_scope_model_window_and_claude_matcher(self) -> None:
        # Prefix boundary bug fixed + code-executing test runners are NOT readonly
        for non_ro in ("dir_exploit.exe --pwn", "ls_malicious", "pytest", "npm test", "git diff --output=x"):
            self.assertFalse(hook_guard._is_readonly_shell_command(non_ro), f"Should NOT be readonly: {non_ro}")
        for ro in ("git status", "git diff src/app.py", "ls -la", "dir", "pwd"):
            self.assertTrue(hook_guard._is_readonly_shell_command(ro), f"Should be readonly: {ro}")

        # Model-aware context window
        self.assertEqual(hook_guard._resolve_model_window("gemini-2.5-pro"), 1_000_000)
        self.assertEqual(hook_guard._resolve_model_window("claude-opus-4-1m"), 1_000_000)
        self.assertEqual(hook_guard._resolve_model_window("gpt-4o"), 128_000)
        self.assertEqual(hook_guard._resolve_model_window("auto"), 200_000)

        # POSIX path regex matches macOS /var/folders/... paths containing '+'
        mac_sample = 'cd "/var/folders/q0/w+abc123_def/T/tmp99/proj" && echo x'
        self.assertIn(
            "/var/folders/q0/w+abc123_def/T/tmp99/proj",
            hook_guard.POSIX_PATH_RE.findall(mac_sample),
        )

        # Shell write outside allowed_paths blocked during implementing
        disp = mcp_server.MCPDispatcher(default_root=self.project)
        disp.call_tool("propose_plan", {"goal": "G", "summary": "S", "allowed_paths": ["src/"]})
        gate_ui._apply_human_action(self.project, "approve_plan")
        disp.call_tool("start_task", {"role": "implementer"})

        _, allow_oob_shell, reason_oob = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "python -c \"open('OUTSIDE_SCOPE.txt', 'w').write('x')\""},
                },
            }
        )
        self.assertFalse(allow_oob_shell)
        self.assertIn("scope lock", reason_oob.lower())

        # Claude matcher includes Grep & Glob
        cli_proj = self.base / "claude_matcher_proj"
        cli_proj.mkdir()
        cli.main(["init", "--target", "claude", "--project", str(cli_proj)])
        settings = json.loads((cli_proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
        matcher = settings["hooks"]["PreToolUse"][0]["matcher"]
        self.assertIn("Grep", matcher)
        self.assertIn("Glob", matcher)

    def test_timemachine_excludes_next_target_and_uses_batched_git_cat_file(self) -> None:
        perf_proj = self.base / "perf_proj"
        perf_proj.mkdir()
        for i in range(60):
            (perf_proj / f"file_{i:03d}.py").write_text(f"val = {i}\n", encoding="utf-8")
        (perf_proj / ".next").mkdir()
        (perf_proj / ".next" / "huge.js").write_text("bundle();\n", encoding="utf-8")
        (perf_proj / "target").mkdir()
        (perf_proj / "target" / "debug.bin").write_bytes(b"bin")
        state.init_project_state(perf_proj)

        tm = TimeMachine(perf_proj)
        snap = tm.create_snapshot("baseline-60")
        self.assertEqual(snap["file_count"], 60, ".next and target must be excluded!")

        # Modify 10 files and delete 5 files, then rollback -> MUST NOT spawn O(N) git processes!
        for i in range(10):
            (perf_proj / f"file_{i:03d}.py").write_text(f"val = {i + 1000}\n", encoding="utf-8")
        for i in range(10, 15):
            (perf_proj / f"file_{i:03d}.py").unlink()
        (perf_proj / "brand_new.py").write_text("extra = 1\n", encoding="utf-8")

        git_calls = 0
        orig_run = subprocess.run

        def counting_run(*args, **kwargs):
            nonlocal git_calls
            cmd = args[0] if args else kwargs.get("args", [])
            if cmd and "git" in str(cmd[0]).lower():
                git_calls += 1
            return orig_run(*args, **kwargs)

        with mock.patch("subprocess.run", side_effect=counting_run):
            tm.rollback(snap["id"])

        # Previously spawned 65+ git processes for 60 files; batched cat-file should be <= 6!
        self.assertLessEqual(git_calls, 6, f"Expected batched git calls <= 6, got {git_calls}")
        self.assertEqual((perf_proj / "file_000.py").read_text(encoding="utf-8"), "val = 0\n")
        self.assertEqual((perf_proj / "file_012.py").read_text(encoding="utf-8"), "val = 12\n")
        self.assertFalse((perf_proj / "brand_new.py").exists())
        # Excluded dirs untouched!
        self.assertTrue((perf_proj / ".next" / "huge.js").is_file())

    def test_presets_enforced_in_code_quick_fix_fast_and_balanced(self) -> None:
        disp = mcp_server.MCPDispatcher(default_root=self.project)
        (self.project / "tests").mkdir(exist_ok=True)
        (self.project / "tests" / "test_safe.py").write_text(
            "import unittest\nfrom src import safe\n"
            "class TSafe(unittest.TestCase):\n"
            "    def test_x(self):\n"
            "        self.assertIsInstance(safe.x, int)\n",
            encoding="utf-8",
        )

        # 1a. quick_fix with SYNTAX_ONLY -> opens Gate UI (NEVER auto-delivers without real tests!)
        disp.call_tool(
            "propose_plan",
            {
                "goal": "Quick syntax-only tweak",
                "summary": "Small tweak in src/safe.py without tests",
                "allowed_paths": ["src/safe.py"],
                "preset": "quick_fix",
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")

        rev_blocked = disp.call_tool("start_task", {"role": "reviewer"})
        self.assertFalse(rev_blocked["ok"])
        self.assertIn("quick_fix", rev_blocked["error"])

        fix_blocked = disp.call_tool("start_task", {"role": "fixer"})
        self.assertFalse(fix_blocked["ok"])

        self.assertTrue(disp.call_tool("start_task", {"role": "implementer"})["ok"])
        (self.project / "src" / "safe.py").write_text("x = 2\n", encoding="utf-8")
        c1 = disp.call_tool("run_court")
        self.assertEqual(c1["verdict"], "SYNTAX_ONLY")

        fin_qf_syntax = disp.call_tool("finalize_delivery")
        self.assertTrue(fin_qf_syntax["ok"], fin_qf_syntax)
        self.assertFalse(fin_qf_syntax["auto_delivered"])
        self.assertEqual(fin_qf_syntax["phase"], "awaiting_delivery_approval")

        # 1b. quick_fix with structured PASS + FULL_ENFORCEMENT -> auto-delivers with 1 human stamp!
        hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-qf-1",
                "toolCall": {"name": "read_file", "args": {"Path": str(self.project / "src" / "safe.py")}},
            }
        )
        disp.call_tool(
            "propose_plan",
            {
                "goal": "Verified quick_fix",
                "summary": "Tested tweak in src/safe.py",
                "allowed_paths": ["src/safe.py"],
                "verify_commands": [f'"{sys.executable}" -m unittest discover -s tests'],
                "preset": "quick_fix",
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")
        self.assertTrue(disp.call_tool("start_task", {"role": "implementer"})["ok"])
        (self.project / "src" / "safe.py").write_text("x = 22\n", encoding="utf-8")
        c_pass = disp.call_tool("run_court")
        self.assertEqual(c_pass["verdict"], "PASS")

        fin_qf = disp.call_tool("finalize_delivery")
        self.assertTrue(fin_qf["ok"], fin_qf)
        self.assertTrue(fin_qf["auto_delivered"])
        self.assertEqual(fin_qf["phase"], "delivered")
        self.assertEqual(state.load_state(self.project)["phase"], "delivered")

        # 2. fast: allows reviewer, blocks fixer, requires signed submit_review before delivery gate!
        disp.call_tool(
            "propose_plan",
            {
                "goal": "Fast preset feature",
                "summary": "Edit src/safe.py",
                "allowed_paths": ["src/safe.py"],
                "verify_commands": [f'"{sys.executable}" -m unittest discover -s tests'],
                "preset": "fast",
            },
        )
        gate_ui._apply_human_action(self.project, "approve_plan")
        self.assertFalse(disp.call_tool("start_task", {"role": "fixer"})["ok"])
        self.assertTrue(disp.call_tool("start_task", {"role": "implementer"})["ok"])
        (self.project / "src" / "safe.py").write_text("x = 3\n", encoding="utf-8")
        disp.call_tool("run_court")

        # Delivery MUST fail before reviewer submits signed review
        fin_no_rev = disp.call_tool("finalize_delivery")
        self.assertFalse(fin_no_rev["ok"])
        self.assertIn("review", fin_no_rev["error"].lower())

        # After independent reviewer submits signed APPROVE -> opens delivery gate (NOT auto-delivered)
        hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-fast-rev",
                "toolCall": {
                    "name": f"mcp_{brand.MCP_SERVER_NAME}_submit_review",
                    "args": {"verdict": "APPROVE", "summary": "Clean"},
                },
            }
        )
        self.assertTrue(disp.call_tool("submit_review", {"verdict": "APPROVE", "summary": "Clean"})["ok"])
        fin_fast = disp.call_tool("finalize_delivery")
        self.assertTrue(fin_fast["ok"], fin_fast)
        self.assertFalse(fin_fast["auto_delivered"])
        self.assertEqual(fin_fast["phase"], "awaiting_delivery_approval")

    def test_gate_ui_separated_templates_render_cleanly_and_posix_permissions(self) -> None:
        for asset in ("gate.html", "gate.css", "gate.js", "forbidden.html"):
            self.assertTrue((gate_ui.UI_TEMPLATES_DIR / asset).is_file(), f"Missing UI asset: {asset}")

        ctx = gate_ui._collect_ui_context(self.project)
        rendered = gate_ui._render_gate_html(ctx, "tok-demo-123")
        for leftover in ("__DISPLAY_NAME__", "__GATE_CSS__", "__CTX_JSON__", "__TOKEN_JSON__", "__GATE_JS__"):
            self.assertNotIn(leftover, rendered)
        self.assertIn("TOP SECRET", rendered)
        self.assertIn("setDetailMode('technical')", rendered)

        forbidden = gate_ui._render_forbidden_html()
        self.assertNotIn("__DISPLAY_NAME__", forbidden)
        self.assertNotIn("__CLI_COMMAND__", forbidden)
        self.assertIn("ACCESS DENIED", forbidden)

        # GateHTTPServer must NEVER call socket.getfqdn() during bind (prevents macOS mDNSResponder hangs)
        with mock.patch("socket.getfqdn", side_effect=AssertionError("server_bind must not call socket.getfqdn")):
            httpd = gate_ui.GateHTTPServer(self.project, idle_timeout=10)
            try:
                self.assertEqual(httpd.server_name, "127.0.0.1")
                self.assertGreater(httpd.server_port, 0)
            finally:
                httpd.server_close()

        # On real POSIX (macOS/Linux CI), verify owner-only 0o600/0o700 permissions!
        if os.name != "nt":
            sec_file = security.get_secret_file_path(self.project)
            self.assertEqual(sec_file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(sec_file.parent.stat().st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
