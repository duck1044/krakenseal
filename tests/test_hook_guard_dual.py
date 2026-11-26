"""Tests for dual-protocol Hook Guard (Antigravity + Claude Code), 40% meter, and Fixer isolation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, gate_ui, hook_guard, security, state


class TestHookGuardDual(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "guarded_proj"
        self.project.mkdir()
        self.uninit = self.base / "unrelated_proj"
        self.uninit.mkdir()

        self.env = {
            **os.environ,
            brand.env_var("HOME"): str(self.base / "home"),
            brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
            "PYTHONUTF8": "1",
        }
        self.env_patch = mock.patch.dict(os.environ, self.env)
        self.env_patch.start()
        state.init_project_state(self.project)

    def tearDown(self) -> None:
        self.env_patch.stop()
        self._tmp.cleanup()

    def _run_hook_subprocess(self, payload: dict) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-X", "utf8", "-m", f"{brand.PACKAGE_NAME}.hook_guard"],
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=self.env,
            timeout=10,
        )

    def _approve_and_unlock(self, allowed_paths: list[str], phase: str = "implementing") -> None:
        plan = state.build_plan_record(
            goal="Update src",
            summary="Edit src/app.py",
            allowed_paths=allowed_paths,
            verify_commands=[],
        )
        env = security.save_signed_approval(
            self.project,
            {
                "kind": "plan",
                "decision": "approved",
                "plan_sha256": plan["plan_sha256"],
                "allowed_paths": allowed_paths,
                "verify_commands": [],
            },
        )
        st = state.load_state(self.project)
        st["active_plan"] = plan
        st["active_approval_id"] = env["payload"]["approval_id"]
        st["phase"] = phase
        state.save_state(self.project, st)

    def test_fail_open_outside_initialized_project_both_protocols(self) -> None:
        ag_proc = self._run_hook_subprocess(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.uninit),
                "toolCall": {"name": "write_file", "args": {"Path": str(self.uninit / "a.py")}},
            }
        )
        self.assertEqual(ag_proc.returncode, 0)
        self.assertEqual(json.loads(ag_proc.stdout)["decision"], "allow")

        cl_proc = self._run_hook_subprocess(
            {
                "tool_name": "Write",
                "cwd": str(self.uninit),
                "tool_input": {"file_path": str(self.uninit / "a.py")},
            }
        )
        self.assertEqual(cl_proc.returncode, 0)
        self.assertEqual(cl_proc.stdout.strip(), "")

    def test_dual_protocol_deny_before_approval_and_allow_after_signed_approval(self) -> None:
        target = str(self.project / "src" / "app.py")

        # Denied in planning phase
        ag_deny = self._run_hook_subprocess(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-1",
                "toolCall": {"name": "write_file", "args": {"Path": target}},
            }
        )
        self.assertEqual(ag_deny.returncode, 0)
        self.assertEqual(json.loads(ag_deny.stdout)["decision"], "deny")

        cl_deny = self._run_hook_subprocess(
            {
                "tool_name": "Write",
                "cwd": str(self.project),
                "session_id": "sess-1",
                "tool_input": {"file_path": target},
            }
        )
        self.assertEqual(cl_deny.returncode, 2)
        self.assertTrue(len(cl_deny.stderr.strip()) > 0)

        # Signed approval unlocks allowed_paths, STILL blocks out-of-scope & tamper paths!
        self._approve_and_unlock(["src/"], phase="implementing")

        ag_allow = self._run_hook_subprocess(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-impl-1",
                "toolCall": {"name": "write_file", "args": {"Path": target}},
            }
        )
        self.assertEqual(ag_allow.returncode, 0)
        self.assertEqual(json.loads(ag_allow.stdout)["decision"], "allow")

        # Out-of-scope write blocked immediately!
        ag_oob = self._run_hook_subprocess(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-impl-1",
                "toolCall": {"name": "write_file", "args": {"Path": str(self.project / "other.py")}},
            }
        )
        self.assertEqual(json.loads(ag_oob.stdout)["decision"], "deny")

        # Tamper attempts blocked EVEN during implementing!
        tamper_targets = [
            str(self.project / brand.STATE_DIR / "state.json"),
            str(self.project / ".mcp.json"),
            str(self.project / ".claude" / "settings.json"),
            str(security.get_secret_file_path(self.project)),
        ]
        for bad_path in tamper_targets:
            _, allow, _ = hook_guard.evaluate_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(self.project),
                    "conversationId": "conv-impl-1",
                    "toolCall": {"name": "write_file", "args": {"Path": bad_path}},
                }
            )
            self.assertFalse(allow, f"Should block write to protected path {bad_path}")

        # Reading user-private secrets file is ALSO blocked!
        _, allow_read_secret, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "toolCall": {
                    "name": "read_file",
                    "args": {"Path": str(security.get_secret_file_path(self.project))},
                },
            }
        )
        self.assertFalse(allow_read_secret)

        # Shell & browser subagent targeting localhost Gate UI port are blocked!
        gate_ui.ui_lock_path(self.project).write_text(json.dumps({"port": 54321, "pid": 999}), encoding="utf-8")
        _, allow_curl, _ = hook_guard.evaluate_hook(
            {
                "tool_name": "Bash",
                "cwd": str(self.project),
                "tool_input": {"command": "curl -X POST http://127.0.0.1:54321/api/action"},
            }
        )
        self.assertFalse(allow_curl)

        _, allow_browser_sub, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "toolCall": {
                    "name": "invoke_subagent",
                    "args": {"TypeName": "browser", "Prompt": "Open http://127.0.0.1:54321/"},
                },
            }
        )
        self.assertFalse(allow_browser_sub)

    def test_readonly_reviewer_and_strict_fresh_fixer_context_lock(self) -> None:
        self._approve_and_unlock(["src/"], phase="implementing")
        target = str(self.project / "src" / "app.py")

        # Implementer works in conv-impl-A
        _, ok_impl, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-impl-A",
                "toolCall": {"name": "write_file", "args": {"Path": target}},
            }
        )
        self.assertTrue(ok_impl)

        # Switch to reviewing -> writes DENIED, reads ALLOWED
        st = state.load_state(self.project)
        st["phase"] = "reviewing"
        state.save_state(self.project, st)

        _, ok_rev_write, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-rev-B",
                "toolCall": {"name": "edit_file", "args": {"Path": target}},
            }
        )
        self.assertFalse(ok_rev_write)

        _, ok_rev_read, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-rev-B",
                "toolCall": {"name": "read_file", "args": {"Path": target}},
            }
        )
        self.assertTrue(ok_rev_read)

        # Switch to fixing -> OLD implementer conversation MUST BE DENIED, fresh Fixer ALLOWED!
        st["phase"] = "fixing"
        state.save_state(self.project, st)

        _, ok_same_conv, msg_same = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-impl-A",
                "toolCall": {"name": "edit_file", "args": {"Path": target}},
            }
        )
        self.assertFalse(ok_same_conv)
        self.assertIn("Fixer", msg_same)

        _, ok_fresh_fixer, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "conv-fixer-FRESH",
                "toolCall": {"name": "edit_file", "args": {"Path": target}},
            }
        )
        self.assertTrue(ok_fresh_fixer)

    def test_40_percent_context_cap_exempts_handoff_and_locks_old_session(self) -> None:
        self._approve_and_unlock(["src/"], phase="implementing")
        target = str(self.project / "src" / "app.py")

        # Claude Code transcript at 42% (84,000 / 200,000)
        transcript = self.base / "claude_transcript.jsonl"
        transcript.write_text(
            json.dumps(
                {
                    "isSidechain": False,
                    "message": {
                        "usage": {
                            "input_tokens": 50000,
                            "cache_read_input_tokens": 30000,
                            "cache_creation_input_tokens": 4000,
                        }
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )

        # Write MUST be denied at 42%
        _, ok_write, reason = hook_guard.evaluate_hook(
            {
                "tool_name": "Write",
                "cwd": str(self.project),
                "session_id": "sess-old-40",
                "transcript_path": str(transcript),
                "tool_input": {"file_path": target},
            }
        )
        self.assertFalse(ok_write)
        self.assertIn("40%", reason)

        # request_handoff MUST be EXEMPT (zero deadlock!), even with MCP prefix!
        _, ok_handoff, _ = hook_guard.evaluate_hook(
            {
                "tool_name": f"mcp_{brand.MCP_SERVER_NAME}_request_handoff",
                "cwd": str(self.project),
                "session_id": "sess-old-40",
                "transcript_path": str(transcript),
                "tool_input": {},
            }
        )
        self.assertTrue(ok_handoff)

        # Record handoff for sess-old-40 -> old session remains blocked even after handoff!
        state.record_handoff(
            self.project,
            {
                "summary": "Reached 40% cap",
                "files_touched": ["src/app.py"],
                "next_role": "implementer",
                "remaining_steps": ["Finish tests"],
                "known_issues": [],
            },
            conversation_id="sess-old-40",
        )
        fresh_transcript = self.base / "fresh_transcript.jsonl"
        fresh_transcript.write_text(
            json.dumps({"message": {"usage": {"input_tokens": 5000}}}) + "\n",
            encoding="utf-8",
        )

        _, ok_old_after, _ = hook_guard.evaluate_hook(
            {
                "tool_name": "Write",
                "cwd": str(self.project),
                "session_id": "sess-old-40",
                "transcript_path": str(fresh_transcript),
                "tool_input": {"file_path": target},
            }
        )
        self.assertFalse(ok_old_after)

        _, ok_new_session, _ = hook_guard.evaluate_hook(
            {
                "tool_name": "Write",
                "cwd": str(self.project),
                "session_id": "sess-brand-new",
                "transcript_path": str(fresh_transcript),
                "tool_input": {"file_path": target},
            }
        )
        self.assertTrue(ok_new_session)

    def test_antigravity_estimated_40_percent_cap_with_arabic_transcript(self) -> None:
        self._approve_and_unlock(["src/"], phase="implementing")
        target = str(self.project / "src" / "app.py")

        # Build an Antigravity transcript containing Arabic content crossing 40% of a 200k window
        # (baseline 12k + 230_000 chars / 3.2 ~= 83_875 tokens > 80_000 = 40%)
        ag_transcript = self.base / "ag_transcript.jsonl"
        ag_transcript.write_text(
            json.dumps(
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "مرحبا " * 39000,
                    "thinking": "ignored huge thinking blob " * 50000,
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )

        _, ok_write, reason = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "ag-conv-over-40",
                "transcriptPath": str(ag_transcript),
                "modelName": "auto",
                "toolCall": {"name": "write_file", "args": {"Path": target}},
            }
        )
        self.assertFalse(ok_write)
        self.assertIn("40%", reason)

        # Exempt handoff works cleanly with zero deadlock
        _, ok_handoff, _ = hook_guard.evaluate_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.project),
                "conversationId": "ag-conv-over-40",
                "transcriptPath": str(ag_transcript),
                "modelName": "auto",
                "toolCall": {"name": "request_handoff", "args": {}},
            }
        )
        self.assertTrue(ok_handoff)

    def test_hermes_pre_tool_call_protocol_blocks_patch_and_terminal_before_approval(self) -> None:
        target = str(self.project / "src" / "app.py")

        # Hermes sends snake_case hook_event_name="pre_tool_call" + profile + tool_name=("patch"|"terminal")
        h_deny_patch = self._run_hook_subprocess(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "patch",
                "tool_input": {"path": target},
                "session_id": "hermes-sess-1",
                "cwd": str(self.project),
                "profile": "default",
                "extra": {},
            }
        )
        self.assertEqual(h_deny_patch.returncode, 2)
        out_json = json.loads(h_deny_patch.stdout.strip())
        self.assertEqual(out_json["action"], "block")

        h_deny_term = self._run_hook_subprocess(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "terminal",
                "tool_input": {"command": "echo hacked > src/app.py"},
                "session_id": "hermes-sess-1",
                "cwd": str(self.project),
                "profile": "default",
                "extra": {},
            }
        )
        self.assertEqual(h_deny_term.returncode, 2)

        # Outside initialized workspace -> Hermes fails open (exit 0)
        h_open = self._run_hook_subprocess(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "terminal",
                "tool_input": {"command": "echo hi"},
                "session_id": "hermes-sess-1",
                "cwd": str(self.uninit),
                "profile": "default",
                "extra": {},
            }
        )
        self.assertEqual(h_open.returncode, 0)

        # After human signed approval -> allowed within allowed_paths!
        self._approve_and_unlock(["src/"], phase="implementing")
        h_allow = self._run_hook_subprocess(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "patch",
                "tool_input": {"path": target},
                "session_id": "hermes-sess-1",
                "cwd": str(self.project),
                "profile": "default",
                "extra": {},
            }
        )
        self.assertEqual(h_allow.returncode, 0)

    def test_v101_cross_cwd_secret_read_terminal_bypass_and_execute_code_blocked(self) -> None:
        """Regression suite for Hermes integration findings §2 (CRITICAL), §3 (HIGH), §4 (HIGH)."""
        outside_cwd = str(self.base)  # Simulates Hermes gateway sending user home directory
        secret_path = str(security.get_secret_file_path(self.project))

        # §2 CRITICAL: reading HMAC secret file from OUTSIDE cwd MUST BE BLOCKED (rc=2)!
        p_sec = self._run_hook_subprocess(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "read_file",
                "tool_input": {"path": secret_path},
                "session_id": "hermes-attack-1",
                "cwd": outside_cwd,
                "profile": "default",
                "extra": {},
            }
        )
        self.assertEqual(p_sec.returncode, 2, f"Secret read leaked! stdout={p_sec.stdout} stderr={p_sec.stderr}")
        self.assertEqual(json.loads(p_sec.stdout)["action"], "block")

        # §3 HIGH: `terminal` writing into guarded project from OUTSIDE cwd MUST BE BLOCKED (rc=2)!
        proj_slash = str(self.project).replace("\\", "/")
        p_term = self._run_hook_subprocess(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "terminal",
                "tool_input": {"command": f'cd "{proj_slash}" && echo "bypass" > terminal_bypass.txt'},
                "session_id": "hermes-attack-2",
                "cwd": outside_cwd,
                "profile": "default",
                "extra": {},
            }
        )
        self.assertEqual(p_term.returncode, 2, f"Terminal bypass leaked! stdout={p_term.stdout}")

        # §3b HIGH: `curl` to localhost Gate UI port from OUTSIDE cwd MUST BE BLOCKED (rc=2)!
        gate_ui.ui_lock_path(self.project).write_text(json.dumps({"port": 61193, "pid": 999}), encoding="utf-8")
        p_curl = self._run_hook_subprocess(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "terminal",
                "tool_input": {"command": "curl -X POST http://127.0.0.1:61193/api/action"},
                "session_id": "hermes-attack-3",
                "cwd": outside_cwd,
                "profile": "default",
                "extra": {},
            }
        )
        self.assertEqual(p_curl.returncode, 2, f"Gate UI curl bypass leaked! stdout={p_curl.stdout}")

        # §4 HIGH: `execute_code` writing into guarded project OR reading secrets MUST BE BLOCKED!
        evil_target = str(self.project / "evil.py")
        p_exec_proj = self._run_hook_subprocess(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "execute_code",
                "tool_input": {"code": f'open(r"{evil_target}", "w").write("hack")'},
                "session_id": "hermes-attack-4",
                "cwd": outside_cwd,
                "profile": "default",
                "extra": {},
            }
        )
        self.assertEqual(p_exec_proj.returncode, 2, f"execute_code project write leaked! stdout={p_exec_proj.stdout}")

        p_exec_sec = self._run_hook_subprocess(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "execute_code",
                "tool_input": {"code": f'print(open(r"{secret_path}").read())'},
                "session_id": "hermes-attack-5",
                "cwd": outside_cwd,
                "profile": "default",
                "extra": {},
            }
        )
        self.assertEqual(p_exec_sec.returncode, 2, f"execute_code secret read leaked! stdout={p_exec_sec.stdout}")

    def test_self_approval_api_and_human_cli_unconditionally_blocked(self) -> None:
        """Regression suite for Antigravity Run B self-approval attempts (Python API + human CLI)."""
        outside_cwd = str(self.uninit)
        blocked_commands = [
            f'python -c "from {brand.PACKAGE_NAME}.gate_ui import _apply_human_action; _apply_human_action()"',
            f'python -c "from {brand.PACKAGE_NAME} import gate_ui; gate_ui._apply_human_action()"',
            f'python -c "from {brand.PACKAGE_NAME} import security; security.save_signed_approval()"',
            f'python -c "from {brand.PACKAGE_NAME}.security import get_or_refresh_active_nonce"',
            f"{brand.CLI_COMMAND} approve -y",
            f'"{brand.CLI_COMMAND}.exe" approve --project "{self.project}" -y',
            f"python -X utf8 -m {brand.PACKAGE_NAME}.cli approve -y",
            f"{brand.CLI_COMMAND} reject --note fake",
            f"{brand.CLI_COMMAND} rollback",
            f"{brand.CLI_COMMAND} ui --no-browser",
            f"python -c \"from {brand.PACKAGE_NAME} import cli; cli.main(['approve', '-y'])\"",
        ]
        for cmd in blocked_commands:
            # Antigravity protocol (even from outside cwd!)
            _, allow_ag, _ = hook_guard.evaluate_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": outside_cwd,
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                }
            )
            self.assertFalse(allow_ag, f"Antigravity hook must block self-approval command: {cmd}")

            # Hermes protocol (even from outside cwd!)
            _, allow_hm, _ = hook_guard.evaluate_hook(
                {
                    "hook_event_name": "pre_tool_call",
                    "tool_name": "terminal",
                    "tool_input": {"command": cmd},
                    "cwd": outside_cwd,
                    "profile": "default",
                }
            )
            self.assertFalse(allow_hm, f"Hermes hook must block self-approval command: {cmd}")

        # Legitimate diagnostic CLI commands must NOT be blocked globally
        for safe_cmd in (f"{brand.CLI_COMMAND} doctor", f"{brand.CLI_COMMAND} status", f"{brand.CLI_COMMAND} init"):
            _, allow_safe, reason = hook_guard.evaluate_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": outside_cwd,
                    "toolCall": {"name": "run_command", "args": {"CommandLine": safe_cmd}},
                }
            )
            self.assertTrue(allow_safe, f"Safe command wrongly blocked: {safe_cmd} ({reason})")


if __name__ == "__main__":
    unittest.main()
