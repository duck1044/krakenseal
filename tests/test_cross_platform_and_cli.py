"""Tests for cross-platform CLI (init, doctor, status, approve, rollback) and OS quoting."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, cli, gate_ui, mcp_server, paths, state


class TestCrossPlatformCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "مشروع اختبار CLI"
        self.project.mkdir()
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                brand.env_var("HOME"): str(self.base / "home"),
                brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
                brand.env_var("NO_BROWSER"): "1",
            },
        )
        self.env_patch.start()

    def tearDown(self) -> None:
        gate_ui.stop_ui_server(self.project)
        self.env_patch.stop()
        self._tmp.cleanup()

    def test_init_all_creates_clean_antigravity_and_claude_configs_without_duplicate_hooks(self) -> None:
        # Pre-existing .mcp.json should be preserved and backed up
        (self.project / ".mcp.json").write_text(
            json.dumps({"mcpServers": {"existing": {"command": "echo"}}}),
            encoding="utf-8",
        )

        rc = cli.main(["init", "--target", "all", "--project", str(self.project)])
        self.assertEqual(rc, 0)

        # Antigravity plugin structure (single hooks.json inside plugin, NO duplicate .agents/hooks.json)
        plugin_dir = self.project / ".agents" / "plugins" / brand.APP_NAME
        self.assertTrue((plugin_dir / "plugin.json").is_file())
        self.assertTrue((plugin_dir / "mcp_config.json").is_file())
        self.assertTrue((plugin_dir / "hooks.json").is_file())
        self.assertTrue((plugin_dir / "rules" / "AGENTS.md").is_file())
        self.assertTrue((plugin_dir / "agents" / "reviewer.md").is_file())
        self.assertFalse(
            (self.project / ".agents" / "hooks.json").exists(),
            "Must NOT create duplicate .agents/hooks.json alongside plugin hooks.json!",
        )

        # Verify Antigravity hooks.json uses named top-level HOOK_KEY, NOT "hooks"
        ag_hooks = json.loads((plugin_dir / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn(brand.HOOK_KEY, ag_hooks)
        self.assertNotIn("hooks", ag_hooks)

        # Claude Code files + preserved existing MCP server + .bak backup
        self.assertTrue((self.project / ".mcp.json.bak").is_file())
        mcp_cfg = json.loads((self.project / ".mcp.json").read_text(encoding="utf-8"))
        self.assertIn("existing", mcp_cfg["mcpServers"])
        self.assertIn(brand.MCP_SERVER_NAME, mcp_cfg["mcpServers"])
        self.assertTrue((self.project / ".claude" / "settings.json").is_file())
        self.assertTrue((self.project / ".claude" / "agents" / "fixer.md").is_file())
        self.assertIn("PASSPORT.md", (self.project / "CLAUDE.md").read_text(encoding="utf-8"))
        self.assertIn("PASSPORT.md", (self.project / "AGENTS.md").read_text(encoding="utf-8"))
        hermes_yaml = self.project / brand.STATE_DIR / "hermes_config_snippet.yaml"
        self.assertTrue(hermes_yaml.is_file())
        hermes_text = hermes_yaml.read_text(encoding="utf-8")
        self.assertIn("pre_tool_call", hermes_text)
        self.assertIn('matcher: ".*"', hermes_text)
        self.assertIn("hermes mcp add", hermes_text)
        self.assertIn("--accept-hooks", hermes_text)

        # Doctor passes cleanly
        rc_doc = cli.main(["doctor", "--project", str(self.project)])
        self.assertEqual(rc_doc, 0)

        # Terminal approve + rollback flow
        dispatcher = mcp_server.MCPDispatcher(default_root=self.project)
        dispatcher.call_tool(
            "propose_plan",
            {"goal": "CLI test", "summary": "Test CLI approve", "allowed_paths": ["a.txt"]},
        )
        self.assertEqual(cli.main(["approve", "--project", str(self.project), "-y"]), 0)
        self.assertEqual(cli.main(["status", "--project", str(self.project)]), 0)

        (self.project / "a.txt").write_text("temp change\n", encoding="utf-8")
        self.assertEqual(cli.main(["rollback", "--project", str(self.project)]), 0)
        self.assertFalse((self.project / "a.txt").exists())

    def test_posix_hook_quoting_and_windows_store_stub_detection(self) -> None:
        with mock.patch.object(cli.os, "name", "posix"):
            cmd = cli._hook_command_string("/Users/my user/venv/bin/python3")
            self.assertIn("'/Users/my user/venv/bin/python3'", cmd)
            self.assertIn("-X utf8 -m", cmd)

        with mock.patch.object(paths.os, "name", "nt"):
            self.assertTrue(
                paths.is_windows_store_python(
                    r"C:\Users\alice\AppData\Local\Microsoft\WindowsApps\python.exe"
                )
            )
            self.assertFalse(
                paths.is_windows_store_python(r"C:\Users\alice\.local\bin\python3.11.exe")
            )

    def test_ui_demo_mode_works_without_initialized_project(self) -> None:
        demo_dir = Path(tempfile.gettempdir()) / f"{brand.APP_NAME}_ui_demo"
        try:
            rc = cli.main(["ui", "--demo", "--no-browser"])
            self.assertEqual(rc, 0)
            self.assertTrue((demo_dir / brand.STATE_DIR / "project.json").is_file())
            self.assertEqual(state.load_state(demo_dir)["phase"], "awaiting_approval")
        finally:
            gate_ui.stop_ui_server(demo_dir)


if __name__ == "__main__":
    unittest.main()
