"""Tests for brand single-source-of-truth, paths, cross-platform storage, security, and state."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, passport, paths, security, state


class TestCoreAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "demo_project"
        self.project.mkdir()
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                brand.env_var("HOME"): str(self.base / "user_home"),
                brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
                brand.env_var("NO_BROWSER"): "1",
            },
        )
        self.env_patch.start()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self._tmp.cleanup()

    def test_zero_hardcoded_brand_strings_outside_brand_py(self) -> None:
        src_dir = Path(brand.__file__).resolve().parent
        forbidden = (".krakenseal", ".redstamp", ".ai-desk", ".maktab")
        for py_file in src_dir.glob("*.py"):
            if py_file.name == "brand.py":
                continue
            text = py_file.read_text(encoding="utf-8")
            for bad in forbidden:
                self.assertNotIn(bad, text, f"Found hardcoded '{bad}' in {py_file.name}")

    def test_live_brand_rename_works_cleanly(self) -> None:
        with mock.patch.multiple(
            brand,
            APP_NAME="seal-desk",
            DISPLAY_NAME="SealDesk",
            STATE_DIR=".seal-desk",
            CLI_COMMAND="seal-desk",
            MCP_SERVER_NAME="seal-desk",
            USER_CONFIG_DIR=".seal-desk",
        ):
            st = state.init_project_state(self.project)
            self.assertEqual(st["app"], "seal-desk")
            self.assertTrue((self.project / ".seal-desk" / "project.json").is_file())
            self.assertTrue((self.project / ".seal-desk" / "PASSPORT.md").is_file())
            md = (self.project / ".seal-desk" / "PASSPORT.md").read_text(encoding="utf-8")
            self.assertIn("SealDesk Project Passport", md)

    def test_path_traversal_and_allowed_paths(self) -> None:
        with self.assertRaises(ValueError):
            paths.safe_join(self.project, "..", "outside.txt")
        with self.assertRaises(ValueError):
            paths.safe_join(self.project, "/etc/passwd")

        ok_path = paths.safe_join(self.project, "src", "app.py")
        self.assertTrue(str(ok_path).startswith(str(self.project.resolve())))

        self.assertTrue(paths.matches_allowed_path("src/app.py", ["src/"]))
        self.assertTrue(paths.matches_allowed_path("src/sub/mod.py", ["src/**/*.py"]))
        self.assertTrue(paths.matches_allowed_path("README.md", ["README.md"]))
        self.assertFalse(paths.matches_allowed_path("secrets.txt", ["src/", "tests/"]))

    def test_cross_platform_shadow_cache_locations(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(brand.env_var("SHADOW_DIR"), None)
            with mock.patch.object(paths.sys, "platform", "darwin"), mock.patch.object(
                Path, "home", return_value=self.base / "mac_home"
            ):
                mac_dir = paths.get_shadow_base_dir()
                self.assertIn("Library", mac_dir.parts)
                self.assertIn("Caches", mac_dir.parts)

            with mock.patch.object(paths.sys, "platform", "linux"), mock.patch.dict(
                os.environ, {"XDG_CACHE_HOME": str(self.base / "xdg")}
            ):
                linux_dir = paths.get_shadow_base_dir()
                self.assertEqual(linux_dir, linux_dir.resolve())
                self.assertTrue(str(linux_dir).startswith(str((self.base / "xdg").resolve())))

            with mock.patch.object(paths.sys, "platform", "win32"), mock.patch.dict(
                os.environ, {"LOCALAPPDATA": str(self.base / "win_local")}
            ):
                win_dir = paths.get_shadow_base_dir()
                self.assertEqual(win_dir, win_dir.resolve())
                self.assertTrue(str(win_dir).startswith(str((self.base / "win_local").resolve())))

    def test_security_hmac_and_single_use_nonce(self) -> None:
        state.init_project_state(self.project)
        secret_file = security.get_secret_file_path(self.project)
        self.assertTrue(secret_file.is_file())
        # Secret file MUST be outside the workspace
        with self.assertRaises(ValueError):
            secret_file.resolve().relative_to(self.project.resolve())

        nonce = security.issue_nonce(self.project, purpose="plan", payload_hash="abc123")
        self.assertIsNotNone(security.validate_nonce(self.project, nonce, consume=False))
        consumed = security.validate_nonce(self.project, nonce, consume=True)
        self.assertIsNotNone(consumed)
        # Replay MUST fail!
        self.assertIsNone(security.validate_nonce(self.project, nonce, consume=True))

        # Signed approval validates and detects tampering
        env = security.save_signed_approval(
            self.project,
            {
                "kind": "plan",
                "decision": "approved",
                "plan_sha256": "hash123",
                "allowed_paths": ["src/app.py"],
                "verify_commands": [],
            },
        )
        ok, _ = security.verify_signed_approval(self.project, env, expected_plan_sha256="hash123")
        self.assertTrue(ok)

        tampered = {"payload": dict(env["payload"], allowed_paths=["*"]), "hmac_sha256": env["hmac_sha256"]}
        ok2, msg2 = security.verify_signed_approval(self.project, tampered, expected_plan_sha256="hash123")
        self.assertFalse(ok2)
        self.assertIn("Invalid HMAC", msg2)

    def test_presets_roles_registry_and_passport(self) -> None:
        preset, roles = state.resolve_preset_roles("quick_fix")
        self.assertEqual(preset, "quick_fix")
        self.assertEqual(roles, ["manager", "implementer"])

        preset2, roles2 = state.resolve_preset_roles("custom", ["sharks", "orca", "ancient_whale"])
        self.assertEqual(preset2, "custom")
        self.assertIn("manager", roles2)
        self.assertIn("implementer", roles2)
        self.assertIn("orca", roles2)
        self.assertIn("ancient_whale", roles2)
        self.assertEqual(len(state.ROLES_REGISTRY), 11)

        st = state.init_project_state(self.project)
        md = passport.render_passport(self.project, st)
        self.assertLessEqual(len(md.splitlines()), 30)


if __name__ == "__main__":
    unittest.main()
