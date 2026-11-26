"""Tests for isolated Shadow Git Time Machine, Arabic paths, dirty .git isolation, and ZIP fallback."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, state
from krakenseal.timemachine import TimeMachine


class TestTimeMachine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                brand.env_var("HOME"): str(self.base / "home"),
                brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
            },
        )
        self.env_patch.start()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self._tmp.cleanup()

    def test_shadow_git_never_touches_user_dirty_git_repo_and_handles_arabic_paths(self) -> None:
        # Path containing spaces AND Arabic characters!
        project = self.base / "مشروع تجريبي جديد"
        project.mkdir()
        (project / "app.py").write_text("print('v1')\n", encoding="utf-8")
        (project / "تطبيق عربي.py").write_text("x = 'مرحبا'\n", encoding="utf-8")
        (project / ".env").write_text("SECRET_KEY=keep_me_safe\n", encoding="utf-8")

        git_exe = shutil.which("git")
        if git_exe:
            subprocess.run([git_exe, "init"], cwd=project, check=True, capture_output=True)
            subprocess.run([git_exe, "config", "user.name", "Owner"], cwd=project, check=True)
            subprocess.run([git_exe, "config", "user.email", "owner@example.com"], cwd=project, check=True)
            subprocess.run([git_exe, "add", "app.py"], cwd=project, check=True)
            subprocess.run([git_exe, "commit", "-m", "initial owner commit"], cwd=project, check=True, capture_output=True)
            # Make real repo dirty before TimeMachine runs
            (project / "dirty_untracked.txt").write_text("owner dirty work\n", encoding="utf-8")
            log_before = subprocess.run(
                [git_exe, "rev-list", "--all", "--count"],
                cwd=project,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

        state.init_project_state(project)
        tm = TimeMachine(project)
        snap1 = tm.create_snapshot("before-agent")

        # Agent modifies existing file, adds a new file, deletes Arabic file, leaves stale __pycache__
        (project / "app.py").write_text("print('v2 broken')\n", encoding="utf-8")
        (project / "extra.py").write_text("bad = True\n", encoding="utf-8")
        (project / "__pycache__").mkdir(exist_ok=True)
        (project / "__pycache__" / "extra.cpython-312.pyc").write_bytes(b"stale")
        (project / "تطبيق عربي.py").unlink()

        diff = tm.diff_since(snap1["id"])
        self.assertIn("app.py", diff.modified)
        self.assertIn("extra.py", diff.added)
        self.assertIn("تطبيق عربي.py", diff.deleted)

        # Undo-safe rollback!
        rb = tm.rollback(snap1["id"])
        self.assertEqual((project / "app.py").read_text(encoding="utf-8"), "print('v1')\n")
        self.assertFalse((project / "extra.py").exists())
        self.assertFalse((project / "__pycache__").exists(), "Rollback should clean stale __pycache__")
        self.assertTrue((project / "تطبيق عربي.py").exists())
        # .env and state dir MUST NEVER be deleted!
        self.assertEqual((project / ".env").read_text(encoding="utf-8"), "SECRET_KEY=keep_me_safe\n")
        self.assertTrue((project / brand.STATE_DIR / "project.json").is_file())

        # Undo the rollback itself using the automatic pre-rollback safety snapshot!
        tm.rollback(rb["safety_snapshot_id"])
        self.assertEqual((project / "app.py").read_text(encoding="utf-8"), "print('v2 broken')\n")
        self.assertTrue((project / "extra.py").exists())

        if git_exe:
            log_after = subprocess.run(
                [git_exe, "rev-list", "--all", "--count"],
                cwd=project,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(log_before, log_after, "User's real .git commit history must NEVER be touched!")

    def test_empty_directory_and_zip_fallback_work_cleanly(self) -> None:
        empty_proj = self.base / "empty_folder"
        empty_proj.mkdir()
        state.init_project_state(empty_proj)

        # Shadow git on completely empty folder
        tm_git = TimeMachine(empty_proj)
        snap0 = tm_git.create_snapshot("empty-start")
        (empty_proj / "hello.py").write_text("x = 1\n", encoding="utf-8")
        diff_git = tm_git.diff_since(snap0["id"])
        self.assertEqual(diff_git.added, ["hello.py"])

        # Pure-Python ZIP fallback
        zip_proj = self.base / "zip fallback project"
        zip_proj.mkdir()
        (zip_proj / "main.py").write_text("a = 1\n", encoding="utf-8")
        state.init_project_state(zip_proj)

        tm_zip = TimeMachine(zip_proj, force_zip=True)
        self.assertEqual(tm_zip.backend, "zip")
        z1 = tm_zip.create_snapshot("zip-base")
        (zip_proj / "main.py").write_text("a = 2\n", encoding="utf-8")
        (zip_proj / "added.js").write_text("console.log(1);\n", encoding="utf-8")
        zdiff = tm_zip.diff_since(z1["id"])
        self.assertEqual(zdiff.modified, ["main.py"])
        self.assertEqual(zdiff.added, ["added.js"])

        rb = tm_zip.rollback(z1["id"])
        self.assertEqual((zip_proj / "main.py").read_text(encoding="utf-8"), "a = 1\n")
        self.assertFalse((zip_proj / "added.js").exists())
        self.assertTrue(rb["safety_snapshot_id"].startswith("snap-"))


if __name__ == "__main__":
    unittest.main()
