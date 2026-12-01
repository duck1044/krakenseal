"""Tests for TimeMachine pinned .gitignore protection, local DB safety on rollback, fast stat-cached diff_since, and real commit-tree GC."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, state
from krakenseal.timemachine import TimeMachine


class TestTimeMachineIgnoreGCPerf(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "tm_v2_proj"
        self.project.mkdir()
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                brand.env_var("HOME"): str(self.base / "home"),
                brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
                brand.env_var("MAX_SNAPSHOTS"): "6",
            },
        )
        self.env_patch.start()
        state.init_project_state(self.project)

    def tearDown(self) -> None:
        self.env_patch.stop()
        self._tmp.cleanup()

    def test_gitignore_and_local_db_preserved_on_rollback_and_gitignore_tamper_cannot_hide_files(self) -> None:
        (self.project / ".gitignore").write_text(
            "cache_dir/\n*.custom_tmp\n!important.custom_tmp\n",
            encoding="utf-8",
        )
        (self.project / "src").mkdir()
        (self.project / "src" / "app.py").write_text("v = 1\n", encoding="utf-8")
        (self.project / "important.custom_tmp").write_text("tracked_by_negation\n", encoding="utf-8")

        tm = TimeMachine(self.project)
        snap = tm.create_snapshot("baseline", pinned=True)

        # Create runtime local DB, log, and gitignored cache AFTER snapshot
        (self.project / "data").mkdir()
        (self.project / "data" / "local.db").write_bytes(b"SQLITE_USER_DATA_DO_NOT_DELETE")
        (self.project / "app.log").write_text("runtime log line\n", encoding="utf-8")
        (self.project / "cache_dir").mkdir()
        (self.project / "cache_dir" / "blob.bin").write_bytes(b"cached")
        (self.project / "scratch.custom_tmp").write_text("ignored tmp\n", encoding="utf-8")

        # Sneaky attack: agent modifies .gitignore to ignore sneaky_backdoor.py AND creates sneaky_backdoor.py!
        (self.project / ".gitignore").write_text(
            "cache_dir/\n*.custom_tmp\n!important.custom_tmp\nsneaky_backdoor.py\n",
            encoding="utf-8",
        )
        (self.project / "sneaky_backdoor.py").write_text("import os\n", encoding="utf-8")
        (self.project / "src" / "app.py").write_text("v = 2\n", encoding="utf-8")
        (self.project / "important.custom_tmp").write_text("modified_negated\n", encoding="utf-8")

        diff = tm.diff_since(snap["id"])
        # Pinned baseline ignore rules MUST still catch sneaky_backdoor.py AND .gitignore!
        self.assertIn("sneaky_backdoor.py", diff.added)
        self.assertIn(".gitignore", diff.modified)
        self.assertIn("src/app.py", diff.modified)
        self.assertIn("important.custom_tmp", diff.modified)
        # Ignored/protected files MUST NOT pollute diff
        self.assertNotIn("data/local.db", diff.all_changed)
        self.assertNotIn("app.log", diff.all_changed)
        self.assertNotIn("cache_dir/blob.bin", diff.all_changed)
        self.assertNotIn("scratch.custom_tmp", diff.all_changed)

        # Rollback MUST remove sneaky_backdoor.py & restore code, while preserving local.db, app.log & cache_dir!
        tm.rollback(snap["id"])
        self.assertFalse((self.project / "sneaky_backdoor.py").exists())
        self.assertEqual((self.project / "src" / "app.py").read_text(encoding="utf-8"), "v = 1\n")
        self.assertEqual(
            (self.project / "important.custom_tmp").read_text(encoding="utf-8"),
            "tracked_by_negation\n",
        )
        self.assertEqual(
            (self.project / "data" / "local.db").read_bytes(),
            b"SQLITE_USER_DATA_DO_NOT_DELETE",
        )
        self.assertTrue((self.project / "app.log").is_file())
        self.assertTrue((self.project / "cache_dir" / "blob.bin").is_file())

    def test_stat_fast_path_skips_reading_unchanged_files_during_diff_since(self) -> None:
        big_file = self.project / "big_asset.txt"
        big_file.write_text("PAYLOAD_" * 50_000, encoding="utf-8")
        small_file = self.project / "small.py"
        small_file.write_text("x = 1\n", encoding="utf-8")

        # Wait >60ms so big_asset.txt mtime_ns is strictly older than RACY_GIT_GUARD_NS
        time.sleep(0.08)
        tm = TimeMachine(self.project)
        if tm.backend != "shadow_git":
            self.skipTest("Shadow Git backend required for stat-cache fast path test")
        snap = tm.create_snapshot("fast-diff-base")

        # Modify ONLY small.py
        small_file.write_text("x = 999\n", encoding="utf-8")

        read_paths: list[str] = []
        orig_read_bytes = Path.read_bytes

        def spy_read_bytes(self_path: Path) -> bytes:
            read_paths.append(self_path.name)
            return orig_read_bytes(self_path)

        with mock.patch.object(Path, "read_bytes", spy_read_bytes):
            diff = tm.diff_since(snap["id"])

        self.assertEqual(diff.modified, ["small.py"])
        self.assertNotIn("big_asset.txt", read_paths, "Unchanged non-racy file must NOT be read during diff_since!")

    def test_orphan_commit_tree_pruning_preserves_pinned_baseline_and_reclaims_commits(self) -> None:
        tm = TimeMachine(self.project)
        (self.project / "main.py").write_text("step = 0\n", encoding="utf-8")
        base_snap = tm.create_snapshot("plan-baseline", pinned=True)

        # Link base_snap as plan_baseline_snapshot_id in state.json
        state.mutate_state(
            self.project,
            lambda st: st.__setitem__("plan_baseline_snapshot_id", base_snap["id"]),
        )

        dropped_commits: list[str] = []
        for i in range(1, 10):
            (self.project / "main.py").write_text(f"step = {i}\n" + ("X" * 2048) + "\n", encoding="utf-8")
            s = tm.create_snapshot(f"iter-{i}")
            if i <= 3 and s.get("commit"):
                dropped_commits.append(str(s["commit"]))

        remaining = tm.list_snapshots()
        remaining_ids = {e["id"] for e in remaining}
        self.assertIn(base_snap["id"], remaining_ids, "Pinned plan_baseline_snapshot_id must NEVER be pruned!")
        self.assertLessEqual(len(remaining), 6)

        if tm.backend == "shadow_git" and dropped_commits:
            # Verify dropped unpinned orphan commits were genuinely garbage-collected by git gc --prune=now!
            proc = tm._run_git(["cat-file", "-e", dropped_commits[0]], check=False)
            self.assertNotEqual(
                proc.returncode,
                0,
                "Pruned orphan snapshot commit should be reclaimed by git gc --prune=now!",
            )

        # Rollback to pinned plan_baseline_snapshot_id MUST still work after GC!
        tm.rollback(base_snap["id"])
        self.assertEqual((self.project / "main.py").read_text(encoding="utf-8"), "step = 0\n")


if __name__ == "__main__":
    unittest.main()
