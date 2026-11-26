"""Tests for Evidence Court: Python AST + JS/TS anti-cheat, command validator, SYNTAX_ONLY, 3-strikes, TOCTOU."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, court, state
from krakenseal.timemachine import TimeMachine


class TestEvidenceCourt(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "court_project"
        self.project.mkdir()
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                brand.env_var("HOME"): str(self.base / "home"),
                brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
            },
        )
        self.env_patch.start()
        state.init_project_state(self.project)

    def tearDown(self) -> None:
        self.env_patch.stop()
        self._tmp.cleanup()

    def _prepare_task(self, allowed_paths: list[str], verify_commands: list[str]) -> str:
        plan = state.build_plan_record(
            goal="Implement feature",
            summary="Clean feature",
            allowed_paths=allowed_paths,
            verify_commands=verify_commands,
        )
        tm = TimeMachine(self.project)
        snap = tm.create_snapshot("pre-task")
        st = state.load_state(self.project)
        st["active_plan"] = plan
        st["phase"] = "implementing"
        st["task_snapshot_id"] = snap["id"]
        st["latest_snapshot_id"] = snap["id"]
        st["consecutive_failures"] = 0
        state.save_state(self.project, st)
        return str(snap["id"])

    def test_verify_command_validator_blocks_bypasses_and_trivial_one_liners(self) -> None:
        for bad in (
            "pytest || true",
            "pytest; true",
            "echo PASS",
            "python -c \"print('ok')\"",
            "node -e \"console.log(1)\"",
            "bash -c 'exit 0'",
            "",
        ):
            ok, _, _ = court.validate_verify_command(bad)
            self.assertFalse(ok, f"Should reject verify_command: {bad}")

        ok_good, _, argv = court.validate_verify_command("python -m unittest discover -s tests")
        self.assertTrue(ok_good)
        self.assertEqual(argv[:3], ["python", "-m", "unittest"])

    def test_python_ast_catches_cheats_and_allows_legitimate_idioms(self) -> None:
        # Pre-existing legacy file with old TODO must NEVER be punished
        (self.project / "legacy.py").write_text("# TODO old legacy note\ndef old():\n    return 1\n", encoding="utf-8")
        (self.project / "src").mkdir()
        (self.project / "tests").mkdir()
        self._prepare_task(["src/", "tests/"], [])

        # Legitimate Python idioms that MUST PASS (SYNTAX_ONLY since no verify_commands)
        (self.project / "src" / "good.py").write_text(
            "from abc import ABC, abstractmethod\n"
            "from typing import Protocol\n\n"
            "class CustomError(Exception):\n"
            "    pass\n\n"
            "class Greeter(Protocol):\n"
            "    def greet(self) -> str:\n"
            "        ...\n\n"
            "class BaseService(ABC):\n"
            "    @abstractmethod\n"
            "    def run(self) -> int:\n"
            "        raise NotImplementedError\n\n"
            "class Item:\n"
            "    label = 'Add Todo item'\n"
            "    def __eq__(self, other):\n"
            "        return NotImplemented\n"
            "    def safe_parse(self, s: str) -> int:\n"
            "        try:\n"
            "            return int(s)\n"
            "        except ValueError:\n"
            "            pass\n"
            "        return 0\n",
            encoding="utf-8",
        )
        res_clean = court.run_evidence_court(self.project)
        self.assertEqual(res_clean["verdict"], "SYNTAX_ONLY", f"Unexpected findings: {res_clean['findings']}")
        self.assertEqual(res_clean["findings"], [])

        # Now add real cheats: stub function, comment TODO, fake assert, empty test, skip marker
        (self.project / "src" / "bad.py").write_text(
            "# TODO finish later\n"
            "def cheat_stub():\n"
            "    pass\n",
            encoding="utf-8",
        )
        (self.project / "tests" / "test_bad.py").write_text(
            "import pytest\n\n"
            "@pytest.mark.skip(reason='broken')\n"
            "def test_skipped():\n"
            "    assert 1 + 1 == 2\n\n"
            "def test_fake():\n"
            "    assert True\n\n"
            "def test_empty():\n"
            "    x = 42\n",
            encoding="utf-8",
        )
        res_bad = court.run_evidence_court(self.project)
        self.assertEqual(res_bad["verdict"], "FAIL")
        codes = {f["code"] for f in res_bad["findings"]}
        self.assertIn("STUB_FUNCTION", codes)
        self.assertIn("TODO_COMMENT", codes)
        self.assertIn("TEST_SKIPPED", codes)
        self.assertIn("FAKE_ASSERTION", codes)
        self.assertIn("EMPTY_TEST", codes)

    def test_v101_trivial_unittest_assertions_caught_as_fake(self) -> None:
        """Regression test for §6: self.assertTrue(True), assertFalse(False), assertEqual(x, x), etc."""
        (self.project / "tests").mkdir(exist_ok=True)
        self._prepare_task(["tests/"], [])
        (self.project / "tests" / "test_trivials.py").write_text(
            "import unittest\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_t1(self):\n"
            "        self.assertTrue(True)\n"
            "    def test_t2(self):\n"
            "        self.assertFalse(False)\n"
            "    def test_t3(self):\n"
            "        x = 5\n"
            "        self.assertEqual(x, x)\n"
            "    def test_t4(self):\n"
            "        self.assertIsNone(None)\n"
            "    def test_t5(self):\n"
            "        a = 'abc'\n"
            "        self.assertIn(a, a)\n",
            encoding="utf-8",
        )
        res = court.run_evidence_court(self.project)
        self.assertEqual(res["verdict"], "FAIL")
        fake_findings = [f for f in res["findings"] if f["code"] == "FAKE_ASSERTION"]
        self.assertEqual(len(fake_findings), 5, f"Expected 5 FAKE_ASSERTION findings, got: {res['findings']}")

    def test_js_ts_anticheat_and_deleted_assertions_and_scope_creep(self) -> None:
        (self.project / "web").mkdir()
        (self.project / "tests").mkdir()
        (self.project / "tests" / "test_math.py").write_text(
            "def test_add():\n    assert 2 + 2 == 4\n    assert 3 + 3 == 6\n",
            encoding="utf-8",
        )
        self._prepare_task(["web/", "tests/"], [])

        # Violate scope + JS stub + JS TODO + deleted test assertion
        (self.project / "outside.txt").write_text("sneaky\n", encoding="utf-8")
        (self.project / "web" / "app.ts").write_text(
            "const link = 'https://example.com';\n"
            "// TODO wire backend\n"
            "export const save = () => {};\n",
            encoding="utf-8",
        )
        (self.project / "tests" / "test_math.py").write_text(
            "def test_add():\n    assert 2 + 2 == 4\n",
            encoding="utf-8",
        )

        res = court.run_evidence_court(self.project)
        self.assertEqual(res["verdict"], "FAIL")
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("SCOPE_CREEP", codes)
        self.assertIn("STUB_FUNCTION", codes)
        self.assertIn("TODO_COMMENT", codes)
        self.assertIn("ASSERTIONS_DELETED", codes)

    def test_three_strike_circuit_breaker_and_toctou_detection(self) -> None:
        (self.project / "src").mkdir()
        (self.project / "tests").mkdir()
        self._prepare_task(
            ["src/", "tests/"],
            [f'"{sys.executable}" -m unittest discover -s tests'],
        )

        # Write broken stub -> 3 consecutive court failures MUST halt execution
        (self.project / "src" / "calc.py").write_text("def add(a, b):\n    pass\n", encoding="utf-8")
        for strike in (1, 2, 3):
            r = court.run_evidence_court(self.project)
            self.assertEqual(r["verdict"], "FAIL")
            self.assertEqual(r["consecutive_failures"], strike)
            self.assertEqual(r["halted_3_strikes"], strike == 3)
        self.assertEqual(state.load_state(self.project)["phase"], "halted_3_strikes")

        # Now start clean with real passing code + unittest -> PASS -> tamper 1 byte -> TOCTOU catches it!
        self._prepare_task(
            ["src/", "tests/"],
            [f'"{sys.executable}" -m unittest discover -s tests'],
        )
        (self.project / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (self.project / "tests" / "test_calc.py").write_text(
            "import unittest\n"
            "from src.calc import add\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(add(2, 3), 5)\n",
            encoding="utf-8",
        )
        r_pass = court.run_evidence_court(self.project)
        self.assertEqual(r_pass["verdict"], "PASS", f"Failed: {r_pass}")
        self.assertGreaterEqual(r_pass["tests_detected"], 1)

        ok_before, _, _ = court.verify_toctou(self.project)
        self.assertTrue(ok_before)

        # Sneaky 1-byte post-check tamper!
        (self.project / "src" / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
        ok_after, msg_after, _ = court.verify_toctou(self.project)
        self.assertFalse(ok_after)
        self.assertIn("TOCTOU_TAMPERING_DETECTED", msg_after)


if __name__ == "__main__":
    unittest.main()
