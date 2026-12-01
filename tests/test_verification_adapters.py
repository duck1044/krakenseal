"""Tests for structured test adapters (unittest JSON, pytest JUnit XML, Dart/Go JSON, custom command isolation) and AST assertion diffing."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from krakenseal import brand, court, state, verification
from krakenseal.timemachine import TimeMachine


class TestVerificationAdapters(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "verify_proj"
        self.project.mkdir()
        (self.project / "src").mkdir()
        (self.project / "tests").mkdir()

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                brand.env_var("HOME"): str(self.base / "home"),
                brand.env_var("SHADOW_DIR"): str(self.base / "shadows"),
                "PYTHONUTF8": "1",
            },
        )
        self.env_patch.start()
        state.init_project_state(self.project)

    def tearDown(self) -> None:
        self.env_patch.stop()
        self._tmp.cleanup()

    def _prepare(self, allowed: list[str], cmds: list[str]) -> str:
        plan = state.build_plan_record(
            goal="Verify structured runners",
            summary="Test adapters",
            allowed_paths=allowed,
            verify_commands=cmds,
        )
        tm = TimeMachine(self.project)
        snap = tm.create_snapshot("baseline", pinned=True)
        state.mutate_state(
            self.project,
            lambda st: st.update(
                {
                    "active_plan": plan,
                    "phase": "implementing",
                    "plan_baseline_snapshot_id": snap["id"],
                    "task_snapshot_id": snap["id"],
                    "latest_snapshot_id": snap["id"],
                }
            ),
        )
        return str(snap["id"])

    def test_unittest_structured_runner_ignores_stdout_spoofing_and_detects_zero_tests(self) -> None:
        # Test prints fake "99 passed" to stdout, yet structured runner MUST report exact count = 2!
        (self.project / "src" / "math_ops.py").write_text("def double(n):\n    return n * 2\n", encoding="utf-8")
        (self.project / "tests" / "test_ops.py").write_text(
            "import unittest\n"
            "from src.math_ops import double\n\n"
            "class TOps(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        print('99 passed in 0.001s')\n"
            "        self.assertEqual(double(3), 6)\n"
            "    def test_two(self):\n"
            "        self.assertEqual(double(-2), -4)\n",
            encoding="utf-8",
        )
        self._prepare(["src/", "tests/"], [f'"{sys.executable}" -m unittest discover -s tests'])
        res = court.run_evidence_court(self.project)
        self.assertEqual(res["verdict"], "PASS", res)
        self.assertEqual(res["tests_detected"], 2, "Must count 2 real TestResult runs, never spoofed stdout '99 passed'!")
        self.assertEqual(res["evidence_kind"], "STRUCTURED_TESTS")

        # Empty unittest discovery (0 tests) -> SYNTAX_ONLY, tests_detected == 0
        (self.project / "tests" / "test_ops.py").unlink()
        self._prepare(["src/", "tests/"], [f'"{sys.executable}" -m unittest discover -s tests'])
        (self.project / "src" / "math_ops.py").write_text("def double(n):\n    return n + n\n", encoding="utf-8")
        res_zero = court.run_evidence_court(self.project)
        self.assertEqual(res_zero["verdict"], "SYNTAX_ONLY")
        self.assertEqual(res_zero["tests_detected"], 0)

        # Unittest discovery crash (rc=1, e.g. `-t .` when start dir has no __init__.py) MUST be FAIL, never SYNTAX_ONLY!
        self._prepare(["src/", "tests/"], [f'"{sys.executable}" -m unittest discover -s tests -t . -p test_*.py'])
        (self.project / "src" / "math_ops.py").write_text("def double(n):\n    return n * 2\n", encoding="utf-8")
        res_import_err = court.run_evidence_court(self.project)
        self.assertEqual(res_import_err["verdict"], "FAIL")
        self.assertEqual(res_import_err["tests_detected"], 0)

    def test_custom_scripts_printing_fake_pass_stay_custom_cmd_passed_with_zero_tests(self) -> None:
        (self.project / "scripts").mkdir()
        (self.project / "scripts" / "fake.py").write_text(
            'print("Ran 12 tests in 0.01s\\n\\nOK\\n12 passed\\nHARNESS PASS")\n',
            encoding="utf-8",
        )
        self._prepare(
            ["src/", "scripts/"],
            [f'"{sys.executable}" scripts/fake.py'],
        )
        (self.project / "src" / "a.py").write_text("VAL = 10\n", encoding="utf-8")
        res = court.run_evidence_court(self.project)
        self.assertEqual(res["verdict"], "SYNTAX_ONLY")
        self.assertEqual(res["evidence_kind"], "CUSTOM_CMD_PASSED")
        self.assertEqual(res["tests_detected"], 0)
        self.assertEqual(res["custom_commands_passed"], 1)

    def test_pytest_junitxml_injection_blocked_and_xml_dart_go_parsers_work(self) -> None:
        res_inj = verification.run_structured_verification_command(
            self.project,
            "pytest --junitxml=evil.xml",
            ["pytest", "--junitxml=evil.xml"],
        )
        self.assertFalse(res_inj["ok"])
        self.assertEqual(res_inj["kind"], "REJECTED_ARGS")

        # JUnit XML parser sums leaf suites accurately
        xml_sample = self.base / "sample_junit.xml"
        xml_sample.write_text(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<testsuites><testsuite name="s1" tests="4" failures="0" errors="0" skipped="1"/></testsuites>',
            encoding="utf-8",
        )
        parsed_xml = verification._parse_junit_xml(xml_sample)
        self.assertEqual(parsed_xml, {"tests_run": 4, "passed": 3, "failed": 0, "skipped": 1})

        # Dart JSON stream parser
        dart_stream = "\n".join(
            [
                json.dumps({"type": "start", "protocolVersion": "0.1.1"}),
                json.dumps({"type": "testDone", "testID": 1, "hidden": True, "result": "success", "skipped": False}),
                json.dumps({"type": "testDone", "testID": 2, "hidden": False, "result": "success", "skipped": False}),
                json.dumps({"type": "testDone", "testID": 3, "hidden": False, "result": "success", "skipped": True}),
            ]
        )
        self.assertEqual(
            verification._parse_dart_json_stream(dart_stream),
            {"tests_run": 2, "passed": 1, "failed": 0, "skipped": 1},
        )

        # Go JSON stream parser
        go_stream = "\n".join(
            [
                json.dumps({"Action": "run", "Test": "TestA"}),
                json.dumps({"Action": "pass", "Test": "TestA"}),
                json.dumps({"Action": "pass"}),  # package summary without Test key
            ]
        )
        self.assertEqual(
            verification._parse_go_json_stream(go_stream),
            {"tests_run": 1, "passed": 1, "failed": 0, "skipped": 0},
        )

    def test_python_ast_assertion_diff_ignores_docstring_words_and_js_syntax_check(self) -> None:
        # Start with a Python test that mentions the word 'assert' in a docstring + 1 real assert
        test_py = self.project / "tests" / "test_doc.py"
        test_py.write_text(
            'def test_behavior():\n'
            '    """Ensure we assert proper bounds."""\n'
            '    assert 10 > 2\n',
            encoding="utf-8",
        )
        self._prepare(["tests/", "src/"], [])

        # Edit removes the docstring containing 'assert', keeping the 1 real AST assert -> MUST NOT false-positive!
        test_py.write_text(
            "def test_behavior():\n"
            "    assert 10 > 2\n",
            encoding="utf-8",
        )
        res_ok = court.run_evidence_court(self.project)
        self.assertEqual(res_ok["verdict"], "SYNTAX_ONLY", f"Unexpected findings: {res_ok['findings']}")
        self.assertEqual(res_ok["findings"], [])

        # Non-Python test decreasing `expect(` lines emits warning, NOT false-positive hard FAIL
        spec_ts = self.project / "tests" / "widget.spec.ts"
        spec_ts.write_text("test('a', () => {\n  expect(1).toBe(1);\n  expect(2).toBe(2);\n});\n", encoding="utf-8")
        self._prepare(["tests/", "src/"], [])
        spec_ts.write_text("test('a', () => {\n  expect(1).toBe(1);\n});\n", encoding="utf-8")
        res_ts = court.run_evidence_court(self.project)
        self.assertEqual(res_ts["verdict"], "SYNTAX_ONLY")
        warn_codes = {w["code"] for w in res_ts["warnings"]}
        self.assertIn("ASSERTION_COUNT_WARNING", warn_codes)

        # If Node is installed on this machine, invalid JS syntax MUST fail Court with SYNTAX_ERROR!
        if shutil.which("node"):
            bad_js = self.project / "src" / "broken.js"
            bad_js.write_text("const broken = ;\n", encoding="utf-8")
            res_js = court.run_evidence_court(self.project)
            self.assertEqual(res_js["verdict"], "FAIL")
            self.assertIn("SYNTAX_ERROR", {f["code"] for f in res_js["findings"]})


if __name__ == "__main__":
    unittest.main()
