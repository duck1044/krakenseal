"""Isolated stdlib unittest wrapper emitting structured JSON results outside the workspace.

Invoked directly by `verification.py` so stdout/stderr text can NEVER spoof test counts.
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path


def main() -> int:
    report_path_str = os.environ.get("_KS_UNITTEST_REPORT_PATH", "").strip()
    # Ensure project working directory is sys.path[0] (matching `python -m unittest`)
    cwd = os.getcwd()
    if sys.path:
        sys.path[0] = cwd
    else:
        sys.path.insert(0, cwd)

    argv = ["unittest", *sys.argv[1:]]
    exit_code = 1
    payload = {
        "framework": "unittest",
        "ok": False,
        "tests_run": 0,
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "test_ids": [],
    }

    class _TrackingTextTestResult(unittest.TextTestResult):
        def __init__(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            super().__init__(*args, **kwargs)
            self.collected_ids: list[str] = []

        def startTest(self, test: unittest.TestCase) -> None:
            super().startTest(test)
            self.collected_ids.append(test.id())

    runner = unittest.TextTestRunner(resultclass=_TrackingTextTestResult, verbosity=1)

    try:
        prog = unittest.main(module=None, argv=argv, testRunner=runner, exit=False)
        res = prog.result
        tests_run = int(res.testsRun)
        failures = len(res.failures)
        errors = len(res.errors)
        skipped = len(getattr(res, "skipped", []))
        unexpected_ok = len(getattr(res, "unexpectedSuccesses", []))
        failed_total = failures + errors + unexpected_ok
        passed = max(0, tests_run - failed_total - skipped)
        was_ok = res.wasSuccessful()
        payload = {
            "framework": "unittest",
            "ok": bool(was_ok and tests_run > 0 and passed > 0),
            "tests_run": tests_run,
            "passed": passed,
            "failed": failed_total,
            "skipped": skipped,
            "zero_tests": tests_run == 0 or passed == 0,
            "test_ids": list(getattr(res, "collected_ids", []))[:200],
        }
        exit_code = 0 if was_ok else 1
    except SystemExit as exc:
        code = exc.code
        exit_code = int(code) if isinstance(code, int) else (0 if code is None else 1)
    except Exception as exc:
        sys.stderr.write(f"unittest_runner error: {exc}\n")
        exit_code = 1

    if report_path_str:
        try:
            rpath = Path(report_path_str)
            rpath.parent.mkdir(parents=True, exist_ok=True)
            rpath.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
