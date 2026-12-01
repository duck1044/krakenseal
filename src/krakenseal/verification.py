"""Structured test framework adapters & honest language syntax/analyzer checks.

Replaces spoofable stdout regexes with structured machine reports (stdlib unittest JSON,
pytest JUnit XML outside workspace, Dart/Jest/Go JSON streams) and labels non-test
commands honestly as `CUSTOM_CMD_PASSED` with `tests_detected = 0`.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .paths import is_windows_store_python

CARGO_SUMMARY_RE = re.compile(
    r"test\s+result:\s+(ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored",
    re.I,
)
CARGO_INDIVIDUAL_OK_RE = re.compile(r"^test\s+\S+\s+\.\.\.\s+ok\s*$", re.MULTILINE)


def resolve_executable_argv(argv: list[str]) -> list[str]:
    """Resolve executable cross-platform (handling Windows .cmd/.exe and Store Python stub)."""
    head = argv[0]
    head_name = Path(head).name.lower()
    if head_name in {"python", "python.exe", "python3", "python3.exe"}:
        resolved = shutil.which(head)
        if not resolved or is_windows_store_python(resolved):
            return [sys.executable, *argv[1:]]
        return [resolved, *argv[1:]]

    if head_name in {"pytest", "pytest.exe"}:
        resolved = shutil.which(head)
        if resolved:
            return [resolved, *argv[1:]]
        if importlib.util.find_spec("pytest") is not None:
            return [sys.executable, "-m", "pytest", *argv[1:]]
        return argv

    resolved = shutil.which(head)
    if resolved:
        return [resolved, *argv[1:]]
    return argv


def _split_python_module_invocation(argv: list[str]) -> tuple[list[str], str, list[str]] | None:
    """If argv runs `python [flags] -m <mod> [args]`, return (py_prefix_with_flags, mod, mod_args)."""
    if not argv:
        return None
    exe_name = Path(argv[0]).name.lower()
    is_py = exe_name in {"python", "python.exe", "python3", "python3.exe", "py", "py.exe"} or bool(
        re.fullmatch(r"python3\.\d+(?:\.exe)?", exe_name)
    )
    if not is_py:
        return None
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok == "-m" and idx + 1 < len(argv):
            return argv[:idx], argv[idx + 1], argv[idx + 2 :]
        if tok in {"-X", "-W", "-Q"}:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break
    return None


def classify_verify_argv(argv: list[str]) -> tuple[str, dict[str, Any]]:
    """Classify parsed argv into a structured test adapter or `custom_command`."""
    if not argv:
        return "custom_command", {}

    py_mod = _split_python_module_invocation(argv)
    if py_mod is not None:
        py_prefix, mod_name, mod_args = py_mod
        if mod_name == "unittest" or mod_name.startswith("unittest."):
            sub_args = mod_args if mod_name == "unittest" else [mod_name, *mod_args]
            return "unittest", {"py_prefix": py_prefix, "unittest_args": sub_args}
        if mod_name == "pytest":
            return "pytest", {"base_argv": [*py_prefix, "-m", "pytest", *mod_args]}

    head_name = Path(argv[0]).name.lower()
    if head_name in {"pytest", "pytest.exe"}:
        return "pytest", {"base_argv": argv}
    if head_name in {"jest", "jest.cmd", "vitest", "vitest.cmd"}:
        return "jest_json", {"framework": head_name.split(".")[0], "base_argv": argv}
    if head_name in {"dart", "dart.exe", "flutter", "flutter.bat", "flutter.cmd"} and len(argv) >= 2 and argv[1] == "test":
        return "dart_test", {"framework": head_name.split(".")[0], "base_argv": argv}
    if head_name in {"go", "go.exe"} and len(argv) >= 2 and argv[1] == "test":
        return "go_test", {"base_argv": argv}
    if head_name in {"cargo", "cargo.exe"} and len(argv) >= 2 and argv[1] == "test":
        return "cargo_test", {"base_argv": argv}

    return "custom_command", {}


def _parse_junit_xml(xml_path: Path) -> dict[str, Any] | None:
    if not xml_path.is_file():
        return None
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except (ET.ParseError, OSError):
        return None

    suites = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
    if not suites and root.tag == "testsuites":
        return {"tests_run": 0, "passed": 0, "failed": 0, "skipped": 0}
    if not suites:
        return None

    total = 0
    failures = 0
    errors = 0
    skipped = 0
    for suite in suites:
        # Only sum leaf testsuites (avoid double counting nested suites)
        if suite.findall("testsuite"):
            continue
        total += int(suite.attrib.get("tests") or 0)
        failures += int(suite.attrib.get("failures") or 0)
        errors += int(suite.attrib.get("errors") or 0)
        skipped += int(suite.attrib.get("skipped") or 0)

    failed_total = failures + errors
    passed = max(0, total - failed_total - skipped)
    return {
        "tests_run": total,
        "passed": passed,
        "failed": failed_total,
        "skipped": skipped,
    }


def _parse_dart_json_stream(stdout_text: str) -> dict[str, Any] | None:
    saw_protocol = False
    passed = 0
    failed = 0
    skipped = 0
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(evt, dict) or "type" not in evt:
            continue
        saw_protocol = True
        if evt.get("type") == "testDone":
            if evt.get("hidden"):
                continue
            if evt.get("skipped"):
                skipped += 1
            elif evt.get("result") == "success":
                passed += 1
            else:
                failed += 1
    if not saw_protocol:
        return None
    return {
        "tests_run": passed + failed + skipped,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
    }


def _parse_go_json_stream(stdout_text: str) -> dict[str, Any] | None:
    saw_json = False
    passed = 0
    failed = 0
    skipped = 0
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(evt, dict) or "Action" not in evt:
            continue
        saw_json = True
        if not evt.get("Test"):
            continue
        act = evt.get("Action")
        if act == "pass":
            passed += 1
        elif act == "fail":
            failed += 1
        elif act == "skip":
            skipped += 1
    if not saw_json:
        return None
    return {
        "tests_run": passed + failed + skipped,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
    }


def run_structured_verification_command(
    project_root: Path,
    command: str,
    argv: list[str],
    *,
    timeout: int = 120,
) -> dict[str, Any]:
    """Run a validated verification command using structured machine reporting where supported."""
    adapter, meta = classify_verify_argv(argv)
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    with tempfile.TemporaryDirectory(prefix="ks_verify_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        report_file: Path | None = None

        if adapter == "unittest":
            py_prefix = resolve_executable_argv(list(meta["py_prefix"]))
            runner_script = Path(__file__).resolve().with_name("unittest_runner.py")
            report_file = tmp_dir / "unittest_report.json"
            env["_KS_UNITTEST_REPORT_PATH"] = str(report_file)
            exec_argv = [*py_prefix, str(runner_script), *meta["unittest_args"]]
        elif adapter == "pytest":
            base_argv = list(meta["base_argv"])
            for tok in base_argv:
                if tok.startswith("--junitxml") or tok.startswith("--junit-xml"):
                    return {
                        "command": command,
                        "adapter": "pytest",
                        "kind": "REJECTED_ARGS",
                        "ok": False,
                        "exit_code": -2,
                        "zero_tests": False,
                        "tests_detected": 0,
                        "skipped_tests": 0,
                        "error": "Custom `--junitxml` flag is disallowed in verify_commands (managed internally).",
                        "stdout": "",
                        "stderr": "Custom --junitxml flag is disallowed.",
                    }
            report_file = tmp_dir / "pytest_junit.xml"
            exec_argv = [*resolve_executable_argv(base_argv), f"--junitxml={report_file}"]
        elif adapter == "jest_json":
            base_argv = list(meta["base_argv"])
            report_file = tmp_dir / "jest_report.json"
            exec_argv = [*resolve_executable_argv(base_argv), "--json", f"--outputFile={report_file}"]
        elif adapter == "dart_test":
            base_argv = list(meta["base_argv"])
            extra = [] if any(t.startswith("--reporter") or t.startswith("-r") for t in base_argv[2:]) else ["--reporter=json"]
            exec_argv = [*resolve_executable_argv(base_argv), *extra]
        elif adapter == "go_test":
            base_argv = list(meta["base_argv"])
            extra = [] if "-json" in base_argv[2:] else ["-json"]
            exec_argv = [*resolve_executable_argv(base_argv), *extra]
        else:
            exec_argv = resolve_executable_argv(argv)

        try:
            proc = subprocess.run(
                exec_argv,
                cwd=str(project_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                shell=False,
                timeout=timeout,
                env=env,
            )
        except FileNotFoundError:
            return {
                "command": command,
                "adapter": adapter,
                "kind": "EXEC_NOT_FOUND",
                "ok": False,
                "exit_code": 127,
                "zero_tests": False,
                "tests_detected": 0,
                "skipped_tests": 0,
                "error": f"Executable not found: {exec_argv[0]}",
                "stdout": "",
                "stderr": f"Executable not found: {exec_argv[0]}",
            }
        except subprocess.TimeoutExpired:
            return {
                "command": command,
                "adapter": adapter,
                "kind": "TIMEOUT",
                "ok": False,
                "exit_code": 124,
                "zero_tests": False,
                "tests_detected": 0,
                "skipped_tests": 0,
                "error": f"Command timed out after {timeout}s.",
                "stdout": "",
                "stderr": f"Timed out after {timeout}s.",
            }

        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")

        # 1. Structured unittest report
        if adapter == "unittest":
            rep = json.loads(report_file.read_text(encoding="utf-8")) if (report_file and report_file.is_file()) else None
            if not isinstance(rep, dict):
                return {
                    "command": command,
                    "adapter": "unittest",
                    "kind": "MISSING_STRUCTURED_REPORT",
                    "ok": False,
                    "exit_code": proc.returncode or 1,
                    "zero_tests": False,
                    "tests_detected": 0,
                    "skipped_tests": 0,
                    "error": "Structured unittest report was not generated.",
                    "stdout": stdout[-4000:],
                    "stderr": stderr[-4000:],
                }
            passed = int(rep.get("passed") or 0)
            failed = int(rep.get("failed") or 0)
            skipped = int(rep.get("skipped") or 0)
            zero_tests = proc.returncode == 0 and passed == 0 and failed == 0
            ok = proc.returncode == 0 and failed == 0 and passed > 0
            err = ""
            if proc.returncode != 0 or failed > 0:
                err = f"unittest failed (rc={proc.returncode}, failed={failed})"
            elif zero_tests:
                err = "0 automated tests executed."
            return {
                "command": command,
                "adapter": "unittest",
                "kind": "STRUCTURED_TESTS",
                "ok": ok,
                "exit_code": proc.returncode,
                "zero_tests": zero_tests,
                "tests_detected": passed,
                "skipped_tests": skipped,
                "error": err,
                "stdout": stdout[-4000:],
                "stderr": stderr[-4000:],
            }

        # 2. Structured pytest JUnit XML report
        if adapter == "pytest":
            parsed = _parse_junit_xml(report_file) if report_file else None
            if parsed is None:
                return {
                    "command": command,
                    "adapter": "pytest",
                    "kind": "MISSING_STRUCTURED_REPORT",
                    "ok": False,
                    "exit_code": proc.returncode or 1,
                    "zero_tests": proc.returncode == 5,
                    "tests_detected": 0,
                    "skipped_tests": 0,
                    "error": "Structured pytest JUnit XML report missing or invalid.",
                    "stdout": stdout[-4000:],
                    "stderr": stderr[-4000:],
                }
            passed = parsed["passed"]
            failed = parsed["failed"]
            skipped = parsed["skipped"]
            zero_tests = proc.returncode in (0, 5) and passed == 0 and failed == 0
            ok = proc.returncode == 0 and failed == 0 and passed > 0
            err = "" if ok else (f"pytest failed (rc={proc.returncode}, failed={failed})" if not zero_tests else "0 pytest tests executed.")
            return {
                "command": command,
                "adapter": "pytest",
                "kind": "STRUCTURED_TESTS",
                "ok": ok,
                "exit_code": proc.returncode,
                "zero_tests": zero_tests,
                "tests_detected": passed,
                "skipped_tests": skipped,
                "error": err,
                "stdout": stdout[-4000:],
                "stderr": stderr[-4000:],
            }

        # 3. Structured Jest / Vitest JSON report
        if adapter == "jest_json":
            rep_j = json.loads(report_file.read_text(encoding="utf-8")) if (report_file and report_file.is_file()) else None
            if not isinstance(rep_j, dict):
                return {
                    "command": command,
                    "adapter": meta["framework"],
                    "kind": "MISSING_STRUCTURED_REPORT",
                    "ok": False,
                    "exit_code": proc.returncode or 1,
                    "zero_tests": False,
                    "tests_detected": 0,
                    "skipped_tests": 0,
                    "error": f"Structured {meta['framework']} JSON report missing.",
                    "stdout": stdout[-4000:],
                    "stderr": stderr[-4000:],
                }
            passed = int(rep_j.get("numPassedTests") or 0)
            failed = int(rep_j.get("numFailedTests") or 0)
            failed_suites = int(rep_j.get("numFailedTestSuites") or 0)
            total_suites = int(rep_j.get("numTotalTestSuites") or 0)
            skipped = int(rep_j.get("numPendingTests") or 0) + int(rep_j.get("numTodoTests") or 0)
            zero_tests = (
                passed == 0
                and failed == 0
                and failed_suites == 0
                and (proc.returncode == 0 or total_suites == 0)
            )
            ok = proc.returncode == 0 and bool(rep_j.get("success", True)) and failed == 0 and failed_suites == 0 and passed > 0
            return {
                "command": command,
                "adapter": meta["framework"],
                "kind": "STRUCTURED_TESTS",
                "ok": ok,
                "exit_code": proc.returncode,
                "zero_tests": zero_tests,
                "tests_detected": passed,
                "skipped_tests": skipped,
                "error": "" if ok else f"{meta['framework']} failed or ran 0 tests.",
                "stdout": stdout[-4000:],
                "stderr": stderr[-4000:],
            }

        # 4. Structured Dart / Flutter JSON event stream
        if adapter == "dart_test":
            parsed_d = _parse_dart_json_stream(stdout)
            if parsed_d is None:
                return {
                    "command": command,
                    "adapter": meta["framework"],
                    "kind": "MISSING_STRUCTURED_REPORT",
                    "ok": False,
                    "exit_code": proc.returncode or 1,
                    "zero_tests": False,
                    "tests_detected": 0,
                    "skipped_tests": 0,
                    "error": f"Unable to parse structured {meta['framework']} JSON test stream.",
                    "stdout": stdout[-4000:],
                    "stderr": stderr[-4000:],
                }
            passed = parsed_d["passed"]
            failed = parsed_d["failed"]
            skipped = parsed_d["skipped"]
            zero_tests = proc.returncode == 0 and passed == 0 and failed == 0
            ok = proc.returncode == 0 and failed == 0 and passed > 0
            return {
                "command": command,
                "adapter": meta["framework"],
                "kind": "STRUCTURED_TESTS",
                "ok": ok,
                "exit_code": proc.returncode,
                "zero_tests": zero_tests,
                "tests_detected": passed,
                "skipped_tests": skipped,
                "error": "" if ok else f"{meta['framework']} test failed or ran 0 tests.",
                "stdout": stdout[-4000:],
                "stderr": stderr[-4000:],
            }

        # 5. Structured Go JSON event stream
        if adapter == "go_test":
            parsed_g = _parse_go_json_stream(stdout)
            if parsed_g is None:
                return {
                    "command": command,
                    "adapter": "go_test",
                    "kind": "MISSING_STRUCTURED_REPORT",
                    "ok": False,
                    "exit_code": proc.returncode or 1,
                    "zero_tests": False,
                    "tests_detected": 0,
                    "skipped_tests": 0,
                    "error": "Unable to parse `go test -json` event stream.",
                    "stdout": stdout[-4000:],
                    "stderr": stderr[-4000:],
                }
            passed = parsed_g["passed"]
            failed = parsed_g["failed"]
            skipped = parsed_g["skipped"]
            zero_tests = proc.returncode == 0 and passed == 0 and failed == 0
            ok = proc.returncode == 0 and failed == 0 and passed > 0
            return {
                "command": command,
                "adapter": "go_test",
                "kind": "STRUCTURED_TESTS",
                "ok": ok,
                "exit_code": proc.returncode,
                "zero_tests": zero_tests,
                "tests_detected": passed,
                "skipped_tests": skipped,
                "error": "" if ok else "go test failed or ran 0 tests.",
                "stdout": stdout[-4000:],
                "stderr": stderr[-4000:],
            }

        # 6. Cargo test (cross-checked individual ok lines + harness summary)
        if adapter == "cargo_test":
            combined = f"{stdout}\n{stderr}"
            matches = list(CARGO_SUMMARY_RE.finditer(combined))
            indiv_ok = len(CARGO_INDIVIDUAL_OK_RE.findall(combined))
            passed = sum(int(m.group(2)) for m in matches)
            failed = sum(int(m.group(3)) for m in matches)
            skipped = sum(int(m.group(4)) for m in matches)
            verified_passed = min(passed, indiv_ok) if matches else 0
            zero_tests = verified_passed == 0 and failed == 0
            ok = proc.returncode == 0 and bool(matches) and failed == 0 and verified_passed > 0
            return {
                "command": command,
                "adapter": "cargo_test",
                "kind": "STRUCTURED_TESTS",
                "ok": ok,
                "exit_code": proc.returncode,
                "zero_tests": zero_tests,
                "tests_detected": verified_passed,
                "skipped_tests": skipped,
                "error": "" if ok else "cargo test failed or ran 0 verified tests.",
                "stdout": stdout[-4000:],
                "stderr": stderr[-4000:],
            }

        # 7. Custom verification command (compilers, linters, custom scripts):
        # NEVER trust stdout text like '1 passed' to claim automated test execution!
        cmd_ok = proc.returncode == 0
        return {
            "command": command,
            "adapter": "custom_command",
            "kind": "CUSTOM_CMD_PASSED" if cmd_ok else "CUSTOM_CMD_FAILED",
            "ok": cmd_ok,
            "exit_code": proc.returncode,
            "zero_tests": False,
            "tests_detected": 0,
            "skipped_tests": 0,
            "error": "" if cmd_ok else f"Exited with code {proc.returncode}",
            "stdout": stdout[-4000:],
            "stderr": stderr[-4000:],
        }


def run_optional_language_syntax_check(
    project_root: Path,
    rel_posix: str,
) -> tuple[str, dict[str, Any] | None]:
    """Run honest installed syntax check for JS files (`node --check`), reporting status truthfully."""
    full = project_root / Path(rel_posix)
    suffix = full.suffix.lower()
    if suffix in {".js", ".mjs", ".cjs"}:
        node_exe = shutil.which("node")
        if not node_exe:
            return "tool_not_installed", None
        try:
            proc = subprocess.run(
                [node_exe, "--check", str(full)],
                cwd=str(project_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                shell=False,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "check_error", None
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            first_line = (err.splitlines() or ["JavaScript syntax error"])[0][:140]
            return "checked", {
                "code": "SYNTAX_ERROR",
                "file": rel_posix,
                "line": 1,
                "message": f"Node syntax check failed: {first_line}",
            }
        return "checked", None

    if suffix in {".ts", ".tsx"}:
        return ("available_via_verify_command" if shutil.which("tsc") else "tool_not_installed"), None
    if suffix == ".dart":
        return ("available_via_verify_command" if shutil.which("dart") else "tool_not_installed"), None
    return "not_applicable", None
