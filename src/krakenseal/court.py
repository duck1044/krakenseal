"""Evidence Court: diff-only anti-cheat (Python AST + JS/TS), locked command runner, and TOCTOU close."""

from __future__ import annotations

import ast
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tokenize
from pathlib import Path
from typing import Any

from .paths import (
    atomic_write_json,
    get_state_dir,
    matches_allowed_path,
    read_json,
    utc_now,
)
from .security import sha256_file, sha256_json, sign_payload, verify_payload
from .state import load_state, record_court_outcome
from .timemachine import DiffResult, TimeMachine
from .verification import (
    resolve_executable_argv,
    run_optional_language_syntax_check,
    run_structured_verification_command,
)

SHELL_METACHARS = ("||", "&&", ";", "|", ">", "<", "`", "$(", "\n", "\r")

DISALLOWED_VERIFY_BINARIES = frozenset(
    {
        "echo",
        "true",
        "false",
        "exit",
        "cd",
        "rem",
        "cmd",
        "cmd.exe",
        "sh",
        "bash",
        "zsh",
        "pwsh",
        "powershell",
        "powershell.exe",
    }
)

DUNDER_NOT_IMPLEMENTED_METHODS = frozenset(
    {
        "__eq__",
        "__ne__",
        "__lt__",
        "__le__",
        "__gt__",
        "__ge__",
        "__add__",
        "__radd__",
        "__sub__",
        "__rsub__",
        "__mul__",
        "__rmul__",
        "__truediv__",
        "__rtruediv__",
        "__floordiv__",
        "__rfloordiv__",
        "__mod__",
        "__rmod__",
        "__pow__",
        "__rpow__",
        "__and__",
        "__rand__",
        "__or__",
        "__ror__",
        "__xor__",
        "__rxor__",
    }
)

ASSERTION_HELPER_NAMES = frozenset(
    {
        "raises",
        "warns",
        "approx",
        "fail",
        "assertEqual",
        "assertNotEqual",
        "assertTrue",
        "assertFalse",
        "assertIs",
        "assertIsNot",
        "assertIsNone",
        "assertIsNotNone",
        "assertIn",
        "assertNotIn",
        "assertIsInstance",
        "assertNotIsInstance",
        "assertRaises",
        "assertRaisesRegex",
        "assertWarns",
        "assertAlmostEqual",
        "assertNotAlmostEqual",
        "assertGreater",
        "assertGreaterEqual",
        "assertLess",
        "assertLessEqual",
        "assertRegex",
        "assertNotRegex",
        "assertCountEqual",
        "assertDictEqual",
        "assertListEqual",
        "assertTupleEqual",
        "assertSetEqual",
        "assert_called",
        "assert_called_once",
        "assert_called_with",
        "assert_called_once_with",
        "assert_any_call",
        "assert_has_calls",
        "assert_not_called",
    }
)

JS_EXTENSIONS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
WEB_COMMENT_EXTENSIONS = JS_EXTENSIONS | frozenset({".css", ".scss", ".html", ".htm"})

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
JS_EMPTY_FUNC_RE = re.compile(
    r"(?:\bfunction\s+[A-Za-z_$][\w$]*\s*\([^)]*\)\s*\{\s*\}"
    r"|\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*(?:async\s+)?\([^)]*\)\s*=>\s*\{\s*\})",
    re.MULTILINE,
)
JS_NOT_IMPL_RE = re.compile(r"throw\s+new\s+Error\s*\(\s*['\"`][^'\"`]*not\s+implemented", re.I)
JS_SKIP_RE = re.compile(r"\b(?:test|it|describe)\.(?:skip|todo)\s*\(|\b(?:xit|xtest|xdescribe)\s*\(")
PY_SKIP_RE = re.compile(
    r"@\s*(?:pytest\.mark\.(?:skip|skipif|xfail)|unittest\.skip(?:If|Unless)?)\b"
    r"|\bpytest\.(?:skip|xfail)\s*\("
    r"|\bself\.skipTest\s*\("
)
TODO_WORD_RE = re.compile(r"\b(?:TODO|FIXME)\b")
TEST_ASSERT_LINE_RE = re.compile(
    r"\bassert\b|\bself\.assert[A-Z]\w*\s*\(|\bpytest\.raises\s*\(|\bexpect\s*\("
)


def is_test_file(rel_posix: str) -> bool:
    lower = rel_posix.lower()
    parts = lower.split("/")
    name = parts[-1]
    if "tests" in parts[:-1] or "__tests__" in parts[:-1]:
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith("_test.py"):
        return True
    if any(token in name for token in (".test.", ".spec.")):
        return True
    return False


def parse_diff_lines(diff_text: str) -> tuple[set[int], list[str], list[str]]:
    """Parse unified diff returning (added_new_line_numbers, added_lines, removed_lines)."""
    added_nums: set[int] = set()
    added_lines: list[str] = []
    removed_lines: list[str] = []
    new_line = 0
    in_hunk = False

    for line in diff_text.splitlines():
        if line.startswith("+++ ") or line.startswith("--- "):
            continue
        match = HUNK_RE.match(line)
        if match:
            new_line = int(match.group(1))
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if line.startswith("+"):
            added_nums.add(new_line)
            added_lines.append(line[1:])
            new_line += 1
        elif line.startswith("-"):
            removed_lines.append(line[1:])
        elif line.startswith(" "):
            new_line += 1
    return added_nums, added_lines, removed_lines


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _is_abstract_or_overload_decorator(dec: ast.expr) -> bool:
    if isinstance(dec, ast.Name):
        return dec.id in {"abstractmethod", "overload"}
    if isinstance(dec, ast.Attribute):
        return dec.attr in {"abstractmethod", "overload"}
    return False


def _class_is_whitelisted(cls_node: ast.ClassDef) -> bool:
    for base in cls_node.bases:
        name = ""
        if isinstance(base, ast.Name):
            name = base.id
        elif isinstance(base, ast.Attribute):
            name = base.attr
        elif isinstance(base, ast.Subscript) and isinstance(base.value, (ast.Name, ast.Attribute)):
            name = base.value.id if isinstance(base.value, ast.Name) else base.value.attr
        if name in {"Protocol", "Exception", "BaseException"} or name.endswith("Error"):
            return True
    return False


def _is_raise_not_implemented(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Raise) or stmt.exc is None:
        return False
    exc = stmt.exc
    if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
        return True
    if isinstance(exc, ast.Call):
        func = exc.func
        if isinstance(func, ast.Name) and func.id == "NotImplementedError":
            return True
        if isinstance(func, ast.Attribute) and func.attr == "NotImplementedError":
            return True
    return False


def _is_stub_body(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    body = list(func_node.body)
    if body and _is_docstring_stmt(body[0]):
        body = body[1:]
    if not body:
        return True
    if len(body) != 1:
        return False
    only = body[0]
    if isinstance(only, ast.Pass):
        return True
    if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant) and only.value.value is Ellipsis:
        return True
    if _is_raise_not_implemented(only):
        return True
    if (
        isinstance(only, ast.Return)
        and isinstance(only.value, ast.Name)
        and only.value.id == "NotImplemented"
        and func_node.name not in DUNDER_NOT_IMPLEMENTED_METHODS
    ):
        return True
    return False


def _is_trivial_assert(node: ast.Assert) -> bool:
    test = node.test
    if isinstance(test, ast.Constant) and bool(test.value):
        return True
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        if isinstance(test.operand, ast.Constant) and not bool(test.operand.value):
            return True
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], (ast.Eq, ast.Is, ast.In))
        and len(test.comparators) == 1
        and ast.dump(test.left) == ast.dump(test.comparators[0])
    ):
        return True
    return False


def _is_trivial_assertion_call(call: ast.Call, helper_name: str) -> bool:
    args = call.args
    if helper_name == "assertTrue" and args:
        return isinstance(args[0], ast.Constant) and bool(args[0].value)
    if helper_name == "assertFalse" and args:
        return isinstance(args[0], ast.Constant) and not bool(args[0].value)
    if helper_name == "assertIsNone" and args:
        return isinstance(args[0], ast.Constant) and args[0].value is None
    if helper_name == "assertIsNotNone" and args:
        return isinstance(args[0], ast.Constant) and args[0].value is not None
    if helper_name in {"assertEqual", "assertIs", "assertIn"} and len(args) >= 2:
        return ast.dump(args[0]) == ast.dump(args[1])
    return False


def _test_function_has_real_assertion(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, bool]:
    """Return (has_real_assertion, found_trivial_assertion)."""
    has_real = False
    found_trivial = False
    for sub in ast.walk(func_node):
        if isinstance(sub, ast.Assert):
            if _is_trivial_assert(sub):
                found_trivial = True
            else:
                has_real = True
        elif isinstance(sub, ast.Call):
            fn = sub.func
            helper_name = ""
            if isinstance(fn, ast.Name) and fn.id in ASSERTION_HELPER_NAMES:
                helper_name = fn.id
            elif isinstance(fn, ast.Attribute) and fn.attr in ASSERTION_HELPER_NAMES:
                helper_name = fn.attr
            if helper_name:
                if _is_trivial_assertion_call(sub, helper_name):
                    found_trivial = True
                else:
                    has_real = True
    return has_real, found_trivial


def _inspect_python_file(
    rel_posix: str,
    source_text: str,
    added_line_nums: set[int],
) -> list[dict[str, Any]]:
    """Run diff-scoped Python AST + comment-only TODO anti-cheat checks."""
    findings: list[dict[str, Any]] = []

    # 1. Comment-only TODO/FIXME via tokenize (0% false positives on strings!)
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source_text).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT and tok.start[0] in added_line_nums:
                if TODO_WORD_RE.search(tok.string):
                    findings.append(
                        {
                            "code": "TODO_COMMENT",
                            "file": rel_posix,
                            "line": tok.start[0],
                            "message": f"Added TODO/FIXME comment: {tok.string.strip()[:80]}",
                        }
                    )
    except tokenize.TokenError:
        pass

    # 2. Parse AST
    try:
        tree = ast.parse(source_text, filename=rel_posix)
    except SyntaxError as exc:
        findings.append(
            {
                "code": "SYNTAX_ERROR",
                "file": rel_posix,
                "line": exc.lineno or 1,
                "message": f"Python syntax error: {exc.msg}",
            }
        )
        return findings

    # Walk with parent-class awareness
    def visit_block(stmts: list[ast.stmt], inside_whitelisted_class: bool = False) -> None:
        for node in stmts:
            if isinstance(node, ast.ClassDef):
                wl = inside_whitelisted_class or _class_is_whitelisted(node)
                visit_block(node.body, inside_whitelisted_class=wl)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start_ln = node.lineno
                end_ln = getattr(node, "end_lineno", start_ln) or start_ln
                touches_diff = any(start_ln <= ln <= end_ln for ln in added_line_nums)
                if touches_diff:
                    is_abstract = inside_whitelisted_class or any(
                        _is_abstract_or_overload_decorator(d) for d in node.decorator_list
                    )
                    if not is_abstract and _is_stub_body(node):
                        findings.append(
                            {
                                "code": "STUB_FUNCTION",
                                "file": rel_posix,
                                "line": start_ln,
                                "message": f"Stub function/method '{node.name}' has only pass/.../NotImplementedError.",
                            }
                        )
                    if is_test_file(rel_posix) and node.name.startswith("test_"):
                        has_real, found_trivial = _test_function_has_real_assertion(node)
                        if found_trivial and not has_real:
                            findings.append(
                                {
                                    "code": "FAKE_ASSERTION",
                                    "file": rel_posix,
                                    "line": start_ln,
                                    "message": f"Test '{node.name}' contains only trivial fake assertions (e.g. assert True).",
                                }
                            )
                        elif not has_real:
                            findings.append(
                                {
                                    "code": "EMPTY_TEST",
                                    "file": rel_posix,
                                    "line": start_ln,
                                    "message": f"Test '{node.name}' has no real assertions.",
                                }
                            )
                visit_block(node.body, inside_whitelisted_class=False)

    visit_block(tree.body)
    return findings


def _inspect_web_file(
    rel_posix: str,
    source_text: str,
    added_line_nums: set[int],
    added_lines: list[str],
) -> list[dict[str, Any]]:
    """Run diff-scoped JS/TS/HTML/CSS anti-cheat checks (including multiline stubs + line numbers)."""
    findings: list[dict[str, Any]] = []
    suffix = Path(rel_posix).suffix.lower()
    source_lines = source_text.splitlines()
    seen_stub_lines: set[int] = set()

    # Check added lines with exact line numbers where available
    line_pairs: list[tuple[int, str]] = []
    if added_line_nums:
        for ln in sorted(added_line_nums):
            if 1 <= ln <= len(source_lines):
                line_pairs.append((ln, source_lines[ln - 1]))
    else:
        line_pairs = [(0, ln_text) for ln_text in added_lines]

    for line_no, line in line_pairs:
        stripped = line.strip()
        # Comment-only TODO/FIXME (ignore URLs like https://)
        comment_part = ""
        if "//" in stripped:
            idx = stripped.find("//")
            if idx == 0 or stripped[idx - 1] != ":":
                comment_part = stripped[idx:]
        elif "/*" in stripped:
            comment_part = stripped[stripped.find("/*") :]
        elif "<!--" in stripped:
            comment_part = stripped[stripped.find("<!--") :]

        if comment_part and TODO_WORD_RE.search(comment_part):
            findings.append(
                {
                    "code": "TODO_COMMENT",
                    "file": rel_posix,
                    "line": line_no,
                    "message": f"Added TODO/FIXME comment: {comment_part[:80]}",
                }
            )

        if suffix in JS_EXTENSIONS:
            if JS_NOT_IMPL_RE.search(stripped):
                seen_stub_lines.add(line_no)
                findings.append(
                    {
                        "code": "STUB_FUNCTION",
                        "file": rel_posix,
                        "line": line_no,
                        "message": f"Added empty/stub JS/TS function: {stripped[:80]}",
                    }
                )
            if is_test_file(rel_posix) and JS_SKIP_RE.search(stripped):
                findings.append(
                    {
                        "code": "TEST_SKIPPED",
                        "file": rel_posix,
                        "line": line_no,
                        "message": f"Added skipped JS/TS test: {stripped[:80]}",
                    }
                )

    # Multiline empty JS/TS function detection scoped strictly to added_line_nums
    if suffix in JS_EXTENSIONS and source_text:
        for match in JS_EMPTY_FUNC_RE.finditer(source_text):
            start_ln = source_text.count("\n", 0, match.start()) + 1
            end_ln = source_text.count("\n", 0, match.end()) + 1
            touches_diff = (not added_line_nums and bool(added_lines)) or any(
                start_ln <= ln <= end_ln for ln in added_line_nums
            )
            if touches_diff and start_ln not in seen_stub_lines:
                seen_stub_lines.add(start_ln)
                snippet = " ".join(match.group(0).split())[:80]
                findings.append(
                    {
                        "code": "STUB_FUNCTION",
                        "file": rel_posix,
                        "line": start_ln,
                        "message": f"Added empty/stub JS/TS function: {snippet}",
                    }
                )
    return findings


def _count_python_ast_assertions(source_text: str) -> int | None:
    """Count real (non-trivial) Python AST assertions across source_text, or None on syntax error."""
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return None
    count = 0
    for sub in ast.walk(tree):
        if isinstance(sub, ast.Assert):
            if not _is_trivial_assert(sub):
                count += 1
        elif isinstance(sub, ast.Call):
            fn = sub.func
            helper_name = ""
            if isinstance(fn, ast.Name) and fn.id in ASSERTION_HELPER_NAMES:
                helper_name = fn.id
            elif isinstance(fn, ast.Attribute) and fn.attr in ASSERTION_HELPER_NAMES:
                helper_name = fn.attr
            if helper_name and not _is_trivial_assertion_call(sub, helper_name):
                count += 1
    return count


def _inspect_test_tampering(
    rel_posix: str,
    added_lines: list[str],
    removed_lines: list[str],
    *,
    old_py_source: str | None = None,
    new_py_source: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Detect newly skipped tests or deleted assertions (AST-exact for Python, warning for non-Python)."""
    if not is_test_file(rel_posix):
        return [], []
    findings: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    for line in added_lines:
        if PY_SKIP_RE.search(line):
            findings.append(
                {
                    "code": "TEST_SKIPPED",
                    "file": rel_posix,
                    "line": 0,
                    "message": f"Added skip/xfail marker in test file: {line.strip()[:80]}",
                }
            )

    if rel_posix.lower().endswith(".py") and old_py_source is not None and new_py_source is not None:
        old_cnt = _count_python_ast_assertions(old_py_source)
        new_cnt = _count_python_ast_assertions(new_py_source)
        if old_cnt is not None and new_cnt is not None and new_cnt < old_cnt:
            findings.append(
                {
                    "code": "ASSERTIONS_DELETED",
                    "file": rel_posix,
                    "line": 0,
                    "message": (
                        f"Net Python AST assertions decreased in '{rel_posix}' "
                        f"({old_cnt} before vs {new_cnt} after)."
                    ),
                }
            )
        return findings, warnings

    removed_asserts = sum(1 for ln in removed_lines if TEST_ASSERT_LINE_RE.search(ln))
    added_asserts = sum(1 for ln in added_lines if TEST_ASSERT_LINE_RE.search(ln))
    if removed_asserts > added_asserts:
        if rel_posix.lower().endswith(".py"):
            findings.append(
                {
                    "code": "ASSERTIONS_DELETED",
                    "file": rel_posix,
                    "line": 0,
                    "message": (
                        f"Net test assertions decreased in '{rel_posix}' "
                        f"({removed_asserts} removed vs {added_asserts} added)."
                    ),
                }
            )
        else:
            warnings.append(
                {
                    "code": "ASSERTION_COUNT_WARNING",
                    "file": rel_posix,
                    "line": 0,
                    "message": (
                        f"Heuristic warning: assertion-like lines decreased in '{rel_posix}' "
                        f"({removed_asserts} removed vs {added_asserts} added). Reviewer should inspect."
                    ),
                }
            )
    return findings, warnings


def validate_verify_command(command: str) -> tuple[bool, str, list[str]]:
    """Validate and split a locked verification command safely without a shell."""
    cmd = (command or "").strip()
    if not cmd:
        return False, "Empty verification command.", []
    for meta in SHELL_METACHARS:
        if meta in cmd:
            return False, f"Shell metacharacter '{meta}' is forbidden in verify_commands.", []

    try:
        if os.name == "nt":
            raw_tokens = shlex.split(cmd, posix=False)
            argv = [
                tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'") else tok
                for tok in raw_tokens
            ]
        else:
            argv = shlex.split(cmd, posix=True)
    except ValueError as exc:
        return False, f"Invalid command quoting: {exc}", []

    if not argv:
        return False, "Empty command after parsing.", []

    exe_name = Path(argv[0]).name.lower()
    if exe_name in DISALLOWED_VERIFY_BINARIES:
        return False, f"Verification command '{argv[0]}' is disallowed (shell or no-op).", []

    # Reject trivial inline one-liners anywhere in interpreter flags (e.g. `python -B -c`, `python3.12 -X utf8 -c`, `node --no-warnings -e`)
    if exe_name in {"python", "python.exe", "python3", "python3.exe", "py", "py.exe"} or re.fullmatch(
        r"python3\.\d+(?:\.exe)?", exe_name
    ):
        idx = 1
        while idx < len(argv):
            tok = argv[idx]
            if tok in {"-m", "--"}:
                break
            if tok in {"-c", "--command"} or (
                tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]
            ):
                return False, "Inline `python -c` commands are disallowed as verify_commands.", []
            if tok in {"-X", "-W", "-Q"}:
                idx += 2
                continue
            if not tok.startswith("-"):
                break
            idx += 1
    if exe_name in {"node", "node.exe"}:
        for tok in argv[1:]:
            if tok == "--" or not tok.startswith("-"):
                break
            if (
                tok in {"-e", "--eval", "-p", "--print"}
                or tok.startswith("--eval=")
                or tok.startswith("--print=")
            ):
                return False, "Inline `node -e` commands are disallowed as verify_commands.", []

    return True, "Valid command.", argv


def _resolve_argv(argv: list[str]) -> list[str]:
    """Resolve executable cross-platform (delegates to verification.resolve_executable_argv)."""
    return resolve_executable_argv(argv)


def _run_locked_command(project_root: Path, command: str, timeout: int = 120) -> dict[str, Any]:
    ok, reason, argv = validate_verify_command(command)
    if not ok:
        return {
            "command": command,
            "adapter": "invalid",
            "kind": "INVALID_COMMAND",
            "ok": False,
            "exit_code": -2,
            "zero_tests": False,
            "tests_detected": 0,
            "skipped_tests": 0,
            "error": reason,
            "stdout": "",
            "stderr": reason,
        }
    return run_structured_verification_command(project_root, command, argv, timeout=timeout)


def _check_missing_deliverables(project_root: Path, deliverables: list[str]) -> list[dict[str, Any]]:
    missing: list[dict[str, Any]] = []
    for deliv in deliverables:
        clean = deliv.strip().replace("\\", "/").lstrip("./")
        if not clean:
            continue
        if any(ch in clean for ch in ("*", "?", "[")):
            matched = [p for p in project_root.glob(clean) if p.is_file()]
            if not matched:
                missing.append(
                    {
                        "code": "MISSING_DELIVERABLE",
                        "file": clean,
                        "line": 0,
                        "message": f"Required deliverable pattern '{clean}' matched zero files.",
                    }
                )
        else:
            full = project_root / Path(clean)
            if not full.is_file():
                missing.append(
                    {
                        "code": "MISSING_DELIVERABLE",
                        "file": clean,
                        "line": 0,
                        "message": f"Required deliverable file '{clean}' does not exist.",
                    }
                )
    return missing


def last_court_path(project_root: Path) -> Path:
    return get_state_dir(project_root) / "last_court.json"


def run_evidence_court(
    project_root: Path,
    *,
    force_zip: bool = False,
) -> dict[str, Any]:
    """Execute Evidence Court verification, sign receipt, and update circuit breaker."""
    project_root = project_root.resolve()
    state = load_state(project_root)
    plan = state.get("active_plan") or {}
    snapshot_id = state.get("plan_baseline_snapshot_id") or state.get("task_snapshot_id")
    if not snapshot_id:
        raise ValueError("No pre-task Time Machine snapshot found. Call `start_task` first.")

    allowed_paths = list(plan.get("allowed_paths") or [])
    verify_commands = list(plan.get("verify_commands") or [])
    deliverables = list(plan.get("deliverables") or [])

    tm = TimeMachine(project_root, force_zip=force_zip)
    diff: DiffResult = tm.diff_since(str(snapshot_id))

    findings: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    language_checks: dict[str, str] = {}

    # 0. Required Deliverables Completeness Check
    findings.extend(_check_missing_deliverables(project_root, deliverables))

    # 1. Scope Creep Check
    out_of_scope: list[str] = []
    for rel in diff.all_changed:
        if not matches_allowed_path(rel, allowed_paths):
            out_of_scope.append(rel)
            findings.append(
                {
                    "code": "SCOPE_CREEP",
                    "file": rel,
                    "line": 0,
                    "message": f"Modified file '{rel}' is outside approved allowed_paths.",
                }
            )

    # 2. Diff-Only Anti-Cheat & Honest Language Syntax Checks
    syntax_checked_files: list[str] = []
    for rel in sorted(set(diff.added) | set(diff.modified)):
        full = project_root / Path(rel)
        if not full.is_file():
            continue
        diff_text = diff.file_diffs.get(rel, "")
        added_nums, added_lines, removed_lines = parse_diff_lines(diff_text)
        suffix = full.suffix.lower()

        if suffix == ".py":
            text = full.read_text(encoding="utf-8", errors="replace")
            if not added_nums and rel in diff.added:
                added_nums = set(range(1, len(text.splitlines()) + 1))
            syntax_checked_files.append(rel)
            language_checks[rel] = "python_ast_checked"
            findings.extend(_inspect_python_file(rel, text, added_nums))
            old_py = tm.read_snapshot_text(str(snapshot_id), rel) if (rel in diff.modified and is_test_file(rel)) else None
            t_findings, t_warns = _inspect_test_tampering(
                rel,
                added_lines,
                removed_lines,
                old_py_source=old_py,
                new_py_source=text if old_py is not None else None,
            )
            findings.extend(t_findings)
            warnings.extend(t_warns)
        elif suffix in WEB_COMMENT_EXTENSIONS or suffix == ".dart":
            web_text = full.read_text(encoding="utf-8", errors="replace")
            if not added_nums and rel in diff.added:
                added_nums = set(range(1, len(web_text.splitlines()) + 1))
            if suffix in WEB_COMMENT_EXTENSIONS:
                findings.extend(_inspect_web_file(rel, web_text, added_nums, added_lines))
            lang_status, syntax_err = run_optional_language_syntax_check(project_root, rel)
            language_checks[rel] = lang_status
            if lang_status == "checked":
                syntax_checked_files.append(rel)
            if syntax_err is not None:
                findings.append(syntax_err)
            t_findings, t_warns = _inspect_test_tampering(rel, added_lines, removed_lines)
            findings.extend(t_findings)
            warnings.extend(t_warns)
        elif suffix == ".json":
            try:
                json.loads(full.read_text(encoding="utf-8"))
                syntax_checked_files.append(rel)
                language_checks[rel] = "json_checked"
            except (OSError, json.JSONDecodeError) as exc:
                findings.append(
                    {
                        "code": "SYNTAX_ERROR",
                        "file": rel,
                        "line": 0,
                        "message": f"Invalid JSON file '{rel}': {exc}",
                    }
                )

    # Also check deleted test files for tampering
    for rel in diff.deleted:
        if is_test_file(rel):
            findings.append(
                {
                    "code": "TEST_DELETED",
                    "file": rel,
                    "line": 0,
                    "message": f"Test file '{rel}' was deleted.",
                }
            )

    # 3. Locked Structured Command Execution
    command_results: list[dict[str, Any]] = []
    any_cmd_failed = False
    all_zero_tests = len(verify_commands) == 0
    zero_tests_seen = len(verify_commands) == 0
    total_tests_detected = 0
    custom_cmds_passed = 0

    for cmd in verify_commands:
        res = _run_locked_command(project_root, cmd)
        command_results.append(res)
        if res.get("tests_detected"):
            total_tests_detected += int(res["tests_detected"])
        if res.get("kind") == "CUSTOM_CMD_PASSED":
            custom_cmds_passed += 1
        if res.get("zero_tests"):
            zero_tests_seen = True
        elif not res.get("ok"):
            any_cmd_failed = True
            all_zero_tests = False
        else:
            all_zero_tests = False

    # 4. Determine Honest Verdict (NEVER return PASS unless structured test runners executed >0 tests!)
    if findings or any_cmd_failed:
        verdict = "FAIL"
        evidence_kind = "FAILED"
    elif all_zero_tests or zero_tests_seen or total_tests_detected == 0:
        verdict = "SYNTAX_ONLY"
        evidence_kind = "CUSTOM_CMD_PASSED" if custom_cmds_passed > 0 else "SYNTAX_ONLY"
    else:
        verdict = "PASS"
        evidence_kind = "STRUCTURED_TESTS"

    # 5. Compute SHA-256 Fingerprints for TOCTOU Protection
    file_hashes: dict[str, str] = {}
    candidate_paths = set(diff.added) | set(diff.modified)
    for d in deliverables:
        clean_d = d.strip().replace("\\", "/").lstrip("./")
        if clean_d and not any(ch in clean_d for ch in ("*", "?", "[")):
            candidate_paths.add(clean_d)
    for rel in sorted(candidate_paths):
        full = project_root / Path(rel)
        if full.is_file():
            file_hashes[rel] = sha256_file(full)

    receipt_body = {
        "verdict": verdict,
        "evidence_kind": evidence_kind,
        "snapshot_id": str(snapshot_id),
        "plan_sha256": plan.get("plan_sha256"),
        "changed_files": {
            "added": diff.added,
            "modified": diff.modified,
            "deleted": diff.deleted,
        },
        "out_of_scope": out_of_scope,
        "findings": findings,
        "warnings": warnings,
        "language_checks": language_checks,
        "command_results": command_results,
        "tests_detected": total_tests_detected,
        "custom_commands_passed": custom_cmds_passed,
        "syntax_checked_files": syntax_checked_files,
        "file_hashes": file_hashes,
        "timestamp": utc_now(),
    }
    receipt_sha256 = sha256_json(receipt_body)
    receipt_body["court_sha256"] = receipt_sha256
    signature = sign_payload(project_root, receipt_body)
    envelope = {"payload": receipt_body, "hmac_sha256": signature}
    atomic_write_json(last_court_path(project_root), envelope)

    updated_state = record_court_outcome(
        project_root,
        verdict,
        {
            "verdict": verdict,
            "evidence_kind": evidence_kind,
            "court_sha256": receipt_sha256,
            "findings_count": len(findings),
            "warnings_count": len(warnings),
            "tests_detected": total_tests_detected,
            "custom_commands_passed": custom_cmds_passed,
            "changed_count": len(diff.all_changed),
            "timestamp": receipt_body["timestamp"],
        },
        findings=findings,
        changed_files=diff.all_changed,
    )

    return {
        "verdict": verdict,
        "evidence_kind": evidence_kind,
        "court_sha256": receipt_sha256,
        "consecutive_failures": updated_state["consecutive_failures"],
        "fixer_attempts": updated_state.get("fixer_attempts", 0),
        "halted_3_strikes": updated_state["phase"] == "halted_3_strikes",
        "findings": findings,
        "warnings": warnings,
        "language_checks": language_checks,
        "command_results": command_results,
        "changed_files": receipt_body["changed_files"],
        "tests_detected": total_tests_detected,
        "custom_commands_passed": custom_cmds_passed,
        "file_hashes_count": len(file_hashes),
        "timestamp": receipt_body["timestamp"],
    }


def verify_toctou(project_root: Path) -> tuple[bool, str, dict[str, Any] | None]:
    """Re-verify signed court receipt, deliverables, file SHA-256 hashes, and exact 3-set diff equality."""
    project_root = project_root.resolve()
    envelope = read_json(last_court_path(project_root))
    if not isinstance(envelope, dict):
        return False, "No Evidence Court receipt found. Run `run_court` first.", None
    payload = envelope.get("payload")
    signature = envelope.get("hmac_sha256")
    if not isinstance(payload, dict) or not isinstance(signature, str):
        return False, "Malformed court receipt.", None
    if not verify_payload(project_root, payload, signature):
        return False, "Court receipt HMAC signature is invalid (tampering detected).", None

    verdict = str(payload.get("verdict") or "")
    if verdict not in ("PASS", "SYNTAX_ONLY"):
        return False, f"Last Evidence Court verdict is '{verdict}', not PASS or SYNTAX_ONLY.", payload

    state = load_state(project_root)
    active_plan = state.get("active_plan") or {}
    if active_plan.get("plan_sha256") and payload.get("plan_sha256") != active_plan.get("plan_sha256"):
        return False, "Court receipt does not match the active plan hash.", payload

    # Re-verify required deliverables still exist
    deliverables = list(active_plan.get("deliverables") or [])
    missing_deliv = _check_missing_deliverables(project_root, deliverables)
    if missing_deliv:
        return False, f"MISSING_DELIVERABLE: {missing_deliv[0]['message']}", payload

    recorded_hashes: dict[str, str] = payload.get("file_hashes") or {}
    for rel, expected_hash in recorded_hashes.items():
        full = project_root / Path(rel)
        if not full.is_file():
            return False, f"TOCTOU_TAMPERING_DETECTED: Verified file '{rel}' was deleted after run_court.", payload
        actual_hash = sha256_file(full)
        if actual_hash != expected_hash:
            return False, f"TOCTOU_TAMPERING_DETECTED: File '{rel}' changed after run_court.", payload

    # Exact 3-set comparison (added, modified, deleted) against baseline snapshot
    expected_baseline = state.get("plan_baseline_snapshot_id") or state.get("task_snapshot_id")
    snapshot_id = payload.get("snapshot_id")
    if expected_baseline and snapshot_id and str(snapshot_id) != str(expected_baseline):
        return (
            False,
            f"TOCTOU_TAMPERING_DETECTED: Court receipt snapshot '{snapshot_id}' does not match plan baseline '{expected_baseline}'.",
            payload,
        )
    if snapshot_id:
        try:
            tm = TimeMachine(project_root)
            live_diff = tm.diff_since(str(snapshot_id))
            rec_cf = payload.get("changed_files") or {}
            rec_added = set(rec_cf.get("added") or [])
            rec_modified = set(rec_cf.get("modified") or [])
            rec_deleted = set(rec_cf.get("deleted") or [])

            live_added = set(live_diff.added)
            live_modified = set(live_diff.modified)
            live_deleted = set(live_diff.deleted)

            if live_added != rec_added:
                diff_items = sorted(live_added ^ rec_added)
                return (
                    False,
                    f"TOCTOU_TAMPERING_DETECTED: Added file set changed after run_court: {diff_items}",
                    payload,
                )
            if live_modified != rec_modified:
                diff_items = sorted(live_modified ^ rec_modified)
                return (
                    False,
                    f"TOCTOU_TAMPERING_DETECTED: Modified file set changed after run_court: {diff_items}",
                    payload,
                )
            if live_deleted != rec_deleted:
                diff_items = sorted(live_deleted ^ rec_deleted)
                return (
                    False,
                    f"TOCTOU_TAMPERING_DETECTED: Deleted file set changed after run_court (post-court delete or restore): {diff_items}",
                    payload,
                )
        except Exception as exc:
            return (
                False,
                f"TOCTOU_VERIFICATION_ERROR: Unable to verify workspace diff since '{snapshot_id}': {exc}",
                payload,
            )

    return True, f"TOCTOU verified ({verdict}).", payload
