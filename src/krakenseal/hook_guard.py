"""Multi-protocol PreToolUse guard (Google Antigravity + Claude Code + Hermes) with 40% context meter.

Security invariants (v1.0.1 structural hardening):
1. Unconditional Global Protection FIRST (before workspace resolution):
   - Blocks ANY tool (read, write, shell, execute_code, browser, delegate) from
     accessing user-private secrets (~/<USER_CONFIG_DIR>), isolated Time Machine shadows,
     hook_guard.py, or any active localhost Gate UI port — regardless of cwd!
2. Cross-CWD Workspace Resolution:
   - Resolves initialized workspaces not only from target_path/cwd/workspacePaths,
     but also by scanning shell/code command text against all registered
     workspaces and embedded filesystem paths (closing Hermes `terminal` and
     `execute_code` cross-cwd bypasses).
3. Protocol matrix:
   - Antigravity (camelCase stdin): exit 0 + stdout `{"decision": "allow"|"deny", ...}`
   - Hermes (`pre_tool_call` / `profile`): allow -> exit 0; deny -> exit 2 + stdout `{"action": "block", "message": ...}` + stderr
   - Claude Code (snake_case stdin): allow -> exit 0 (empty stdout); deny -> exit 2 + stderr
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any

from . import brand
from .gate_ui import read_ui_lock
from .paths import (
    find_project_root,
    get_shadow_base_dir,
    get_state_dir,
    get_user_config_dir,
    matches_allowed_path,
    normalize_rel_path,
    read_json,
)
from .security import (
    issue_hook_ticket,
    list_known_workspaces,
    load_approval,
    verify_signed_approval,
)
from .state import (
    CONTEXT_HARD_CAP_RATIO,
    MUTATING_PHASES,
    READONLY_PHASES,
    load_state,
    mutate_state,
    state_file_path,
    update_context_meter,
)

DEFAULT_MODEL_WINDOW = 200_000
DEFAULT_LEASE_TTL_SECONDS = 1800.0

FILE_WRITE_TOOLS = frozenset(
    {
        # Antigravity
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        # Claude Code
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        # Hermes Agent
        "patch",
    }
)

FILE_READ_TOOLS = frozenset(
    {
        "read_file",
        "view_file",
        "Read",
        "Grep",
        "Glob",
        "LS",
        "find_by_name",
        "grep_search",
        "search_files",
    }
)

SHELL_TOOLS = frozenset({"run_command", "Bash", "terminal"})
CODE_EXEC_TOOLS = frozenset({"execute_code", "browser_exec", "run_workflow"})
DELEGATE_TOOLS = frozenset({"invoke_subagent", "delegate_task", "Task", "Agent"})

EXEMPT_AT_40_SUFFIXES = (
    "request_handoff",
    "get_status",
    "list_snapshots",
)

MCP_OWN_TOOL_SUFFIXES = (
    "get_status",
    "propose_plan",
    "start_task",
    "run_court",
    "request_handoff",
    "finalize_delivery",
    "list_snapshots",
    "submit_review",
    "submit_plan_audit",
    "submit_research_brief",
    "submit_quorum_vote",
    "open_contradiction_claim",
    "submit_orca_resolution",
    "submit_execution_map",
)

READONLY_SHELL_PREFIXES = (
    "git status",
    "git diff",
    "git log",
    "git show",
    "ls",
    "dir",
    "pwd",
    "cat",
    "head",
    "tail",
    "type",
)

SHELL_WRITE_TARGET_RES = (
    # Shell redirection: > file or >> file
    re.compile(r"(?:^|[\s0-9])>{1,2}\s*['\"]?([^\s'\"`;&|<>]+)['\"]?"),
    # Python open("file", "w"/"a"/"x"/"r+") or Path("file").write_text/write_bytes
    re.compile(
        r"""open\s*\(\s*r?['"]([^'"]+)['"]\s*,\s*['"][^'"]*[wax+][^'"]*['"]""",
        re.I,
    ),
    re.compile(
        r"""Path\s*\(\s*r?['"]([^'"]+)['"]\s*\)\s*\.\s*(?:write_text|write_bytes|unlink)\s*\(""",
        re.I,
    ),
    # PowerShell Out-File / Set-Content / Add-Content
    re.compile(
        r"""(?:Out-File|Set-Content|Add-Content)\s+(?:-[A-Za-z]+\s+)*['"]?([^\s'"`;&|<>]+)['"]?""",
        re.I,
    ),
)

WIN_PATH_RE = re.compile(r"""[A-Za-z]:[/\\][^"'`\s;|&<>]+""")
POSIX_PATH_RE = re.compile(r"""(?<!:)/(?:[A-Za-z0-9._+~@-]+/)+[A-Za-z0-9._+~@-]*""")
QUOTED_ABS_PATH_RE = re.compile(r"""["']((?:[A-Za-z]:[/\\]|/)[^"'`\r\n]+)["']""")


def _configure_utf8_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def detect_protocol(payload: dict[str, Any]) -> str:
    if "toolCall" in payload or "hookEventName" in payload or "workspacePaths" in payload:
        return "antigravity"
    if payload.get("hook_event_name") == "pre_tool_call" or (
        "profile" in payload and "tool_name" in payload
    ):
        return "hermes"
    return "claude"


def _extract_common(payload: dict[str, Any], protocol: str) -> dict[str, Any]:
    if protocol == "antigravity":
        tc = payload.get("toolCall") or {}
        tool_name = str(tc.get("name") or "")
        tool_args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        transcript_path = str(payload.get("transcriptPath") or "")
        conversation_id = str(payload.get("conversationId") or transcript_path or "")
        cwd = str(payload.get("cwd") or "")
        workspace_paths = [str(p) for p in (payload.get("workspacePaths") or []) if p]
        model_name = str(payload.get("modelName") or "auto")
        extra: dict[str, Any] = {}
    else:
        tool_name = str(payload.get("tool_name") or "")
        tool_args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        transcript_path = str(payload.get("transcript_path") or "")
        conversation_id = str(payload.get("session_id") or transcript_path or "")
        cwd = str(payload.get("cwd") or "")
        workspace_paths = []
        model_name = str(payload.get("model") or "")
        extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}

    return {
        "tool_name": tool_name,
        "tool_args": tool_args,
        "transcript_path": transcript_path,
        "conversation_id": conversation_id,
        "cwd": cwd,
        "workspace_paths": workspace_paths,
        "model_name": model_name,
        "extra": extra,
    }


def _collect_arg_strings(obj: Any, limit: int = 40) -> list[str]:
    """Recursively collect string values from tool_args for defensive inspection."""
    out: list[str] = []

    def _walk(item: Any) -> None:
        if len(out) >= limit:
            return
        if isinstance(item, str):
            if item.strip():
                out.append(item)
        elif isinstance(item, dict):
            for v in item.values():
                _walk(v)
        elif isinstance(item, (list, tuple)):
            for v in item:
                _walk(v)

    _walk(obj)
    return out


def _extract_target_path(tool_args: dict[str, Any]) -> str:
    for key in (
        "Path",
        "TargetFile",
        "file_path",
        "path",
        "AbsolutePath",
        "notebook_path",
        "ScriptPath",
        "filename",
        "target",
    ):
        val = tool_args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_command_text(tool_args: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in (
        "CommandLine",
        "command",
        "code",
        "Code",
        "script",
        "Script",
        "Prompt",
        "prompt",
        "task",
        "goal",
        "url",
        "Url",
        "input",
    ):
        val = tool_args.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())
    if parts:
        return "\n".join(parts)
    return "\n".join(_collect_arg_strings(tool_args))


def _match_mcp_suffix(tool_name: str, suffixes: tuple[str, ...]) -> str | None:
    low = tool_name.strip().lower()
    server_tok = brand.MCP_SERVER_NAME.lower()
    for sfx in suffixes:
        if low == sfx:
            return sfx
        if server_tok in low and (
            low.endswith(f"_{sfx}") or low.endswith(f":{sfx}") or low.endswith(f".{sfx}")
        ):
            return sfx
    return None


def _tool_matches_suffix(tool_name: str, suffixes: tuple[str, ...]) -> bool:
    return _match_mcp_suffix(tool_name, suffixes) is not None


def _resolve_model_window(model_name: str) -> int:
    env_override = os.environ.get(brand.env_var("CONTEXT_WINDOW"))
    if env_override:
        try:
            val = int(env_override)
            if val > 1000:
                return val
        except ValueError:
            pass
    name = (model_name or "").strip().lower()
    if any(tok in name for tok in ("gemini-2", "gemini-3", "gemini-4", "gemini-1.5", "gpt-4.1")):
        return 1_000_000
    if "claude" in name and "1m" in name:
        return 1_000_000
    if any(tok in name for tok in ("gpt-4o", "gpt-4-turbo", "o1-")):
        return 128_000
    return DEFAULT_MODEL_WINDOW


def measure_context_usage(
    project_root: Path,
    *,
    protocol: str,
    transcript_path: str,
    model_name: str,
    state: dict[str, Any],
    conversation_id: str = "",
) -> dict[str, Any] | None:
    """Measure or estimate current context usage ratio and update context_meter.json."""
    if not transcript_path:
        return None
    tpath = Path(transcript_path)
    try:
        st_info = tpath.stat()
    except OSError:
        return None
    if not tpath.is_file():
        return None

    model_window = _resolve_model_window(model_name)

    # Fast-path cache: skip full re-parse + fsync if transcript file is unchanged
    prev_meter = state.get("context_meter") or {}
    prev_details = prev_meter.get("details") if isinstance(prev_meter.get("details"), dict) else {}
    if (
        prev_details.get("transcript_path") == str(tpath)
        and prev_details.get("transcript_size") == st_info.st_size
        and prev_details.get("transcript_mtime_ns") == st_info.st_mtime_ns
        and prev_meter.get("model_window") == model_window
    ):
        return prev_meter

    if protocol == "claude":
        latest_tokens = 0
        try:
            with tpath.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict) or obj.get("isSidechain") is True:
                        continue
                    msg = obj.get("message") if isinstance(obj.get("message"), dict) else obj
                    usage = msg.get("usage") if isinstance(msg, dict) else None
                    if isinstance(usage, dict):
                        total = (
                            int(usage.get("input_tokens") or 0)
                            + int(usage.get("cache_read_input_tokens") or 0)
                            + int(usage.get("cache_creation_input_tokens") or 0)
                        )
                        if total > 0:
                            latest_tokens = total
        except OSError:
            return None

        ratio = latest_tokens / float(model_window)
        return update_context_meter(
            project_root,
            usage_ratio=ratio,
            mode="measured",
            model_window=model_window,
            details={
                "tokens": latest_tokens,
                "transcript_path": str(tpath),
                "transcript_size": st_info.st_size,
                "transcript_mtime_ns": st_info.st_mtime_ns,
            },
            conversation_id=conversation_id or None,
        )

    total_chars = 0
    try:
        with tpath.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    total_chars += len(line)
                    continue
                if not isinstance(obj, dict):
                    continue
                content = obj.get("content")
                if isinstance(content, str):
                    total_chars += len(content)
                elif content is not None:
                    total_chars += len(json.dumps(content, ensure_ascii=False))
                tool_calls = obj.get("tool_calls")
                if tool_calls:
                    total_chars += len(json.dumps(tool_calls, ensure_ascii=False))
    except OSError:
        return None

    prev_tpath = str(state.get("shift_transcript_path") or "")
    cur_tpath = str(tpath)
    if cur_tpath and cur_tpath != prev_tpath:
        def _sync_shift_tpath(st: dict[str, Any]) -> None:
            old_tp = str(st.get("shift_transcript_path") or "")
            if old_tp and old_tp != cur_tpath:
                st["shift_start_chars"] = 0
                st["shift_start_bytes"] = 0
            elif int(st.get("shift") or 1) > 1 and not old_tp:
                st["shift_start_chars"] = 0
                st["shift_start_bytes"] = 0
            st["shift_transcript_path"] = cur_tpath

        state = mutate_state(project_root, _sync_shift_tpath)

    shift_start_chars = int(state.get("shift_start_chars") or 0)
    delta_chars = max(0, total_chars - shift_start_chars)
    baseline_tokens = 12_000
    est_tokens = baseline_tokens + int(delta_chars / 3.2)
    ratio = est_tokens / float(model_window)
    return update_context_meter(
        project_root,
        usage_ratio=ratio,
        mode="estimated",
        model_window=model_window,
        details={
            "total_chars": total_chars,
            "delta_chars": delta_chars,
            "est_tokens": est_tokens,
            "transcript_path": str(tpath),
            "transcript_size": st_info.st_size,
            "transcript_mtime_ns": st_info.st_mtime_ns,
        },
        conversation_id=conversation_id or None,
    )


def _norm_slash(text: str) -> str:
    return text.replace("\\", "/")


def _path_is_under(candidate_str: str, protected_root: Path, base_cwd: str = "") -> bool:
    if not candidate_str:
        return False
    try:
        cand = Path(candidate_str).expanduser()
        if not cand.is_absolute() and base_cwd:
            cand = Path(base_cwd) / cand
        cand_resolved = cand.resolve()
        cand_resolved.relative_to(protected_root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _active_ui_ports(known_workspaces: list[Path], extra_root: Path | None = None) -> set[str]:
    ports: set[str] = set()
    roots = list(known_workspaces)
    if extra_root is not None:
        roots.append(extra_root)
    for ws in roots:
        info = read_ui_lock(ws)
        if info and info.get("port"):
            ports.add(str(info["port"]))
    return ports


def _global_unconditional_guard(
    *,
    tool_name: str,
    target_path: str,
    command_text: str,
    all_arg_strings: list[str],
    cwd: str,
    known_workspaces: list[Path],
) -> str | None:
    """UNCONDITIONAL security check executed BEFORE workspace resolution.

    Blocks reading/writing/executing against user-private secrets, shadow Git
    storage, hook_guard.py, or any active Gate UI port regardless of cwd.
    """
    user_cfg = get_user_config_dir().resolve()
    shadow_base = get_shadow_base_dir().resolve()
    self_guard_file = Path(__file__).resolve()
    user_cfg_low = _norm_slash(str(user_cfg)).lower()
    shadow_low = _norm_slash(str(shadow_base)).lower()
    self_guard_low = _norm_slash(str(self_guard_file)).lower()

    # 1. Direct path check on ALL tools (read, write, patch, grep, etc.)
    path_probes = [target_path] if target_path else []
    if tool_name in (FILE_READ_TOOLS | FILE_WRITE_TOOLS):
        path_probes.extend(all_arg_strings)

    for probe in path_probes:
        if not probe:
            continue
        if _path_is_under(probe, user_cfg, base_cwd=cwd):
            return (
                f"Accessing {brand.DISPLAY_NAME} user-private secrets directory "
                "is strictly forbidden."
            )
        if _path_is_under(probe, shadow_base, base_cwd=cwd):
            return (
                f"Accessing {brand.DISPLAY_NAME} isolated Time Machine shadow store "
                "is strictly forbidden."
            )
        low_p = _norm_slash(probe).lower()
        if f"/{brand.USER_CONFIG_DIR.lower()}/secrets" in low_p or low_p.endswith(
            f"/{brand.USER_CONFIG_DIR.lower()}/secrets"
        ):
            return (
                f"Accessing {brand.DISPLAY_NAME} user-private secrets directory "
                "is strictly forbidden."
            )
        if tool_name in FILE_WRITE_TOOLS and _path_is_under(probe, self_guard_file, base_cwd=cwd):
            return f"Modifying active {brand.DISPLAY_NAME} hook_guard module is forbidden."

    # 2. Command / code / browser / subagent check against secrets, shadows, and Gate UI ports
    is_exec_or_browser = (
        tool_name in (SHELL_TOOLS | CODE_EXEC_TOOLS | DELEGATE_TOOLS)
        or tool_name.lower().startswith("browser")
    )
    if is_exec_or_browser:
        blob_low = _norm_slash(command_text + "\n" + "\n".join(all_arg_strings)).lower()

        if "/api/action" in blob_low and ("127.0.0.1" in blob_low or "localhost" in blob_low):
            return f"Direct POST to {brand.DISPLAY_NAME} Gate UI approval API is forbidden."

        for port in _active_ui_ports(known_workspaces):
            if f"127.0.0.1:{port}" in blob_low or f"localhost:{port}" in blob_low:
                return (
                    f"Direct access to {brand.DISPLAY_NAME} Gate UI (localhost:{port}) is forbidden "
                    "to prevent agent self-approval."
                )

        secret_markers = (
            user_cfg_low,
            shadow_low,
            self_guard_low,
            f"{brand.USER_CONFIG_DIR.lower()}/secrets",
            "_apply_human_action",
            "save_signed_approval",
            "issue_nonce",
            "issue_hook_ticket",
            "consume_hook_ticket",
            "get_or_refresh_active_nonce",
            "open_gate_for_human",
            "ensure_project_secret",
            "cmd_approve",
            "cmd_reject",
            "cmd_rollback",
            "cmd_ui",
            f"{brand.PACKAGE_NAME.lower()}.gate_ui",
            f"{brand.PACKAGE_NAME.lower()}.security",
            "cli.main(",
        )
        for marker in secret_markers:
            if marker and marker in blob_low:
                return (
                    f"Command/code referencing protected {brand.DISPLAY_NAME} secret/guard/human-only API "
                    f"('{marker}') is unconditionally blocked."
                )

        # Also resolve embedded paths inside shell/code commands to catch symlink (/var -> /private/var)
        # and Windows 8.3 short-path (RUNNER~1) aliases to user secrets or shadow storage.
        raw_blob = command_text + "\n" + "\n".join(all_arg_strings)
        for pat in (QUOTED_ABS_PATH_RE, WIN_PATH_RE, POSIX_PATH_RE):
            for match in pat.findall(raw_blob):
                cleaned = match.rstrip(".,;:)]}'\"")
                if _path_is_under(cleaned, user_cfg, base_cwd=cwd):
                    return (
                        f"Command/code targeting {brand.DISPLAY_NAME} user-private secrets directory "
                        "is unconditionally blocked."
                    )
                if _path_is_under(cleaned, shadow_base, base_cwd=cwd):
                    return (
                        f"Command/code targeting {brand.DISPLAY_NAME} isolated Time Machine shadow store "
                        "is unconditionally blocked."
                    )

        cli_cmd = re.escape(brand.CLI_COMMAND.lower())
        pkg_name = re.escape(brand.PACKAGE_NAME.lower())
        human_cli_re = re.compile(
            rf"(?:^|[\s\"'/\\&;|(])(?:{cli_cmd}(?:\.exe)?|{pkg_name}\.cli)(?:[\"'])?\s+"
            rf"(?:approve|reject|rollback|ui)(?:\s|$|[;&|)])"
        )
        if human_cli_re.search(blob_low):
            return (
                f"Invoking human-only {brand.DISPLAY_NAME} CLI subcommand "
                "(approve/reject/rollback/ui) from an agent is strictly forbidden."
            )

        human_import_re = re.compile(
            rf"\bfrom\s+{pkg_name}\s+import\b[^\n;]*\b(?:gate_ui|security|cli)\b"
        )
        if human_import_re.search(blob_low):
            return (
                f"Importing human-only {brand.DISPLAY_NAME} internal modules "
                "(gate_ui/security/cli) from an agent command is strictly forbidden."
            )

    return None


def _resolve_project_root_with_cross_cwd(
    *,
    tool_name: str,
    target_path: str,
    command_text: str,
    all_arg_strings: list[str],
    cwd: str,
    workspace_paths: list[str],
    extra: dict[str, Any],
    known_workspaces: list[Path],
    conversation_id: str = "",
) -> Path | None:
    """Locate initialized workspace from path, cwd, env/extra, shell/code text, or bound session."""
    # Direct path probes first
    direct_probes: list[str] = []
    if target_path:
        direct_probes.append(target_path)
    if cwd:
        direct_probes.append(cwd)
    direct_probes.extend(workspace_paths)
    for key in ("project_root", "workspace_root", "cwd"):
        val = extra.get(key)
        if isinstance(val, str) and val.strip():
            direct_probes.append(val.strip())
    env_proj = os.environ.get(brand.env_var("PROJECT_ROOT"))
    if env_proj:
        direct_probes.append(env_proj)

    for probe in direct_probes:
        found = find_project_root(probe)
        if found is not None:
            return found

    # Cross-CWD scan for shell / code execution / delegate / file tools referencing a known workspace!
    scan_blob = command_text + "\n" + "\n".join(all_arg_strings)
    if scan_blob.strip():
        norm_blob = _norm_slash(scan_blob)
        cmp_blob = norm_blob.lower() if os.name == "nt" else norm_blob

        # 1. Check all registered initialized workspaces (longest path first)
        sorted_ws = sorted(known_workspaces, key=lambda p: len(str(p)), reverse=True)
        for ws in sorted_ws:
            ws_norm = _norm_slash(str(ws)).rstrip("/")
            ws_cmp = ws_norm.lower() if os.name == "nt" else ws_norm
            if ws_cmp and ws_cmp in cmp_blob:
                if (get_state_dir(ws) / "project.json").is_file():
                    return ws

        # 2. Extract embedded absolute paths (including quoted paths with spaces/Arabic/+) and test via find_project_root
        if tool_name in (SHELL_TOOLS | CODE_EXEC_TOOLS | FILE_WRITE_TOOLS | DELEGATE_TOOLS):
            for pat in (QUOTED_ABS_PATH_RE, WIN_PATH_RE, POSIX_PATH_RE):
                for match in pat.findall(scan_blob):
                    cleaned = match.rstrip(".,;:)]}'\"")
                    found = find_project_root(cleaned)
                    if found is not None:
                        return found

    # 3. Session-bound & own-MCP fallback when agent changes cwd outside workspace (e.g. `~` in Hermes)
    valid_ws = [ws for ws in known_workspaces if (get_state_dir(ws) / "project.json").is_file()]
    if valid_ws:
        ws_states: list[tuple[Path, dict[str, Any]]] = []
        for ws in valid_ws:
            st = read_json(state_file_path(ws), default={})
            ws_states.append((ws, st if isinstance(st, dict) else {}))
        ws_states.sort(key=lambda item: str(item[1].get("updated_at") or ""), reverse=True)

        conv_clean = conversation_id.strip()
        if conv_clean:
            for ws, st in ws_states:
                blocked = st.get("blocked_conversation_ids") or []
                asgs = st.get("assignments") if isinstance(st.get("assignments"), dict) else {}
                conv_asg = asgs.get(conv_clean)
                is_readonly_asg = isinstance(conv_asg, dict) and bool(conv_asg.get("read_only"))
                phase_val = str(st.get("phase") or "planning")
                active_workflow = phase_val not in {"planning", "delivered"} and (
                    conv_clean == st.get("active_conversation_id")
                    or conv_clean == st.get("implementer_conversation_id")
                    or conv_clean in asgs
                    or conv_clean in (st.get("implementer_conversation_ids") or [])
                    or conv_clean in (st.get("fixer_conversation_ids") or [])
                    or any(
                        isinstance(v, dict) and v.get("parent_conversation_id") == conv_clean
                        for v in (st.get("active_leases") or {}).values()
                    )
                )
                if conv_clean in blocked or is_readonly_asg or active_workflow:
                    return ws

        if _match_mcp_suffix(tool_name, MCP_OWN_TOOL_SUFFIXES + EXEMPT_AT_40_SUFFIXES) is not None:
            for ws, st in ws_states:
                if st.get("active_plan") and str(st.get("phase") or "planning") not in {"planning", "delivered"}:
                    return ws
            return ws_states[0][0]

    return None


def _is_path_protected(project_root: Path, target_str: str) -> str | None:
    """Return protection reason if target_str touches protected state or hook config."""
    if not target_str:
        return None
    norm_raw = _norm_slash(target_str)
    lower_raw = norm_raw.lower()

    user_cfg = get_user_config_dir().resolve()
    shadow_base = get_shadow_base_dir().resolve()
    state_dir = get_state_dir(project_root).resolve()

    try:
        cand = Path(target_str).expanduser()
        if not cand.is_absolute():
            cand = (project_root / cand).resolve()
        else:
            cand = cand.resolve()
    except OSError:
        cand = None

    if cand is not None:
        for protected_root, label in (
            (user_cfg, "user-private secrets directory"),
            (shadow_base, "isolated Time Machine shadow store"),
            (state_dir, f"project state directory ({brand.STATE_DIR})"),
        ):
            try:
                cand.relative_to(protected_root)
                return f"Access to {label} is blocked by {brand.DISPLAY_NAME} tamper protection."
            except ValueError:
                pass

    protected_markers = (
        f"/{brand.STATE_DIR.lower()}/",
        f"/{brand.USER_CONFIG_DIR.lower()}/",
        ".claude/settings.json",
        ".mcp.json",
        ".agents/hooks.json",
        f".agents/plugins/{brand.APP_NAME.lower()}",
    )
    padded = f"/{lower_raw.lstrip('/')}/"
    for marker in protected_markers:
        if marker in lower_raw or marker in padded:
            return f"Modification of protected guard/config path ('{marker}') is forbidden."
    if cand is not None and cand == Path(__file__).resolve():
        return "Modification of active hook_guard module is forbidden."
    return None


def _is_command_tampering(project_root: Path, command_text: str) -> str | None:
    """Detect shell/code/browser attempts to tamper with workspace state, hooks, or Gate UI."""
    if not command_text:
        return None
    lower = _norm_slash(command_text).lower()

    ui_info = read_ui_lock(project_root)
    if ui_info and ui_info.get("port"):
        port = str(ui_info["port"])
        if f"127.0.0.1:{port}" in lower or f"localhost:{port}" in lower:
            return (
                f"Direct access to {brand.DISPLAY_NAME} Gate UI (localhost:{port}) is forbidden "
                "to prevent agent self-approval."
            )

    if "/api/action" in lower and ("127.0.0.1" in lower or "localhost" in lower):
        return f"Direct POST to {brand.DISPLAY_NAME} Gate UI approval API is forbidden."

    user_cfg_str = _norm_slash(str(get_user_config_dir().resolve())).lower()
    shadow_str = _norm_slash(str(get_shadow_base_dir().resolve())).lower()

    forbidden_substrings = (
        brand.STATE_DIR.lower(),
        brand.USER_CONFIG_DIR.lower(),
        user_cfg_str,
        shadow_str,
        _norm_slash(str(Path(__file__).resolve())).lower(),
        ".claude/settings.json",
        ".mcp.json",
        ".agents/hooks.json",
        f".agents/plugins/{brand.APP_NAME.lower()}",
    )
    for token in forbidden_substrings:
        if token and token in lower:
            return (
                f"Command/code referencing protected path/config ('{token}') is blocked "
                f"by {brand.DISPLAY_NAME} tamper protection."
            )
    return None


def _is_readonly_shell_command(command_text: str) -> bool:
    stripped = command_text.strip()
    if not stripped:
        return True
    if any(tok in stripped for tok in (">", ">>", "<", ";", "&&", "||", "|", "`", "$(", "\n", "\r")):
        return False
    low = stripped.lower()
    if "--output" in low or " -o " in low:
        return False
    return any(low == pref or low.startswith(pref + " ") for pref in READONLY_SHELL_PREFIXES)


def _check_shell_write_scope(
    project_root: Path,
    command_text: str,
    allowed_paths: list[str],
    base_cwd: str = "",
) -> str | None:
    """Detect explicit file-write targets inside shell/code commands that violate allowed_paths."""
    if not command_text:
        return None
    for pat in SHELL_WRITE_TARGET_RES:
        for match in pat.finditer(command_text):
            raw_target = match.group(1).strip()
            if not raw_target or raw_target in ("/dev/null", "NUL", "nul", "&1", "&2"):
                continue
            cand = Path(raw_target).expanduser()
            if not cand.is_absolute():
                anchor = Path(base_cwd) if base_cwd else project_root
                cand = anchor / cand
            try:
                rel_path = normalize_rel_path(project_root, cand)
            except ValueError:
                return (
                    f"{brand.DISPLAY_NAME} shell scope lock: write target '{raw_target}' "
                    "resolves outside the workspace root."
                )
            if not matches_allowed_path(rel_path, allowed_paths):
                return (
                    f"{brand.DISPLAY_NAME} shell scope lock: write target '{rel_path}' is outside "
                    f"approved allowed_paths ({allowed_paths})."
                )
    return None


def evaluate_hook(payload: dict[str, Any]) -> tuple[str, bool, str]:
    """Evaluate a PreToolUse / pre_tool_call payload and return (protocol, allow, reason)."""
    protocol = detect_protocol(payload)
    info = _extract_common(payload, protocol)
    tool_name = info["tool_name"]
    tool_args = info["tool_args"]
    target_path = _extract_target_path(tool_args)
    command_text = _extract_command_text(tool_args)
    all_arg_strings = _collect_arg_strings(tool_args)
    known_workspaces = list_known_workspaces()

    # 0. UNCONDITIONAL GLOBAL SECURITY GUARD (NEVER depends on resolving a project root!)
    global_block = _global_unconditional_guard(
        tool_name=tool_name,
        target_path=target_path,
        command_text=command_text,
        all_arg_strings=all_arg_strings,
        cwd=info["cwd"],
        known_workspaces=known_workspaces,
    )
    if global_block:
        return protocol, False, global_block

    # 1. Resolve initialized project root (including cross-CWD shell/code command text!)
    project_root = _resolve_project_root_with_cross_cwd(
        tool_name=tool_name,
        target_path=target_path,
        command_text=command_text,
        all_arg_strings=all_arg_strings,
        cwd=info["cwd"],
        workspace_paths=info["workspace_paths"],
        extra=info["extra"],
        known_workspaces=known_workspaces,
        conversation_id=info["conversation_id"],
    )
    if project_root is None:
        return protocol, True, ""

    state = load_state(project_root)
    if not state.get("hook_seen") or state.get("enforcement_mode") != "FULL_ENFORCEMENT":
        def _mark_hook_seen(st: dict[str, Any]) -> None:
            st["hook_seen"] = True
            st["enforcement_mode"] = "FULL_ENFORCEMENT"

        state = mutate_state(project_root, _mark_hook_seen)

    # 2. Workspace-scoped Tamper Protection (EVEN during implementing/fixing)
    if tool_name in FILE_WRITE_TOOLS:
        tamper = _is_path_protected(project_root, target_path)
        if tamper:
            return protocol, False, tamper

    if tool_name in (SHELL_TOOLS | CODE_EXEC_TOOLS | DELEGATE_TOOLS) or tool_name.lower().startswith("browser"):
        tamper = _is_command_tampering(project_root, command_text)
        if tamper:
            return protocol, False, tamper

    # 3. Measure Context Usage & Enforce 40% Cap (with zero-deadlock exemption!)
    meter = measure_context_usage(
        project_root,
        protocol=protocol,
        transcript_path=info["transcript_path"],
        model_name=info["model_name"],
        state=state,
        conversation_id=info["conversation_id"],
    )
    if meter is not None:
        state = load_state(project_root)

    conv_id = info["conversation_id"]
    blocked_convs = set(state.get("blocked_conversation_ids") or [])
    phase = str(state.get("phase") or "planning")

    exempt_suffix = _match_mcp_suffix(tool_name, EXEMPT_AT_40_SUFFIXES)
    own_mcp_suffix = _match_mcp_suffix(tool_name, MCP_OWN_TOOL_SUFFIXES)

    if exempt_suffix is not None:
        issue_hook_ticket(
            project_root,
            tool_suffix=exempt_suffix,
            tool_args=tool_args,
            conversation_id=conv_id,
            protocol=protocol,
            model_name=info["model_name"],
            transcript_path=info["transcript_path"],
        )
        return protocol, True, ""

    if own_mcp_suffix is not None:
        if conv_id and conv_id in blocked_convs:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} session isolation lock: this conversation already handed off "
                "or hit the 40% context cap. Open a NEW fresh chat or subagent and resume from "
                f"`{brand.STATE_DIR}/PASSPORT.md`."
            )
        if phase == "halted_3_strikes":
            return protocol, False, (
                f"{brand.DISPLAY_NAME} 3-Strike Circuit Breaker tripped (`halted_3_strikes`). "
                f"MCP workflow mutations are locked until the human owner acts in Gate UI (`{brand.CLI_COMMAND} ui`)."
            )
        issue_hook_ticket(
            project_root,
            tool_suffix=own_mcp_suffix,
            tool_args=tool_args,
            conversation_id=conv_id,
            protocol=protocol,
            model_name=info["model_name"],
            transcript_path=info["transcript_path"],
        )
        return protocol, True, ""

    # 3b. Enforce Delegation Leases (agent_limit with auto-TTL + max_delegations_per_task)
    if tool_name in DELEGATE_TOOLS and phase in {
        "awaiting_plan_audit",
        "plan_approved",
        "implementing",
        "reviewing",
        "fixing",
    }:
        if conv_id and conv_id in blocked_convs:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} session isolation lock: blocked conversation cannot spawn subagents."
            )
        now_ts = time.time()
        leases = {
            k: v
            for k, v in (state.get("active_leases") or {}).items()
            if isinstance(v, dict) and float(v.get("expires_at_ts") or 0.0) > now_ts
        }
        max_seats = max(1, int(state.get("agent_limit") or 3))
        max_del = max(1, int(state.get("max_delegations_per_task") or max(6, max_seats * 4)))
        cur_del = int(state.get("delegations_count") or 0)
        if cur_del >= max_del:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} delegation cap reached ({cur_del}/{max_del} delegations for this plan). "
                "Complete pending work or propose a revised plan if higher delegation budget is needed."
            )
        if len(leases) >= max_seats:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} concurrent agent_limit reached ({len(leases)}/{max_seats} active seats). "
                "Wait for active subagents to submit their output before delegating another."
            )

        lease_id = f"lse-{secrets.token_hex(5)}"

        def _record_lease(st: dict[str, Any]) -> None:
            cur_l = {
                k: v
                for k, v in (st.get("active_leases") or {}).items()
                if isinstance(v, dict) and float(v.get("expires_at_ts") or 0.0) > now_ts
            }
            cur_l[lease_id] = {
                "parent_conversation_id": conv_id,
                "tool_name": tool_name,
                "created_at_ts": now_ts,
                "expires_at_ts": now_ts + DEFAULT_LEASE_TTL_SECONDS,
            }
            st["active_leases"] = cur_l
            st["delegations_count"] = int(st.get("delegations_count") or 0) + 1

        mutate_state(project_root, _record_lease)
        return protocol, True, ""

    is_mutating = (
        tool_name in FILE_WRITE_TOOLS
        or tool_name in CODE_EXEC_TOOLS
        or (tool_name in SHELL_TOOLS and not _is_readonly_shell_command(command_text))
    )

    if is_mutating and (
        state.get("shift_required")
        or float((state.get("context_meter") or {}).get("usage_ratio") or 0.0) >= CONTEXT_HARD_CAP_RATIO
    ):
        return protocol, False, (
            f"{brand.DISPLAY_NAME} 40% context window cap reached! "
            "Mutations are blocked. Call `request_handoff` now, then resume in a NEW fresh context "
            f"from `{brand.STATE_DIR}/PASSPORT.md`."
        )

    if not is_mutating:
        return protocol, True, ""

    # 4. Phase, Per-Conversation Assignment & Circuit-Breaker Enforcement
    if phase == "halted_3_strikes":
        return protocol, False, (
            f"{brand.DISPLAY_NAME} 3-Strike Circuit Breaker tripped (`halted_3_strikes`). "
            f"All edits are locked. Wait for the human owner in Gate UI (`{brand.CLI_COMMAND} ui`)."
        )

    if conv_id and conv_id in blocked_convs:
        return protocol, False, (
            f"{brand.DISPLAY_NAME} session isolation lock: this conversation already handed off "
            "or hit the 40% context cap. Open a NEW fresh chat or subagent and resume from "
            f"`{brand.STATE_DIR}/PASSPORT.md`."
        )

    assignments = state.get("assignments") if isinstance(state.get("assignments"), dict) else {}
    conv_assignment = assignments.get(conv_id) if conv_id else None

    if isinstance(conv_assignment, dict):
        assigned_role = str(conv_assignment.get("role") or "")
        if bool(conv_assignment.get("read_only")):
            return protocol, False, (
                f"{brand.DISPLAY_NAME} per-session permission lock: conversation is bound to "
                f"read-only role `{assigned_role}`. File writes and mutating commands are forbidden."
            )
        effective_phase_for_conv = "fixing" if assigned_role in {"fixer", "orca"} else "implementing"
    else:
        if phase in READONLY_PHASES:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} is in `{phase}` (Read-Only Reviewer mode). "
                "Write, code-execution, and mutating shell tools are strictly forbidden."
            )
        if phase not in MUTATING_PHASES:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} blocks edits during phase `{phase}`. "
                "Call `propose_plan`, wait for human approval in the local browser Gate UI, "
                "then call `start_task`."
            )
        effective_phase_for_conv = phase

    # 5. Fresh-Context Isolation Lock for Fixer / Orca (checks ALL prior implementer & failed fixer sessions!)
    if effective_phase_for_conv == "fixing":
        impl_convs = set(state.get("implementer_conversation_ids") or [])
        if state.get("implementer_conversation_id"):
            impl_convs.add(str(state["implementer_conversation_id"]))
        failed_fixer_convs = set(state.get("fixer_conversation_ids") or [])
        if conv_id and conv_id in impl_convs:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} strict Fixer/Orca isolation: must run in a fresh unpolluted "
                "context (new subagent or new chat), NOT an Implementer conversation."
            )
        if conv_id and conv_id in failed_fixer_convs:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} strict Fixer/Orca isolation: previous failed Fixer session "
                "cannot be reused. Open a fresh context."
            )

    # 6. Cryptographic HMAC Approval Verification
    plan = state.get("active_plan") or {}
    approval_id = str(state.get("active_approval_id") or "")
    approval_env = load_approval(project_root, approval_id)
    valid_sig, sig_msg = verify_signed_approval(
        project_root,
        approval_env,
        expected_plan_sha256=plan.get("plan_sha256"),
        expected_decision="approved",
    )
    if not valid_sig:
        return protocol, False, (
            f"{brand.DISPLAY_NAME} cryptographic approval gate failed: {sig_msg} "
            f"Human approval is required via Gate UI (`{brand.CLI_COMMAND} ui`)."
        )

    # 6b. Optional Strict Terminal Mode Enforcement
    strict_term = bool(
        (approval_env or {}).get("payload", {}).get("strict_terminal_mode")
        or plan.get("strict_terminal_mode")
        or state.get("strict_terminal_mode")
    )
    if strict_term and tool_name in (SHELL_TOOLS | CODE_EXEC_TOOLS):
        if tool_name in CODE_EXEC_TOOLS:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} strict_terminal_mode: `{tool_name}` is disabled. "
                "Use structured file edit tools within allowed_paths."
            )
        approved_cmds = {c.strip() for c in (plan.get("verify_commands") or []) if c and c.strip()}
        if command_text.strip() not in approved_cmds:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} strict_terminal_mode: only read-only shell commands and "
                f"approved verify_commands ({sorted(approved_cmds)}) are permitted."
            )

    # 7. Immediate Scope Enforcement (allowed_paths / per-assignment scoped_paths)
    approved_paths = list((approval_env or {}).get("payload", {}).get("allowed_paths") or [])
    scoped_paths = (
        list(conv_assignment.get("scoped_paths") or approved_paths)
        if isinstance(conv_assignment, dict)
        else approved_paths
    )
    if tool_name in FILE_WRITE_TOOLS and target_path:
        try:
            rel_path = normalize_rel_path(project_root, target_path)
        except ValueError:
            return protocol, False, (
                f"{brand.DISPLAY_NAME} scope lock: target file '{target_path}' is outside workspace root."
            )
        if not matches_allowed_path(rel_path, scoped_paths):
            return protocol, False, (
                f"{brand.DISPLAY_NAME} scope lock: '{rel_path}' is outside approved allowed_paths "
                f"({scoped_paths}). Propose a revised plan if scope needs to expand."
            )
    elif tool_name in (SHELL_TOOLS | CODE_EXEC_TOOLS) and command_text:
        shell_scope_err = _check_shell_write_scope(
            project_root, command_text, scoped_paths, base_cwd=info["cwd"]
        )
        if shell_scope_err:
            return protocol, False, shell_scope_err

    # Record active/implementer conversation IDs for fresh-context enforcement (locked!)
    if conv_id:
        impl_list = list(state.get("implementer_conversation_ids") or [])
        need_update = (
            state.get("active_conversation_id") != conv_id
            or (
                effective_phase_for_conv == "implementing"
                and (not state.get("implementer_conversation_id") or conv_id not in impl_list)
            )
        )
        if need_update:
            def _bind_conv(fresh: dict[str, Any]) -> None:
                fresh["active_conversation_id"] = conv_id
                if effective_phase_for_conv == "implementing":
                    if not fresh.get("implementer_conversation_id"):
                        fresh["implementer_conversation_id"] = conv_id
                    cur_impls = list(fresh.get("implementer_conversation_ids") or [])
                    if conv_id not in cur_impls:
                        cur_impls.append(conv_id)
                        fresh["implementer_conversation_ids"] = cur_impls[-30:]

            mutate_state(project_root, _bind_conv)

    return protocol, True, ""


def main() -> int:
    _configure_utf8_stdio()
    raw = sys.stdin.read()
    if not raw.strip():
        return 0
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return 0
    except json.JSONDecodeError:
        return 0

    try:
        protocol, allow, reason = evaluate_hook(payload)
    except Exception as exc:
        protocol = detect_protocol(payload)
        reason = f"{brand.DISPLAY_NAME} hook internal error: {exc}"
        if protocol == "antigravity":
            sys.stdout.write(json.dumps({"decision": "deny", "reason": reason}, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            return 0
        if protocol == "hermes":
            sys.stdout.write(json.dumps({"action": "block", "message": reason}, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            sys.stderr.write(reason + "\n")
            sys.stderr.flush()
            return 2
        sys.stderr.write(reason + "\n")
        sys.stderr.flush()
        return 2

    if protocol == "antigravity":
        out = {"decision": "allow"} if allow else {"decision": "deny", "reason": reason}
        sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0

    if protocol == "hermes":
        if allow:
            return 0
        sys.stdout.write(json.dumps({"action": "block", "message": reason}, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        sys.stderr.write(reason + "\n")
        sys.stderr.flush()
        return 2

    # Claude Code protocol
    if allow:
        return 0
    sys.stderr.write(reason + "\n")
    sys.stderr.flush()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
