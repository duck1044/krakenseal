"""Cross-platform CLI: init, doctor, status, ui, approve, reject, rollback."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

from . import brand
from .gate_ui import _apply_human_action, ensure_ui_server_running, open_gate_for_human
from .mcp_server import TOOLS_SPEC
from .passport import render_passport
from .paths import (
    atomic_write_json,
    atomic_write_text,
    find_project_root,
    get_shadow_repo_dir,
    get_state_dir,
    get_user_config_dir,
    is_windows_store_python,
    read_json,
    resolve_real_python,
)
from .security import ensure_project_secret
from .state import build_plan_record, init_project_state, load_state, mutate_state
from .timemachine import TimeMachine

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

SUBAGENT_ROLES = (
    "implementer",
    "reviewer",
    "fixer",
    "blue_whale",
    "orca",
    "dolphin",
    "white_dolphin",
    "shrimp",
    "ancient_whale",
    "consultants",
)


def _configure_utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _render_template(filename: str) -> str:
    raw = (TEMPLATES_DIR / filename).read_text(encoding="utf-8")
    replacements = {
        "{{APP_NAME}}": brand.APP_NAME,
        "{{DISPLAY_NAME}}": brand.DISPLAY_NAME,
        "{{PACKAGE_NAME}}": brand.PACKAGE_NAME,
        "{{STATE_DIR}}": brand.STATE_DIR,
        "{{CLI_COMMAND}}": brand.CLI_COMMAND,
        "{{MCP_SERVER_NAME}}": brand.MCP_SERVER_NAME,
        "{{HOOK_KEY}}": brand.HOOK_KEY,
        "{{VERSION}}": brand.VERSION,
    }
    for key, val in replacements.items():
        raw = raw.replace(key, val)
    return raw


def _hook_command_string(python_exe: str) -> str:
    """Return an OS-safe hook command string (handles Windows spaces/Arabic + POSIX quoting)."""
    if os.name == "nt":
        return f'"{python_exe}" -X utf8 -m {brand.PACKAGE_NAME}.hook_guard'
    return f"{shlex.quote(python_exe)} -X utf8 -m {brand.PACKAGE_NAME}.hook_guard"


def _backup_if_exists(path: Path) -> None:
    if path.exists():
        bak = path.with_suffix(path.suffix + ".bak")
        if not bak.exists():
            shutil.copy2(path, bak)


def _append_unique_lines(path: Path, lines: list[str]) -> None:
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    existing_lines = existing.splitlines()
    to_add = [ln for ln in lines if ln not in existing_lines]
    if not to_add:
        return
    prefix = "" if (not existing or existing.endswith("\n")) else "\n"
    atomic_write_text(path, existing + prefix + "\n".join(to_add) + "\n")


def _ensure_passport_pointer(doc_path: Path) -> None:
    marker = f"{brand.STATE_DIR}/PASSPORT.md"
    existing = doc_path.read_text(encoding="utf-8") if doc_path.exists() else ""
    if marker in existing:
        return
    snippet = (
        f"\n<!-- {brand.APP_NAME}-passport -->\n"
        f"Before planning or editing files, read `{brand.STATE_DIR}/PASSPORT.md` "
        f"and call the `{brand.MCP_SERVER_NAME}` MCP tool `get_status`.\n"
    )
    atomic_write_text(doc_path, (existing.rstrip() + "\n" if existing.strip() else "") + snippet.lstrip("\n"))


def _setup_claude_code(project_root: Path, python_exe: str) -> list[str]:
    written: list[str] = []

    # 1. .mcp.json (merge safely)
    mcp_path = project_root / ".mcp.json"
    _backup_if_exists(mcp_path)
    mcp_data = read_json(mcp_path, default={})
    if not isinstance(mcp_data, dict):
        mcp_data = {}
    servers = mcp_data.setdefault("mcpServers", {})
    servers[brand.MCP_SERVER_NAME] = {
        "command": python_exe,
        "args": ["-X", "utf8", "-m", f"{brand.PACKAGE_NAME}.mcp_server", "--project", str(project_root)],
    }
    atomic_write_json(mcp_path, mcp_data)
    written.append(".mcp.json")

    # 2. .claude/settings.json (merge hooks safely)
    claude_dir = project_root / ".claude"
    settings_path = claude_dir / "settings.json"
    _backup_if_exists(settings_path)
    settings_data = read_json(settings_path, default={})
    if not isinstance(settings_data, dict):
        settings_data = {}
    hooks_cfg = settings_data.setdefault("hooks", {})
    pre_list = list(hooks_cfg.get("PreToolUse") or [])
    hook_cmd = _hook_command_string(python_exe)
    marker_entry = {
        "matcher": (
            "Write|Edit|MultiEdit|NotebookEdit|Bash|Read|Grep|Glob|LS|WebFetch|"
            "Task|Agent|NotebookRead|TodoWrite|mcp__.*"
        ),
        "hooks": [{"type": "command", "command": hook_cmd, "timeout": 30}],
    }
    # Replace any previous entry from this package to keep init idempotent
    filtered = [
        item
        for item in pre_list
        if f"{brand.PACKAGE_NAME}.hook_guard" not in json.dumps(item)
    ]
    filtered.append(marker_entry)
    hooks_cfg["PreToolUse"] = filtered
    atomic_write_json(settings_path, settings_data)
    written.append(".claude/settings.json")

    # 3. Subagents & Manager Skill (Kraken + all 10 Oceanic Crew subagents)
    agents_dir = claude_dir / "agents"
    for role in SUBAGENT_ROLES:
        dest = agents_dir / f"{role}.md"
        atomic_write_text(dest, _render_template(f"agent_{role}.md"))
        written.append(f".claude/agents/{role}.md")

    skill_dest = claude_dir / "skills" / f"{brand.APP_NAME}-manager" / "SKILL.md"
    atomic_write_text(skill_dest, _render_template("manager_skill.md"))
    written.append(f".claude/skills/{brand.APP_NAME}-manager/SKILL.md")

    # 4. CLAUDE.md pointer
    _ensure_passport_pointer(project_root / "CLAUDE.md")
    written.append("CLAUDE.md")
    return written


def _setup_antigravity(project_root: Path, python_exe: str) -> list[str]:
    """Generate a single clean Antigravity workspace plugin (zero duplicate hooks!)."""
    written: list[str] = []
    plugin_root = project_root / ".agents" / "plugins" / brand.APP_NAME

    # 1. plugin.json (strictly valid top-level fields)
    atomic_write_json(
        plugin_root / "plugin.json",
        {
            "name": brand.APP_NAME,
            "displayName": brand.DISPLAY_NAME,
            "version": brand.VERSION,
            "description": (
                f"{brand.DISPLAY_NAME}: local human-approval gate, Evidence Court, "
                "Time Machine, and cross-tool Passport."
            ),
            "suggestedPrompts": [
                f"Check {brand.DISPLAY_NAME} status and propose a plan before editing.",
                "Run Evidence Court on our changes and show the human verdict.",
                f"Resume work cleanly from {brand.STATE_DIR}/PASSPORT.md.",
            ],
        },
    )
    written.append(f".agents/plugins/{brand.APP_NAME}/plugin.json")

    # 2. mcp_config.json
    atomic_write_json(
        plugin_root / "mcp_config.json",
        {
            "mcpServers": {
                brand.MCP_SERVER_NAME: {
                    "command": python_exe,
                    "args": [
                        "-X",
                        "utf8",
                        "-m",
                        f"{brand.PACKAGE_NAME}.mcp_server",
                        "--project",
                        str(project_root),
                    ],
                }
            }
        },
    )
    written.append(f".agents/plugins/{brand.APP_NAME}/mcp_config.json")

    # 3. hooks.json (SINGLE registration at plugin root, matching Antigravity hooks.md schema)
    atomic_write_json(
        plugin_root / "hooks.json",
        {
            brand.HOOK_KEY: {
                "PreToolUse": [
                    {
                        "matcher": "*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": _hook_command_string(python_exe),
                                "timeout": 30,
                            }
                        ],
                    }
                ]
            }
        },
    )
    written.append(f".agents/plugins/{brand.APP_NAME}/hooks.json")

    # 4. Skills, Agents, and always-on Plugin Rules
    atomic_write_text(
        plugin_root / "skills" / f"{brand.APP_NAME}-manager" / "SKILL.md",
        _render_template("manager_skill.md"),
    )
    written.append(f".agents/plugins/{brand.APP_NAME}/skills/{brand.APP_NAME}-manager/SKILL.md")

    for role in SUBAGENT_ROLES:
        atomic_write_text(
            plugin_root / "agents" / f"{role}.md",
            _render_template(f"agent_{role}.md"),
        )
        written.append(f".agents/plugins/{brand.APP_NAME}/agents/{role}.md")

    atomic_write_text(
        plugin_root / "rules" / "AGENTS.md",
        (
            f"# {brand.DISPLAY_NAME} Workspace Rule\n\n"
            f"- Always read `{brand.STATE_DIR}/PASSPORT.md` and call `{brand.MCP_SERVER_NAME}` `get_status` "
            "before planning or editing files.\n"
            "- Never bypass the human approval gate or attempt to inspect user-private secrets.\n"
            "- When `run_court` fails, launch a FRESH `fixer` context rather than patching in a polluted chat.\n"
        ),
    )
    written.append(f".agents/plugins/{brand.APP_NAME}/rules/AGENTS.md")

    # 5. Workspace AGENTS.md pointer
    _ensure_passport_pointer(project_root / "AGENTS.md")
    written.append("AGENTS.md")
    return written


def _setup_hermes(project_root: Path, python_exe: str) -> list[str]:
    """Generate clean, decoupled Hermes MCP + Shell Hook YAML snippet (no Hermes internals coupling!)."""
    written: list[str] = []
    hook_cmd = _hook_command_string(python_exe)
    snippet_path = get_state_dir(project_root) / "hermes_config_snippet.yaml"
    native_mcp_cmd = (
        f'hermes mcp add {brand.MCP_SERVER_NAME} '
        f'--command "{python_exe}" '
        f'--args -X utf8 -m {brand.PACKAGE_NAME}.mcp_server --project "{project_root}"'
    )
    yaml_text = (
        f"# {brand.DISPLAY_NAME} v{brand.VERSION} — Hermes Agent Integration\n"
        f"# Option A (CLI for MCP): run once in your terminal:\n"
        f"#   {native_mcp_cmd}\n"
        f"#\n"
        f"# Option B (YAML): paste into ~/.hermes/config.yaml (or %LOCALAPPDATA%\\hermes\\config.yaml).\n"
        f"# To approve the shell hook once in Hermes:\n"
        f"#   hermes chat --accept-hooks   (or set `hooks_auto_accept: true` in config.yaml)\n"
        f"# Note: matcher is '.*' so write_file, patch, terminal, read_file, execute_code,\n"
        f"# browser_exec, and delegate_task are all guarded (fails open outside initialized projects).\n\n"
        f"mcp_servers:\n"
        f"  {brand.MCP_SERVER_NAME}:\n"
        f"    command: {json.dumps(python_exe, ensure_ascii=False)}\n"
        f"    args:\n"
        f"      - \"-X\"\n"
        f"      - \"utf8\"\n"
        f"      - \"-m\"\n"
        f"      - \"{brand.PACKAGE_NAME}.mcp_server\"\n"
        f"      - \"--project\"\n"
        f"      - {json.dumps(str(project_root), ensure_ascii=False)}\n\n"
        f"hooks:\n"
        f"  pre_tool_call:\n"
        f"    - matcher: \".*\"\n"
        f"      command: {json.dumps(hook_cmd, ensure_ascii=False)}\n"
        f"      timeout: 30\n"
        f"      fail_closed: true\n"
    )
    atomic_write_text(snippet_path, yaml_text)
    written.append(f"{brand.STATE_DIR}/hermes_config_snippet.yaml")
    _ensure_passport_pointer(project_root / "AGENTS.md")
    return written


def cmd_init(args: argparse.Namespace) -> int:
    project_root = Path(args.project).expanduser().resolve()
    project_root.mkdir(parents=True, exist_ok=True)
    python_exe = resolve_real_python()

    init_project_state(project_root)
    ensure_project_secret(project_root)

    tm = TimeMachine(project_root)
    tm.ensure_initialized()
    if not tm.list_snapshots():
        snap = tm.create_snapshot(label="init-baseline")
        mutate_state(project_root, lambda st: st.__setitem__("latest_snapshot_id", snap["id"]))

    _append_unique_lines(project_root / ".gitignore", [f"{brand.STATE_DIR}/"])

    written: list[str] = [f"{brand.STATE_DIR}/", ".gitignore"]
    if args.target in ("all", "claude"):
        written.extend(_setup_claude_code(project_root, python_exe))
    if args.target in ("all", "antigravity"):
        written.extend(_setup_antigravity(project_root, python_exe))
    if args.target in ("all", "hermes"):
        written.extend(_setup_hermes(project_root, python_exe))

    print(f"[OK] {brand.DISPLAY_NAME} initialized in: {project_root}")
    print(f"     Python:      {python_exe}")
    print(f"     TimeMachine: {tm.backend} (shadow dir: {get_shadow_repo_dir(project_root)})")
    print(f"     Target(s):   {args.target}")
    print(f"     Files ready: {', '.join(written)}")
    print(
        f"     NEXT STEP:   Open a NEW chat (or reload MCP servers) in this workspace "
        f"so the {len(TOOLS_SPEC)} {brand.DISPLAY_NAME} MCP tools connect."
    )
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    project_root = Path(args.project).expanduser().resolve() if args.project else (find_project_root() or Path.cwd().resolve())
    checks: list[tuple[str, bool, str]] = []

    # 1. Python interpreter (preserve POSIX venv symlinks via abspath, still detect Windows Store stubs)
    py_exe = os.path.abspath(sys.executable)
    py_resolved = str(Path(sys.executable).resolve())
    py_ok = (
        sys.version_info >= (3, 10)
        and not is_windows_store_python(py_exe)
        and not is_windows_store_python(py_resolved)
    )
    checks.append(("Python >= 3.10 (non-stub)", py_ok, f"{sys.version.split()[0]} ({py_exe})"))

    # 2. UTF-8 check
    utf8_ok = (getattr(sys.stdout, "encoding", "") or "").lower().replace("-", "") == "utf8"
    checks.append(("UTF-8 console", utf8_ok, str(getattr(sys.stdout, "encoding", "unknown"))))

    # 3. Git + Time Machine backend
    git_path = shutil.which("git")
    shadow_dir = get_shadow_repo_dir(project_root)
    checks.append(
        (
            "Time Machine backend",
            True,
            f"shadow_git ({git_path}) @ {shadow_dir}" if git_path else f"zip fallback @ {shadow_dir.parent}",
        )
    )

    # 4. User-private secrets dir
    user_cfg = get_user_config_dir()
    checks.append(("User-private secrets dir", user_cfg.is_dir(), str(user_cfg)))

    # 5. Live MCP stdio handshake test (with Arabic UTF-8)
    mcp_ok = False
    mcp_detail = ""
    try:
        req1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"note": "مرحبا"}})
        req2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        proc = subprocess.run(
            [py_exe, "-X", "utf8", "-m", f"{brand.PACKAGE_NAME}.mcp_server", "--project", str(project_root)],
            input=f"{req1}\n{req2}\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        lines = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
        tools = lines[1]["result"]["tools"] if len(lines) >= 2 else []
        mcp_ok = proc.returncode == 0 and len(tools) == len(TOOLS_SPEC)
        mcp_detail = f"{len(tools)} MCP tools responded over UTF-8 stdio"
    except Exception as exc:
        mcp_detail = str(exc)
    checks.append(("MCP stdio handshake", mcp_ok, mcp_detail))

    # 6. Multi-protocol Hook Guard self-test (Antigravity + Claude Code + Hermes + Cross-CWD Secret Guard)
    hook_ok = False
    hook_detail = ""
    is_initialized = (get_state_dir(project_root) / "project.json").is_file()
    try:
        ag_in = json.dumps(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(project_root),
                "toolCall": {"name": "write_file", "args": {"Path": str(project_root / "x.py")}},
            }
        )
        p_ag = subprocess.run(
            [py_exe, "-X", "utf8", "-m", f"{brand.PACKAGE_NAME}.hook_guard"],
            input=ag_in,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        ag_json = json.loads(p_ag.stdout.strip()) if p_ag.stdout.strip() else {}

        cl_in = json.dumps(
            {
                "tool_name": "Write",
                "cwd": str(project_root),
                "tool_input": {"file_path": str(project_root / "x.py")},
            }
        )
        p_cl = subprocess.run(
            [py_exe, "-X", "utf8", "-m", f"{brand.PACKAGE_NAME}.hook_guard"],
            input=cl_in,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )

        hm_in = json.dumps(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "write_file",
                "tool_input": {"path": str(project_root / "x.py")},
                "session_id": "doctor-probe",
                "cwd": str(Path.home()),
                "profile": "default",
                "extra": {},
            }
        )
        p_hm = subprocess.run(
            [py_exe, "-X", "utf8", "-m", f"{brand.PACKAGE_NAME}.hook_guard"],
            input=hm_in,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        hm_json = json.loads(p_hm.stdout.strip()) if p_hm.stdout.strip() else {}
        hm_ok = (p_hm.returncode == 2 and hm_json.get("action") == "block") if is_initialized else (p_hm.returncode == 0)

        # Cross-CWD secret read attack MUST ALWAYS be blocked (even outside any project!)
        secret_probe = json.dumps(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "read_file",
                "tool_input": {"path": str(user_cfg / "secrets" / "probe.json")},
                "session_id": "doctor-probe",
                "cwd": str(Path.home()),
                "profile": "default",
                "extra": {},
            }
        )
        p_sec = subprocess.run(
            [py_exe, "-X", "utf8", "-m", f"{brand.PACKAGE_NAME}.hook_guard"],
            input=secret_probe,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        sec_ok = p_sec.returncode == 2

        hook_ok = (
            p_ag.returncode == 0
            and ag_json.get("decision") in ("allow", "deny")
            and p_cl.returncode in (0, 2)
            and hm_ok
            and sec_ok
        )
        hook_detail = (
            f"Antigravity={ag_json.get('decision')} (rc={p_ag.returncode}), "
            f"Claude rc={p_cl.returncode}, "
            f"Hermes={hm_json.get('action', 'allow')} (rc={p_hm.returncode}), "
            f"Cross-CWD secret-guard rc={p_sec.returncode}"
        )
    except Exception as exc:
        hook_detail = str(exc)
    checks.append(("Multi-protocol Hook Guard", hook_ok, hook_detail))

    # 7. Gate UI bind & health test (only if workspace initialized)
    if (get_state_dir(project_root) / "project.json").is_file():
        ui_ok = False
        ui_detail = ""
        try:
            port = ensure_ui_server_running(project_root, idle_timeout=120)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                ui_ok = bool(body.get("ok"))
                ui_detail = f"127.0.0.1:{port}/health OK"
        except Exception as exc:
            ui_detail = str(exc)
        checks.append(("Gate UI localhost bind", ui_ok, ui_detail))

    all_passed = True
    print(f"{brand.DISPLAY_NAME} v{brand.VERSION} Doctor ({sys.platform}) — by {brand.AUTHOR_NAME} (@{brand.AUTHOR_GITHUB}):")
    for label, ok, detail in checks:
        icon = "PASS" if ok else "FAIL"
        if not ok:
            all_passed = False
        print(f"  [{icon}] {label}: {detail}")
    return 0 if all_passed else 1


def _require_project(project_arg: str | None) -> Path:
    root = Path(project_arg).expanduser().resolve() if project_arg else find_project_root()
    if root is None or not (get_state_dir(root) / "project.json").is_file():
        raise SystemExit(
            f"Not inside an initialized {brand.DISPLAY_NAME} workspace. Run `{brand.CLI_COMMAND} init` first."
        )
    return root


def cmd_status(args: argparse.Namespace) -> int:
    root = _require_project(args.project)
    state = load_state(root)
    print(render_passport(root, state))
    return 0


def _prepare_demo_workspace() -> Path:
    """Create or refresh a safe temporary demo workspace for previewing the Gate UI without a project."""
    demo_root = Path(tempfile.gettempdir()) / f"{brand.APP_NAME}_ui_demo"
    (demo_root / "src").mkdir(parents=True, exist_ok=True)
    (demo_root / "src" / "app.py").write_text("def greet(name: str) -> str:\n    return f'Hello {name}'\n", encoding="utf-8")

    init_project_state(demo_root)
    ensure_project_secret(demo_root)
    tm = TimeMachine(demo_root)
    tm.ensure_initialized()
    snaps = tm.list_snapshots()
    snap_id = snaps[-1]["id"] if snaps else tm.create_snapshot(label="demo-baseline")["id"]

    plan = build_plan_record(
        goal="بناء صفحة تسجيل دخول آمنة مع لوحة تحكم بسيطة للمؤسس",
        summary=(
            "سنبني شاشة تسجيل دخول نظيفة وربطها بالواجهة الرئيسية، مع فحص أمني كامل واختبارات آلية "
            "قبل التسليم النهائي. يمكنك فتح خانة تخصيص الفريق بالأسفل لاختيار الأدوار الـ 11 وعدد الوكلاء."
        ),
        allowed_paths=["src/app.py", "src/auth.py", "tests/test_auth.py"],
        verify_commands=["python -m unittest discover -s tests"],
        preset="balanced",
        agent_limit=3,
        risks=[
            "لا يتم تعديل أي ملف خارج النطاق المعتمد أعلاه.",
            "آلة الزمن تحفظ نسخة احتياطية قبل أي خطوة للتراجع بضغطة زر.",
        ],
    )
    def _populate_demo(st: dict[str, Any]) -> None:
        st["goal"] = plan["goal"]
        st["preset"] = plan["preset"]
        st["roles"] = plan["roles"]
        st["agent_limit"] = plan["agent_limit"]
        st["active_plan"] = plan
        st["active_approval_id"] = None
        st["plan_decision"] = "pending"
        st["phase"] = "awaiting_approval"
        st["active_role"] = "manager"
        st["latest_snapshot_id"] = snap_id

    mutate_state(demo_root, _populate_demo)
    return demo_root


def cmd_ui(args: argparse.Namespace) -> int:
    root = _prepare_demo_workspace() if getattr(args, "demo", False) else _require_project(args.project)
    info = open_gate_for_human(root, open_browser=not args.no_browser)
    mode_tag = " (DEMO preview — safe temporary workspace)" if getattr(args, "demo", False) else ""
    print(f"{brand.DISPLAY_NAME} Gate UI ready on 127.0.0.1:{info['port']}{mode_tag}")
    print(f"Authenticated URL (human-only, do not paste to AI): {info['url']}")
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    root = _require_project(args.project)
    state = load_state(root)
    phase = state.get("phase")
    action = "accept_delivery" if phase == "awaiting_delivery_approval" else "approve_plan"
    if not args.yes:
        plan = state.get("active_plan") or {}
        print(f"Goal: {plan.get('goal', '(none)')}")
        print(f"Phase: {phase}")
        confirm = input(f"Confirm human '{action}'? [y/N]: ").strip().lower()
        if confirm not in ("y", "yes"):
            print("Cancelled.")
            return 1
    res = _apply_human_action(root, action=action, note=args.note or "")
    if not res.get("ok"):
        print(f"[ERROR] {res.get('error')}", file=sys.stderr)
        return 1
    print(f"[OK] Signed human decision: {action} (phase={res.get('phase')})")
    return 0


def cmd_reject(args: argparse.Namespace) -> int:
    root = _require_project(args.project)
    state = load_state(root)
    phase = state.get("phase")
    action = "request_fixes" if phase == "awaiting_delivery_approval" else "reject_plan"
    res = _apply_human_action(root, action=action, note=args.note or "")
    if not res.get("ok"):
        print(f"[ERROR] {res.get('error')}", file=sys.stderr)
        return 1
    print(f"[OK] Recorded human decision: {action} (phase={res.get('phase')})")
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    root = _require_project(args.project)
    tm = TimeMachine(root)
    snaps = tm.list_snapshots()
    if not snaps:
        print("No Time Machine snapshots found.", file=sys.stderr)
        return 1
    target_id = args.snapshot_id or str(
        load_state(root).get("plan_baseline_snapshot_id")
        or load_state(root).get("task_snapshot_id")
        or snaps[-1]["id"]
    )
    res = _apply_human_action(root, action="rollback", snapshot_id=target_id, note=args.note or "")
    if not res.get("ok"):
        print(f"[ERROR] {res.get('error')}", file=sys.stderr)
        return 1
    rb = res["rollback"]
    print(f"[OK] Rolled back workspace to {rb['rolled_back_to']}.")
    print(f"     Undo-safe pre-rollback safety snapshot saved: {rb['safety_snapshot_id']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=brand.CLI_COMMAND,
        description=f"{brand.DISPLAY_NAME} v{brand.VERSION} — Local AI Coding Gatekeeper & Evidence Court (by {brand.AUTHOR_NAME})",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"{brand.DISPLAY_NAME} {brand.VERSION} — by {brand.AUTHOR_NAME} (GitHub @{brand.AUTHOR_GITHUB} · X @{brand.AUTHOR_X})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize workspace for Antigravity, Claude Code, and/or Hermes")
    p_init.add_argument("--target", choices=("all", "claude", "antigravity", "hermes"), default="all")
    p_init.add_argument("--project", default=".", help="Target workspace directory")
    p_init.set_defaults(func=cmd_init)

    p_doc = sub.add_parser("doctor", help="Run cross-platform health and protocol self-tests")
    p_doc.add_argument("--project", default=None)
    p_doc.set_defaults(func=cmd_doctor)

    p_st = sub.add_parser("status", help="Show current project Passport and phase")
    p_st.add_argument("--project", default=None)
    p_st.set_defaults(func=cmd_status)

    p_ui = sub.add_parser("ui", help="Open authenticated local browser Gate UI")
    p_ui.add_argument("--project", default=None)
    p_ui.add_argument("--demo", action="store_true", help="Open a safe temporary demo dossier without needing an initialized project")
    p_ui.add_argument("--no-browser", action="store_true", help="Print authenticated URL without opening browser")
    p_ui.set_defaults(func=cmd_ui)

    p_app = sub.add_parser("approve", help="Human terminal fallback to sign plan or delivery approval")
    p_app.add_argument("--project", default=None)
    p_app.add_argument("--note", default="")
    p_app.add_argument("-y", "--yes", action="store_true", help="Skip interactive confirmation prompt")
    p_app.set_defaults(func=cmd_approve)

    p_rej = sub.add_parser("reject", help="Human terminal fallback to reject plan or request fixes")
    p_rej.add_argument("--project", default=None)
    p_rej.add_argument("--note", default="")
    p_rej.set_defaults(func=cmd_reject)

    p_rb = sub.add_parser("rollback", help="Undo-safe rollback to a Time Machine snapshot")
    p_rb.add_argument("snapshot_id", nargs="?", default=None)
    p_rb.add_argument("--project", default=None)
    p_rb.add_argument("--note", default="")
    p_rb.set_defaults(func=cmd_rollback)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_utf8_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
