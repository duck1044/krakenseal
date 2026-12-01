"""Detached localhost Gate UI server (127.0.0.1:0) with CSP, Host/Origin defense, and Crew Dossier cards.

Security design:
- Bound strictly to 127.0.0.1:0 (loopback only, OS-picked free port).
- Enforces strict Content-Security-Policy, Host header validation (DNS rebinding defense),
  and Origin validation on POST /api/action.
- Requires a user-private one-time cryptographic nonce (?token=...) stored outside the workspace.
- Agents NEVER receive the nonce in MCP responses or workspace files.
- Frontend UI assets live separately under `templates/ui/` (`gate.html`, `gate.css`, `gate.js`,
  `forbidden.html`) so UI edits never risk touching server security logic.
- Human toggles (Arabic/English + Simple/Technical) live in browser localStorage; the AI cannot control them.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import brand
from .court import last_court_path, verify_toctou
from .crew import sanitize_state_for_agent
from .paths import atomic_write_json, file_lock, get_state_dir, read_json, utc_now
from .security import (
    get_or_refresh_active_nonce,
    save_signed_approval,
    validate_nonce,
)
from .state import (
    PRESETS,
    ROLES_REGISTRY,
    _save_state_unlocked,
    load_lessons,
    load_state,
    normalize_role,
    state_lock_path,
)
from .timemachine import TimeMachine

IDLE_SHUTDOWN_SECONDS = 1800  # 30 minutes
UI_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates" / "ui"

GATE_CSP = (
    "default-src 'none'; "
    "script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "img-src data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'none'"
)

# Strictly bind each human action to allowed nonce purposes (prevents cross-purpose token abuse)
ACTION_ALLOWED_PURPOSES: dict[str, frozenset[str]] = {
    "approve_plan": frozenset({"plan"}),
    "request_plan_audit": frozenset({"plan"}),
    "reject_plan": frozenset({"plan", "halt_resolution"}),
    "accept_delivery": frozenset({"delivery"}),
    "request_fixes": frozenset({"delivery"}),
    "reset_strikes": frozenset({"halt_resolution"}),
    "rollback": frozenset({"delivery", "halt_resolution", "status", "rollback"}),
}

PLAN_BOUND_ACTIONS: frozenset[str] = frozenset(
    {"approve_plan", "request_plan_audit", "reject_plan", "accept_delivery", "request_fixes"}
)


def ui_lock_path(project_root: Path) -> Path:
    return get_state_dir(project_root) / "ui.lock"


def read_ui_lock(project_root: Path) -> dict[str, Any] | None:
    data = read_json(ui_lock_path(project_root))
    return data if isinstance(data, dict) else None


def _is_port_alive(port: int) -> bool:
    if not port or port <= 0:
        return False
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=0.4):
            return True
    except OSError:
        return False


def get_running_ui_port(project_root: Path) -> int | None:
    info = read_ui_lock(project_root)
    if not info:
        return None
    port = int(info.get("port") or 0)
    if _is_port_alive(port):
        return port
    return None


def _current_gate_purpose_and_hash(state: dict[str, Any]) -> tuple[str, str]:
    phase = str(state.get("phase") or "planning")
    plan_hash = str((state.get("active_plan") or {}).get("plan_sha256") or "none")
    if phase == "halted_3_strikes":
        return "halt_resolution", plan_hash
    if phase == "awaiting_delivery_approval":
        return "delivery", plan_hash
    if phase in ("awaiting_approval", "awaiting_plan_audit"):
        return "plan", plan_hash
    return "status", plan_hash


def _apply_human_action(
    project_root: Path,
    action: str,
    note: str = "",
    snapshot_id: str = "",
    expected_plan_sha256: str | None = None,
    selected_roles: list[str] | None = None,
    agent_limit: int | None = None,
    strict_terminal_mode: bool | None = None,
) -> dict[str, Any]:
    """Execute a human-authorized gate decision and persist signed state."""
    with file_lock(state_lock_path(project_root)):
        state = load_state(project_root)
        plan = state.get("active_plan") or {}
        clean_note = (note or "").strip()

        if expected_plan_sha256 and action in PLAN_BOUND_ACTIONS:
            active_hash = str(plan.get("plan_sha256") or "")
            if active_hash != expected_plan_sha256:
                return {
                    "ok": False,
                    "conflict": True,
                    "error": (
                        "Plan changed after this approval dossier was opened (bait-and-switch protection). "
                        f"Run `{brand.CLI_COMMAND} ui` to review the latest plan before approving."
                    ),
                }

        if action == "request_plan_audit":
            if not plan:
                return {"ok": False, "error": "No proposed plan to send for audit."}
            roles = list(state.get("roles") or plan.get("roles") or PRESETS["balanced"])
            if selected_roles is not None:
                roles = []
                for raw_r in selected_roles:
                    norm = normalize_role(str(raw_r))
                    if norm in ROLES_REGISTRY and norm not in roles:
                        roles.append(norm)
            if "manager" not in roles:
                roles.insert(0, "manager")
            if "consultants" not in roles:
                roles.append("consultants")
            state["roles"] = roles
            state["preset"] = next(
                (p_name for p_name, p_roles in PRESETS.items() if p_roles == roles),
                "custom",
            )
            state["phase"] = "awaiting_plan_audit"
            state["last_human_note"] = clean_note
            _save_state_unlocked(project_root, state)
            return {
                "ok": True,
                "action": action,
                "phase": "awaiting_plan_audit",
                "roles": roles,
            }

        if action == "approve_plan":
            if not plan:
                return {"ok": False, "error": "No proposed plan to approve."}

            effective_roles = list(state.get("roles") or plan.get("roles") or PRESETS["balanced"])
            effective_preset = str(plan.get("preset") or state.get("preset") or "balanced")
            if selected_roles is not None:
                cleaned_roles: list[str] = []
                for raw_r in selected_roles:
                    norm = normalize_role(str(raw_r))
                    if norm not in ROLES_REGISTRY:
                        return {"ok": False, "error": f"Unknown selected role: '{raw_r}'"}
                    if norm not in cleaned_roles:
                        cleaned_roles.append(norm)
                if "manager" not in cleaned_roles:
                    cleaned_roles.insert(0, "manager")
                if len(cleaned_roles) < 2:
                    return {
                        "ok": False,
                        "error": "Select at least one crew role alongside Kraken (manager).",
                    }
                effective_roles = cleaned_roles
                matched_preset = next(
                    (p_name for p_name, p_roles in PRESETS.items() if p_roles == effective_roles),
                    "custom",
                )
                effective_preset = matched_preset

            effective_limit = int(state.get("agent_limit") or plan.get("agent_limit") or 3)
            if agent_limit is not None:
                try:
                    effective_limit = max(1, min(20, int(agent_limit)))
                except (TypeError, ValueError):
                    return {"ok": False, "error": f"Invalid agent_limit: {agent_limit!r}"}

            effective_strict_term = (
                bool(strict_terminal_mode)
                if strict_terminal_mode is not None
                else bool(state.get("strict_terminal_mode") or plan.get("strict_terminal_mode"))
            )

            # Check if 3-Consultant board requested REVISE; require explicit human note if overriding REVISE!
            cons_board = (state.get("role_outputs") or {}).get("consultants") or {}
            if (
                isinstance(cons_board, dict)
                and cons_board.get("plan_sha256") == plan.get("plan_sha256")
                and cons_board.get("board_verdict") == "REVISE"
                and not clean_note
            ):
                return {
                    "ok": False,
                    "error": (
                        "The 3-Consultant Board recommended plan revisions (`REVISE`). "
                        "Provide a brief override note in the Director's Note box to approve anyway, or click Reject."
                    ),
                }

            envelope = save_signed_approval(
                project_root,
                {
                    "kind": "plan",
                    "decision": "approved",
                    "plan_sha256": plan.get("plan_sha256"),
                    "allowed_paths": plan.get("allowed_paths") or [],
                    "verify_commands": plan.get("verify_commands") or [],
                    "preset": effective_preset,
                    "roles": effective_roles,
                    "agent_limit": effective_limit,
                    "strict_terminal_mode": effective_strict_term,
                    "note": clean_note,
                },
            )
            state["active_approval_id"] = envelope["payload"]["approval_id"]
            state["plan_decision"] = "approved"
            state["phase"] = "plan_approved"
            state["preset"] = effective_preset
            state["roles"] = effective_roles
            state["agent_limit"] = effective_limit
            state["strict_terminal_mode"] = effective_strict_term
            state["last_human_note"] = clean_note
            _save_state_unlocked(project_root, state)
            return {
                "ok": True,
                "action": action,
                "approval_id": envelope["payload"]["approval_id"],
                "phase": state["phase"],
                "preset": effective_preset,
                "roles": effective_roles,
                "agent_limit": effective_limit,
                "strict_terminal_mode": effective_strict_term,
            }

        if action == "reject_plan":
            envelope = save_signed_approval(
                project_root,
                {
                    "kind": "plan",
                    "decision": "rejected",
                    "plan_sha256": plan.get("plan_sha256"),
                    "allowed_paths": plan.get("allowed_paths") or [],
                    "verify_commands": plan.get("verify_commands") or [],
                    "preset": plan.get("preset") or state.get("preset"),
                    "note": clean_note,
                },
            )
            state["active_approval_id"] = None
            state["plan_decision"] = "rejected"
            state["phase"] = "planning"
            state["active_role"] = "manager"
            state["last_human_note"] = clean_note
            _save_state_unlocked(project_root, state)
            return {
                "ok": True,
                "action": action,
                "approval_id": envelope["payload"]["approval_id"],
                "phase": state["phase"],
            }

        if action == "accept_delivery":
            ok, msg, receipt = verify_toctou(project_root)
            if not ok:
                return {"ok": False, "error": msg}
            envelope = save_signed_approval(
                project_root,
                {
                    "kind": "delivery",
                    "decision": "approved",
                    "plan_sha256": plan.get("plan_sha256"),
                    "verdict": (receipt or {}).get("verdict"),
                    "court_sha256": (receipt or {}).get("court_sha256"),
                    "note": clean_note,
                },
            )
            state["delivery_approval_id"] = envelope["payload"]["approval_id"]
            state["phase"] = "delivered"
            state["active_role"] = "manager"
            state["shift_required"] = False
            state["last_human_note"] = clean_note
            _save_state_unlocked(project_root, state)
            return {
                "ok": True,
                "action": action,
                "approval_id": envelope["payload"]["approval_id"],
                "phase": state["phase"],
            }

        if action == "request_fixes":
            state["phase"] = "fixing"
            state["active_role"] = "fixer"
            state["consecutive_failures"] = 0
            state["last_human_note"] = clean_note
            state["review_completed_court_ts"] = None
            # Supersede active writer assignments and force fresh context for Fixer
            asgs = dict(state.get("assignments") or {})
            for cid, abody in asgs.items():
                if isinstance(abody, dict) and not abody.get("read_only") and abody.get("status") == "active":
                    abody["status"] = "superseded"
            state["assignments"] = asgs
            old_conv = state.get("active_conversation_id")
            if old_conv:
                blocked = list(state.get("blocked_conversation_ids") or [])
                if old_conv not in blocked:
                    blocked.append(str(old_conv))
                    state["blocked_conversation_ids"] = blocked[-50:]
            state["active_conversation_id"] = None
            _save_state_unlocked(project_root, state)
            return {"ok": True, "action": action, "phase": state["phase"]}

        if action == "reset_strikes":
            state["consecutive_failures"] = 0
            state["fixer_attempts"] = 0
            state["phase"] = "fixing"
            # After 3 strikes, automatically escalate from Blue Shark (fixer) to Orca!
            roles = list(state.get("roles") or [])
            if "orca" not in roles:
                roles.append("orca")
                state["roles"] = roles
            asgs = dict(state.get("assignments") or {})
            for cid, abody in asgs.items():
                if isinstance(abody, dict) and not abody.get("read_only") and abody.get("status") == "active":
                    abody["status"] = "superseded"
            state["assignments"] = asgs
            state["active_role"] = "orca"
            state["escalation_recommended"] = None
            state["last_human_note"] = clean_note
            state["active_conversation_id"] = None
            state["review_completed_court_ts"] = None
            _save_state_unlocked(project_root, state)
            return {"ok": True, "action": action, "phase": state["phase"], "active_role": "orca"}

        if action == "rollback":
            tm = TimeMachine(project_root)
            target_id = snapshot_id or str(
                state.get("plan_baseline_snapshot_id")
                or state.get("task_snapshot_id")
                or state.get("latest_snapshot_id")
                or ""
            )
            if not target_id:
                snaps = tm.list_snapshots()
                if not snaps:
                    return {"ok": False, "error": "No snapshots available for rollback."}
                target_id = str(snaps[-1]["id"])
            rb = tm.rollback(target_id)
            state["phase"] = "planning"
            state["active_role"] = "manager"
            state["consecutive_failures"] = 0
            state["fixer_attempts"] = 0
            state["shift_required"] = False
            state["active_approval_id"] = None
            state["plan_baseline_snapshot_id"] = None
            state["task_snapshot_id"] = None
            state["assignments"] = {}
            state["role_outputs"] = {}
            state["contradiction_claims"] = {}
            state["review_completed_court_ts"] = None
            state["latest_snapshot_id"] = rb["safety_snapshot_id"]
            state["last_human_note"] = clean_note or f"Rolled back to {target_id}"
            _save_state_unlocked(project_root, state)
            return {"ok": True, "action": action, "rollback": rb, "phase": state["phase"]}

        return {"ok": False, "error": f"Unknown action: {action}"}


def _collect_ui_context(project_root: Path) -> dict[str, Any]:
    raw_state = load_state(project_root)
    state = sanitize_state_for_agent(raw_state)
    court_env = read_json(last_court_path(project_root)) or {}
    court_payload = court_env.get("payload") if isinstance(court_env, dict) else None
    tm = TimeMachine(project_root)
    snapshots = tm.list_snapshots()
    lessons = load_lessons(project_root)[-5:]
    return {
        "brand_display": brand.DISPLAY_NAME,
        "brand_cli": brand.CLI_COMMAND,
        "workspace_name": project_root.resolve().name,
        "workspace_path": str(project_root.resolve()),
        "state": state,
        "court": court_payload,
        "lessons": lessons,
        "snapshots": snapshots[-15:],
        "roles_catalog": ROLES_REGISTRY,
        "presets": PRESETS,
        "rendered_at": utc_now(),
    }


def _read_ui_asset(filename: str) -> str:
    return (UI_TEMPLATES_DIR / filename).read_text(encoding="utf-8")


def _render_forbidden_html() -> str:
    tpl = _read_ui_asset("forbidden.html")
    return tpl.replace("__DISPLAY_NAME__", html.escape(brand.DISPLAY_NAME)).replace(
        "__CLI_COMMAND__", html.escape(brand.CLI_COMMAND)
    )


def _render_gate_html(context: dict[str, Any], token: str) -> str:
    """Render self-contained offline TOP SECRET Manila Dossier Gate UI from separated template assets."""
    safe_json = json.dumps(context, ensure_ascii=False).replace("</", "<\\/")
    safe_token = json.dumps(token)
    display = html.escape(brand.DISPLAY_NAME)

    tpl = _read_ui_asset("gate.html")
    css = _read_ui_asset("gate.css")
    js = _read_ui_asset("gate.js")
    return (
        tpl.replace("__DISPLAY_NAME__", display)
        .replace("__VERSION__", html.escape(brand.VERSION))
        .replace("__AUTHOR_NAME__", html.escape(brand.AUTHOR_NAME))
        .replace("__AUTHOR_GITHUB__", html.escape(brand.AUTHOR_GITHUB))
        .replace("__AUTHOR_X__", html.escape(brand.AUTHOR_X))
        .replace("__GITHUB_URL__", html.escape(brand.GITHUB_URL))
        .replace("__X_URL__", html.escape(brand.X_URL))
        .replace("__GATE_CSS__", css)
        .replace("__CTX_JSON__", safe_json)
        .replace("__TOKEN_JSON__", safe_token)
        .replace("__GATE_JS__", js)
    )


class GateHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def server_bind(self) -> None:
        """Bind loopback socket directly without HTTPServer's slow socket.getfqdn() reverse-DNS lookup."""
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port

    def __init__(self, project_root: Path, idle_timeout: int = IDLE_SHUTDOWN_SECONDS) -> None:
        self.project_root = project_root.resolve()
        self.idle_timeout = idle_timeout
        self.last_activity = time.monotonic()
        super().__init__(("127.0.0.1", 0), GateRequestHandler)


class GateRequestHandler(BaseHTTPRequestHandler):
    server: GateHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _is_valid_loopback_host(self) -> bool:
        raw_host = (self.headers.get("Host") or "").strip().lower()
        if not raw_host:
            return True
        port = self.server.server_port
        allowed = {
            "127.0.0.1",
            "localhost",
            f"127.0.0.1:{port}",
            f"localhost:{port}",
        }
        return raw_host in allowed

    def _is_valid_origin(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not origin:
            return True
        port = self.server.server_port
        allowed_origins = {
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
        }
        return origin in allowed_origins

    def _send_html(self, status: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", GATE_CSP)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        self.server.last_activity = time.monotonic()
        if not self._is_valid_loopback_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden Host header (DNS rebinding guard)."})
            return

        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(HTTPStatus.OK, {"ok": True, "app": brand.APP_NAME})
            return
        if parsed.path != "/":
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
            return

        qs = urllib.parse.parse_qs(parsed.query)
        token = (qs.get("token") or [""])[0]
        if not token or not validate_nonce(self.server.project_root, token, consume=False):
            self._send_html(HTTPStatus.FORBIDDEN, _render_forbidden_html())
            return

        ctx = _collect_ui_context(self.server.project_root)
        self._send_html(HTTPStatus.OK, _render_gate_html(ctx, token))

    def do_POST(self) -> None:  # noqa: N802
        self.server.last_activity = time.monotonic()
        if not self._is_valid_loopback_host() or not self._is_valid_origin():
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Forbidden Host or Origin header (loopback origin required)."},
            )
            return

        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/action":
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(min(length, 65536))
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid JSON body."})
            return

        token = str(body.get("token") or "")
        action = str(body.get("action") or "")
        note = str(body.get("note") or "")
        snapshot_id = str(body.get("snapshot_id") or "")
        client_plan_hash = str(body.get("expected_plan_sha256") or "")
        raw_roles = body.get("selected_roles")
        selected_roles = [str(r) for r in raw_roles] if isinstance(raw_roles, list) else None
        raw_limit = body.get("agent_limit")
        agent_limit = raw_limit if raw_limit is not None else None
        raw_strict_term = body.get("strict_terminal_mode")
        strict_terminal_mode = bool(raw_strict_term) if raw_strict_term is not None else None

        allowed_purposes = ACTION_ALLOWED_PURPOSES.get(action)
        if allowed_purposes is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Unknown action: {action}"})
            return

        # Serialize validate -> apply -> consume under workspace gate lock (zero TOCTOU / double-spend!)
        with file_lock(state_lock_path(self.server.project_root)):
            nonce_entry = validate_nonce(
                self.server.project_root,
                token,
                consume=False,
            )
            if not nonce_entry:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "Invalid, expired, or already-used approval token."},
                )
                return

            nonce_purpose = str(nonce_entry.get("purpose") or "")
            if nonce_purpose not in allowed_purposes:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "ok": False,
                        "error": (
                            f"Token purpose '{nonce_purpose}' is not authorized for action '{action}'."
                        ),
                    },
                )
                return

            nonce_plan_hash = str(nonce_entry.get("payload_hash") or "")
            effective_expected_hash: str | None = None
            if action in PLAN_BOUND_ACTIONS:
                if client_plan_hash and nonce_plan_hash and client_plan_hash != nonce_plan_hash:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "ok": False,
                            "error": "Submitted plan hash does not match the issued approval token.",
                        },
                    )
                    return
                effective_expected_hash = nonce_plan_hash or client_plan_hash or None

            result = _apply_human_action(
                self.server.project_root,
                action=action,
                note=note,
                snapshot_id=snapshot_id,
                expected_plan_sha256=effective_expected_hash,
                selected_roles=selected_roles,
                agent_limit=agent_limit,
                strict_terminal_mode=strict_terminal_mode,
            )
            if result.get("ok"):
                validate_nonce(self.server.project_root, token, consume=True)
                self._send_json(HTTPStatus.OK, result)
            elif result.get("conflict"):
                self._send_json(HTTPStatus.CONFLICT, result)
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, result)


def serve_forever(project_root: Path, idle_timeout: int = IDLE_SHUTDOWN_SECONDS) -> None:
    """Run the localhost Gate UI HTTP server with automatic idle shutdown."""
    project_root = project_root.resolve()
    httpd = GateHTTPServer(project_root, idle_timeout=idle_timeout)
    port = int(httpd.server_address[1])
    lock_file = ui_lock_path(project_root)
    atomic_write_json(
        lock_file,
        {
            "pid": os.getpid(),
            "port": port,
            "host": "127.0.0.1",
            "started_at": utc_now(),
        },
    )

    stop_event = threading.Event()

    def _watchdog() -> None:
        while not stop_event.wait(timeout=5.0):
            if time.monotonic() - httpd.last_activity >= httpd.idle_timeout:
                httpd.shutdown()
                break

    watcher = threading.Thread(target=_watchdog, daemon=True)
    watcher.start()
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        stop_event.set()
        httpd.server_close()
        try:
            current = read_json(lock_file)
            if isinstance(current, dict) and current.get("pid") == os.getpid():
                lock_file.unlink(missing_ok=True)
        except OSError:
            pass


def ensure_ui_server_running(project_root: Path, idle_timeout: int = IDLE_SHUTDOWN_SECONDS) -> int:
    """Ensure a detached Gate UI server is running and return its localhost port."""
    project_root = project_root.resolve()
    existing = get_running_ui_port(project_root)
    if existing:
        return existing

    cmd = [
        sys.executable,
        "-X",
        "utf8",
        "-m",
        f"{brand.PACKAGE_NAME}.gate_ui",
        "--project",
        str(project_root),
        "--idle-timeout",
        str(idle_timeout),
    ]
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        creationflags = 0
        creationflags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        creationflags |= getattr(subprocess, "DETACHED_PROCESS", 0)
        creationflags |= getattr(subprocess, "CREATE_NO_WINDOW", 0)
        kwargs["creationflags"] = creationflags
    else:
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **kwargs)

    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        port = get_running_ui_port(project_root)
        if port:
            proc._child_created = False  # type: ignore[attr-defined]
            return port
        rc = proc.poll()
        if rc is not None:
            port = get_running_ui_port(project_root)
            if port:
                return port
            raise RuntimeError(f"Detached Gate UI server exited prematurely with code {rc}.")
        time.sleep(0.1)
    proc._child_created = False  # type: ignore[attr-defined]
    raise RuntimeError("Failed to start detached Gate UI server within 12 seconds.")


def stop_ui_server(project_root: Path) -> bool:
    """Stop any running detached Gate UI server recorded in ui.lock."""
    lock_file = ui_lock_path(project_root)
    info = read_ui_lock(project_root)
    if not info:
        return False
    pid = int(info.get("pid") or 0)
    stopped = False
    if pid > 0 and pid != os.getpid():
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            else:
                os.kill(pid, 15)
            stopped = True
        except Exception:
            pass
    try:
        lock_file.unlink(missing_ok=True)
    except OSError:
        pass
    return stopped


def _can_open_browser() -> bool:
    if os.environ.get(brand.env_var("NO_BROWSER")) == "1":
        return False
    if sys.platform.startswith("linux"):
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return False
    return True


def launch_gate_for_agent(project_root: Path, purpose: str, payload_hash: str) -> dict[str, Any]:
    """Start detached Gate UI and open human browser WITHOUT returning the nonce to the agent!"""
    token = get_or_refresh_active_nonce(project_root, purpose=purpose, payload_hash=payload_hash)
    port = ensure_ui_server_running(project_root)
    url = f"http://127.0.0.1:{port}/?token={urllib.parse.quote(token)}"
    opened = False
    if _can_open_browser():
        try:
            opened = bool(webbrowser.open(url, new=2))
        except Exception:
            opened = False
    return {
        "ui_running": True,
        "browser_opened": opened,
        "human_cli_hint": f"{brand.CLI_COMMAND} ui",
    }


def open_gate_for_human(project_root: Path, open_browser: bool = True) -> dict[str, Any]:
    """Open/re-open the authenticated Gate UI directly for the human CLI user."""
    state = load_state(project_root)
    purpose, payload_hash = _current_gate_purpose_and_hash(state)
    token = get_or_refresh_active_nonce(project_root, purpose=purpose, payload_hash=payload_hash)
    port = ensure_ui_server_running(project_root)
    url = f"http://127.0.0.1:{port}/?token={urllib.parse.quote(token)}"
    opened = False
    if open_browser and _can_open_browser():
        try:
            opened = bool(webbrowser.open(url, new=2))
        except Exception:
            opened = False
    return {"port": port, "url": url, "browser_opened": opened, "purpose": purpose}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{brand.DISPLAY_NAME} Gate UI Server")
    parser.add_argument("--project", required=True, help="Workspace root directory")
    parser.add_argument("--idle-timeout", type=int, default=IDLE_SHUTDOWN_SECONDS)
    args = parser.parse_args(argv)
    serve_forever(Path(args.project), idle_timeout=args.idle_timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
