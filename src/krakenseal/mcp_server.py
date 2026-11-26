"""100% Python stdlib JSON-RPC 2.0 stdio MCP server exposing the 7 KrakenSeal tools."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import brand
from .court import run_evidence_court, validate_verify_command, verify_toctou
from .gate_ui import launch_gate_for_agent
from .passport import render_passport
from .paths import find_project_root, validate_project_root
from .security import load_approval, save_signed_approval, verify_signed_approval
from .state import (
    HANDOFF_FIELDS,
    PRESETS,
    ROLE_ALIASES,
    ROLES_REGISTRY,
    build_plan_record,
    init_project_state,
    load_state,
    normalize_role,
    record_handoff,
    save_state,
)
from .timemachine import TimeMachine

PROTOCOL_VERSION = "2024-11-05"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "get_status",
        "description": "Return project Passport, current phase, approval state, context meter %, failure streak, and latest Evidence Court verdict.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_root": {"type": "string", "description": "Optional workspace path override."}
            },
        },
    },
    {
        "name": "propose_plan",
        "description": "Submit a plain-language plan for human approval in the local browser Gate UI. Returns immediately without exposing approval secrets.",
        "inputSchema": {
            "type": "object",
            "required": ["goal", "summary", "allowed_paths"],
            "properties": {
                "goal": {"type": "string", "description": "Clear human-readable goal."},
                "summary": {"type": "string", "description": "Plain-language explanation of what will change and why."},
                "allowed_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative file paths or globs permitted to be modified.",
                },
                "verify_commands": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Locked verification commands (no shell chaining, no trivial one-liners).",
                },
                "preset": {
                    "type": "string",
                    "enum": ["quick_fix", "fast", "balanced", "full_ocean", "custom"],
                    "description": "Workflow preset: quick_fix (tiny tweaks), fast, balanced (default), full_ocean (all 11 Oceanic roles), or custom.",
                },
                "custom_roles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Selected Oceanic Crew roles when preset is 'custom' (accepts canonical keys or oceanic aliases like kraken/sharks/whale_shark/blue_shark/orca/blue_whale/dolphin/white_dolphin/shrimp/ancient_whale/consultants).",
                },
                "agent_limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "description": "Maximum concurrent agents allowed for this task (default: 3).",
                },
                "deliverables": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Expected deliverable file paths.",
                },
                "risks": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Plain-language risks or notes for the human owner.",
                },
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "start_task",
        "description": "Verify cryptographic human approval and 3-strike status, take pre-task Time Machine snapshot, and unlock the requested Oceanic Crew role with its real read-only/scoped-write/fresh-context guardrails.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "role": {
                    "type": "string",
                    "enum": [
                        "implementer",
                        "sharks",
                        "reviewer",
                        "whale_shark",
                        "fixer",
                        "blue_shark",
                        "blue_whale",
                        "orca",
                        "dolphin",
                        "white_dolphin",
                        "shrimp",
                        "ancient_whale",
                        "consultants",
                    ],
                    "description": "Target Oceanic Crew role to enter (default: implementer / sharks).",
                },
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "run_court",
        "description": "Run the Evidence Court (scope check, diff-only Python AST + JS/TS anti-cheat, locked verification commands, SHA-256 TOCTOU hashes, 3-strike breaker).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "request_handoff",
        "description": "Record a clean structured handoff before switching context or after hitting the 40% context cap. Updates PASSPORT.md and locks the old context.",
        "inputSchema": {
            "type": "object",
            "required": list(HANDOFF_FIELDS),
            "properties": {
                "summary": {"type": "string"},
                "files_touched": {"type": "array", "items": {"type": "string"}},
                "next_role": {"type": "string"},
                "remaining_steps": {"type": "array", "items": {"type": "string"}},
                "known_issues": {"type": "array", "items": {"type": "string"}},
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "finalize_delivery",
        "description": "Verify Evidence Court PASS/SYNTAX_ONLY and TOCTOU SHA-256 integrity, then open the local browser Gate UI for final human acceptance or 1-click rollback.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "list_snapshots",
        "description": "Read-only list of Time Machine snapshots (rollback itself is human-only via Gate UI or CLI).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_root": {"type": "string"},
            },
        },
    },
]


class MCPDispatcher:
    """Pure-Python dispatcher for all 7 KrakenSeal MCP tools."""

    def __init__(self, default_root: Path | None = None) -> None:
        self.default_root = default_root.resolve() if default_root else None

    def _resolve_root(self, args: dict[str, Any]) -> Path:
        raw = args.get("project_root")
        if raw:
            root = validate_project_root(str(raw))
        elif self.default_root:
            root = self.default_root
        else:
            found = find_project_root()
            if found is None:
                raise ValueError(
                    f"Workspace is not initialized with {brand.DISPLAY_NAME}. "
                    f"Run `{brand.CLI_COMMAND} init` first."
                )
            root = found
        init_project_state(root)
        return root

    def call_tool(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        params = args if isinstance(args, dict) else {}
        root = self._resolve_root(params)

        if name == "get_status":
            state = load_state(root)
            plan = state.get("active_plan") or {}
            approval_valid = False
            if state.get("active_approval_id") and plan:
                env = load_approval(root, str(state["active_approval_id"]))
                approval_valid, _ = verify_signed_approval(
                    root, env, expected_plan_sha256=plan.get("plan_sha256")
                )
            return {
                "ok": True,
                "app": brand.APP_NAME,
                "phase": state["phase"],
                "active_role": state["active_role"],
                "preset": state["preset"],
                "roles": state["roles"],
                "agent_limit": int(state.get("agent_limit") or 3),
                "escalation_recommended": state.get("escalation_recommended"),
                "available_presets": list(PRESETS.keys()) + ["custom"],
                "roles_registry": list(ROLES_REGISTRY.keys()),
                "role_aliases": dict(ROLE_ALIASES),
                "roles_catalog": ROLES_REGISTRY,
                "plan_approved": approval_valid,
                "consecutive_failures": state["consecutive_failures"],
                "max_consecutive_failures": state["max_consecutive_failures"],
                "shift": state["shift"],
                "shift_required": state["shift_required"],
                "context_meter": state["context_meter"],
                "last_court": state["last_court"],
                "latest_snapshot_id": state["latest_snapshot_id"],
                "last_human_note": state.get("last_human_note", ""),
                "passport_md": render_passport(root, state),
            }

        if name == "propose_plan":
            verify_cmds = [str(c) for c in (params.get("verify_commands") or []) if str(c).strip()]
            for cmd in verify_cmds:
                valid_cmd, cmd_err, _ = validate_verify_command(cmd)
                if not valid_cmd:
                    return {"ok": False, "error": f"Rejected verify_command '{cmd}': {cmd_err}"}

            plan = build_plan_record(
                goal=str(params.get("goal") or ""),
                summary=str(params.get("summary") or ""),
                allowed_paths=[str(p) for p in (params.get("allowed_paths") or [])],
                verify_commands=verify_cmds,
                preset=str(params.get("preset") or "balanced"),
                custom_roles=[str(r) for r in (params.get("custom_roles") or [])],
                agent_limit=int(params.get("agent_limit") or 3),
                deliverables=[str(d) for d in (params.get("deliverables") or [])],
                risks=[str(r) for r in (params.get("risks") or [])],
            )
            state = load_state(root)
            state["goal"] = plan["goal"]
            state["preset"] = plan["preset"]
            state["roles"] = plan["roles"]
            state["agent_limit"] = plan["agent_limit"]
            state["escalation_recommended"] = None
            state["active_plan"] = plan
            state["active_approval_id"] = None
            state["plan_decision"] = "pending"
            state["phase"] = "awaiting_approval"
            state["active_role"] = "manager"
            state["consecutive_failures"] = 0
            state["implementer_conversation_id"] = None
            state["review_completed_court_ts"] = None
            save_state(root, state)

            ui_info = launch_gate_for_agent(root, purpose="plan", payload_hash=plan["plan_sha256"])
            return {
                "ok": True,
                "phase": "awaiting_approval",
                "plan_sha256": plan["plan_sha256"],
                "preset": plan["preset"],
                "roles": plan["roles"],
                "agent_limit": plan["agent_limit"],
                "gate_ui": ui_info,
                "message": (
                    "Plan submitted. Ask the human owner to approve or reject it in the opened "
                    f"local browser Gate UI (or run `{brand.CLI_COMMAND} ui`)."
                ),
            }

        if name == "start_task":
            state = load_state(root)
            if state.get("phase") == "halted_3_strikes":
                return {
                    "ok": False,
                    "error": (
                        "3-strike circuit breaker is active (`halted_3_strikes`). "
                        f"Human must choose Escalate to Orca, Rollback, or Re-plan in Gate UI (`{brand.CLI_COMMAND} ui`)."
                    ),
                }
            raw_role = str(params.get("role") or "implementer").strip().lower()
            role = normalize_role(raw_role)
            if role not in ROLES_REGISTRY or role == "manager":
                return {"ok": False, "error": f"Unsupported start_task role '{raw_role}'."}

            active_roles = list(state.get("roles") or [])
            if active_roles and role not in active_roles:
                return {
                    "ok": False,
                    "error": (
                        f"Preset '{state.get('preset')}' does not include role '{role}' "
                        f"(active roles: {active_roles}). Propose a revised plan or enable it in Gate UI."
                    ),
                }

            plan = state.get("active_plan") or {}
            if not plan:
                return {"ok": False, "error": "No active plan. Call `propose_plan` first."}

            approval_env = load_approval(root, str(state.get("active_approval_id") or ""))
            valid_sig, sig_msg = verify_signed_approval(
                root,
                approval_env,
                expected_plan_sha256=plan.get("plan_sha256"),
                expected_decision="approved",
            )
            if not valid_sig:
                return {"ok": False, "error": f"Cannot start task without human approval: {sig_msg}"}

            role_spec = ROLES_REGISTRY[role]
            if role_spec.get("read_only"):
                state["phase"] = "reviewing"
                state["active_role"] = role
                if role == "reviewer":
                    last_court = state.get("last_court") or {}
                    if last_court.get("verdict") in ("PASS", "SYNTAX_ONLY") and last_court.get("timestamp"):
                        state["review_completed_court_ts"] = last_court["timestamp"]
            elif role_spec.get("fresh_context_required"):
                # Fresh-context mutating specialists (Blue Shark / Orca): enforce session isolation!
                if not state.get("task_snapshot_id"):
                    tm = TimeMachine(root)
                    snap = tm.create_snapshot(label=f"pre-{role}:{plan['plan_sha256'][:8]}")
                    state["task_snapshot_id"] = snap["id"]
                    state["latest_snapshot_id"] = snap["id"]
                state["phase"] = "fixing"
                state["active_role"] = role
                state["active_conversation_id"] = None
                state["review_completed_court_ts"] = None
            else:
                # Primary scoped implementers (Sharks / Dolphin)
                if role == "implementer" or not state.get("task_snapshot_id"):
                    tm = TimeMachine(root)
                    snap = tm.create_snapshot(label=f"pre-task:{plan['plan_sha256'][:8]}")
                    state["task_snapshot_id"] = snap["id"]
                    state["latest_snapshot_id"] = snap["id"]
                state["phase"] = "implementing"
                state["active_role"] = role
                if role == "implementer":
                    state["implementer_conversation_id"] = None
                state["review_completed_court_ts"] = None

            save_state(root, state)
            return {
                "ok": True,
                "phase": state["phase"],
                "active_role": state["active_role"],
                "ocean_id": role_spec.get("ocean_id", role),
                "read_only": bool(role_spec.get("read_only")),
                "fresh_context_required": bool(role_spec.get("fresh_context_required")),
                "agent_limit": int(state.get("agent_limit") or 3),
                "task_snapshot_id": state["task_snapshot_id"],
                "allowed_paths": plan.get("allowed_paths") or [],
                "verify_commands": plan.get("verify_commands") or [],
            }

        if name == "run_court":
            result = run_evidence_court(root)
            if result.get("halted_3_strikes"):
                plan_hash = str((load_state(root).get("active_plan") or {}).get("plan_sha256") or "none")
                result["gate_ui"] = launch_gate_for_agent(
                    root, purpose="halt_resolution", payload_hash=plan_hash
                )
            return {"ok": True, **result}

        if name == "request_handoff":
            updated = record_handoff(root, params)
            return {
                "ok": True,
                "shift": updated["shift"],
                "next_role": updated["active_role"],
                "passport_path": f"{brand.STATE_DIR}/PASSPORT.md",
                "message": (
                    "Handoff recorded and old context locked. Open a fresh context/subagent "
                    f"and resume from `{brand.STATE_DIR}/PASSPORT.md`."
                ),
            }

        if name == "finalize_delivery":
            ok, msg, receipt = verify_toctou(root)
            if not ok:
                return {"ok": False, "error": msg}
            state = load_state(root)
            preset = str(state.get("preset") or "balanced")
            roles = list(state.get("roles") or [])
            plan = state.get("active_plan") or {}
            plan_hash = str(plan.get("plan_sha256") or "none")
            court_ts = (receipt or {}).get("timestamp")

            # Enforce Reviewer preset requirement: fast/balanced/custom-with-reviewer MUST pass read-only review
            if "reviewer" in roles and state.get("review_completed_court_ts") != court_ts:
                return {
                    "ok": False,
                    "error": (
                        f"Preset '{preset}' requires a read-only Reviewer audit on the latest Evidence Court "
                        "result before delivery. Call `start_task(role='reviewer')` to review changes first."
                    ),
                }

            # Enforce quick_fix fast lane: 1 human plan stamp + passing Court + TOCTOU -> auto-deliver (no 2nd popup!)
            if preset == "quick_fix":
                approval_env = load_approval(root, str(state.get("active_approval_id") or ""))
                valid_sig, sig_msg = verify_signed_approval(
                    root,
                    approval_env,
                    expected_plan_sha256=plan.get("plan_sha256"),
                    expected_decision="approved",
                )
                if not valid_sig:
                    return {"ok": False, "error": f"Cannot auto-deliver quick_fix without plan approval: {sig_msg}"}
                deliv_env = save_signed_approval(
                    root,
                    {
                        "kind": "delivery",
                        "decision": "approved",
                        "plan_sha256": plan.get("plan_sha256"),
                        "verdict": (receipt or {}).get("verdict"),
                        "preset": "quick_fix",
                        "auto_delivered_quick_fix": True,
                        "note": "Auto-delivered via approved quick_fix preset after Evidence Court + TOCTOU.",
                    },
                )
                state["delivery_approval_id"] = deliv_env["payload"]["approval_id"]
                state["phase"] = "delivered"
                state["active_role"] = "manager"
                state["shift_required"] = False
                save_state(root, state)
                return {
                    "ok": True,
                    "phase": "delivered",
                    "preset": "quick_fix",
                    "auto_delivered": True,
                    "verdict": (receipt or {}).get("verdict"),
                    "tests_detected": (receipt or {}).get("tests_detected", 0),
                    "rollback_hint": f"{brand.CLI_COMMAND} rollback",
                    "message": (
                        "TOCTOU verified and auto-delivered under approved `quick_fix` preset (no second popup). "
                        f"Instant undo-safe rollback remains available via `{brand.CLI_COMMAND} rollback`."
                    ),
                }

            state["phase"] = "awaiting_delivery_approval"
            state["active_role"] = "manager"
            save_state(root, state)

            ui_info = launch_gate_for_agent(root, purpose="delivery", payload_hash=plan_hash)
            return {
                "ok": True,
                "phase": "awaiting_delivery_approval",
                "preset": preset,
                "auto_delivered": False,
                "verdict": (receipt or {}).get("verdict"),
                "tests_detected": (receipt or {}).get("tests_detected", 0),
                "gate_ui": ui_info,
                "message": (
                    "TOCTOU hashes verified. Ask the human owner to accept delivery or roll back "
                    f"in the local browser Gate UI (`{brand.CLI_COMMAND} ui`)."
                ),
            }

        if name == "list_snapshots":
            tm = TimeMachine(root)
            return {
                "ok": True,
                "backend": tm.backend,
                "snapshots": tm.list_snapshots(),
                "note": "Rollback is human-only via Gate UI or CLI.",
            }

        return {"ok": False, "error": f"Unknown tool: {name}"}

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any] | None:
        method = request.get("method")
        req_id = request.get("id")
        params = request.get("params") or {}

        # Notifications have no `id` and expect no response
        if method == "notifications/initialized" or (req_id is None and str(method).startswith("notifications/")):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": brand.MCP_SERVER_NAME, "version": brand.VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            try:
                outcome = self.call_tool(tool_name, tool_args)
                is_error = not bool(outcome.get("ok", True))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(outcome, indent=2, ensure_ascii=False),
                            }
                        ],
                        "isError": is_error,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False),
                            }
                        ],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def run_stdio_server(project_root: Path | None = None) -> int:
    """Run newline-delimited UTF-8 JSON-RPC 2.0 loop over stdio."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace", newline="\n")
            except Exception:
                pass

    dispatcher = MCPDispatcher(default_root=project_root)

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        if not isinstance(msg, dict):
            continue
        resp = dispatcher.handle_jsonrpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{brand.DISPLAY_NAME} Stdio MCP Server")
    parser.add_argument("--project", default=None, help="Default workspace root directory")
    args = parser.parse_args(argv)
    root = Path(args.project).resolve() if args.project else None
    return run_stdio_server(project_root=root)


if __name__ == "__main__":
    raise SystemExit(main())
