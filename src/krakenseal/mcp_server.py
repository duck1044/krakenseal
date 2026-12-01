"""100% Python stdlib JSON-RPC 2.0 stdio MCP server exposing the KrakenSeal tools & Oceanic Fleet contracts."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import brand
from .court import last_court_path, run_evidence_court, validate_verify_command, verify_toctou
from .crew import (
    handle_open_contradiction_claim,
    handle_submit_execution_map,
    handle_submit_orca_resolution,
    handle_submit_plan_audit,
    handle_submit_quorum_vote,
    handle_submit_research_brief,
    handle_submit_review,
    paths_potentially_overlap,
    sanitize_state_for_agent,
    verify_latest_review_for_delivery,
)
from .gate_ui import launch_gate_for_agent
from .passport import render_passport
from .paths import (
    file_lock,
    find_project_root,
    matches_allowed_path,
    normalize_pattern,
    utc_now,
    validate_project_root,
)
from .security import (
    consume_hook_ticket,
    load_approval,
    save_signed_approval,
    verify_signed_approval,
)
from .state import (
    HANDOFF_FIELDS,
    PRESETS,
    ROLE_ALIASES,
    ROLES_REGISTRY,
    _save_state_unlocked,
    build_plan_record,
    init_project_state,
    load_lessons,
    load_state,
    mutate_state,
    normalize_role,
    record_handoff,
    state_lock_path,
)
from .timemachine import TimeMachine

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = frozenset(
    {
        "2024-11-05",
        "2025-03-26",
        "2025-06-18",
        "2025-11-25",
    }
)

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "get_status",
        "description": "Return project Passport, phase, enforcement mode, active crew outputs, White Dolphin lessons, context meter %, failure streak, and latest Evidence Court verdict.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_root": {"type": "string", "description": "Optional workspace path override."}
            },
        },
    },
    {
        "name": "propose_plan",
        "description": "Submit a plain-language plan for human approval in the local browser Gate UI (entering 3-Consultant pre-audit first when `consultants` is selected). Returns immediately without exposing approval secrets.",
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
                    "description": "Workflow preset: quick_fix, fast, balanced (default), full_ocean (all 11 Oceanic roles), or custom.",
                },
                "custom_roles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Selected Oceanic Crew roles when preset is 'custom'.",
                },
                "agent_limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "description": "Maximum concurrent subagent leases allowed (default: 3).",
                },
                "max_delegations_per_task": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 60,
                    "description": "Optional total subagent delegation ceiling for this plan.",
                },
                "strict_terminal_mode": {
                    "type": "boolean",
                    "description": "When true, blocks non-readonly shell commands except approved verify_commands.",
                },
                "deliverables": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Expected deliverable file paths (verified by Evidence Court & TOCTOU).",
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
        "description": "Verify human approval and 3-strike status, pin the single plan baseline Time Machine snapshot on first write, bind per-session permissions, and return White Dolphin lessons.",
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
                "mode": {
                    "type": "string",
                    "enum": ["task", "research"],
                    "description": "Optional mode for Dolphin ('research' for read-only brief vs 'task' for scoped write).",
                },
                "scoped_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional narrower subset of allowed_paths for disjoint parallel execution.",
                },
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "run_court",
        "description": "Run the Evidence Court (deliverables check, scope check, Python AST + JS/TS checks, structured test runners, SHA-256 + 3-set TOCTOU receipt, 3-strike breaker).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "submit_review",
        "description": "Whale Shark (`reviewer`) signed code review bound to the latest Evidence Court receipt from an independent session (`APPROVE` or `CHANGES_REQUIRED`).",
        "inputSchema": {
            "type": "object",
            "required": ["verdict", "summary"],
            "properties": {
                "verdict": {"type": "string", "enum": ["APPROVE", "CHANGES_REQUIRED"]},
                "summary": {"type": "string"},
                "findings": {"type": "array", "items": {"type": "string"}},
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "submit_plan_audit",
        "description": "Consultants (`consultants`) blind independent plan audit (3 separate sessions required before Gate UI opens when Consultants are enabled).",
        "inputSchema": {
            "type": "object",
            "required": ["score", "verdict", "summary"],
            "properties": {
                "score": {"type": "number", "minimum": 1, "maximum": 10},
                "verdict": {"type": "string", "enum": ["APPROVE", "REVISE"]},
                "summary": {"type": "string"},
                "risks": {"type": "array", "items": {"type": "string"}},
                "gaps": {"type": "array", "items": {"type": "string"}},
                "advisor_slot": {"type": "string"},
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "submit_research_brief",
        "description": "Dolphin (`dolphin`) signed research brief recording verified findings and file/doc sources.",
        "inputSchema": {
            "type": "object",
            "required": ["topic", "findings", "sources"],
            "properties": {
                "topic": {"type": "string"},
                "findings": {"type": "array", "items": {"type": "string"}},
                "sources": {"type": "array", "items": {"type": "string"}},
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "open_contradiction_claim",
        "description": "Open a formal contradiction or dispute claim triggering a conditional 2-of-3 Ancient Whale quorum.",
        "inputSchema": {
            "type": "object",
            "required": ["claim_summary"],
            "properties": {
                "claim_id": {"type": "string"},
                "claim_summary": {"type": "string"},
                "target_files": {"type": "array", "items": {"type": "string"}},
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "submit_quorum_vote",
        "description": "Ancient Whale (`ancient_whale`) blind independent vote on a contradiction claim (2-of-3 quorum across 3 separate sessions).",
        "inputSchema": {
            "type": "object",
            "required": ["claim_id", "vote", "evidence"],
            "properties": {
                "claim_id": {"type": "string"},
                "vote": {
                    "type": "string",
                    "enum": ["CONTRADICTION_CONFIRMED", "NO_CONTRADICTION", "INCONCLUSIVE"],
                },
                "evidence": {"type": "string"},
                "voter_slot": {"type": "string"},
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "submit_orca_resolution",
        "description": "Orca (`orca`) root-cause analysis and escalation fix report from a clean session.",
        "inputSchema": {
            "type": "object",
            "required": ["root_cause", "fix_summary"],
            "properties": {
                "root_cause": {"type": "string"},
                "fix_summary": {"type": "string"},
                "verification_note": {"type": "string"},
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "submit_execution_map",
        "description": "Blue Whale (`blue_whale`) optional parallel task DAG validator checking cycle-freedom, scope bounds, and disjoint write paths.",
        "inputSchema": {
            "type": "object",
            "required": ["tasks"],
            "properties": {
                "tasks": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                            "id": {"type": "string"},
                            "role": {"type": "string"},
                            "depends_on": {"type": "array", "items": {"type": "string"}},
                            "write_paths": {"type": "array", "items": {"type": "string"}},
                        },
                    },
                },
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
        "description": "Verify Evidence Court receipt, exact 3-set TOCTOU integrity, deliverables, Whale Shark review, and resolved Ancient Whale claims, then open Gate UI (or auto-deliver verified PASS quick_fix).",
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
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_root": {"type": "string"},
            },
        },
    },
]


class MCPDispatcher:
    """Pure-Python dispatcher for all KrakenSeal MCP tools."""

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
        ticket = consume_hook_ticket(root, tool_suffix=name, tool_args=params)

        if name == "get_status":
            raw_state = load_state(root)
            state = sanitize_state_for_agent(raw_state)
            plan = state.get("active_plan") or {}
            approval_valid = False
            if state.get("active_approval_id") and plan:
                env = load_approval(root, str(state["active_approval_id"]))
                approval_valid, _ = verify_signed_approval(
                    root, env, expected_plan_sha256=plan.get("plan_sha256")
                )
            lessons = load_lessons(root)[-5:]
            return {
                "ok": True,
                "app": brand.APP_NAME,
                "version": brand.VERSION,
                "phase": state["phase"],
                "enforcement_mode": state.get("enforcement_mode", "ASSISTED_ORCHESTRATION"),
                "active_role": state["active_role"],
                "preset": state["preset"],
                "roles": state["roles"],
                "agent_limit": int(state.get("agent_limit") or 3),
                "max_delegations_per_task": int(state.get("max_delegations_per_task") or 12),
                "delegations_count": int(state.get("delegations_count") or 0),
                "strict_terminal_mode": bool(state.get("strict_terminal_mode")),
                "escalation_recommended": state.get("escalation_recommended"),
                "available_presets": list(PRESETS.keys()) + ["custom"],
                "roles_registry": list(ROLES_REGISTRY.keys()),
                "role_aliases": dict(ROLE_ALIASES),
                "roles_catalog": ROLES_REGISTRY,
                "plan_approved": approval_valid,
                "consecutive_failures": state["consecutive_failures"],
                "max_consecutive_failures": state["max_consecutive_failures"],
                "fixer_attempts": int(state.get("fixer_attempts") or 0),
                "shift": state["shift"],
                "shift_required": state["shift_required"],
                "context_meter": state["context_meter"],
                "last_court": state["last_court"],
                "role_outputs": state.get("role_outputs") or {},
                "contradiction_claims": state.get("contradiction_claims") or {},
                "recent_lessons": lessons,
                "plan_baseline_snapshot_id": state.get("plan_baseline_snapshot_id"),
                "latest_snapshot_id": state["latest_snapshot_id"],
                "last_human_note": state.get("last_human_note", ""),
                "passport_md": render_passport(root, raw_state),
            }

        if name == "propose_plan":
            verify_cmds = [str(c) for c in (params.get("verify_commands") or []) if str(c).strip()]
            for cmd in verify_cmds:
                valid_cmd, cmd_err, _ = validate_verify_command(cmd)
                if not valid_cmd:
                    return {"ok": False, "error": f"Rejected verify_command '{cmd}': {cmd_err}"}

            raw_max_del = params.get("max_delegations_per_task")
            plan = build_plan_record(
                goal=str(params.get("goal") or ""),
                summary=str(params.get("summary") or ""),
                allowed_paths=[str(p) for p in (params.get("allowed_paths") or [])],
                verify_commands=verify_cmds,
                preset=str(params.get("preset") or "balanced"),
                custom_roles=[str(r) for r in (params.get("custom_roles") or [])],
                agent_limit=int(params.get("agent_limit") or 3),
                max_delegations_per_task=int(raw_max_del) if raw_max_del is not None else None,
                strict_terminal_mode=bool(params.get("strict_terminal_mode", False)),
                deliverables=[str(d) for d in (params.get("deliverables") or [])],
                risks=[str(r) for r in (params.get("risks") or [])],
            )
            needs_consultant_board = "consultants" in plan["roles"]
            initial_phase = "awaiting_plan_audit" if needs_consultant_board else "awaiting_approval"

            def _reset_for_new_plan(state: dict[str, Any]) -> None:
                state["goal"] = plan["goal"]
                state["preset"] = plan["preset"]
                state["roles"] = plan["roles"]
                state["agent_limit"] = plan["agent_limit"]
                state["max_delegations_per_task"] = plan["max_delegations_per_task"]
                state["delegations_count"] = 0
                state["active_leases"] = {}
                state["strict_terminal_mode"] = plan["strict_terminal_mode"]
                state["escalation_recommended"] = None
                state["active_plan"] = plan
                state["active_approval_id"] = None
                state["delivery_approval_id"] = None
                state["plan_decision"] = "pending"
                state["phase"] = initial_phase
                state["active_role"] = "manager"
                state["consecutive_failures"] = 0
                state["fixer_attempts"] = 0
                state["plan_baseline_snapshot_id"] = None
                state["task_snapshot_id"] = None
                state["implementer_conversation_id"] = None
                state["implementer_conversation_ids"] = []
                state["fixer_conversation_ids"] = []
                state["assignments"] = {}
                state["role_outputs"] = {}
                state["contradiction_claims"] = {}
                state["review_completed_court_ts"] = None
                state["last_court"] = None
                state["pending_lesson_failure"] = None
                if ticket and ticket.get("verified_by_hook"):
                    state["hook_seen"] = True
                    state["enforcement_mode"] = "FULL_ENFORCEMENT"

            mutate_state(root, _reset_for_new_plan)
            last_court_path(root).unlink(missing_ok=True)

            if needs_consultant_board:
                return {
                    "ok": True,
                    "phase": "awaiting_plan_audit",
                    "plan_sha256": plan["plan_sha256"],
                    "preset": plan["preset"],
                    "roles": plan["roles"],
                    "agent_limit": plan["agent_limit"],
                    "consultants_required": 3,
                    "message": (
                        "Plan registered for 3-Consultant Board pre-audit (`awaiting_plan_audit`). "
                        "Spawn 3 independent Consultant sessions to call `submit_plan_audit` (Gate UI will open "
                        f"automatically once all 3 complete, or owner can run `{brand.CLI_COMMAND} ui`)."
                    ),
                }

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
            raw_role = str(params.get("role") or "implementer").strip().lower()
            role = normalize_role(raw_role)
            if role not in ROLES_REGISTRY or role == "manager":
                return {"ok": False, "error": f"Unsupported start_task role '{raw_role}'."}

            state = load_state(root)
            if state.get("phase") == "halted_3_strikes":
                return {
                    "ok": False,
                    "error": (
                        "3-strike circuit breaker is active (`halted_3_strikes`). "
                        f"Human must choose Escalate to Orca, Rollback, or Re-plan in Gate UI (`{brand.CLI_COMMAND} ui`)."
                    ),
                }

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

            conv_id = str((ticket or {}).get("conversation_id") or "").strip()

            # Consultants may start read-only during pre-approval audit before human stamp!
            if role == "consultants" and state.get("phase") in ("awaiting_plan_audit", "awaiting_approval"):
                def _bind_consultant(st: dict[str, Any]) -> None:
                    if conv_id:
                        asgs = dict(st.get("assignments") or {})
                        asgs[conv_id] = {
                            "role": "consultants",
                            "mode": "audit",
                            "read_only": True,
                            "status": "active",
                            "started_at": utc_now(),
                        }
                        st["assignments"] = asgs

                mutate_state(root, _bind_consultant)
                return {
                    "ok": True,
                    "phase": state["phase"],
                    "active_role": "consultants",
                    "ocean_id": "consultants",
                    "read_only": True,
                    "fresh_context_required": True,
                    "plan_sha256": plan.get("plan_sha256"),
                    "message": "Read-only Consultant session active. Review the plan and call `submit_plan_audit`.",
                }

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
            mode = str(params.get("mode") or ("research" if role_spec.get("read_only") else "task")).strip().lower()
            effective_read_only = bool(role_spec.get("read_only")) or (role == "dolphin" and mode == "research")

            approved_paths = list((approval_env or {}).get("payload", {}).get("allowed_paths") or plan.get("allowed_paths") or [])
            requested_scoped = [normalize_pattern(str(p)) for p in (params.get("scoped_paths") or []) if str(p).strip()]
            if requested_scoped:
                for sp in requested_scoped:
                    probe = sp.split("*", 1)[0].rstrip("/") or sp
                    if not matches_allowed_path(sp, approved_paths) and not matches_allowed_path(probe, approved_paths):
                        return {
                            "ok": False,
                            "error": f"Requested scoped_path '{sp}' is outside approved allowed_paths ({approved_paths}).",
                        }
                effective_scoped_paths = requested_scoped
            else:
                effective_scoped_paths = approved_paths

            # Enforce Fixer/Orca session isolation & parallel write disjointness at start_task when conv_id is known
            if not effective_read_only and role_spec.get("fresh_context_required") and conv_id:
                impl_set = set(state.get("implementer_conversation_ids") or [])
                if state.get("implementer_conversation_id"):
                    impl_set.add(str(state["implementer_conversation_id"]))
                failed_fixers = set(state.get("fixer_conversation_ids") or [])
                if conv_id in impl_set or conv_id in failed_fixers:
                    return {
                        "ok": False,
                        "error": (
                            f"`{role}` requires a fresh unpolluted session separate from previous "
                            "Implementer/Fixer conversations."
                        ),
                    }

            if not effective_read_only and conv_id:
                existing_asgs = state.get("assignments") or {}
                for other_conv, other_asg in existing_asgs.items():
                    if other_conv == conv_id or not isinstance(other_asg, dict):
                        continue
                    if other_asg.get("read_only") or other_asg.get("status") != "active":
                        continue
                    other_paths = list(other_asg.get("scoped_paths") or approved_paths)
                    for p_a in effective_scoped_paths:
                        for p_b in other_paths:
                            if paths_potentially_overlap(p_a, p_b):
                                return {
                                    "ok": False,
                                    "error": (
                                        f"PARALLEL_WRITE_CONFLICT: active session '{other_conv}' ({other_asg.get('role')}) "
                                        f"already holds overlapping write scope '{p_b}'. Pass disjoint `scoped_paths` or wait."
                                    ),
                                }

            # Atomically pin ONE plan_baseline_snapshot_id on the very first write-capable start_task!
            with file_lock(state_lock_path(root)):
                locked_state = load_state(root)
                if not effective_read_only and not locked_state.get("plan_baseline_snapshot_id"):
                    tm = TimeMachine(root)
                    snap = tm.create_snapshot(
                        label=f"plan-baseline:{plan['plan_sha256'][:8]}",
                        pinned=True,
                    )
                    locked_state["plan_baseline_snapshot_id"] = snap["id"]
                    locked_state["task_snapshot_id"] = snap["id"]
                    locked_state["latest_snapshot_id"] = snap["id"]
                elif locked_state.get("plan_baseline_snapshot_id"):
                    # Keep task_snapshot_id pinned to plan_baseline_snapshot_id (NEVER overwrite!)
                    locked_state["task_snapshot_id"] = locked_state["plan_baseline_snapshot_id"]

                if effective_read_only:
                    if role == "reviewer" or not conv_id:
                        locked_state["phase"] = "reviewing"
                        locked_state["active_role"] = role
                elif role_spec.get("fresh_context_required"):
                    locked_state["phase"] = "fixing"
                    locked_state["active_role"] = role
                    locked_state["active_conversation_id"] = conv_id or None
                else:
                    locked_state["phase"] = "implementing"
                    locked_state["active_role"] = role
                    if conv_id:
                        locked_state["active_conversation_id"] = conv_id
                        if not locked_state.get("implementer_conversation_id"):
                            locked_state["implementer_conversation_id"] = conv_id
                        impl_list = list(locked_state.get("implementer_conversation_ids") or [])
                        if conv_id not in impl_list:
                            impl_list.append(conv_id)
                            locked_state["implementer_conversation_ids"] = impl_list[-30:]

                if conv_id:
                    asgs = dict(locked_state.get("assignments") or {})
                    asgs[conv_id] = {
                        "role": role,
                        "mode": mode,
                        "read_only": effective_read_only,
                        "scoped_paths": effective_scoped_paths if not effective_read_only else [],
                        "status": "active",
                        "started_at": utc_now(),
                    }
                    locked_state["assignments"] = asgs

                saved_state = _save_state_unlocked(root, locked_state)

            lessons = load_lessons(root)[-5:]
            briefs = ((saved_state.get("role_outputs") or {}).get("dolphin_briefs") or [])[-3:]
            return {
                "ok": True,
                "phase": saved_state["phase"],
                "active_role": saved_state["active_role"],
                "ocean_id": role_spec.get("ocean_id", role),
                "mode": mode,
                "read_only": effective_read_only,
                "fresh_context_required": bool(role_spec.get("fresh_context_required")),
                "enforcement_mode": saved_state.get("enforcement_mode", "ASSISTED_ORCHESTRATION"),
                "agent_limit": int(saved_state.get("agent_limit") or 3),
                "plan_baseline_snapshot_id": saved_state.get("plan_baseline_snapshot_id"),
                "task_snapshot_id": saved_state.get("task_snapshot_id"),
                "allowed_paths": effective_scoped_paths,
                "verify_commands": plan.get("verify_commands") or [],
                "white_dolphin_lessons": lessons,
                "dolphin_research_briefs": briefs,
            }

        if name == "run_court":
            result = run_evidence_court(root)
            if result.get("halted_3_strikes"):
                plan_hash = str((load_state(root).get("active_plan") or {}).get("plan_sha256") or "none")
                result["gate_ui"] = launch_gate_for_agent(
                    root, purpose="halt_resolution", payload_hash=plan_hash
                )
            return {"ok": True, **result}

        if name == "submit_review":
            res = handle_submit_review(root, params, ticket)
            if res.get("halted_3_strikes"):
                plan_hash = str((load_state(root).get("active_plan") or {}).get("plan_sha256") or "none")
                res["gate_ui"] = launch_gate_for_agent(
                    root, purpose="halt_resolution", payload_hash=plan_hash
                )
            return res

        if name == "submit_plan_audit":
            res = handle_submit_plan_audit(root, params, ticket)
            if res.get("ok") and res.get("board_completed"):
                plan_hash = str((load_state(root).get("active_plan") or {}).get("plan_sha256") or "none")
                res["gate_ui"] = launch_gate_for_agent(root, purpose="plan", payload_hash=plan_hash)
            return res

        if name == "submit_research_brief":
            return handle_submit_research_brief(root, params, ticket)

        if name == "open_contradiction_claim":
            return handle_open_contradiction_claim(root, params, ticket)

        if name == "submit_quorum_vote":
            return handle_submit_quorum_vote(root, params, ticket)

        if name == "submit_orca_resolution":
            return handle_submit_orca_resolution(root, params, ticket)

        if name == "submit_execution_map":
            return handle_submit_execution_map(root, params, ticket)

        if name == "request_handoff":
            conv_id = str((ticket or {}).get("conversation_id") or "") or None
            updated = record_handoff(root, params, conversation_id=conv_id)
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
            receipt_dict = receipt or {}

            # Block delivery if any Ancient Whale contradiction claim is unresolved or ratified!
            claims = state.get("contradiction_claims") or {}
            blocking_claims = [
                cid
                for cid, cbody in claims.items()
                if isinstance(cbody, dict)
                and cbody.get("plan_sha256") == plan_hash
                and cbody.get("status") in {"pending_quorum", "ratified_contradiction", "deadlocked_human_review"}
            ]
            if blocking_claims:
                return {
                    "ok": False,
                    "error": (
                        f"Cannot finalize delivery while contradiction claim(s) {blocking_claims} "
                        "await Ancient Whale 2-of-3 quorum resolution or fix."
                    ),
                }

            # Enforce real signed Whale Shark review bound to latest Court receipt!
            if "reviewer" in roles:
                rev_ok, rev_msg = verify_latest_review_for_delivery(root, state, receipt_dict)
                if not rev_ok:
                    return {"ok": False, "error": rev_msg}

            verdict = str(receipt_dict.get("verdict") or "")
            tests_detected = int(receipt_dict.get("tests_detected") or 0)
            is_full_enforcement = state.get("enforcement_mode") == "FULL_ENFORCEMENT"

            # Strict quick_fix auto-delivery: ONLY when verdict == PASS, tests_detected > 0, AND FULL_ENFORCEMENT!
            if preset == "quick_fix" and verdict == "PASS" and tests_detected > 0 and is_full_enforcement:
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
                        "verdict": verdict,
                        "tests_detected": tests_detected,
                        "preset": "quick_fix",
                        "auto_delivered_quick_fix": True,
                        "note": "Auto-delivered via approved quick_fix preset after structured PASS + TOCTOU.",
                    },
                )

                def _mark_auto_delivered(st: dict[str, Any]) -> None:
                    st["delivery_approval_id"] = deliv_env["payload"]["approval_id"]
                    st["phase"] = "delivered"
                    st["active_role"] = "manager"
                    st["shift_required"] = False

                mutate_state(root, _mark_auto_delivered)
                return {
                    "ok": True,
                    "phase": "delivered",
                    "preset": "quick_fix",
                    "auto_delivered": True,
                    "verdict": verdict,
                    "tests_detected": tests_detected,
                    "rollback_hint": f"{brand.CLI_COMMAND} rollback",
                    "message": (
                        "Structured tests PASSED and TOCTOU verified; auto-delivered under `quick_fix`. "
                        f"Instant undo-safe rollback remains available via `{brand.CLI_COMMAND} rollback`."
                    ),
                }

            def _mark_awaiting_delivery(st: dict[str, Any]) -> None:
                st["phase"] = "awaiting_delivery_approval"
                st["active_role"] = "manager"

            mutate_state(root, _mark_awaiting_delivery)

            ui_info = launch_gate_for_agent(root, purpose="delivery", payload_hash=plan_hash)
            return {
                "ok": True,
                "phase": "awaiting_delivery_approval",
                "preset": preset,
                "auto_delivered": False,
                "verdict": verdict,
                "evidence_kind": receipt_dict.get("evidence_kind"),
                "tests_detected": tests_detected,
                "enforcement_mode": state.get("enforcement_mode", "ASSISTED_ORCHESTRATION"),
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
            req_ver = str(params.get("protocolVersion") or "")
            negotiated = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": brand.MCP_SERVER_NAME, "version": brand.VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}}

        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}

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
