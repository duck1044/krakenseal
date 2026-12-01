"""Cross-tool project Passport (<STATE_DIR>/PASSPORT.md) generator.

Produces a concise (~25-30 lines) human- and agent-readable state summary so
switching between Google Antigravity and Claude Code (or resuming in a fresh
context after hitting the 40% cap) requires zero re-explaining.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import brand
from .paths import atomic_write_text, get_state_dir, read_json


def render_passport(project_root: Path, state: dict[str, Any]) -> str:
    """Render concise PASSPORT.md text from current project state."""
    plan = state.get("active_plan") or {}
    ctx = state.get("context_meter") or {}
    court = state.get("last_court") or {}
    handoff = state.get("last_handoff") or {}

    goal = str(plan.get("goal") or state.get("goal") or "(No plan proposed yet)")
    plan_hash = str(plan.get("plan_sha256") or "none")[:12]
    phase = str(state.get("phase") or "planning")
    active_role = str(state.get("active_role") or "manager")
    preset = str(state.get("preset") or "balanced")
    roles = ", ".join(state.get("roles") or [])
    agent_limit = int(state.get("agent_limit") or 3)
    enf_mode = str(state.get("enforcement_mode") or "ASSISTED_ORCHESTRATION")
    shift = int(state.get("shift") or 1)
    failures = int(state.get("consecutive_failures") or 0)
    max_failures = int(state.get("max_consecutive_failures") or 3)
    fixer_tries = int(state.get("fixer_attempts") or 0)
    pct = round(float(ctx.get("usage_ratio") or 0.0) * 100.0, 1)
    meter_mode = str(ctx.get("mode") or "idle")
    shift_req = "YES (open fresh context)" if state.get("shift_required") else "no"
    allowed = ", ".join(plan.get("allowed_paths") or []) or "(not locked yet)"
    verify = "; ".join(plan.get("verify_commands") or []) or "(none)"
    verdict = str(court.get("verdict") or "none")
    base_snap = str(state.get("plan_baseline_snapshot_id") or state.get("task_snapshot_id") or state.get("latest_snapshot_id") or "none")
    completed = ", ".join(handoff.get("files_touched") or []) or "none"
    remaining = "; ".join(handoff.get("remaining_steps") or []) or "none"
    issues = "; ".join(handoff.get("known_issues") or []) or "none"

    lessons_raw = read_json(get_state_dir(project_root) / "lessons.json", default=[])
    lessons_list = lessons_raw if isinstance(lessons_raw, list) else []
    if lessons_list:
        recent_lsn = [
            f"[{','.join(item.get('failure_codes') or ['ERR'])}] {item.get('failure_summary', '')[:60]}"
            for item in lessons_list[-2:]
            if isinstance(item, dict)
        ]
        lessons_line = " | ".join(recent_lsn) or "none"
    else:
        lessons_line = "none"

    next_hint = _next_action_hint(phase, bool(state.get("shift_required")))

    lines = [
        f"# {brand.DISPLAY_NAME} Project Passport",
        "",
        f"- **Workspace:** `{project_root.resolve().name}` | **Mode:** `{enf_mode}`",
        f"- **Goal:** {goal}",
        f"- **Phase:** `{phase}` | **Active Role:** `{active_role}` | **Shift:** #{shift}",
        f"- **Preset:** `{preset}` ({roles}) | **Max Delegations/Seats:** `{agent_limit}`",
        f"- **Plan Hash:** `{plan_hash}` | **Baseline Snapshot:** `{base_snap}`",
        f"- **Failure Streak:** `{failures}/{max_failures}` (Fixer: `{fixer_tries}/3`) | **Last Court Verdict:** `{verdict}`",
        f"- **Context Meter:** `{pct}%` ({meter_mode}) | **Handoff Required:** `{shift_req}`",
        f"- **Allowed Paths:** `{allowed}`",
        f"- **Verify Commands:** `{verify}`",
        f"- **White Dolphin Lessons:** {lessons_line}",
        f"- **Recent Files Touched:** {completed}",
        f"- **Remaining Steps:** {remaining}",
        f"- **Known Issues:** {issues}",
        f"- **Next Action:** {next_hint}",
    ]
    return "\n".join(lines) + "\n"


def _next_action_hint(phase: str, shift_required: bool) -> str:
    if shift_required:
        return (
            "Context hit 40% cap. Call `request_handoff` if not done, then resume "
            "in a NEW fresh chat or subagent from this Passport."
        )
    mapping = {
        "planning": "Ask clarifying questions (or quick_fix), then call `propose_plan`.",
        "awaiting_plan_audit": (
            "3 independent Consultants must call `submit_plan_audit` before human Gate UI opens."
        ),
        "awaiting_approval": (
            f"Wait for human approval in browser Gate UI (or `{brand.CLI_COMMAND} ui`)."
        ),
        "plan_approved": (
            "Human approved the plan! Call `start_task(role=\"implementer\")` to take a Time Machine "
            "snapshot and unlock implementing."
        ),
        "implementing": "Implement strictly within allowed_paths, then call `run_court`.",
        "reviewing": "Read-only review of diff and court findings; never modify files.",
        "fixing": (
            "In a FRESH Fixer context, fix reported court/review failures, then call `run_court`."
        ),
        "awaiting_delivery_approval": (
            f"Wait for human delivery acceptance or rollback in Gate UI (`{brand.CLI_COMMAND} ui`)."
        ),
        "delivered": "Delivery accepted. Start next task via `propose_plan`.",
        "halted_3_strikes": (
            "3-strike circuit breaker tripped (Orca escalation recommended)! "
            "Wait for human Rollback / Escalate to Orca / Re-plan in Gate UI."
        ),
    }
    return mapping.get(phase, "Call `get_status` to inspect current workflow state.")


def write_passport(project_root: Path, state: dict[str, Any]) -> Path:
    """Atomically write <STATE_DIR>/PASSPORT.md."""
    path = get_state_dir(project_root) / "PASSPORT.md"
    atomic_write_text(path, render_passport(project_root, state))
    return path
