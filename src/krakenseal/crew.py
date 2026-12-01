"""Oceanic Crew contracts: independent reviews, 3-consultant board, 2-of-3 Ancient Whale quorum, Dolphin briefs, Orca resolution, and Blue Whale execution maps."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from .artifacts import load_verified_artifact, save_signed_artifact
from .court import last_court_path
from .paths import matches_allowed_path, normalize_pattern, read_json, utc_now
from .security import verify_payload
from .state import (
    MAX_CONSECUTIVE_FAILURES,
    ROLES_REGISTRY,
    load_state,
    mutate_state,
)


def release_one_active_lease(state: dict[str, Any], conversation_id: str = "") -> None:
    """Release an active delegation lease upon clean role output submission."""
    leases = dict(state.get("active_leases") or {})
    if not leases:
        return
    if conversation_id and conversation_id in leases:
        leases.pop(conversation_id, None)
    else:
        oldest_key = next(iter(leases))
        leases.pop(oldest_key, None)
    state["active_leases"] = leases


def paths_potentially_overlap(pat_a: str, pat_b: str) -> bool:
    """Conservative check whether two normalized path/glob patterns can write the same file."""
    a = normalize_pattern(pat_a)
    b = normalize_pattern(pat_b)
    if not a or not b:
        return False
    if a in ("*", "**", ".") or b in ("*", "**", "."):
        return True
    if a == b or a.startswith(b + "/") or b.startswith(a + "/"):
        return True
    if matches_allowed_path(a, [b]) or matches_allowed_path(b, [a]):
        return True
    # Check static prefix before any wildcard
    pref_a = a.split("*", 1)[0].split("?", 1)[0].rstrip("/")
    pref_b = b.split("*", 1)[0].split("?", 1)[0].rstrip("/")
    if not pref_a or not pref_b:
        return True
    return pref_a == pref_b or pref_a.startswith(pref_b + "/") or pref_b.startswith(pref_a + "/")


def _require_hook_session_if_enforced(
    state: dict[str, Any],
    ticket: dict[str, Any] | None,
    role_label: str,
) -> tuple[bool, str, str, bool]:
    """Return (ok, error_msg, effective_conv_id, verified_by_hook)."""
    verified = bool(ticket and ticket.get("verified_by_hook"))
    conv_id = str((ticket or {}).get("conversation_id") or "").strip()
    if state.get("hook_seen"):
        if not verified:
            return (
                False,
                f"Fail-closed Hook Ticket check: `{role_label}` requires an active PreToolUse hook receipt.",
                "",
                False,
            )
        if not conv_id:
            return (
                False,
                f"`{role_label}` requires a non-empty host conversation/session ID to prove session isolation.",
                "",
                False,
            )
    return True, "", conv_id, verified


def _load_verified_last_court(project_root: Path) -> tuple[bool, str, dict[str, Any] | None]:
    env = read_json(last_court_path(project_root))
    if not isinstance(env, dict):
        return False, "No Evidence Court receipt found. Run `run_court` first.", None
    payload = env.get("payload")
    sig = env.get("hmac_sha256")
    if not isinstance(payload, dict) or not isinstance(sig, str):
        return False, "Malformed court receipt.", None
    if not verify_payload(project_root, payload, sig):
        return False, "Invalid HMAC signature on court receipt.", None
    return True, "", payload


def handle_submit_review(
    project_root: Path,
    params: dict[str, Any],
    ticket: dict[str, Any] | None,
) -> dict[str, Any]:
    """Handle Whale Shark (`reviewer`) signed review submission bound to latest Court receipt."""
    state = load_state(project_root)
    roles = list(state.get("roles") or [])
    if "reviewer" not in roles:
        return {"ok": False, "error": f"Active preset '{state.get('preset')}' does not include 'reviewer'."}

    plan = state.get("active_plan") or {}
    plan_hash = str(plan.get("plan_sha256") or "")
    if not plan_hash:
        return {"ok": False, "error": "No active plan."}

    ok_sess, err_sess, conv_id, verified_hook = _require_hook_session_if_enforced(
        state, ticket, "submit_review"
    )
    if not ok_sess:
        return {"ok": False, "error": err_sess}

    writer_convs = set(state.get("implementer_conversation_ids") or []) | set(
        state.get("fixer_conversation_ids") or []
    )
    if state.get("implementer_conversation_id"):
        writer_convs.add(str(state["implementer_conversation_id"]))
    for c_key, c_asg in (state.get("assignments") or {}).items():
        if isinstance(c_asg, dict) and not c_asg.get("read_only"):
            writer_convs.add(str(c_key))

    if conv_id and conv_id in writer_convs:
        return {
            "ok": False,
            "error": (
                "Whale Shark (`reviewer`) session isolation violation: `submit_review` MUST be called "
                "from an independent read-only session, NOT an Implementer or Fixer conversation."
            ),
        }

    ok_court, err_court, court_payload = _load_verified_last_court(project_root)
    if not ok_court or court_payload is None:
        return {"ok": False, "error": err_court}
    if court_payload.get("plan_sha256") != plan_hash:
        return {"ok": False, "error": "Latest Evidence Court receipt does not match active plan_sha256."}
    if court_payload.get("verdict") not in ("PASS", "SYNTAX_ONLY"):
        return {
            "ok": False,
            "error": f"Cannot submit review when Evidence Court verdict is '{court_payload.get('verdict')}'.",
        }

    verdict = str(params.get("verdict") or "").strip().upper()
    if verdict not in ("APPROVE", "CHANGES_REQUIRED"):
        return {"ok": False, "error": "Review `verdict` must be 'APPROVE' or 'CHANGES_REQUIRED'."}
    summary = str(params.get("summary") or "").strip()
    if not summary:
        return {"ok": False, "error": "Review `summary` must not be empty."}
    findings = [str(f).strip() for f in (params.get("findings") or []) if str(f).strip()]
    if verdict == "CHANGES_REQUIRED" and not findings:
        return {
            "ok": False,
            "error": "`CHANGES_REQUIRED` review must include at least one specific item in `findings`.",
        }

    court_sha = str(court_payload.get("court_sha256") or "")
    art_env = save_signed_artifact(
        project_root,
        kind="review",
        role="reviewer",
        plan_sha256=plan_hash,
        conversation_id=conv_id,
        verified_by_hook=verified_hook,
        court_sha256=court_sha,
        body={
            "verdict": verdict,
            "summary": summary,
            "findings": findings,
            "court_verdict": court_payload.get("verdict"),
            "court_timestamp": court_payload.get("timestamp"),
        },
    )
    art_id = art_env["payload"]["artifact_id"]

    def _apply_review(st: dict[str, Any]) -> None:
        release_one_active_lease(st, conv_id)
        outputs = dict(st.get("role_outputs") or {})
        outputs["reviewer"] = {
            "artifact_id": art_id,
            "verdict": verdict,
            "summary": summary[:240],
            "findings": findings[:20],
            "court_sha256": court_sha,
            "verified_by_hook": verified_hook,
            "updated_at": utc_now(),
        }
        st["role_outputs"] = outputs
        if conv_id:
            asgs = dict(st.get("assignments") or {})
            asgs[conv_id] = {
                "role": "reviewer",
                "mode": "audit",
                "read_only": True,
                "status": "submitted",
                "artifact_id": art_id,
                "updated_at": utc_now(),
            }
            st["assignments"] = asgs

        if verdict == "APPROVE":
            st["phase"] = "reviewing"
            st["active_role"] = "reviewer"
            st["review_completed_court_ts"] = str(court_payload.get("timestamp") or utc_now())
        else:
            st["review_completed_court_ts"] = None
            # Supersede any lingering writer assignments before entering Fixer / Orca
            asgs_mut = dict(st.get("assignments") or {})
            for c_id, a_body in asgs_mut.items():
                if isinstance(a_body, dict) and not a_body.get("read_only") and a_body.get("status") == "active":
                    a_body["status"] = "superseded"
            st["assignments"] = asgs_mut
            st["pending_lesson_failure"] = {
                "codes": ["REVIEW_CHANGES_REQUIRED"],
                "summary": findings[0][:220],
                "files": list((court_payload.get("changed_files") or {}).get("modified") or [])[:10],
                "timestamp": utc_now(),
            }
            # Record previous active writer conversation as spent so next Fixer uses a fresh session!
            prev_active = st.get("active_conversation_id")
            if prev_active:
                f_list = list(st.get("fixer_conversation_ids") or [])
                if prev_active not in f_list:
                    f_list.append(str(prev_active))
                    st["fixer_conversation_ids"] = f_list[-20:]

            tries = int(st.get("fixer_attempts") or 0) + 1
            st["fixer_attempts"] = tries
            max_tries = int(ROLES_REGISTRY["fixer"]["max_attempts"])
            if tries >= max_tries:
                st["consecutive_failures"] = max(
                    int(st.get("consecutive_failures") or 0),
                    MAX_CONSECUTIVE_FAILURES,
                )
                st["phase"] = "halted_3_strikes"
                st["active_role"] = "manager"
                st["escalation_recommended"] = "orca"
            else:
                st["phase"] = "fixing"
                st["active_role"] = "fixer"
                st["active_conversation_id"] = None

    updated = mutate_state(project_root, _apply_review)
    return {
        "ok": True,
        "artifact_id": art_id,
        "verdict": verdict,
        "phase": updated["phase"],
        "fixer_attempts": updated["fixer_attempts"],
        "halted_3_strikes": updated["phase"] == "halted_3_strikes",
        "verified_by_hook": verified_hook,
    }


def verify_latest_review_for_delivery(
    project_root: Path,
    state: dict[str, Any],
    court_receipt: dict[str, Any],
) -> tuple[bool, str]:
    """Verify that a signed APPROVE Whale Shark review matches the current Court receipt."""
    rev_meta = (state.get("role_outputs") or {}).get("reviewer")
    if not isinstance(rev_meta, dict) or not rev_meta.get("artifact_id"):
        return (
            False,
            "Whale Shark (`reviewer`) review is missing. Call `submit_review` from an independent read-only session first.",
        )
    plan_hash = str((state.get("active_plan") or {}).get("plan_sha256") or "")
    court_sha = str(court_receipt.get("court_sha256") or "")
    ok, msg, payload = load_verified_artifact(
        project_root,
        str(rev_meta["artifact_id"]),
        expected_plan_sha256=plan_hash,
        expected_kind="review",
        expected_court_sha256=court_sha,
    )
    if not ok or payload is None:
        return False, f"Invalid or stale Whale Shark review: {msg}"
    body = payload.get("body") or {}
    if body.get("verdict") != "APPROVE":
        return False, f"Latest Whale Shark review verdict is '{body.get('verdict')}', not 'APPROVE'."
    if state.get("hook_seen") and not payload.get("verified_by_hook"):
        return False, "Whale Shark review lacks verified Hook Ticket session proof."
    return True, "Verified independent Whale Shark review."


def handle_submit_plan_audit(
    project_root: Path,
    params: dict[str, Any],
    ticket: dict[str, Any] | None,
) -> dict[str, Any]:
    """Handle one of the 3 independent Consultant plan audits (`submit_plan_audit`)."""
    state = load_state(project_root)
    roles = list(state.get("roles") or [])
    if "consultants" not in roles:
        return {"ok": False, "error": "Role 'consultants' is not enabled in the current plan."}
    if state.get("phase") not in ("awaiting_plan_audit", "awaiting_approval"):
        return {
            "ok": False,
            "error": f"`submit_plan_audit` is only valid before plan execution (current phase: '{state.get('phase')}').",
        }
    plan = state.get("active_plan") or {}
    plan_hash = str(plan.get("plan_sha256") or "")
    if not plan_hash:
        return {"ok": False, "error": "No proposed plan to audit."}

    ok_sess, err_sess, conv_id, verified_hook = _require_hook_session_if_enforced(
        state, ticket, "submit_plan_audit"
    )
    if not ok_sess:
        return {"ok": False, "error": err_sess}
    if not conv_id:
        # In ASSISTED_ORCHESTRATION mode without hooks, allow explicit distinct slot IDs
        slot_hint = str(params.get("advisor_slot") or "").strip()
        conv_id = f"assisted-consultant-{slot_hint or secrets.token_hex(4)}"

    verdict = str(params.get("verdict") or "APPROVE").strip().upper()
    if verdict not in ("APPROVE", "REVISE"):
        return {"ok": False, "error": "Consultant `verdict` must be 'APPROVE' or 'REVISE'."}
    try:
        score = float(params.get("score", 8.0))
    except (TypeError, ValueError):
        return {"ok": False, "error": "Consultant `score` must be a number between 1 and 10."}
    score = max(1.0, min(10.0, score))
    summary = str(params.get("summary") or "").strip()
    risks = [str(r).strip() for r in (params.get("risks") or []) if str(r).strip()]
    gaps = [str(g).strip() for g in (params.get("gaps") or []) if str(g).strip()]
    if not summary and not risks and not gaps:
        return {"ok": False, "error": "Consultant audit must provide `summary`, `risks`, or `gaps`."}

    existing_board = ((state.get("role_outputs") or {}).get("consultants") or {})
    existing_entries: list[dict[str, Any]] = (
        list(existing_board.get("entries") or [])
        if existing_board.get("plan_sha256") == plan_hash
        else []
    )
    used_convs = {str(e.get("conversation_id") or "") for e in existing_entries if e.get("conversation_id")}
    if conv_id in used_convs:
        return {
            "ok": False,
            "error": (
                "Consultants board isolation: this session already submitted a plan audit. "
                "Each of the 3 Consultants MUST run in a separate independent session."
            ),
        }
    if len(existing_entries) >= 3:
        return {"ok": False, "error": "All 3 Consultant audits have already been submitted for this plan."}

    art_env = save_signed_artifact(
        project_root,
        kind="plan_audit",
        role="consultants",
        plan_sha256=plan_hash,
        conversation_id=conv_id,
        verified_by_hook=verified_hook,
        body={
            "score": round(score, 2),
            "verdict": verdict,
            "summary": summary,
            "risks": risks,
            "gaps": gaps,
        },
    )
    art_id = art_env["payload"]["artifact_id"]

    board_ready = False
    board_result: dict[str, Any] = {}

    def _record_audit(st: dict[str, Any]) -> None:
        nonlocal board_ready, board_result
        release_one_active_lease(st, conv_id)
        outputs = dict(st.get("role_outputs") or {})
        cur_board = dict(outputs.get("consultants") or {})
        entries = list(cur_board.get("entries") or []) if cur_board.get("plan_sha256") == plan_hash else []
        if any(e.get("conversation_id") == conv_id for e in entries) or len(entries) >= 3:
            return
        entries.append(
            {
                "artifact_id": art_id,
                "conversation_id": conv_id,
                "verified_by_hook": verified_hook,
                "score": round(score, 2),
                "verdict": verdict,
                "summary": summary[:240],
                "risks": risks[:10],
                "gaps": gaps[:10],
                "submitted_at": utc_now(),
            }
        )
        if len(entries) >= 3:
            avg_score = round(sum(float(e["score"]) for e in entries) / len(entries), 2)
            revise_votes = sum(1 for e in entries if e["verdict"] == "REVISE")
            board_verdict = "REVISE" if (revise_votes >= 2 or avg_score < 6.0) else "APPROVE"
            merged_risks = list(dict.fromkeys(r for e in entries for r in e.get("risks", [])))[:15]
            merged_gaps = list(dict.fromkeys(g for e in entries for g in e.get("gaps", [])))[:15]
            cur_board = {
                "plan_sha256": plan_hash,
                "status": "completed",
                "submitted_count": len(entries),
                "required_count": 3,
                "average_score": avg_score,
                "board_verdict": board_verdict,
                "revise_votes": revise_votes,
                "merged_risks": merged_risks,
                "merged_gaps": merged_gaps,
                "entries": entries,
                "completed_at": utc_now(),
            }
            if st.get("phase") == "awaiting_plan_audit":
                st["phase"] = "awaiting_approval"
            board_ready = True
            board_result = cur_board
        else:
            cur_board = {
                "plan_sha256": plan_hash,
                "status": "collecting_blind",
                "submitted_count": len(entries),
                "required_count": 3,
                "entries": entries,
            }
            board_result = {
                "status": "collecting_blind",
                "submitted_count": len(entries),
                "required_count": 3,
            }
        outputs["consultants"] = cur_board
        st["role_outputs"] = outputs

    mutate_state(project_root, _record_audit)
    if not board_ready:
        # Blind voting: NEVER leak peer consultant scores/risks before all 3 finish!
        return {
            "ok": True,
            "artifact_id": art_id,
            "board_completed": False,
            "submitted_count": board_result.get("submitted_count", 1),
            "required_count": 3,
            "message": "Consultant audit recorded (blind). Spawn remaining independent Consultant session(s).",
        }
    return {
        "ok": True,
        "artifact_id": art_id,
        "board_completed": True,
        "average_score": board_result["average_score"],
        "board_verdict": board_result["board_verdict"],
        "merged_risks": board_result["merged_risks"],
        "merged_gaps": board_result["merged_gaps"],
    }


def handle_submit_research_brief(
    project_root: Path,
    params: dict[str, Any],
    ticket: dict[str, Any] | None,
) -> dict[str, Any]:
    """Handle Dolphin (`dolphin`) verified research brief submission."""
    state = load_state(project_root)
    roles = list(state.get("roles") or [])
    if "dolphin" not in roles:
        return {"ok": False, "error": "Role 'dolphin' is not enabled in the current preset/plan."}
    plan = state.get("active_plan") or {}
    plan_hash = str(plan.get("plan_sha256") or "")
    if not plan_hash:
        return {"ok": False, "error": "No active plan."}

    topic = str(params.get("topic") or "").strip()
    findings = [str(f).strip() for f in (params.get("findings") or []) if str(f).strip()]
    sources = [str(s).strip() for s in (params.get("sources") or []) if str(s).strip()]
    if not topic or not findings or not sources:
        return {
            "ok": False,
            "error": "`submit_research_brief` requires non-empty `topic`, `findings`, and cited `sources`.",
        }

    conv_id = str((ticket or {}).get("conversation_id") or "")
    verified_hook = bool(ticket and ticket.get("verified_by_hook"))
    art_env = save_signed_artifact(
        project_root,
        kind="research_brief",
        role="dolphin",
        plan_sha256=plan_hash,
        conversation_id=conv_id,
        verified_by_hook=verified_hook,
        body={"topic": topic, "findings": findings, "sources": sources},
    )
    art_id = art_env["payload"]["artifact_id"]

    def _save_brief(st: dict[str, Any]) -> None:
        release_one_active_lease(st, conv_id)
        outputs = dict(st.get("role_outputs") or {})
        briefs = list(outputs.get("dolphin_briefs") or [])
        briefs.append(
            {
                "artifact_id": art_id,
                "topic": topic[:140],
                "findings": findings[:15],
                "sources": sources[:15],
                "verified_by_hook": verified_hook,
                "submitted_at": utc_now(),
            }
        )
        outputs["dolphin_briefs"] = briefs[-10:]
        st["role_outputs"] = outputs

    mutate_state(project_root, _save_brief)
    return {"ok": True, "artifact_id": art_id, "topic": topic, "findings_count": len(findings)}


def handle_open_contradiction_claim(
    project_root: Path,
    params: dict[str, Any],
    ticket: dict[str, Any] | None,
) -> dict[str, Any]:
    """Open a contradiction/dispute claim requiring a 2-of-3 Ancient Whale quorum."""
    state = load_state(project_root)
    plan = state.get("active_plan") or {}
    plan_hash = str(plan.get("plan_sha256") or "")
    if not plan_hash:
        return {"ok": False, "error": "No active plan."}

    claim_summary = str(params.get("claim_summary") or "").strip()
    if not claim_summary:
        return {"ok": False, "error": "`claim_summary` must not be empty."}
    target_files = [str(f).strip() for f in (params.get("target_files") or []) if str(f).strip()]
    claim_id = str(params.get("claim_id") or f"clm-{secrets.token_hex(4)}").strip()
    conv_id = str((ticket or {}).get("conversation_id") or "")

    def _open_claim(st: dict[str, Any]) -> None:
        roles = list(st.get("roles") or [])
        if "ancient_whale" not in roles:
            roles.append("ancient_whale")
            st["roles"] = roles
        claims = dict(st.get("contradiction_claims") or {})
        claims[claim_id] = {
            "claim_id": claim_id,
            "plan_sha256": plan_hash,
            "claim_summary": claim_summary[:300],
            "target_files": target_files[:15],
            "opened_by_conversation_id": conv_id,
            "status": "pending_quorum",
            "votes": [],
            "quorum_decision": None,
            "created_at": utc_now(),
        }
        st["contradiction_claims"] = claims

    mutate_state(project_root, _open_claim)
    return {
        "ok": True,
        "claim_id": claim_id,
        "status": "pending_quorum",
        "quorum_required": "2 of 3 independent Ancient Whale sessions",
    }


def handle_submit_quorum_vote(
    project_root: Path,
    params: dict[str, Any],
    ticket: dict[str, Any] | None,
) -> dict[str, Any]:
    """Handle Ancient Whale (`ancient_whale`) 2-of-3 blind independent quorum vote."""
    state = load_state(project_root)
    plan = state.get("active_plan") or {}
    plan_hash = str(plan.get("plan_sha256") or "")
    if not plan_hash:
        return {"ok": False, "error": "No active plan."}

    ok_sess, err_sess, conv_id, verified_hook = _require_hook_session_if_enforced(
        state, ticket, "submit_quorum_vote"
    )
    if not ok_sess:
        return {"ok": False, "error": err_sess}
    if not conv_id:
        voter_slot = str(params.get("voter_slot") or "").strip()
        conv_id = f"assisted-whale-{voter_slot or secrets.token_hex(4)}"

    writer_convs = set(state.get("implementer_conversation_ids") or []) | set(
        state.get("fixer_conversation_ids") or []
    )
    if state.get("implementer_conversation_id"):
        writer_convs.add(str(state["implementer_conversation_id"]))
    if conv_id in writer_convs:
        return {
            "ok": False,
            "error": "Ancient Whale isolation violation: quorum voters cannot share an Implementer/Fixer session.",
        }

    claim_id = str(params.get("claim_id") or "").strip()
    if not claim_id:
        return {"ok": False, "error": "`claim_id` is required."}
    vote = str(params.get("vote") or "").strip().upper()
    if vote not in ("CONTRADICTION_CONFIRMED", "NO_CONTRADICTION", "INCONCLUSIVE"):
        return {
            "ok": False,
            "error": "`vote` must be 'CONTRADICTION_CONFIRMED', 'NO_CONTRADICTION', or 'INCONCLUSIVE'.",
        }
    evidence = str(params.get("evidence") or "").strip()
    if not evidence:
        return {"ok": False, "error": "Ancient Whale `evidence` must cite concrete files/lines or findings."}

    claims = dict(state.get("contradiction_claims") or {})
    claim = claims.get(claim_id)
    if not isinstance(claim, dict):
        # Auto-initialize claim if submitted directly with claim_id
        claim = {
            "claim_id": claim_id,
            "plan_sha256": plan_hash,
            "claim_summary": f"Dispute claim {claim_id}",
            "target_files": [],
            "status": "pending_quorum",
            "votes": [],
            "quorum_decision": None,
            "created_at": utc_now(),
        }
    if claim.get("plan_sha256") != plan_hash:
        return {"ok": False, "error": f"Claim '{claim_id}' belongs to an older plan."}

    votes_so_far: list[dict[str, Any]] = list(claim.get("votes") or [])
    if len(votes_so_far) >= 3:
        return {"ok": False, "error": f"Quorum for claim '{claim_id}' already has all 3 votes."}
    if any(v.get("conversation_id") == conv_id for v in votes_so_far):
        return {
            "ok": False,
            "error": (
                "Ancient Whale quorum isolation: this session already voted on this claim. "
                "Each vote MUST come from a separate independent session."
            ),
        }

    _, _, court_payload = _load_verified_last_court(project_root)
    court_sha = str((court_payload or {}).get("court_sha256") or "")

    art_env = save_signed_artifact(
        project_root,
        kind="quorum_vote",
        role="ancient_whale",
        plan_sha256=plan_hash,
        conversation_id=conv_id,
        verified_by_hook=verified_hook,
        court_sha256=court_sha,
        body={"claim_id": claim_id, "vote": vote, "evidence": evidence},
    )
    art_id = art_env["payload"]["artifact_id"]

    quorum_done = False
    final_claim: dict[str, Any] = {}

    def _record_vote(st: dict[str, Any]) -> None:
        nonlocal quorum_done, final_claim
        release_one_active_lease(st, conv_id)
        c_map = dict(st.get("contradiction_claims") or {})
        cur_c = dict(c_map.get(claim_id) or claim)
        v_list = list(cur_c.get("votes") or [])
        if any(v.get("conversation_id") == conv_id for v in v_list) or len(v_list) >= 3:
            return
        v_list.append(
            {
                "artifact_id": art_id,
                "conversation_id": conv_id,
                "verified_by_hook": verified_hook,
                "vote": vote,
                "evidence": evidence[:300],
                "voted_at": utc_now(),
            }
        )
        cur_c["votes"] = v_list
        if len(v_list) >= 3:
            quorum_done = True
            confirmed_n = sum(1 for v in v_list if v["vote"] == "CONTRADICTION_CONFIRMED")
            cleared_n = sum(1 for v in v_list if v["vote"] == "NO_CONTRADICTION")
            if confirmed_n >= 2:
                cur_c["status"] = "ratified_contradiction"
                cur_c["quorum_decision"] = "CONTRADICTION_CONFIRMED"
                st["phase"] = "fixing"
                st["active_role"] = "fixer" if int(st.get("fixer_attempts") or 0) < 3 else "orca"
            elif cleared_n >= 2:
                cur_c["status"] = "cleared"
                cur_c["quorum_decision"] = "NO_CONTRADICTION"
            else:
                cur_c["status"] = "deadlocked_human_review"
                cur_c["quorum_decision"] = "INCONCLUSIVE_SPLIT"
            cur_c["resolved_at"] = utc_now()
        c_map[claim_id] = cur_c
        st["contradiction_claims"] = c_map
        final_claim = cur_c

    mutate_state(project_root, _record_vote)
    if not quorum_done:
        # Blind peer voting: hide peer votes until all 3 independent sessions submit!
        return {
            "ok": True,
            "artifact_id": art_id,
            "claim_id": claim_id,
            "quorum_completed": False,
            "votes_submitted": len(final_claim.get("votes") or []),
            "votes_required": 3,
            "message": "Vote recorded (blind). Peer votes stay hidden until 3 independent sessions submit.",
        }
    return {
        "ok": True,
        "artifact_id": art_id,
        "claim_id": claim_id,
        "quorum_completed": True,
        "status": final_claim["status"],
        "quorum_decision": final_claim["quorum_decision"],
        "votes": final_claim["votes"],
    }


def handle_submit_orca_resolution(
    project_root: Path,
    params: dict[str, Any],
    ticket: dict[str, Any] | None,
) -> dict[str, Any]:
    """Record Orca (`orca`) root-cause analysis and escalation fix report."""
    state = load_state(project_root)
    plan = state.get("active_plan") or {}
    plan_hash = str(plan.get("plan_sha256") or "")
    if not plan_hash:
        return {"ok": False, "error": "No active plan."}
    root_cause = str(params.get("root_cause") or "").strip()
    fix_summary = str(params.get("fix_summary") or "").strip()
    verification_note = str(params.get("verification_note") or "").strip()
    if not root_cause or not fix_summary:
        return {"ok": False, "error": "`submit_orca_resolution` requires `root_cause` and `fix_summary`."}

    conv_id = str((ticket or {}).get("conversation_id") or "")
    verified_hook = bool(ticket and ticket.get("verified_by_hook"))
    impl_convs = set(state.get("implementer_conversation_ids") or []) | set(
        state.get("fixer_conversation_ids") or []
    )
    if conv_id and conv_id in impl_convs:
        return {
            "ok": False,
            "error": "Orca isolation violation: Orca MUST run in a fresh session separate from Sharks/Fixer.",
        }

    art_env = save_signed_artifact(
        project_root,
        kind="orca_resolution",
        role="orca",
        plan_sha256=plan_hash,
        conversation_id=conv_id,
        verified_by_hook=verified_hook,
        body={
            "root_cause": root_cause,
            "fix_summary": fix_summary,
            "verification_note": verification_note,
        },
    )
    art_id = art_env["payload"]["artifact_id"]

    def _save_orca(st: dict[str, Any]) -> None:
        release_one_active_lease(st, conv_id)
        outputs = dict(st.get("role_outputs") or {})
        outputs["orca"] = {
            "artifact_id": art_id,
            "root_cause": root_cause[:240],
            "fix_summary": fix_summary[:240],
            "verification_note": verification_note[:240],
            "verified_by_hook": verified_hook,
            "submitted_at": utc_now(),
        }
        st["role_outputs"] = outputs
        # Clear ratified contradiction claims resolved by Orca so fresh Court + Review can verify
        claims = dict(st.get("contradiction_claims") or {})
        for cid, cbody in claims.items():
            if isinstance(cbody, dict) and cbody.get("status") == "ratified_contradiction":
                cbody["status"] = "addressed_pending_reverify"
        st["contradiction_claims"] = claims

    mutate_state(project_root, _save_orca)
    return {"ok": True, "artifact_id": art_id, "message": "Orca resolution recorded. Run `run_court` next."}


def handle_submit_execution_map(
    project_root: Path,
    params: dict[str, Any],
    ticket: dict[str, Any] | None,
) -> dict[str, Any]:
    """Validate Blue Whale's execution_map for dependency cycles, scope leaks, and parallel write conflicts."""
    state = load_state(project_root)
    plan = state.get("active_plan") or {}
    plan_hash = str(plan.get("plan_sha256") or "")
    if not plan_hash:
        return {"ok": False, "error": "No active plan."}
    allowed_paths = list(plan.get("allowed_paths") or [])
    raw_tasks = params.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        return {"ok": False, "error": "`tasks` must be a non-empty list of task objects."}

    tasks_by_id: dict[str, dict[str, Any]] = {}
    for idx, raw_t in enumerate(raw_tasks):
        if not isinstance(raw_t, dict):
            return {"ok": False, "error": f"Task at index {idx} must be an object."}
        tid = str(raw_t.get("id") or "").strip()
        if not tid or tid in tasks_by_id:
            return {"ok": False, "error": f"Invalid or duplicate task id: '{tid}'."}
        deps = [str(d).strip() for d in (raw_t.get("depends_on") or []) if str(d).strip()]
        wpaths = [normalize_pattern(str(p)) for p in (raw_t.get("write_paths") or []) if str(p).strip()]
        for wp in wpaths:
            # Verify task write_paths stay within approved plan allowed_paths
            probe = wp.split("*", 1)[0].rstrip("/") or wp
            if not matches_allowed_path(wp, allowed_paths) and not matches_allowed_path(probe, allowed_paths):
                return {
                    "ok": False,
                    "error": f"OUT_OF_SCOPE_TASK: task '{tid}' write_path '{wp}' is outside plan allowed_paths.",
                }
        tasks_by_id[tid] = {
            "id": tid,
            "role": str(raw_t.get("role") or "implementer"),
            "depends_on": deps,
            "write_paths": wpaths,
        }

    for tid, spec in tasks_by_id.items():
        for dep in spec["depends_on"]:
            if dep not in tasks_by_id:
                return {"ok": False, "error": f"Task '{tid}' depends on unknown task '{dep}'."}

    # Cycle detection + transitive dependency reachability
    visiting: set[str] = set()
    visited: set[str] = set()
    ancestors: dict[str, set[str]] = {tid: set() for tid in tasks_by_id}

    def _dfs(node: str) -> bool:
        if node in visiting:
            return False
        if node in visited:
            return True
        visiting.add(node)
        for dep in tasks_by_id[node]["depends_on"]:
            if not _dfs(dep):
                return False
            ancestors[node].add(dep)
            ancestors[node].update(ancestors[dep])
        visiting.remove(node)
        visited.add(node)
        return True

    for tid in tasks_by_id:
        if not _dfs(tid):
            return {"ok": False, "error": "DEPENDENCY_CYCLE: execution_map contains a dependency cycle."}

    # Parallel write conflict check: unordered task pairs cannot write overlapping paths!
    tids = list(tasks_by_id.keys())
    for i in range(len(tids)):
        for j in range(i + 1, len(tids)):
            a_id, b_id = tids[i], tids[j]
            if a_id in ancestors[b_id] or b_id in ancestors[a_id]:
                continue
            for pa in tasks_by_id[a_id]["write_paths"]:
                for pb in tasks_by_id[b_id]["write_paths"]:
                    if paths_potentially_overlap(pa, pb):
                        return {
                            "ok": False,
                            "error": (
                                f"PARALLEL_WRITE_CONFLICT: concurrent tasks '{a_id}' ('{pa}') and "
                                f"'{b_id}' ('{pb}') have overlapping write scopes without a dependency link."
                            ),
                        }

    conv_id = str((ticket or {}).get("conversation_id") or "")
    verified_hook = bool(ticket and ticket.get("verified_by_hook"))
    art_env = save_signed_artifact(
        project_root,
        kind="execution_map",
        role="blue_whale",
        plan_sha256=plan_hash,
        conversation_id=conv_id,
        verified_by_hook=verified_hook,
        body={"tasks": list(tasks_by_id.values())},
    )
    art_id = art_env["payload"]["artifact_id"]

    def _save_map(st: dict[str, Any]) -> None:
        outputs = dict(st.get("role_outputs") or {})
        outputs["execution_map"] = {
            "artifact_id": art_id,
            "task_count": len(tasks_by_id),
            "tasks": list(tasks_by_id.values()),
            "submitted_at": utc_now(),
        }
        st["role_outputs"] = outputs

    mutate_state(project_root, _save_map)
    return {"ok": True, "artifact_id": art_id, "task_count": len(tasks_by_id)}


def sanitize_state_for_agent(state: dict[str, Any]) -> dict[str, Any]:
    """Redact uncompleted blind peer votes (Consultants & Ancient Whale) from MCP status outputs."""
    clean = dict(state)
    outputs = dict(clean.get("role_outputs") or {})
    cons = outputs.get("consultants")
    if isinstance(cons, dict) and cons.get("status") == "collecting_blind":
        outputs["consultants"] = {
            "status": "collecting_blind",
            "submitted_count": cons.get("submitted_count", 0),
            "required_count": cons.get("required_count", 3),
        }
    clean["role_outputs"] = outputs

    claims = dict(clean.get("contradiction_claims") or {})
    redacted_claims: dict[str, Any] = {}
    for cid, cbody in claims.items():
        if isinstance(cbody, dict) and cbody.get("status") == "pending_quorum":
            redacted_claims[cid] = {
                "claim_id": cid,
                "status": "pending_quorum",
                "claim_summary": cbody.get("claim_summary"),
                "votes_submitted": len(cbody.get("votes") or []),
                "votes_required": 3,
            }
        else:
            redacted_claims[cid] = cbody
    clean["contradiction_claims"] = redacted_claims
    return clean
