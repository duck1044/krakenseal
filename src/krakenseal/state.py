"""Atomic JSON state machine, presets, extensible roles registry, and circuit breaker."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import brand
from .passport import write_passport
from .paths import (
    atomic_write_json,
    file_lock,
    get_project_meta_path,
    get_state_dir,
    normalize_pattern,
    project_id_hash,
    read_json,
    utc_now,
)
from .security import ensure_project_secret, sha256_json

PHASES = (
    "planning",
    "awaiting_approval",
    "plan_approved",
    "implementing",
    "reviewing",
    "fixing",
    "awaiting_delivery_approval",
    "delivered",
    "halted_3_strikes",
)

MUTATING_PHASES = frozenset({"implementing", "fixing"})
READONLY_PHASES = frozenset({"reviewing"})

CONTEXT_WARN_RATIO = 0.35
CONTEXT_HARD_CAP_RATIO = 0.40
MAX_CONSECUTIVE_FAILURES = 3

HANDOFF_FIELDS = (
    "summary",
    "files_touched",
    "next_role",
    "remaining_steps",
    "known_issues",
)

# 11 Oceanic Crew Roles (0..10) with bilingual Simple & Technical metadata and real runtime enforcement
ROLE_ALIASES: dict[str, str] = {
    "kraken": "manager",
    "sharks": "implementer",
    "shark": "implementer",
    "whale_shark": "reviewer",
    "blue_shark": "fixer",
    "beluga": "white_dolphin",
}

ROLES_REGISTRY: dict[str, dict[str, Any]] = {
    "manager": {
        "order": 0,
        "ocean_id": "kraken",
        "icon": "🐙",
        "title": "Kraken (General Manager)",
        "name_ar": "كراكن — المدير العام للمكتب",
        "name_en": "Kraken — General Manager",
        "simple_desc_ar": "يحقق معك ويفهم فكرتك وميزانيتك ونوع مشروعك وعدد الوكلاء، ثم يمثّلك أمام الفريق ويعود لك عند الانتهاء للتأكد من كل تفصيل.",
        "simple_desc_en": "Interviews you about goals, budget, project type, and agent count, represents you to the crew, and returns at delivery to verify everything.",
        "tech_desc_ar": "وكيل الاستقبال والتخطيط الأعلى (قراءة فقط): يجمع المتطلبات والقيود والميزانية، يبني خطة مشفّرة، ويدير تسليم النتائج للمؤسس.",
        "tech_desc_en": "Chief intake & founder-proxy orchestrator (read-only): captures scope, budget, project domain, and concurrency limits, proposes hashed plans, and verifies delivery.",
        "tier": "core",
        "model_tier": "frontier",
        "read_only": True,
        "fresh_context_required": False,
        "required": True,
        "default_count": 1,
        "description": "Chief intake & founder proxy: gathers requirements/budget/limits, builds plan, represents founder until delivery.",
    },
    "blue_whale": {
        "order": 1,
        "ocean_id": "blue_whale",
        "icon": "🐋",
        "title": "Blue Whale (Executive Director)",
        "name_ar": "الحوت الأزرق — المدير التنفيذي",
        "name_en": "Blue Whale — Executive Director",
        "simple_desc_ar": "يحمل أقوى عقل لإدارة التنفيذ وتوزيع المهام على الفريق ومتابعة التقارير وحسم القرارات الصعبة.",
        "simple_desc_en": "Carries the strongest reasoning model to direct execution, assign crew tasks, review audit reports, and decide escalations.",
        "tech_desc_ar": "المدير التنفيذي بأقوى نموذج استدلال (قراءة فقط): ينسّق القروش وقرش الحوت والروبيان ويقرر التصعيد لحوت الأوركا أو الحيتان القديمة.",
        "tech_desc_en": "Frontier-tier executive coordinator (read-only): orchestrates Sharks, Whale Shark, and Shrimp relays; dispatches Orca or Ancient Whale quorum.",
        "tier": "core",
        "model_tier": "frontier",
        "read_only": True,
        "fresh_context_required": False,
        "required": False,
        "default_count": 1,
        "description": "Executive Director with frontier reasoning: orchestrates crew execution and escalations.",
    },
    "orca": {
        "order": 2,
        "ocean_id": "orca",
        "icon": "🐳",
        "title": "Orca (Complex Tasks & Escalation)",
        "name_ar": "حوت الأوركا — قائد المهام المعقدة",
        "name_en": "Orca — Complex Tasks & Escalation",
        "simple_desc_ar": "يتدخل للمهام الهندسية المعقدة جدًا، ويتسلّم المهمة تلقائيًا إذا فشلت القروش والقرش الأزرق بعد 3 محاولات.",
        "simple_desc_en": "Handles heavy, complex engineering tasks and automatically takes over when Sharks and Blue Shark fail after 3 attempts.",
        "tech_desc_ar": "منفّذ ثقيل بعقل يوازي المدير (تعديل ضمن النطاق + سياق نظيف إجباري): يُفعّل للمهام المعقدة أو عند التصعيد التلقائي بعد قاطع 3 ضربات.",
        "tech_desc_en": "Frontier-grade scoped implementer/escalator (fresh context required): solves complex bottlenecks and handles automatic post-3-strike escalations.",
        "tier": "specialist",
        "model_tier": "frontier",
        "read_only": False,
        "fresh_context_required": True,
        "required": False,
        "default_count": 1,
        "description": "Frontier-grade specialist for complex tasks and automatic escalation when Sharks/Blue Shark exhaust 3 retries.",
    },
    "implementer": {
        "order": 3,
        "ocean_id": "sharks",
        "icon": "🦈",
        "title": "Sharks (Implementers)",
        "name_ar": "القروش — المنفّذون",
        "name_en": "Sharks — Implementers",
        "simple_desc_ar": "فريق البناء السريع الذي يكتب الكود وينفّذ الخطة المعتمدة بدقة داخل الملفات المسموح بها فقط.",
        "simple_desc_en": "Fast execution crew that builds features and real tests strictly inside your approved files.",
        "tech_desc_ar": "فريق التنفيذ البرمجي (تعديل ضمن allowed_paths فقط): يكتب كودًا كاملاً واختبارات حقيقية بلا دوال فارغة، ويتوسع حسب عدد الوكلاء.",
        "tech_desc_en": "Primary implementation crew (scoped write within allowed_paths): writes production code and real tests with zero stubs; scales with agent_limit.",
        "tier": "core",
        "model_tier": "standard",
        "read_only": False,
        "fresh_context_required": False,
        "required": False,
        "default_count": 1,
        "description": "Core implementers building approved changes strictly within allowed_paths.",
    },
    "reviewer": {
        "order": 4,
        "ocean_id": "whale_shark",
        "icon": "🦈",
        "title": "Whale Shark (Independent Reviewer)",
        "name_ar": "قرش الحوت — المراجع",
        "name_en": "Whale Shark — Reviewer",
        "simple_desc_ar": "يملك عقلاً أقوى من القروش، يراجع شغلهم بدقة دون لمس الملفات ويبلّغ المدير الحوت الأزرق بكل خطأ.",
        "simple_desc_en": "Stronger model than Sharks; audits their code read-only without touching files and reports every issue to Blue Whale.",
        "tech_desc_ar": "مراجع مستقل بنموذج أقوى من القروش (قراءة فقط + سياق نظيف): يدقّق الفروقات والاختبارات ويتأكد من إصلاحات القرش الأزرق قبل التسليم.",
        "tech_desc_en": "Higher-tier read-only auditor (fresh context required): audits Sharks diffs & tests, reports defects to Blue Whale, and re-verifies Blue Shark fixes.",
        "tier": "core",
        "model_tier": "strong",
        "read_only": True,
        "fresh_context_required": True,
        "required": False,
        "default_count": 1,
        "description": "Higher-tier strictly read-only code auditor checking Sharks and re-verifying Blue Shark fixes.",
    },
    "fixer": {
        "order": 5,
        "ocean_id": "blue_shark",
        "icon": "💠",
        "title": "Blue Shark (Fixer — Max 3 Tries)",
        "name_ar": "القرش الأزرق — المُصلِح",
        "name_en": "Blue Shark — Fixer",
        "simple_desc_ar": "يصلح الأخطاء التي اكتشفها قرش الحوت في جلسة نظيفة (بحد أقصى 3 محاولات)، وإذا فشل تتحول المهمة لحوت الأوركا.",
        "simple_desc_en": "Fixes issues reported by Whale Shark in a fresh session (max 3 attempts), escalating to Orca if unresolved.",
        "tech_desc_ar": "مُصلِح متخصص بمستوى القروش (تعديل ضمن النطاق + سياق نظيف إجباري): يعالج تقرير قرش الحوت ثم يعيده للمراجعة؛ عند الفشل 3 مرات يصعّد تلقائيًا لحوت الأوركا.",
        "tech_desc_en": "Fresh-context surgical fixer at Sharks tier (scoped write): resolves Whale Shark findings for re-audit; max 3 attempts before escalating to Orca.",
        "tier": "core",
        "model_tier": "standard",
        "read_only": False,
        "fresh_context_required": True,
        "required": False,
        "default_count": 1,
        "max_attempts": 3,
        "escalates_to": "orca",
        "description": "Fresh-context fixer resolving Whale Shark findings (max 3 attempts before escalating to Orca).",
    },
    "dolphin": {
        "order": 6,
        "ocean_id": "dolphin",
        "icon": "🐬",
        "title": "Dolphin (Research & Medium Tasks)",
        "name_ar": "الدلفين — البحث والمهام المتوسطة",
        "name_en": "Dolphin — Research & Medium Tasks",
        "simple_desc_ar": "يجمع البيانات ويبحث ويتحقق من المعلومات وينجز المهام الصغيرة والمتوسطة والثانوية بسرعة وكفاءة.",
        "simple_desc_en": "Gathers data, researches docs, verifies facts, and handles small-to-medium supporting tasks quickly.",
        "tech_desc_ar": "وكيل البحث والمهام المساندة (نموذج سريع، تعديل ضمن النطاق): يجمع الوثائق ويتحقق من المعطيات وينفّذ التعديلات الثانوية والمتوسطة.",
        "tech_desc_en": "Fast research, verification, and small/medium task worker (scoped write): gathers context, validates assumptions, and completes secondary tasks.",
        "tier": "specialist",
        "model_tier": "fast",
        "read_only": False,
        "fresh_context_required": False,
        "required": False,
        "default_count": 1,
        "description": "Research, data gathering, verification, and small/medium supporting tasks.",
    },
    "white_dolphin": {
        "order": 7,
        "ocean_id": "white_dolphin",
        "icon": "🤍",
        "title": "White Dolphin (Lessons Broadcaster)",
        "name_ar": "الدلفين الأبيض — ناقل الأخطاء والحلول",
        "name_en": "White Dolphin — Error & Fix Broadcaster",
        "simple_desc_ar": "ينبّه القروش المنفّذين بالأخطاء التي حدثت سابقًا وكيف تم حلها حتى لا يكرروا نفس الغلطة أبدًا.",
        "simple_desc_en": "Briefs Sharks on previous errors and exactly how they were fixed so the crew never repeats the same mistake.",
        "tech_desc_ar": "ناقل الدروس المستفادة (قراءة فقط): يلخّص سجل الأعطال والحلول المعتمدة ويزوّد به القروش قبل التنفيذ لمنع تكرار الأخطاء.",
        "tech_desc_en": "Read-only postmortem & lesson broadcaster: distills prior failures and verified fixes into concise briefings for Sharks to prevent regressions.",
        "tier": "specialist",
        "model_tier": "fast",
        "read_only": True,
        "fresh_context_required": False,
        "required": False,
        "default_count": 1,
        "description": "Read-only lesson broadcaster informing Sharks of past failures and verified solutions.",
    },
    "shrimp": {
        "order": 8,
        "ocean_id": "shrimp",
        "icon": "🦐",
        "title": "Shrimp (Director's Courier)",
        "name_ar": "الروبيان — مراسل الشركة",
        "name_en": "Shrimp — Director's Messenger",
        "simple_desc_ar": "مراسل خفيف مهمته الوحيدة نقل المعلومات إلى المدير الحوت الأزرق وتوصيل توجيهات المدير للفريق حرفيًا فقط.",
        "simple_desc_en": "Lightweight courier whose sole job is relaying information to Blue Whale and delivering Blue Whale's instructions verbatim.",
        "tech_desc_ar": "ناقل رسائل خفيف جدًا (قراءة فقط بدون أي تعديل): يمرّر ملخصات التسليم وتوجيهات الحوت الأزرق حرفيًا دون تفسير أو تعديل.",
        "tech_desc_en": "Ultra-lightweight read-only relay courier: delivers structured status payloads to Blue Whale and verbatim directives back—zero edits, zero improvisation.",
        "tier": "specialist",
        "model_tier": "light",
        "read_only": True,
        "fresh_context_required": False,
        "required": False,
        "default_count": 1,
        "description": "Read-only verbatim courier strictly relaying messages to and from the Blue Whale Director.",
    },
    "ancient_whale": {
        "order": 9,
        "ocean_id": "ancient_whale",
        "icon": "🗿",
        "title": "Ancient Whale (Contradiction Quorum 2/3)",
        "name_ar": "الحوت القديم — كاشف التناقضات (2 من 3)",
        "name_en": "Ancient Whale — Contradiction Quorum (2 of 3)",
        "simple_desc_ar": "يدقّق في التناقضات وصحة الادعاءات بعقل المدير دون تعديل أو تواصل مباشر؛ وإذا وجد تناقضًا يُستدعى 3 حيتان قديمة ويجب اتفاق 2 من 3 لاعتماده.",
        "simple_desc_en": "Frontier-grade isolated claim auditor; if a contradiction is found, 3 Ancient Whales vote independently and 2 of 3 must agree to ratify it.",
        "tech_desc_ar": "مدقّق التناقضات والتحقق من الادعاءات (قراءة فقط + معزول بسياق نظيف + نصاب 2 من 3): لا يعدّل ولا يتواصل مباشرة؛ يرفع التناقض للمدير فقط بعد اتفاق 2 من أصل 3 حيتان قديمة.",
        "tech_desc_en": "Isolated frontier claim & contradiction verifier (read-only, fresh context, 2-of-3 quorum): cannot modify code; escalates verified contradictions only when at least 2 of 3 independent Ancient Whales concur.",
        "tier": "specialist",
        "model_tier": "frontier",
        "read_only": True,
        "fresh_context_required": True,
        "required": False,
        "default_count": 3,
        "quorum_required": 2,
        "description": "Isolated frontier contradiction & claim verifier requiring 2-of-3 Ancient Whale quorum agreement.",
    },
    "consultants": {
        "order": 10,
        "ocean_id": "consultants",
        "icon": "🎓",
        "title": "Consultants (3-Advisor Plan Board)",
        "name_ar": "الاستشاريون (مجلس الـ 3)",
        "name_en": "Consultants (3-Advisor Board)",
        "simple_desc_ar": "3 مستشارين بعقل قوي يوازي المدير، يراجعون خطة المدير ويقيّمون دقتها ويكشفون ثغراتها قبل بدء العمل.",
        "simple_desc_en": "3 frontier-grade advisors who stress-test, verify, and score the Director's plan before any work begins.",
        "tech_desc_ar": "مجلس مراجعة الخطة من 3 مستشارين بأقوى نموذج (قراءة فقط + سياق نظيف): يفحصون دقة الخطة والمخاطر ونطاق الملفات قبل بدء التنفيذ.",
        "tech_desc_en": "3-member frontier pre-execution advisory board (read-only, fresh context): stress-tests plan accuracy, risks, scope, and testability before implementation.",
        "tier": "specialist",
        "model_tier": "frontier",
        "read_only": True,
        "fresh_context_required": True,
        "required": False,
        "default_count": 3,
        "description": "3 frontier-tier read-only advisors auditing and scoring the Director's plan before execution.",
    },
}

PRESETS: dict[str, list[str]] = {
    "quick_fix": ["manager", "implementer"],
    "fast": ["manager", "implementer", "reviewer"],
    "balanced": ["manager", "implementer", "reviewer", "fixer"],
    "full_ocean": list(ROLES_REGISTRY.keys()),
}


def normalize_role(role: str) -> str:
    """Resolve an Oceanic Crew alias (e.g. 'kraken', 'sharks', 'whale_shark', 'blue_shark') to its canonical key."""
    key = (role or "").strip().lower()
    return ROLE_ALIASES.get(key, key)


def resolve_preset_roles(
    preset: str = "balanced",
    custom_roles: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Validate preset and return canonical (preset_name, roles_list)."""
    key = (preset or "balanced").strip().lower()
    if key in PRESETS:
        return key, list(PRESETS[key])
    if key == "custom":
        chosen: list[str] = []
        for raw in (custom_roles or []):
            if not raw or not str(raw).strip():
                continue
            norm = normalize_role(str(raw))
            if norm not in ROLES_REGISTRY:
                raise ValueError(f"Unknown custom role: '{raw}'")
            if norm not in chosen:
                chosen.append(norm)
        if not chosen:
            chosen = list(PRESETS["balanced"])
        if "manager" not in chosen:
            chosen.insert(0, "manager")
        return "custom", chosen
    raise ValueError(f"Invalid preset '{preset}'. Expected one of: {list(PRESETS) + ['custom']}")


def state_file_path(project_root: Path) -> Path:
    return get_state_dir(project_root) / "state.json"


def state_lock_path(project_root: Path) -> Path:
    return get_state_dir(project_root) / ".state.lock"


def context_meter_path(project_root: Path) -> Path:
    return get_state_dir(project_root) / "context_meter.json"


def default_state(project_root: Path) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "app": brand.APP_NAME,
        "project_id": project_id_hash(project_root),
        "phase": "planning",
        "active_role": "manager",
        "preset": "balanced",
        "roles": list(PRESETS["balanced"]),
        "agent_limit": 3,
        "roles_registry_keys": list(ROLES_REGISTRY.keys()),
        "escalation_recommended": None,
        "goal": "",
        "shift": 1,
        "shift_required": False,
        "shift_start_bytes": 0,
        "shift_start_chars": 0,
        "consecutive_failures": 0,
        "max_consecutive_failures": MAX_CONSECUTIVE_FAILURES,
        "active_plan": None,
        "active_approval_id": None,
        "delivery_approval_id": None,
        "task_snapshot_id": None,
        "latest_snapshot_id": None,
        "last_court": None,
        "review_completed_court_ts": None,
        "last_handoff": None,
        "handoff_history": [],
        "active_conversation_id": None,
        "implementer_conversation_id": None,
        "blocked_conversation_ids": [],
        "context_meter": {
            "usage_ratio": 0.0,
            "mode": "idle",
            "warning": False,
            "hard_blocked": False,
            "model_window": 200000,
            "updated_at": utc_now(),
        },
        "updated_at": utc_now(),
    }


def init_project_state(project_root: Path) -> dict[str, Any]:
    """Initialize <STATE_DIR>/project.json, state.json, user secret, and PASSPORT.md."""
    state_dir = get_state_dir(project_root)
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "approvals").mkdir(parents=True, exist_ok=True)

    project_id = ensure_project_secret(project_root)
    meta_path = get_project_meta_path(project_root)
    if not meta_path.exists():
        atomic_write_json(
            meta_path,
            {
                "app": brand.APP_NAME,
                "version": brand.VERSION,
                "project_id": project_id,
                "project_root": str(project_root.resolve()),
                "created_at": utc_now(),
            },
        )

    s_path = state_file_path(project_root)
    if s_path.exists():
        state = load_state(project_root)
    else:
        state = default_state(project_root)
        save_state(project_root, state)
    return state


def load_state(project_root: Path) -> dict[str, Any]:
    """Load persisted state, merging any missing default keys safely."""
    base = default_state(project_root)
    loaded = read_json(state_file_path(project_root))
    if isinstance(loaded, dict):
        base.update(loaded)
    return base


def save_state(project_root: Path, state: dict[str, Any]) -> dict[str, Any]:
    """Atomically save state.json and regenerate PASSPORT.md."""
    state["updated_at"] = utc_now()
    atomic_write_json(state_file_path(project_root), state)
    write_passport(project_root, state)
    return state


def build_plan_record(
    *,
    goal: str,
    summary: str,
    allowed_paths: list[str],
    verify_commands: list[str],
    preset: str = "balanced",
    custom_roles: list[str] | None = None,
    agent_limit: int = 3,
    deliverables: list[str] | None = None,
    risks: list[str] | None = None,
) -> dict[str, Any]:
    """Validate and construct a canonical hashed plan object."""
    clean_goal = (goal or "").strip()
    clean_summary = (summary or "").strip()
    if not clean_goal:
        raise ValueError("Plan 'goal' must not be empty.")
    if not clean_summary:
        raise ValueError("Plan 'summary' must not be empty.")

    clean_paths = [normalize_pattern(p) for p in (allowed_paths or []) if p and p.strip()]
    if not clean_paths:
        raise ValueError("Plan 'allowed_paths' must contain at least one path or glob.")

    clean_cmds = [c.strip() for c in (verify_commands or []) if c and c.strip()]
    clean_deliverables = [normalize_pattern(d) for d in (deliverables or []) if d and d.strip()]
    clean_risks = [r.strip() for r in (risks or []) if r and r.strip()]
    resolved_preset, roles = resolve_preset_roles(preset, custom_roles)
    clamped_limit = max(1, min(20, int(agent_limit or 3)))

    canonical_body = {
        "goal": clean_goal,
        "summary": clean_summary,
        "allowed_paths": clean_paths,
        "verify_commands": clean_cmds,
        "preset": resolved_preset,
        "roles": roles,
        "agent_limit": clamped_limit,
        "deliverables": clean_deliverables,
        "risks": clean_risks,
    }
    plan_hash = sha256_json(canonical_body)
    return {
        **canonical_body,
        "plan_sha256": plan_hash,
        "proposed_at": utc_now(),
    }


def record_court_outcome(
    project_root: Path,
    verdict: str,
    court_summary: dict[str, Any],
) -> dict[str, Any]:
    """Update state with court verdict and enforce the 3-strike circuit breaker (escalating to Orca)."""
    with file_lock(state_lock_path(project_root)):
        state = load_state(project_root)
        state["last_court"] = court_summary
        state["review_completed_court_ts"] = None
        if verdict in ("PASS", "SYNTAX_ONLY"):
            state["consecutive_failures"] = 0
            state["escalation_recommended"] = None
        else:
            failures = int(state.get("consecutive_failures") or 0) + 1
            state["consecutive_failures"] = failures
            if failures >= int(state.get("max_consecutive_failures") or MAX_CONSECUTIVE_FAILURES):
                state["phase"] = "halted_3_strikes"
                state["active_role"] = "manager"
                state["escalation_recommended"] = "orca"
        return save_state(project_root, state)


def record_handoff(
    project_root: Path,
    handoff_data: dict[str, Any],
    transcript_bytes: int = 0,
    transcript_chars: int = 0,
    conversation_id: str | None = None,
) -> dict[str, Any]:
    """Validate HANDOFF_FIELDS, lock old conversation ID, increment shift, update Passport."""
    missing = [field for field in HANDOFF_FIELDS if field not in handoff_data]
    if missing:
        raise ValueError(f"Missing required handoff fields: {missing}")

    summary = str(handoff_data["summary"]).strip()
    if not summary:
        raise ValueError("Handoff 'summary' must not be empty.")
    next_role = normalize_role(str(handoff_data["next_role"]))
    if next_role not in ROLES_REGISTRY:
        raise ValueError(f"Unknown handoff next_role '{next_role}'.")

    normalized = {
        "summary": summary,
        "files_touched": [str(x) for x in (handoff_data.get("files_touched") or [])],
        "next_role": next_role,
        "remaining_steps": [str(x) for x in (handoff_data.get("remaining_steps") or [])],
        "known_issues": [str(x) for x in (handoff_data.get("known_issues") or [])],
        "timestamp": utc_now(),
    }

    with file_lock(state_lock_path(project_root)):
        state = load_state(project_root)
        old_conv = conversation_id or state.get("active_conversation_id")
        blocked: list[str] = list(state.get("blocked_conversation_ids") or [])
        if old_conv and old_conv not in blocked:
            blocked.append(str(old_conv))

        ctx_details = (state.get("context_meter") or {}).get("details") or {}
        effective_chars = int(transcript_chars or ctx_details.get("total_chars") or 0)

        state["blocked_conversation_ids"] = blocked[-50:]
        state["shift"] = int(state.get("shift") or 1) + 1
        state["shift_required"] = False
        state["shift_start_bytes"] = int(transcript_bytes)
        state["shift_start_chars"] = effective_chars
        state["last_handoff"] = normalized
        history = list(state.get("handoff_history") or [])
        history.append(normalized)
        state["handoff_history"] = history[-20:]
        state["active_role"] = next_role
        state["active_conversation_id"] = None

        ctx = dict(state.get("context_meter") or {})
        ctx["warning"] = False
        ctx["hard_blocked"] = False
        ctx["updated_at"] = utc_now()
        state["context_meter"] = ctx

        return save_state(project_root, state)


def update_context_meter(
    project_root: Path,
    *,
    usage_ratio: float,
    mode: str,
    model_window: int,
    details: dict[str, Any] | None = None,
    conversation_id: str | None = None,
) -> dict[str, Any]:
    """Persist context meter reading and set shift_required at >= 40%."""
    ratio = max(0.0, float(usage_ratio))
    warning = ratio >= CONTEXT_WARN_RATIO
    hard_blocked = ratio >= CONTEXT_HARD_CAP_RATIO

    meter = {
        "usage_ratio": round(ratio, 4),
        "usage_percent": round(ratio * 100.0, 1),
        "mode": mode,
        "model_window": int(model_window),
        "warning": warning,
        "hard_blocked": hard_blocked,
        "warn_threshold": CONTEXT_WARN_RATIO,
        "hard_cap_threshold": CONTEXT_HARD_CAP_RATIO,
        "details": details or {},
        "updated_at": utc_now(),
    }
    with file_lock(state_lock_path(project_root)):
        atomic_write_json(context_meter_path(project_root), meter)

        state = load_state(project_root)
        prev_meter = state.get("context_meter") or {}
        prev_ratio = float(prev_meter.get("usage_ratio") or 0.0)
        needs_state_write = (
            hard_blocked != bool(prev_meter.get("hard_blocked"))
            or warning != bool(prev_meter.get("warning"))
            or abs(round(ratio, 4) - round(prev_ratio, 4)) >= 0.005
            or mode != prev_meter.get("mode")
            or (conversation_id and state.get("active_conversation_id") != conversation_id)
        )
        state["context_meter"] = meter
        if conversation_id and not state.get("active_conversation_id"):
            state["active_conversation_id"] = conversation_id
            needs_state_write = True
        if hard_blocked:
            state["shift_required"] = True
            active_conv = conversation_id or state.get("active_conversation_id")
            if active_conv:
                blocked = list(state.get("blocked_conversation_ids") or [])
                if active_conv not in blocked:
                    blocked.append(str(active_conv))
                    state["blocked_conversation_ids"] = blocked[-50:]
            needs_state_write = True
        if needs_state_write:
            save_state(project_root, state)
    return meter
