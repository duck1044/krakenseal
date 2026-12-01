"""Atomic JSON state machine, presets, extensible roles registry, and circuit breaker."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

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
    "awaiting_plan_audit",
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
        "enforcement_kind": "code_enforced",
        "conditional": False,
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
        "simple_desc_ar": "دور تنسيقي بالبرومبت (قراءة فقط) لإدارة توزيع المهام على الفريق ومتابعة التقارير واقتراح التصعيد، مع فحص اختياري لخريطة التبعيات.",
        "simple_desc_en": "Read-only prompt coordination director guiding task distribution, audit review, and escalations, with optional dependency-map validation.",
        "tech_desc_ar": "دور تنسيق قيادي بالبرومبت (قراءة فقط + أداة فحص خريطة تبعيات اختيارية submit_execution_map لمنع الدورات وتضارب الكتابة المتوازية).",
        "tech_desc_en": "Read-only prompt-level executive coordinator (+ optional programmatic submit_execution_map validator for cycle-free, disjoint parallel scopes).",
        "tier": "core",
        "model_tier": "frontier",
        "enforcement_kind": "prompt_coordination",
        "conditional": False,
        "read_only": True,
        "fresh_context_required": False,
        "required": False,
        "default_count": 1,
        "description": "Read-only prompt-level executive coordinator with optional execution-map scope & cycle verification.",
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
        "enforcement_kind": "code_enforced",
        "conditional": True,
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
        "tech_desc_ar": "فريق التنفيذ البرمجي (تعديل ضمن allowed_paths فقط): يكتب كودًا كاملاً واختبارات حقيقية بلا دوال فارغة، ويتوسع حسب حد التفويض.",
        "tech_desc_en": "Primary implementation crew (scoped write within allowed_paths): writes production code and real tests with zero stubs.",
        "tier": "core",
        "model_tier": "standard",
        "enforcement_kind": "code_enforced",
        "conditional": False,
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
        "simple_desc_ar": "يراجع شغل القروش من جلسة مستقلة دون لمس الملفات، ويوقّع تقرير مراجعة رسمي مرتبط بآخر محكمة.",
        "simple_desc_en": "Audits Sharks' code read-only from an independent session and submits a signed review bound to the latest Court receipt.",
        "tech_desc_ar": "مراجع مستقل (قراءة فقط + سياق نظيف مفروض بتذكرة الجلسة): يقدّم تقرير submit_review موقّع ومربوط ببصمة آخر محكمة.",
        "tech_desc_en": "Independent read-only auditor (fresh session verified via Hook Ticket): submits signed submit_review bound to the latest Court receipt.",
        "tier": "core",
        "model_tier": "strong",
        "enforcement_kind": "code_enforced",
        "conditional": False,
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
        "simple_desc_ar": "يصلح الأخطاء التي اكتشفها قرش الحوت أو المحكمة في جلسة نظيفة (بحد أقصى 3 محاولات)، وإذا فشل تتحول المهمة لحوت الأوركا.",
        "simple_desc_en": "Fixes Court or Whale Shark findings in a fresh session (max 3 attempts), escalating to Orca if unresolved.",
        "tech_desc_ar": "مُصلِح متخصص (تعديل ضمن النطاق + سياق نظيف إجباري + عدّاد fixer_attempts شامل لرفض المراجع والمحكمة <= 3 قبل التصعيد للأوركا).",
        "tech_desc_en": "Fresh-context surgical fixer (scoped write + cumulative fixer_attempts <= 3 across Court & Reviewer rejections before escalating to Orca).",
        "tier": "core",
        "model_tier": "standard",
        "enforcement_kind": "code_enforced",
        "conditional": True,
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
        "simple_desc_ar": "يجمع البيانات ويوثّق ملخص البحث، أو ينجز المهام المساندة الصغيرة والمتوسطة ضمن نطاق مستقل.",
        "simple_desc_en": "Gathers verified research briefs with sources, or handles small-to-medium supporting tasks within disjoint allowed paths.",
        "tech_desc_ar": "وكيل مزدوج الوضع مفروض بالكود: وضع بحثي قراءة فقط (submit_research_brief)، أو وضع تنفيذي مساند ضمن مسارات غير متداخلة.",
        "tech_desc_en": "Dual-mode worker: read-only research brief producer (submit_research_brief) or disjoint-scope supporting task implementer.",
        "tier": "specialist",
        "model_tier": "fast",
        "enforcement_kind": "code_enforced",
        "conditional": False,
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
        "name_ar": "الدلفين الأبيض — ذاكرة الأخطاء والحلول",
        "name_en": "White Dolphin — Automatic Lessons Memory",
        "simple_desc_ar": "ذاكرة تلقائية تسجّل كل خطأ سابق وكيف تم حله وتنبّه القروش قبل العمل حتى لا تتكرر نفس الغلطة.",
        "simple_desc_en": "Automatic error-to-fix memory that records resolved failures and briefs Sharks at task start so mistakes never repeat.",
        "tech_desc_ar": "ذاكرة دروس تلقائية مفروضة بالكود (lessons.json، قراءة فقط، صفر تكلفة جلسة): تلتقط الأعطال المحلولة وتحقنها في PASSPORT.md وstart_task.",
        "tech_desc_en": "Zero-cost automatic postmortem memory (lessons.json, read-only): captures fail->pass transitions and injects lessons into PASSPORT.md & start_task.",
        "tier": "specialist",
        "model_tier": "fast",
        "enforcement_kind": "code_enforced",
        "conditional": False,
        "read_only": True,
        "fresh_context_required": False,
        "required": False,
        "default_count": 1,
        "description": "Automatic read-only lesson memory informing Sharks of past failures and verified solutions.",
    },
    "shrimp": {
        "order": 8,
        "ocean_id": "shrimp",
        "icon": "🦐",
        "title": "Shrimp (Director's Courier)",
        "name_ar": "الروبيان — ملخّص ومراسل خفيف",
        "name_en": "Shrimp — Lightweight Context Courier",
        "simple_desc_ar": "دور تلخيص ونقل خفيف بالبرومبت (قراءة فقط) ينقل خلاصة الحالة والتوجيهات باختصار لتوفير استهلاك السياق.",
        "simple_desc_en": "Lightweight read-only prompt courier summarizing PASSPORT.md and status updates to save context tokens.",
        "tech_desc_ar": "دور تلخيص ونقل خفيف بالبرومبت (قراءة فقط مفروضة بالخطاف): يختصر نقل الحالة بين الجلسات دون ادعاء فرض حرفي برمجي.",
        "tech_desc_en": "Read-only prompt-level context summarizer & relay courier (write-blocked by Hook Guard; honest prompt coordination role).",
        "tier": "specialist",
        "model_tier": "light",
        "enforcement_kind": "prompt_coordination",
        "conditional": False,
        "read_only": True,
        "fresh_context_required": False,
        "required": False,
        "default_count": 1,
        "description": "Read-only lightweight prompt courier summarizing context between sessions.",
    },
    "ancient_whale": {
        "order": 9,
        "ocean_id": "ancient_whale",
        "icon": "🗿",
        "title": "Ancient Whale (Contradiction Quorum 2/3)",
        "name_ar": "الحوت القديم — كاشف التناقضات (2 من 3)",
        "name_en": "Ancient Whale — Contradiction Quorum (2 of 3)",
        "simple_desc_ar": "يُفعّل عند ظهور تناقض؛ يصوّت 3 حيتان قديمة من 3 جلسات مستقلة ويجب اتفاق 2 من 3 لحسم الادعاء.",
        "simple_desc_en": "Conditional dispute & contradiction quorum: 3 independent sessions vote blind and 2 of 3 must concur to ratify.",
        "tech_desc_ar": "محكّم تناقضات شرطي مفروض بالكود (قراءة فقط + 3 جلسات مستقلة عبر submit_quorum_vote + إخفاء أصوات الأقران + حسم 2/3 آلي).",
        "tech_desc_en": "Code-enforced conditional 2-of-3 quorum verifier (read-only, 3 distinct Hook-verified sessions, blind peer voting).",
        "tier": "specialist",
        "model_tier": "frontier",
        "enforcement_kind": "code_enforced",
        "conditional": True,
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
        "simple_desc_ar": "3 مستشارين في 3 جلسات مستقلة يفحصون الخطة ويقيّمون مخاطرها وثغراتها قبل أن تختم الموافقة.",
        "simple_desc_en": "3 independent advisors who audit and score the proposed plan before Gate UI approval.",
        "tech_desc_ar": "مجلس مراجعة خطة قبل الموافقة مفروض بالكود (طور awaiting_plan_audit + 3 جلسات مستقلة عبر submit_plan_audit + حساب متوسط آلي).",
        "tech_desc_en": "Code-enforced 3-session pre-approval plan audit board (awaiting_plan_audit phase + blind independent submit_plan_audit scoring).",
        "tier": "specialist",
        "model_tier": "frontier",
        "enforcement_kind": "code_enforced",
        "conditional": True,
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


def lessons_file_path(project_root: Path) -> Path:
    return get_state_dir(project_root) / "lessons.json"


def load_lessons(project_root: Path) -> list[dict[str, Any]]:
    data = read_json(lessons_file_path(project_root), default=[])
    return data if isinstance(data, list) else []


def record_auto_lesson(
    project_root: Path,
    *,
    goal: str,
    failure_codes: list[str],
    failure_summary: str,
    resolution_summary: str,
    files: list[str] | None = None,
) -> dict[str, Any]:
    """Persist an automatic White Dolphin postmortem lesson when a failure is resolved."""
    lesson = {
        "lesson_id": f"lsn-{sha256_json({'g': goal, 'f': failure_summary, 't': utc_now()})[:10]}",
        "goal": (goal or "").strip()[:140],
        "failure_codes": sorted(set(str(c) for c in failure_codes if c)),
        "failure_summary": (failure_summary or "").strip()[:240],
        "resolution_summary": (resolution_summary or "").strip()[:240],
        "files": [str(f) for f in (files or [])][:12],
        "recorded_at": utc_now(),
    }
    with file_lock(state_lock_path(project_root)):
        existing = load_lessons(project_root)
        existing.append(lesson)
        existing = existing[-50:]
        atomic_write_json(lessons_file_path(project_root), existing)
    return lesson


def default_state(project_root: Path) -> dict[str, Any]:
    return {
        "schema_version": 2,
        "app": brand.APP_NAME,
        "project_id": project_id_hash(project_root),
        "phase": "planning",
        "active_role": "manager",
        "preset": "balanced",
        "roles": list(PRESETS["balanced"]),
        "agent_limit": 3,
        "max_delegations_per_task": 12,
        "delegations_count": 0,
        "active_leases": {},
        "strict_terminal_mode": False,
        "enforcement_mode": "ASSISTED_ORCHESTRATION",
        "hook_seen": False,
        "roles_registry_keys": list(ROLES_REGISTRY.keys()),
        "escalation_recommended": None,
        "goal": "",
        "shift": 1,
        "shift_required": False,
        "shift_start_bytes": 0,
        "shift_start_chars": 0,
        "shift_transcript_path": "",
        "consecutive_failures": 0,
        "max_consecutive_failures": MAX_CONSECUTIVE_FAILURES,
        "fixer_attempts": 0,
        "active_plan": None,
        "active_approval_id": None,
        "delivery_approval_id": None,
        "plan_baseline_snapshot_id": None,
        "task_snapshot_id": None,
        "latest_snapshot_id": None,
        "last_court": None,
        "review_completed_court_ts": None,
        "pending_lesson_failure": None,
        "last_handoff": None,
        "handoff_history": [],
        "active_conversation_id": None,
        "implementer_conversation_id": None,
        "implementer_conversation_ids": [],
        "fixer_conversation_ids": [],
        "blocked_conversation_ids": [],
        "assignments": {},
        "role_outputs": {},
        "contradiction_claims": {},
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
    else:
        meta_existing = read_json(meta_path, default={})
        if isinstance(meta_existing, dict) and meta_existing.get("version") != brand.VERSION:
            meta_existing["version"] = brand.VERSION
            meta_existing["updated_at"] = utc_now()
            atomic_write_json(meta_path, meta_existing)

    s_path = state_file_path(project_root)
    if s_path.exists():
        state = load_state(project_root)
    else:
        state = default_state(project_root)
        save_state(project_root, state)
    return state


def load_state(project_root: Path) -> dict[str, Any]:
    """Load persisted state, merging any missing default keys safely and upgrading schema_version."""
    base = default_state(project_root)
    loaded = read_json(state_file_path(project_root))
    if isinstance(loaded, dict):
        base.update(loaded)
        base["schema_version"] = 2
    return base


def _save_state_unlocked(project_root: Path, state: dict[str, Any]) -> dict[str, Any]:
    """Persist state.json and PASSPORT.md assuming caller already holds state_lock_path."""
    state["updated_at"] = utc_now()
    atomic_write_json(state_file_path(project_root), state)
    write_passport(project_root, state)
    return state


def save_state(project_root: Path, state: dict[str, Any]) -> dict[str, Any]:
    """Atomically save state.json under state_lock_path and regenerate PASSPORT.md."""
    with file_lock(state_lock_path(project_root)):
        return _save_state_unlocked(project_root, state)


def mutate_state(
    project_root: Path,
    mutator: Callable[[dict[str, Any]], Any],
) -> dict[str, Any]:
    """Serialize read -> mutate -> write of state.json under a single short-lived file lock."""
    with file_lock(state_lock_path(project_root)):
        state = load_state(project_root)
        mutator(state)
        return _save_state_unlocked(project_root, state)


def build_plan_record(
    *,
    goal: str,
    summary: str,
    allowed_paths: list[str],
    verify_commands: list[str],
    preset: str = "balanced",
    custom_roles: list[str] | None = None,
    agent_limit: int = 3,
    max_delegations_per_task: int | None = None,
    strict_terminal_mode: bool = False,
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
    default_delegations = max(6, clamped_limit * 4)
    clamped_delegations = max(
        1,
        min(60, int(max_delegations_per_task if max_delegations_per_task is not None else default_delegations)),
    )

    canonical_body = {
        "goal": clean_goal,
        "summary": clean_summary,
        "allowed_paths": clean_paths,
        "verify_commands": clean_cmds,
        "preset": resolved_preset,
        "roles": roles,
        "agent_limit": clamped_limit,
        "max_delegations_per_task": clamped_delegations,
        "strict_terminal_mode": bool(strict_terminal_mode),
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
    *,
    findings: list[dict[str, Any]] | None = None,
    changed_files: list[str] | None = None,
) -> dict[str, Any]:
    """Update state with court verdict, auto-capture White Dolphin lessons, and enforce 3-strikes."""
    captured_lesson: dict[str, Any] | None = None
    with file_lock(state_lock_path(project_root)):
        state = load_state(project_root)
        prev_pending = state.get("pending_lesson_failure")
        state["last_court"] = court_summary
        state["review_completed_court_ts"] = None
        # Close active writer assignments at Evidence Court boundary so sequential Fixer/Orca never hit false parallel conflicts
        asgs = dict(state.get("assignments") or {})
        for c_id, a_body in asgs.items():
            if isinstance(a_body, dict) and not a_body.get("read_only") and a_body.get("status") == "active":
                a_body["status"] = "court_evaluated"
        state["assignments"] = asgs
        if verdict in ("PASS", "SYNTAX_ONLY"):
            state["consecutive_failures"] = 0
            state["escalation_recommended"] = None
            has_verify_cmds = bool((state.get("active_plan") or {}).get("verify_commands"))
            lesson_resolved = (verdict == "PASS") or (verdict == "SYNTAX_ONLY" and not has_verify_cmds)
            if lesson_resolved and isinstance(prev_pending, dict) and prev_pending.get("summary"):
                captured_lesson = {
                    "goal": str((state.get("active_plan") or {}).get("goal") or state.get("goal") or ""),
                    "failure_codes": list(prev_pending.get("codes") or []),
                    "failure_summary": str(prev_pending.get("summary") or ""),
                    "resolution_summary": (
                        f"Resolved and passed Evidence Court ({verdict}) touching {len(changed_files or [])} file(s)."
                    ),
                    "files": list(changed_files or prev_pending.get("files") or []),
                }
                state["pending_lesson_failure"] = None
        else:
            codes = [str(f.get("code") or "CMD_FAILED") for f in (findings or [])]
            if not codes:
                codes = ["VERIFY_COMMAND_FAILED"]
            first_msg = (
                str((findings or [{}])[0].get("message") or "Verification command failed")
                if findings
                else "Verification command failed"
            )
            state["pending_lesson_failure"] = {
                "codes": codes[:8],
                "summary": first_msg[:220],
                "files": list(changed_files or [])[:10],
                "timestamp": utc_now(),
            }
            failures = int(state.get("consecutive_failures") or 0) + 1
            state["consecutive_failures"] = failures
            if state.get("phase") == "fixing" and state.get("active_role") == "fixer":
                fixer_tries = int(state.get("fixer_attempts") or 0) + 1
                state["fixer_attempts"] = fixer_tries
                active_conv = state.get("active_conversation_id")
                if active_conv:
                    fconvs = list(state.get("fixer_conversation_ids") or [])
                    if active_conv not in fconvs:
                        fconvs.append(str(active_conv))
                        state["fixer_conversation_ids"] = fconvs[-20:]
                if fixer_tries >= int(ROLES_REGISTRY["fixer"]["max_attempts"]):
                    failures = max(failures, MAX_CONSECUTIVE_FAILURES)
                    state["consecutive_failures"] = failures
            if failures >= int(state.get("max_consecutive_failures") or MAX_CONSECUTIVE_FAILURES):
                state["phase"] = "halted_3_strikes"
                state["active_role"] = "manager"
                state["escalation_recommended"] = "orca"
        saved = _save_state_unlocked(project_root, state)

    if captured_lesson is not None:
        record_auto_lesson(project_root, **captured_lesson)
    return saved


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
        recorded_tpath = str(ctx_details.get("transcript_path") or state.get("shift_transcript_path") or "")

        state["blocked_conversation_ids"] = blocked[-50:]
        state["shift"] = int(state.get("shift") or 1) + 1
        state["shift_required"] = False
        state["shift_start_bytes"] = int(transcript_bytes)
        state["shift_start_chars"] = effective_chars
        state["shift_transcript_path"] = recorded_tpath
        state["last_handoff"] = normalized
        history = list(state.get("handoff_history") or [])
        history.append(normalized)
        state["handoff_history"] = history[-20:]
        state["active_role"] = next_role
        state["active_conversation_id"] = None

        # Release one active delegation lease on clean handoff if present
        leases = dict(state.get("active_leases") or {})
        if old_conv and old_conv in leases:
            leases.pop(old_conv, None)
        elif leases:
            oldest_key = next(iter(leases))
            leases.pop(oldest_key, None)
        state["active_leases"] = leases

        ctx = dict(state.get("context_meter") or {})
        ctx["warning"] = False
        ctx["hard_blocked"] = False
        ctx["updated_at"] = utc_now()
        state["context_meter"] = ctx

        return _save_state_unlocked(project_root, state)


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
            _save_state_unlocked(project_root, state)
    return meter
