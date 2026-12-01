const I18N = {
  ar: {
    simple: "عرض بسيط",
    technical: "عرض تقني",
    replayCover: "📁 الغلاف",
    coverSub: "ملف اعتماد رسمي — بانتظار الختم البشري",
    coverHint: "جارٍ فتح الملف تلقائيًا… (أو اضغط للفتح الفوري)",
    miniStamp: "TOP SECRET",
    userControlsHint: "أنت من يتحكم بطريقة العرض (بسيط / تقني) — وليس نموذج الذكاء الاصطناعي.",
    phaseLabel: "المرحلة الحالية",
    presetLabel: "النظام المختار",
    failuresLabel: "محاولات الفشل / المصلح",
    contextLabel: "استهلاك الذاكرة",
    enfFull: "🔒 فرض كامل بالخطاف (FULL_ENFORCEMENT)",
    enfAssisted: "⚠️ تنسيق مساعد بلا خطاف (ASSISTED_ORCHESTRATION)",
    planTitle: "ملف مراجعة الخطة — قبل أي تعديل",
    auditWaitTitle: "بانتظار تدقيق مجلس الاستشاريين الـ 3",
    deliveryTitle: "محكمة الأدلة — ملف الاعتماد النهائي",
    haltTitle: "توقف إجباري — قاطع 3 ضربات",
    statusTitle: "حالة الملف السري الحالية",
    goalHeading: "الهدف المطلوب",
    summaryHeading: "ماذا سيتغير؟ (شرح بشري واضح)",
    risksHeading: "مخاطر أو ملاحظات محتملة",
    noRisks: "لا توجد مخاطر خاصة مذكورة.",
    allowedHeading: "الملفات المسموح بتعديلها فقط",
    deliverablesHeading: "المخرجات المطلوب تسليمها",
    verifyHeading: "أوامر التحقق المقفلة",
    noVerify: "لا توجد أوامر اختبار آلي (سيتم فحص سلامة البنية فقط).",
    noteHeading: "توجيهات أو شروط المدير (اختياري)",
    notePlaceholder: "اكتب شرطك أو ملاحظتك هنا (أو مبرر التجاوز إذا أوصى المستشارون بالتعديل)...",
    btnApprovePlan: "✓ ختم الموافقة — ابدأ التنفيذ",
    btnRequestAudit: "🎓 اطلب تدقيق المستشارين الـ 3 أولًا",
    btnRejectPlan: "✕ ختم الرفض — عدّل الخطة",
    btnAcceptDelivery: "✓ ختم قبول التسليم النهائي",
    btnRequestFixes: "✎ اطلب إصلاحات (القرش الأزرق — سياق نظيف)",
    btnResetStrikes: "🐳 تصعيد لحوت الأوركا وتصفير العداد",
    btnRollback: "↶ تراجع فوري بآلة الزمن (آمن)",
    crewDrawerTitle: "🐙 تخصيص الأسطول البحري وحد التفويض (اختياري)",
    crewDrawerMeta: (cnt, lim) => `${cnt} أدوار • حد المقاعد/التفويض: ${lim}`,
    crewSummaryHeading: "الفريق المكلّف بهذه المهمة",
    agentLimitLabel: "حد المقاعد المتزامنة للتفويض:",
    strictTermLabel: "🔒 وضع الطرفية الصارم (يقصر أوامر الطرفية على القراءة و verify_commands فقط)",
    presetQuickFix: "تعديل سريع (2)",
    presetFast: "سريع (3)",
    presetBalanced: "متوازن (4)",
    presetFullOcean: "الأسطول الكامل (11)",
    roleCoreBadge: "أساسي ✓",
    roleSelectedBadge: "مُختار ✓",
    roleAddBadge: "+ اختيار",
    tagCodeEnforced: "🔒 مفروض بالكود",
    tagPromptRole: "📋 دور تنسيقي بالبرومبت",
    tagConditional: "⚡ شرطي عند الحاجة",
    tagRecommendedTier: "توصية نموذج:",
    crewReadonlyHint: "يمكنك استعراض أدوار الفريق وحدود الفرض؛ التعديل متاح أثناء مراجعة الخطة قبل الختم.",
    crewHelpHint: "اضغط على أي دور لإضافته أو إزالته — الشارات توضح بصدق ما يفرضه الكود وما هو دور تنسيقي بالبرومبت.",
    consultantsHeading: "🎓 تقرير مجلس الاستشاريين (3 جلسات مستقلة)",
    consultantsCollecting: (n, req) => `جارٍ جمع تقارير المستشارين بشكل مستقل ومخفي: (${n} من ${req})`,
    dolphinHeading: "🐬 ملخصات بحث الدلفين الموثّقة",
    lessonsHeading: "🤍 ذاكرة الدلفين الأبيض التلقائية (دروس سابقة)",
    reviewerHeading: "🦈 تقرير مراجعة قرش الحوت المستقل",
    orcaHeading: "🐳 تقرير حوت الأوركا (تحليل السبب الجذري)",
    quorumHeading: "🗿 نصاب الحوت القديم لكشف التناقضات (2 من 3)",
    verdictPass: "✓ نجحت المحكمة والاختبارات المهيكلة (PASS)",
    verdictSyntax: "! سلامة البنية / أمر مخصص فقط — 0 اختبارات آلية مهيكلة (SYNTAX_ONLY)",
    verdictFail: "✕ رفضت المحكمة — توجد أخطاء أو مخالفات",
    verdictNone: "لم تعمل محكمة الأدلة بعد",
    findingsHeading: "نتائج كاشف الغش والمخالفات",
    warningsHeading: "تنبيهات استدلالية للمراجع",
    noFindings: "نظيف 100% — لا توجد دوال فارغة أو تجاوز نطاق أو حذف اختبارات أو نقص مخرجات.",
    changedHeading: "الملفات التي تغيرت منذ لقطة أساس الخطة",
    cmdOutHeading: "مخرجات أوامر الفحص وتقارير المحولات (التفاصيل التقنية)",
    hashesHeading: "بصمات SHA-256 (حماية TOCTOU ضد التلاعب بعد الفحص)",
    snapshotsHeading: "نسخ آلة الزمن المتاحة للتراجع",
    testsCount: "عدد الاختبارات المهيكلة المكتشفة",
    evidenceKindLabel: "نوع الدليل",
    actionDone: "تم ختم قرارك وتوقيعه رقميًا بنجاح! يمكنك إغلاق هذه الصفحة والعودة للوكيل.",
    actionErr: "تعذر تنفيذ القرار: ",
    alreadyApproved: "هذه الخطة معتمدة ومختومة بالفعل.",
    deliveredBanner: "تم اعتماد التسليم النهائي وإغلاق الملف بنجاح.",
    stamps: {
      approve_plan: { main: "APPROVED", sub: "مُعتمَد للتنفيذ", tone: "green" },
      request_plan_audit: { main: "AUDIT", sub: "أُحيل لمجلس الـ 3", tone: "navy" },
      accept_delivery: { main: "DELIVERED", sub: "مُعتمَد نهائيًا", tone: "green" },
      reject_plan: { main: "REJECTED", sub: "مرفوض — يُعاد تعديله", tone: "red" },
      request_fixes: { main: "REVISE", sub: "إعادة لمُصلِح جديد", tone: "navy" },
      reset_strikes: { main: "CLEARED", sub: "تصعيد لحوت الأوركا", tone: "navy" },
      rollback: { main: "REVERTED", sub: "تم التراجع بآلة الزمن", tone: "amber" },
    }
  },
  en: {
    simple: "Simple View",
    technical: "Technical View",
    replayCover: "📁 Cover",
    coverSub: "CLASSIFIED APPROVAL DOSSIER — HUMAN CLEARANCE REQUIRED",
    coverHint: "Opening dossier automatically… (click to open immediately)",
    miniStamp: "TOP SECRET",
    userControlsHint: "You control Simple vs Technical view — never the AI model.",
    phaseLabel: "Current Phase",
    presetLabel: "Workflow Preset",
    failuresLabel: "Failures / Fixer Tries",
    contextLabel: "Context Usage",
    enfFull: "🔒 Hook-Verified Full Enforcement (FULL_ENFORCEMENT)",
    enfAssisted: "⚠️ Assisted Orchestration — No Hook Receipt (ASSISTED_ORCHESTRATION)",
    planTitle: "Plan Approval Dossier — No Edits Allowed Yet",
    auditWaitTitle: "Awaiting 3-Consultant Board Pre-Audit",
    deliveryTitle: "Evidence Court — Final Delivery Dossier",
    haltTitle: "Hard Halt — 3-Strike Circuit Breaker",
    statusTitle: "Active Dossier Status",
    goalHeading: "Objective",
    summaryHeading: "What Will Change? (Plain Summary)",
    risksHeading: "Potential Risks / Notes",
    noRisks: "No special risks listed.",
    allowedHeading: "Allowed Files / Paths Only",
    deliverablesHeading: "Required Deliverables",
    verifyHeading: "Locked Verification Commands",
    noVerify: "No automated test commands (syntax verification only).",
    noteHeading: "Director's Note / Conditions (Optional)",
    notePlaceholder: "Optional condition, feedback, or explicit override note if Consultants advised revisions...",
    btnApprovePlan: "✓ Stamp APPROVED & Unlock",
    btnRequestAudit: "🎓 Request 3-Consultant Audit First",
    btnRejectPlan: "✕ Stamp REJECTED & Revise",
    btnAcceptDelivery: "✓ Stamp Final Delivery APPROVED",
    btnRequestFixes: "✎ Request Fixes (Fresh Blue Shark)",
    btnResetStrikes: "🐳 Escalate to Orca & Reset Strikes",
    btnRollback: "↶ 1-Click Undo-Safe Rollback",
    crewDrawerTitle: "🐙 Customize Oceanic Crew & Delegation Limit (Optional)",
    crewDrawerMeta: (cnt, lim) => `${cnt} roles • Max delegation seats: ${lim}`,
    crewSummaryHeading: "Assigned Crew for This Task",
    agentLimitLabel: "Max concurrent delegation seats:",
    strictTermLabel: "🔒 Strict Terminal Mode (restricts shell to read-only & approved verify_commands)",
    presetQuickFix: "Quick Fix (2)",
    presetFast: "Fast (3)",
    presetBalanced: "Balanced (4)",
    presetFullOcean: "Full Ocean (11)",
    roleCoreBadge: "Core ✓",
    roleSelectedBadge: "Selected ✓",
    roleAddBadge: "+ Select",
    tagCodeEnforced: "🔒 Code-Enforced",
    tagPromptRole: "📋 Prompt Coordination Role",
    tagConditional: "⚡ Conditional",
    tagRecommendedTier: "rec-tier:",
    crewReadonlyHint: "Viewing assigned crew & honest enforcement badges (customizable during plan approval).",
    crewHelpHint: "Click any role card to toggle it — badges distinguish code-enforced guardrails from prompt coordination roles.",
    consultantsHeading: "🎓 3-Consultant Plan Audit Board (3 Independent Sessions)",
    consultantsCollecting: (n, req) => `Collecting blind independent Consultant audits: (${n} of ${req})`,
    dolphinHeading: "🐬 Dolphin Verified Research Briefs",
    lessonsHeading: "🤍 White Dolphin Automatic Lessons Memory",
    reviewerHeading: "🦈 Whale Shark Independent Review Report",
    orcaHeading: "🐳 Orca Root-Cause & Escalation Report",
    quorumHeading: "🗿 Ancient Whale Contradiction Quorum (2 of 3)",
    verdictPass: "✓ Evidence Court PASSED (Structured Automated Tests Verified)",
    verdictSyntax: "! Syntax / Custom Check Only — 0 Structured Tests (SYNTAX_ONLY)",
    verdictFail: "✕ Evidence Court FAILED — Violations or Test Errors",
    verdictNone: "Evidence Court has not run yet",
    findingsHeading: "Anti-Cheat, Deliverables & Scope Findings",
    warningsHeading: "Heuristic Warnings for Reviewer",
    noFindings: "Clean — no stubs, scope creep, missing deliverables, or deleted tests detected.",
    changedHeading: "Files Changed Since Plan Baseline Snapshot",
    cmdOutHeading: "Structured Runner & Command Output (Technical)",
    hashesHeading: "SHA-256 File Fingerprints (3-Set TOCTOU Protection)",
    snapshotsHeading: "Available Time Machine Snapshots",
    testsCount: "Structured Automated Tests Executed",
    evidenceKindLabel: "Evidence Level",
    actionDone: "Your clearance decision was cryptographically signed and saved! Return to your AI tool.",
    actionErr: "Action failed: ",
    alreadyApproved: "This dossier plan is already stamped and approved.",
    deliveredBanner: "Final delivery has been stamped and accepted.",
    stamps: {
      approve_plan: { main: "APPROVED", sub: "CLEARANCE GRANTED", tone: "green" },
      request_plan_audit: { main: "AUDIT", sub: "3-ADVISOR REVIEW", tone: "navy" },
      accept_delivery: { main: "DELIVERED", sub: "FINAL ACCEPTANCE", tone: "green" },
      reject_plan: { main: "REJECTED", sub: "REVISION REQUIRED", tone: "red" },
      request_fixes: { main: "FIX ORDER", sub: "FRESH FIXER ASSIGNED", tone: "navy" },
      reset_strikes: { main: "CLEARED", sub: "ORCA ESCALATION", tone: "navy" },
      rollback: { main: "REVERTED", sub: "TIME MACHINE RESTORE", tone: "amber" },
    }
  }
};

let lang = localStorage.getItem(CTX.brand_cli + "_lang") || "ar";
let detailMode = localStorage.getItem(CTX.brand_cli + "_detail") || "simple";
let activeStampAction = null;
let coverTimer = null;
let crewDrawerOpen = false;
let selectedRoles = Array.isArray((CTX.state || {}).roles) && CTX.state.roles.length
  ? [...CTX.state.roles]
  : ["manager", "implementer", "reviewer", "fixer"];
let agentLimit = Number((CTX.state || {}).agent_limit || ((CTX.state || {}).active_plan || {}).agent_limit || 3);
if (!Number.isFinite(agentLimit) || agentLimit < 1) agentLimit = 3;
let strictTerminalMode = Boolean(
  (CTX.state || {}).strict_terminal_mode || ((CTX.state || {}).active_plan || {}).strict_terminal_mode
);

function sortedCatalogEntries() {
  const cat = CTX.roles_catalog || {};
  return Object.entries(cat).sort((a, b) => (a[1].order ?? 99) - (b[1].order ?? 99));
}

function toggleRole(roleKey) {
  const cat = CTX.roles_catalog || {};
  const spec = cat[roleKey];
  if (!spec || spec.required) return;
  const idx = selectedRoles.indexOf(roleKey);
  if (idx >= 0) {
    if (selectedRoles.length <= 2) return;
    selectedRoles.splice(idx, 1);
  } else {
    selectedRoles.push(roleKey);
  }
  render();
}

function applyCrewPreset(presetKey) {
  const presets = CTX.presets || {};
  if (Array.isArray(presets[presetKey])) {
    selectedRoles = [...presets[presetKey]];
    render();
  }
}

function adjustAgentLimit(delta) {
  agentLimit = Math.max(1, Math.min(20, Number(agentLimit || 3) + delta));
  render();
}

function setAgentLimitDirect(rawVal) {
  const n = parseInt(rawVal, 10);
  if (Number.isFinite(n)) {
    agentLimit = Math.max(1, Math.min(20, n));
  }
  render();
}

function toggleStrictTerminal(checked) {
  strictTerminalMode = Boolean(checked);
  render();
}

function onCrewDrawerToggle(el) {
  crewDrawerOpen = Boolean(el && el.open);
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
}

function openCover() {
  if (coverTimer) { clearTimeout(coverTimer); coverTimer = null; }
  const cov = document.getElementById("dossierCover");
  if (cov) cov.classList.add("opened");
}

function replayCover() {
  const cov = document.getElementById("dossierCover");
  if (!cov) return;
  cov.classList.remove("opened");
  if (coverTimer) clearTimeout(coverTimer);
  coverTimer = setTimeout(openCover, 750);
}

function showStamp(actionKey, withShake) {
  const t = I18N[lang] || I18N.ar;
  const spec = (t.stamps || {})[actionKey];
  const overlay = document.getElementById("decisionStamp");
  const mark = document.getElementById("decisionStampMark");
  if (!spec || !overlay || !mark) return;
  activeStampAction = actionKey;
  mark.innerHTML = `${esc(spec.main)}<small>${esc(spec.sub)}</small>`;
  overlay.className = "decision-stamp-overlay show tone-" + spec.tone;
  if (withShake) {
    const shell = document.getElementById("folderShell");
    if (shell) {
      shell.classList.remove("shake");
      void shell.offsetWidth;
      shell.classList.add("shake");
    }
  }
}

function setLang(next) {
  lang = next;
  localStorage.setItem(CTX.brand_cli + "_lang", lang);
  render();
}

function setDetailMode(next) {
  detailMode = next;
  localStorage.setItem(CTX.brand_cli + "_detail", detailMode);
  render();
}

function verdictBadge(t, verdict) {
  if (verdict === "PASS") return `<span class="stamp-badge green">${esc(t.verdictPass)}</span>`;
  if (verdict === "SYNTAX_ONLY") return `<span class="stamp-badge amber">${esc(t.verdictSyntax)}</span>`;
  if (verdict === "FAIL") return `<span class="stamp-badge red">${esc(t.verdictFail)}</span>`;
  return `<span class="stamp-badge navy">${esc(t.verdictNone)}</span>`;
}

function renderCrewArtifactsSection(t, st, lessons) {
  const outputs = st.role_outputs || {};
  const claims = st.contradiction_claims || {};
  let out = "";

  // 1. Consultants 3-Advisor Board Card
  const cons = outputs.consultants;
  if (cons && typeof cons === "object") {
    if (cons.status === "collecting_blind") {
      out += `
        <div class="dossier-report-card tone-amber">
          <div class="dossier-report-head">
            <span>${esc(t.consultantsHeading)}</span>
            <span class="role-tag rw">${esc(cons.submitted_count || 0)} / ${esc(cons.required_count || 3)}</span>
          </div>
          <div class="muted">${esc(t.consultantsCollecting(cons.submitted_count || 0, cons.required_count || 3))}</div>
        </div>`;
    } else if (cons.status === "completed") {
      const tone = cons.board_verdict === "APPROVE" ? "green" : "red";
      const risks = (cons.merged_risks || []).map(r => `<li>${esc(r)}</li>`).join("");
      const gaps = (cons.merged_gaps || []).map(g => `<li>${esc(g)}</li>`).join("");
      out += `
        <div class="dossier-report-card tone-${tone}">
          <div class="dossier-report-head">
            <span>${esc(t.consultantsHeading)}</span>
            <span class="stamp-badge ${tone}" style="padding:3px 10px;font-size:12px;">${esc(cons.board_verdict)} • ${esc(cons.average_score)}/10</span>
          </div>
          ${risks ? `<div class="muted"><strong>Risks:</strong></div><ul class="clean">${risks}</ul>` : ""}
          ${gaps ? `<div class="muted"><strong>Gaps:</strong></div><ul class="clean">${gaps}</ul>` : ""}
        </div>`;
    }
  }

  // 2. Dolphin Verified Research Briefs
  const briefs = Array.isArray(outputs.dolphin_briefs) ? outputs.dolphin_briefs : [];
  if (briefs.length) {
    out += `
      <div class="dossier-report-card">
        <div class="dossier-report-head"><span>${esc(t.dolphinHeading)} (${briefs.length})</span></div>
        ${briefs.map(b => `
          <div style="margin-top:6px;">
            <strong>${esc(b.topic)}</strong>
            <ul class="clean">${(b.findings || []).map(f => `<li>${esc(f)}</li>`).join("")}</ul>
            <div class="muted tech-only">Sources: ${esc((b.sources || []).join(", "))}</div>
          </div>
        `).join("")}
      </div>`;
  }

  // 3. White Dolphin Automatic Lessons Memory
  if (Array.isArray(lessons) && lessons.length) {
    out += `
      <div class="dossier-report-card">
        <div class="dossier-report-head"><span>${esc(t.lessonsHeading)} (${lessons.length})</span></div>
        <ul class="clean">
          ${lessons.map(lsn => `<li><code>${esc((lsn.failure_codes || []).join(","))}</code> ${esc(lsn.failure_summary)} → <em>${esc(lsn.resolution_summary)}</em></li>`).join("")}
        </ul>
      </div>`;
  }

  // 4. Whale Shark Independent Review Card
  const rev = outputs.reviewer;
  if (rev && typeof rev === "object") {
    const rTone = rev.verdict === "APPROVE" ? "green" : "red";
    const hookBadge = rev.verified_by_hook ? "🔒 Hook-Verified Session" : "⚠️ Unverified Session";
    out += `
      <div class="dossier-report-card tone-${rTone}">
        <div class="dossier-report-head">
          <span>${esc(t.reviewerHeading)}</span>
          <span class="stamp-badge ${rTone}" style="padding:3px 10px;font-size:12px;">${esc(rev.verdict)} • ${esc(hookBadge)}</span>
        </div>
        <div dir="auto">${esc(rev.summary)}</div>
        ${(rev.findings && rev.findings.length) ? `<ul class="clean">${rev.findings.map(f => `<li>${esc(f)}</li>`).join("")}</ul>` : ""}
      </div>`;
  }

  // 5. Orca Root-Cause Card
  const orca = outputs.orca;
  if (orca && typeof orca === "object") {
    out += `
      <div class="dossier-report-card tone-green">
        <div class="dossier-report-head"><span>${esc(t.orcaHeading)}</span></div>
        <div dir="auto"><strong>Root Cause:</strong> ${esc(orca.root_cause)}</div>
        <div dir="auto"><strong>Fix:</strong> ${esc(orca.fix_summary)}</div>
      </div>`;
  }

  // 6. Ancient Whale Contradiction Quorum (2 of 3)
  const claimEntries = Object.values(claims || {});
  if (claimEntries.length) {
    out += `
      <div class="dossier-report-card tone-amber">
        <div class="dossier-report-head"><span>${esc(t.quorumHeading)}</span></div>
        <ul class="clean">
          ${claimEntries.map(c => `<li><code>${esc(c.claim_id)}</code> — <strong>${esc(c.status)}</strong> (${esc(c.quorum_decision || `${c.votes_submitted ?? (c.votes || []).length}/3`)}) — ${esc(c.claim_summary || "")}</li>`).join("")}
        </ul>
      </div>`;
  }

  return out;
}

function render() {
  const t = I18N[lang] || I18N.ar;
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  document.body.className = detailMode === "technical" ? "mode-technical" : "mode-simple";

  const st = CTX.state || {};
  const plan = st.active_plan || null;
  const court = CTX.court || null;
  const lessons = CTX.lessons || [];
  const ctxm = st.context_meter || {};
  const snaps = CTX.snapshots || [];
  const phase = st.phase || "planning";
  const enfMode = st.enforcement_mode || "ASSISTED_ORCHESTRATION";
  const pct = Math.round((ctxm.usage_ratio || 0) * 1000) / 10;
  const planHashShort = plan && plan.plan_sha256 ? String(plan.plan_sha256).slice(0, 10).toUpperCase() : "DRAFT-001";

  document.getElementById("brandName").textContent = CTX.brand_display.toUpperCase();
  document.getElementById("workspacePill").textContent = CTX.workspace_name;
  document.getElementById("btnSimple").textContent = t.simple;
  document.getElementById("btnTech").textContent = t.technical;
  document.getElementById("btnReplayCover").textContent = t.replayCover;
  document.getElementById("coverRef").textContent = `FILE // ${planHashShort} • ${CTX.workspace_name}`;
  document.getElementById("coverSub").textContent = t.coverSub;
  document.getElementById("coverHint").textContent = t.coverHint;
  document.getElementById("btnSimple").className = "toggle-btn" + (detailMode === "simple" ? " active" : "");
  document.getElementById("btnTech").className = "toggle-btn" + (detailMode === "technical" ? " active" : "");
  document.getElementById("btnAr").className = "toggle-btn" + (lang === "ar" ? " active" : "");
  document.getElementById("btnEn").className = "toggle-btn" + (lang === "en" ? " active" : "");

  let title = t.statusTitle;
  if (phase === "halted_3_strikes") title = t.haltTitle;
  else if (phase === "awaiting_delivery_approval") title = t.deliveryTitle;
  else if (phase === "awaiting_plan_audit") title = t.auditWaitTitle;
  else if (phase === "awaiting_approval") title = t.planTitle;

  const enfBadgeHtml = enfMode === "FULL_ENFORCEMENT"
    ? `<span class="stamp-badge green" style="padding:4px 10px;font-size:12px;">${esc(t.enfFull)}</span>`
    : `<span class="stamp-badge amber" style="padding:4px 10px;font-size:12px;">${esc(t.enfAssisted)}</span>`;

  let htmlOut = `
    <div class="dossier-header">
      <div class="dossier-title-wrap">
        <h1>${esc(title)}</h1>
        <div class="dossier-sub">${esc(t.userControlsHint)}</div>
        <div style="margin-top:8px;">${enfBadgeHtml}</div>
      </div>
      <div class="mini-secret-stamp">${esc(t.miniStamp)}</div>
    </div>

    <div class="meta-grid">
      <div class="meta-cell"><div class="meta-label">${esc(t.phaseLabel)}</div><div class="meta-val">${esc(phase)}</div></div>
      <div class="meta-cell"><div class="meta-label">${esc(t.presetLabel)}</div><div class="meta-val">${esc(st.preset || "balanced")}</div></div>
      <div class="meta-cell"><div class="meta-label">${esc(t.failuresLabel)}</div><div class="meta-val">${esc(st.consecutive_failures || 0)}/${esc(st.max_consecutive_failures || 3)} • Fixer:${esc(st.fixer_attempts || 0)}/3</div></div>
      <div class="meta-cell"><div class="meta-label">${esc(t.contextLabel)}</div><div class="meta-val">${pct}% (${esc(ctxm.mode || "idle")})</div></div>
    </div>
  `;

  if (plan) {
    const canEditCrew = (phase === "awaiting_approval" || phase === "awaiting_plan_audit") && !(st.active_approval_id && st.plan_decision === "approved");
    const catalog = CTX.roles_catalog || {};
    const catalogEntries = sortedCatalogEntries();
    const activeChips = selectedRoles.map(rk => {
      const sp = catalog[rk] || {};
      const label = lang === "ar" ? (sp.name_ar || sp.title || rk) : (sp.name_en || sp.title || rk);
      return `<span class="crew-chip">${esc(sp.icon || "🌊")} ${esc(label)}</span>`;
    }).join("");

    const roleCardsHtml = catalogEntries.map(([rk, sp]) => {
      const isSel = selectedRoles.includes(rk);
      const isReq = Boolean(sp.required);
      const name = lang === "ar" ? (sp.name_ar || sp.title || rk) : (sp.name_en || sp.title || rk);
      const simpleDesc = lang === "ar" ? (sp.simple_desc_ar || sp.description || "") : (sp.simple_desc_en || sp.description || "");
      const techDesc = lang === "ar" ? (sp.tech_desc_ar || simpleDesc) : (sp.tech_desc_en || simpleDesc);
      const badgeText = isReq ? t.roleCoreBadge : (isSel ? t.roleSelectedBadge : t.roleAddBadge);
      const isPromptRole = sp.enforcement_kind === "prompt_coordination";
      const enfTag = isPromptRole
        ? `<span class="role-tag prompt-role">${esc(t.tagPromptRole)}</span>`
        : `<span class="role-tag enforced">${esc(t.tagCodeEnforced)}</span>`;
      const condTag = sp.conditional ? `<span class="role-tag cond">${esc(t.tagConditional)}</span>` : "";
      const rwTag = sp.read_only
        ? `<span class="role-tag ro">🔒 Read-Only</span>`
        : `<span class="role-tag rw">✏️ Scoped Write</span>`;
      const freshTag = sp.fresh_context_required ? `<span class="role-tag fresh">✨ Fresh Session</span>` : "";
      const quorumTag = sp.quorum_required ? `<span class="role-tag">⚖️ Quorum ${esc(sp.quorum_required)}/${esc(sp.default_count || 3)}</span>` : "";
      const countTag = (!sp.quorum_required && (sp.default_count || 1) > 1) ? `<span class="role-tag">👥 Panel x${esc(sp.default_count)}</span>` : "";
      const escTag = sp.escalates_to ? `<span class="role-tag">↑ Orca (max ${esc(sp.max_attempts || 3)})</span>` : "";
      const disabledAttr = (!canEditCrew || isReq) ? "disabled" : "";
      return `
        <button type="button" class="role-card${isSel ? " selected" : ""}${isReq ? " locked" : ""}" ${disabledAttr} onclick="toggleRole('${esc(rk)}')">
          <div class="role-card-top">
            <span class="role-title">${esc(sp.icon || "🌊")} ${esc(name)}</span>
            <span class="role-check">${esc(badgeText)}</span>
          </div>
          <div class="role-tech-tags">${enfTag}${condTag}</div>
          <div class="role-desc simple-only">${esc(simpleDesc)}</div>
          <div class="role-desc tech-only">${esc(techDesc)}</div>
          <div class="role-tech-tags tech-only">
            <span class="role-tag">${esc(sp.ocean_id || rk)}</span>
            <span class="role-tag">${esc(t.tagRecommendedTier)} ${esc(sp.model_tier || "standard")}</span>
            ${rwTag}${freshTag}${quorumTag}${countTag}${escTag}
          </div>
        </button>
      `;
    }).join("");

    const disPreset = canEditCrew ? "" : "disabled";
    htmlOut += `
      <div class="section-head">${esc(t.goalHeading)}</div>
      <div class="doc-box goal-box" dir="auto">${esc(plan.goal)}</div>
      <div class="section-head">${esc(t.summaryHeading)}</div>
      <div class="doc-box" dir="auto">${esc(plan.summary)}</div>
      <div class="section-head">${esc(t.crewSummaryHeading)}</div>
      <div class="crew-summary-strip">${activeChips}</div>

      <details class="crew-drawer" id="crewDrawer" ${crewDrawerOpen ? "open" : ""} ontoggle="onCrewDrawerToggle(this)">
        <summary>
          <span>${esc(t.crewDrawerTitle)}</span>
          <span class="muted">${esc(t.crewDrawerMeta(selectedRoles.length, agentLimit))}</span>
        </summary>
        <div class="crew-drawer-body">
          <div class="muted" style="margin-bottom:10px;">${esc(canEditCrew ? t.crewHelpHint : t.crewReadonlyHint)}</div>
          <div class="crew-controls-bar">
            <div class="agent-limit-box">
              <span>${esc(t.agentLimitLabel)}</span>
              <div class="stepper">
                <button type="button" ${disPreset} onclick="adjustAgentLimit(-1)">−</button>
                <input id="agentLimitInput" type="number" min="1" max="20" value="${esc(agentLimit)}" ${disPreset} onchange="setAgentLimitDirect(this.value)" />
                <button type="button" ${disPreset} onclick="adjustAgentLimit(1)">+</button>
              </div>
            </div>
            <div class="preset-pills">
              <button type="button" class="preset-pill" ${disPreset} onclick="applyCrewPreset('quick_fix')">${esc(t.presetQuickFix)}</button>
              <button type="button" class="preset-pill" ${disPreset} onclick="applyCrewPreset('fast')">${esc(t.presetFast)}</button>
              <button type="button" class="preset-pill" ${disPreset} onclick="applyCrewPreset('balanced')">${esc(t.presetBalanced)}</button>
              <button type="button" class="preset-pill" ${disPreset} onclick="applyCrewPreset('full_ocean')">${esc(t.presetFullOcean)}</button>
            </div>
          </div>
          <label class="strict-term-box">
            <input type="checkbox" ${strictTerminalMode ? "checked" : ""} ${disPreset} onchange="toggleStrictTerminal(this.checked)" />
            <span>${esc(t.strictTermLabel)}</span>
          </label>
          <div class="crew-grid">${roleCardsHtml}</div>
        </div>
      </details>

      <div class="section-head">${esc(t.risksHeading)}</div>
      <div class="doc-box" dir="auto">${(plan.risks && plan.risks.length) ? plan.risks.map(r => "• " + esc(r)).join("\n") : esc(t.noRisks)}</div>
      <div class="tech-only">
        <div class="section-head">${esc(t.allowedHeading)}</div>
        <ul class="clean">${(plan.allowed_paths || []).map(p => `<li><code>${esc(p)}</code></li>`).join("")}</ul>
        ${(plan.deliverables && plan.deliverables.length)
          ? `<div class="section-head">${esc(t.deliverablesHeading)}</div><ul class="clean">${plan.deliverables.map(d => `<li><code>${esc(d)}</code></li>`).join("")}</ul>`
          : ""}
        <div class="section-head">${esc(t.verifyHeading)}</div>
        ${(plan.verify_commands && plan.verify_commands.length)
          ? `<ul class="clean">${plan.verify_commands.map(c => `<li><code>${esc(c)}</code></li>`).join("")}</ul>`
          : `<div class="muted">${esc(t.noVerify)}</div>`}
      </div>
    `;
  }

  htmlOut += renderCrewArtifactsSection(t, st, lessons);

  if (court) {
    const ch = court.changed_files || {};
    const allChanged = [].concat(ch.added || [], ch.modified || [], ch.deleted || []);
    const findings = court.findings || [];
    const warnings = court.warnings || [];
    const cmds = court.command_results || [];
    const hashes = court.file_hashes || {};
    htmlOut += `
      <hr class="memo-divider" />
      <div>${verdictBadge(t, court.verdict)}</div>
      <div class="muted" style="margin-top:8px;">
        ${esc(t.testsCount)}: <strong>${esc(court.tests_detected ?? 0)}</strong>
        • ${esc(t.evidenceKindLabel)}: <code>${esc(court.evidence_kind || court.verdict)}</code>
      </div>
      <div class="section-head">${esc(t.changedHeading)} (${allChanged.length})</div>
      <ul class="clean">${allChanged.length ? allChanged.map(f => `<li><code>${esc(f)}</code></li>`).join("") : `<li>-</li>`}</ul>
      <div class="section-head">${esc(t.findingsHeading)} (${findings.length})</div>
      ${findings.length
        ? `<ul class="clean">${findings.map(f => `<li><span class="stamp-badge red" style="padding:2px 8px;font-size:11.5px;">${esc(f.code)}</span> <code>${esc(f.file)}</code> — <span dir="auto">${esc(f.message)}</span></li>`).join("")}</ul>`
        : `<div class="muted">${esc(t.noFindings)}</div>`}
      ${warnings.length
        ? `<div class="section-head">${esc(t.warningsHeading)} (${warnings.length})</div><ul class="clean">${warnings.map(w => `<li><span class="stamp-badge amber" style="padding:2px 8px;font-size:11.5px;">${esc(w.code)}</span> <code>${esc(w.file)}</code> — <span dir="auto">${esc(w.message)}</span></li>`).join("")}</ul>`
        : ""}
      <div class="tech-only">
        <div class="section-head">${esc(t.cmdOutHeading)}</div>
        ${cmds.length ? cmds.map(c => `<pre>$ ${esc(c.command)} [${esc(c.kind || c.adapter || "cmd")} • exit ${esc(c.exit_code)}]\n${esc(c.stdout || "")}\n${esc(c.stderr || "")}</pre>`).join("") : `<div class="muted">${esc(t.noVerify)}</div>`}
        <div class="section-head">${esc(t.hashesHeading)}</div>
        <pre>${esc(JSON.stringify(hashes, null, 2))}</pre>
      </div>
    `;
  }

  htmlOut += `
    <hr class="memo-divider" />
    <div class="section-head">${esc(t.noteHeading)}</div>
    <textarea id="humanNote" dir="auto" placeholder="${esc(t.notePlaceholder)}"></textarea>
    <div class="actions">
  `;

  const consDone = ((st.role_outputs || {}).consultants || {}).status === "completed";
  if (phase === "awaiting_approval" || phase === "awaiting_plan_audit") {
    if (st.active_approval_id && st.plan_decision === "approved") {
      htmlOut += `<span class="stamp-badge green">${esc(t.alreadyApproved)}</span>`;
    } else {
      htmlOut += `<button class="act btn-green" onclick="sendAction('approve_plan')">${esc(t.btnApprovePlan)}</button>`;
      if (selectedRoles.includes("consultants") && !consDone && phase !== "awaiting_plan_audit") {
        htmlOut += `<button class="act btn-navy" onclick="sendAction('request_plan_audit')">${esc(t.btnRequestAudit)}</button>`;
      }
      htmlOut += `<button class="act btn-red" onclick="sendAction('reject_plan')">${esc(t.btnRejectPlan)}</button>`;
    }
  } else if (phase === "plan_approved") {
    htmlOut += `<span class="stamp-badge green">${esc(t.alreadyApproved)}</span>`;
  } else if (phase === "awaiting_delivery_approval") {
    htmlOut += `<button class="act btn-green" onclick="sendAction('accept_delivery')">${esc(t.btnAcceptDelivery)}</button>`;
    htmlOut += `<button class="act btn-navy" onclick="sendAction('request_fixes')">${esc(t.btnRequestFixes)}</button>`;
  } else if (phase === "halted_3_strikes") {
    htmlOut += `<button class="act btn-navy" onclick="sendAction('reset_strikes')">${esc(t.btnResetStrikes)}</button>`;
    htmlOut += `<button class="act btn-red" onclick="sendAction('reject_plan')">${esc(t.btnRejectPlan)}</button>`;
  } else if (phase === "delivered") {
    htmlOut += `<span class="stamp-badge green">${esc(t.deliveredBanner)}</span>`;
  }

  const canRollback = phase !== "awaiting_approval" && phase !== "awaiting_plan_audit";
  if (snaps.length && canRollback) {
    htmlOut += `</div>
      <div class="rollback-row">
        <select id="snapSelect">
          ${snaps.slice().reverse().map(s => `<option value="${esc(s.id)}">${esc(s.id)} — ${esc(s.label)} (${esc(s.created_at)})</option>`).join("")}
        </select>
        <button class="act btn-amber" onclick="sendAction('rollback')">${esc(t.btnRollback)}</button>
      </div>`;
  } else {
    htmlOut += `</div>`;
  }

  document.getElementById("mainContent").innerHTML = htmlOut;

  if (activeStampAction) {
    showStamp(activeStampAction, false);
  } else if (phase === "delivered") {
    showStamp("accept_delivery", false);
  } else if (phase === "plan_approved" || (phase === "awaiting_approval" && st.active_approval_id && st.plan_decision === "approved")) {
    showStamp("approve_plan", false);
  }
}

async function sendAction(action) {
  const t = I18N[lang] || I18N.ar;
  const note = (document.getElementById("humanNote") || {}).value || "";
  const snapSel = document.getElementById("snapSelect");
  const snapshot_id = snapSel ? snapSel.value : "";
  const expected_plan_sha256 = (CTX.state && CTX.state.active_plan && CTX.state.active_plan.plan_sha256) || "";
  const buttons = document.querySelectorAll("button.act");
  buttons.forEach(b => b.disabled = true);

  try {
    const payload = { token: TOKEN, action, note, snapshot_id, expected_plan_sha256 };
    if (action === "approve_plan" || action === "request_plan_audit") {
      payload.selected_roles = selectedRoles;
      payload.agent_limit = agentLimit;
      payload.strict_terminal_mode = strictTerminalMode;
    }
    const res = await fetch("/api/action", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    const banner = document.getElementById("resultBanner");
    if (res.ok && data.ok) {
      showStamp(action, true);
      banner.className = "banner show ok";
      banner.textContent = t.actionDone;
    } else {
      banner.className = "banner show err";
      banner.textContent = t.actionErr + (data.error || res.statusText);
      buttons.forEach(b => b.disabled = false);
    }
  } catch (err) {
    const banner = document.getElementById("resultBanner");
    banner.className = "banner show err";
    banner.textContent = t.actionErr + err.message;
    buttons.forEach(b => b.disabled = false);
  }
}

// Scrub single-use token from browser address bar immediately
try {
  if (window.history && window.history.replaceState && window.location.search.includes("token=")) {
    window.history.replaceState({}, document.title, window.location.pathname);
  }
} catch (_) {}

render();
coverTimer = setTimeout(openCover, 600);
