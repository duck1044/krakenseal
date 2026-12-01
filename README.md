# KrakenSeal (`v2.0.0`) — Local AI Oceanic Crew Gatekeeper, Evidence Court & Time Machine

[![CI](https://github.com/duck1044/krakenseal/actions/workflows/ci.yml/badge.svg)](https://github.com/duck1044/krakenseal/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**100% local · \$0 budget · Open source (MIT) · Zero external Python runtime dependencies · Cross-platform (Windows, macOS, Linux)**

> *Kraken commands your AI fleet — no agent touches your code without your **KrakenSeal**.*

<p align="center">
  <img src="docs/gate-ui-preview.png" alt="KrakenSeal TOP SECRET Plan Approval Dossier Gate UI (English with Arabic toggle)" width="780" />
</p>

KrakenSeal plugs locally into **Google Antigravity**, **Claude Code**, and **Hermes Agent** via standard **MCP + PreToolUse Hooks + Skills/Subagents** to provide verifiable engineering guardrails:
- **Signed Human Approval Gate (`gate_ui.py` + `security.py`):** Localhost **TOP SECRET Dossier** (`127.0.0.1:0` with strict `Content-Security-Policy` and `Host`/`Origin` loopback validation) where you review plain-language plans, customize the **11-Role Oceanic Crew**, set delegation limits, and optionally enable `strict_terminal_mode` before any file is edited.
- **Hook Call Tickets & Per-Session Isolation (`hook_guard.py` + `mcp_server.py`):** Short-lived HMAC-signed tickets prove caller `conversation_id` out-of-band from the PreToolUse hook to the stdio MCP server, isolating parallel read-only researchers/reviewers from scoped writers and automatically flagging MCP-only environments as `ASSISTED_ORCHESTRATION`.
- **Structured Evidence Court (`court.py` + `verification.py`):** Pins a single `plan_baseline_snapshot_id` per plan, verifies `deliverables` completeness, checks Python AST stubs/trivial assertions/AST assertion deletions and JS/TS heuristics, counts automated tests strictly from **structured runner outputs** (stdlib `unittest` JSON, out-of-workspace `pytest` JUnit XML, `dart test` / `jest` / `go test` JSON — never spoofable `1 passed` stdout), and enforces exact 3-set (`added`, `modified`, `deleted`) SHA-256 **TOCTOU** equality.
- **Prunable Shadow Git Time Machine (`timemachine.py`):** Never touches your real `.git` repository; pins baseline `.gitignore` rules so agents cannot hide files by editing `.gitignore`, preserves local `*.db`/`*.sqlite`/`*.log` files across rollbacks, skips reading unchanged files via racy-clean stat caching, and creates parentless `git commit-tree` snapshots so `git gc --prune=now` genuinely reclaims disk space.
- **40% Context Cap & Automatic Failure Memory (`state.py` + `passport.py`):** Resets shift character baselines cleanly across new transcript files, enforces cumulative 3-strike escalation across both Court failures and Reviewer rejections, and automatically records resolved defects into White Dolphin's `.krakenseal/lessons.json`.

---

## The 11-Role Oceanic Crew (Transparent Enforcement Matrix)

KrakenSeal separates **9 code-enforced roles** from **2 honest prompt-coordination roles** (marked visually in Gate UI):

| # | Role | Arabic Name | Enforcement | Real Contract & Gate Effect |
|---:|---|---|---|---|
| 0 | **Kraken** (`kraken` / `manager`) | كراكن — المدير العام للمكتب | 🔒 Code-Enforced | Read-only chief intake; proposes hashed plans (`propose_plan`) and opens final human delivery gate |
| 1 | **Consultants** (`consultants`) | الاستشاريون (مجلس الـ 3) | 🔒 Code-Enforced *(Conditional)* | Enters `awaiting_plan_audit`; 3 blind independent sessions call `submit_plan_audit` before Gate UI opens |
| 2 | **Dolphin** (`dolphin`) | الدلفين — البحث والمهام المتوسطة | 🔒 Code-Enforced | Dual-mode: read-only cited research (`submit_research_brief`) or disjoint `scoped_paths` task execution |
| 3 | **White Dolphin** (`white_dolphin`) | الدلفين الأبيض — ذاكرة الأخطاء والحلول | 🔒 Code-Enforced *(Auto)* | Zero-cost automatic `lessons.json` memory capturing fail->pass fixes and injecting them into `PASSPORT.md` & `start_task` |
| 4 | **Sharks** (`sharks` / `implementer`) | القروش — المنفّذون | 🔒 Code-Enforced | Scoped write inside `allowed_paths`; pins `plan_baseline_snapshot_id` once per approved plan |
| 5 | **Whale Shark** (`whale_shark` / `reviewer`) | قرش الحوت — المراجع | 🔒 Code-Enforced | Read-only; requires signed `submit_review` bound to `court_sha256` from an independent session |
| 6 | **Blue Shark** (`blue_shark` / `fixer`) | القرش الأزرق — المُصلِح | 🔒 Code-Enforced *(Conditional)* | Fresh-session surgical fixer; cumulative `fixer_attempts <= 3` across Court & Reviewer rejections |
| 7 | **Orca** (`orca`) | حوت الأوركا — قائد المهام المعقدة | 🔒 Code-Enforced *(Conditional)* | Fresh-session specialist for complex tasks & 3-strike escalations (`submit_orca_resolution`) |
| 8 | **Ancient Whale** (`ancient_whale`) | الحوت القديم — كاشف التناقضات | 🔒 Code-Enforced *(Conditional)* | Triggered on disputes (`open_contradiction_claim`); 3 blind independent sessions vote via `submit_quorum_vote` (2-of-3 quorum) |
| 9 | **Blue Whale** (`blue_whale`) | الحوت الأزرق — المدير التنفيذي | 📋 Prompt Role *(+ Optional DAG Check)* | Read-only executive coordinator; optional `submit_execution_map` checks DAG cycles & parallel scope conflicts |
| 10 | **Shrimp** (`shrimp`) | الروبيان — ملخّص ومراسل خفيف | 📋 Prompt Role | Read-only lightweight context summarizer/courier saving context tokens between sessions |

See [`docs/SECURITY_BOUNDARY.md`](docs/SECURITY_BOUNDARY.md) for the full threat model, language verification matrix, and non-goals (KrakenSeal is an application-level workflow gatekeeper, not an OS-level sandbox).

---

## Supported Environments (Honest Compatibility Matrix)

| Environment | Mode | What Is Enforced | Known Limits |
|---|---|---|---|
| **Google Antigravity** | `FULL_ENFORCEMENT` | Plan gate, per-session scope lock, Hook Call Tickets, Evidence Court, Time Machine, 40% estimated context cap, 14 MCP tools | Open a **new chat** (or reload MCP) after `krakenseal init` so MCP tools attach |
| **Claude Code** | `FULL_ENFORCEMENT` | Plan gate, per-session scope lock, Hook Call Tickets (`mcp__.*` matcher), Evidence Court, Time Machine, **exact** 40% token cap | Auto-configured via `.mcp.json` + `.claude/settings.json` |
| **Hermes Agent** | `FULL_ENFORCEMENT` | Plan gate, cross-CWD secret & terminal guard, Hook Call Tickets, Evidence Court, Time Machine | Hermes does not pass `transcript_path` to hooks yet, so automatic 40% metering relies on manual handoff |
| **MCP-only IDEs** *(Cursor, Windsurf, Cline, etc.)* | `ASSISTED_ORCHESTRATION` | Gate UI, Evidence Court, Time Machine, `PASSPORT.md` via stdio MCP (`quick_fix` auto-delivery disabled) | Without a PreToolUse hook adapter, file-edit locking and session independence are not hook-enforced |

---

## Quick Install

### Not a developer? Let your AI install it for you
Open your AI coding assistant (**Antigravity**, **Claude Code**, or **Hermes**), paste this repository's GitHub URL, and send:

```text
Install krakenseal from https://github.com/duck1044/krakenseal on my machine, initialize it in my current project folder (`krakenseal init`), and run `krakenseal doctor` to confirm all checks pass.
```

Or unzip the repository and run:
- **Windows (PowerShell):** `powershell -ExecutionPolicy Bypass -File .\install.ps1`
- **macOS & Linux:** `bash ./install.sh`

### For Developers (1-Command CLI Install)

Requires **Python 3.10+** (zero third-party runtime dependencies).

```bash
uv tool install git+https://github.com/duck1044/krakenseal.git
# Or with pipx:
pipx install git+https://github.com/duck1044/krakenseal.git
```

---

## Initialize Any Project

```bash
cd /path/to/your-project
krakenseal init          # configures Antigravity + Claude Code + Hermes snippet
krakenseal doctor        # live cross-platform MCP (14 tools), Hook Ticket, Time Machine & Gate UI self-test
krakenseal ui --demo     # preview the TOP SECRET Dossier & 11-Role Oceanic Crew picker safely
```

---

## Everyday Commands

| Command | What it does |
|---|---|
| `krakenseal init` | Configures `.krakenseal/`, Shadow Git Time Machine, Antigravity plugin, Claude Code hooks/MCP, 11 Oceanic roles, and Hermes snippet |
| `krakenseal doctor` | Self-tests Python, UTF-8, Time Machine, 14-tool MCP stdio handshake, multi-protocol Hook Guard, and Gate UI |
| `krakenseal status` | Displays the live `.krakenseal/PASSPORT.md` summary |
| `krakenseal ui` | Opens (or prints for headless Linux/SSH) the authenticated local **TOP SECRET Dossier** Gate UI (`127.0.0.1`) |
| `krakenseal ui --demo` | Opens a safe temporary demo dossier without needing an initialized project |
| `krakenseal approve` | Human terminal fallback to cryptographically sign a plan or delivery approval |
| `krakenseal reject` | Human terminal fallback to reject a plan or request fixes |
| `krakenseal rollback [id]` | Undo-safe human rollback to `plan_baseline_snapshot_id` (creates a `pre-rollback` safety snapshot first and preserves local `*.db`/`*.log` files) |

---

## Single-File Brand Renaming (`< 2 minutes`)

All identifiers (`APP_NAME`, `DISPLAY_NAME`, `STATE_DIR`, `CLI_COMMAND`, `MCP_SERVER_NAME`, `HOOK_KEY`, `USER_CONFIG_DIR`, `ENV_PREFIX`, `GIT_REF_PREFIX`) live in [`src/krakenseal/brand.py`](src/krakenseal/brand.py).

---

## Running Tests

```bash
PYTHONPATH=src python3 -X utf8 -m unittest discover -s tests -v
```

## Author

Created by **Ahmed Al-Rashidi (أحمد الرشيدي)**
- GitHub: [@duck1044](https://github.com/duck1044)
- X (Twitter): [@duck_1044](https://x.com/duck_1044)

## License

[MIT](LICENSE)
