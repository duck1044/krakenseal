# KrakenSeal (`v1.0.1`) — Local AI Oceanic Crew Gatekeeper, Evidence Court & Time Machine

[![CI](https://github.com/duck1044/krakenseal/actions/workflows/ci.yml/badge.svg)](https://github.com/duck1044/krakenseal/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**100% local · $0 budget · Open source (MIT) · Zero external Python runtime dependencies · Cross-platform (Windows, macOS, Linux)**

> *Kraken commands your AI fleet — no agent touches your code without your **KrakenSeal**.*

KrakenSeal plugs locally into **Google Antigravity**, **Claude Code**, and **Hermes Agent** via standard **MCP + PreToolUse Hooks + Skills/Subagents** to protect founders and developers from:
- AI agents editing files before a human stamps a plain-language plan in a local **TOP SECRET Dossier** approval gate (with a collapsible **11-Role Oceanic Crew & Agent Limit** picker),
- Stub code (`pass`, `...`, `NotImplementedError`, single- or multi-line empty JS/TS functions), `# TODO` placeholders, trivial/fake assertions (`assert True`, `self.assertTrue(True)`), deleted test assertions, and post-verification tampering (**TOCTOU**),
- Polluted context loops (enforces a **40% context window cap** with model-aware window sizing + clean handoffs + **fresh-context Blue Shark / Orca** isolation),
- Runaway retries (**code-enforced 3-strike circuit breaker** escalating directly to **Orca**),
- Broken projects with no instant undo (**batched isolated Shadow Git Time Machine** stored safely outside OneDrive/iCloud, with automatic `pre-rollback` safety snapshots and pure-Python ZIP fallback),
- Tool lock-in (auto-generated concise `.krakenseal/PASSPORT.md` lets you switch seamlessly between Antigravity, Claude Code, and Hermes Agent).

---

## The 11-Role Oceanic Crew (Code-Enforced Permissions)

| # | Role | Arabic Name | Permissions & Enforcement |
|---:|---|---|---|
| 0 | **Kraken** (`kraken` / `manager`) | كراكن — المدير العام للمكتب | Read-only chief intake & founder proxy (interviews on scope, budget, project type, agent limit) |
| 1 | **Blue Whale** (`blue_whale`) | الحوت الأزرق — المدير التنفيذي | Read-only frontier executive director coordinating crew & escalations |
| 2 | **Orca** (`orca`) | حوت الأوركا — قائد المهام المعقدة | Frontier scoped-write + fresh-context isolation; takes over complex tasks & 3-strike escalations |
| 3 | **Sharks** (`sharks` / `implementer`) | القروش — المنفّذون | Scoped-write strictly inside `allowed_paths`; builds production code & real tests |
| 4 | **Whale Shark** (`whale_shark` / `reviewer`) | قرش الحوت — المراجع | Strictly read-only higher-tier auditor checking Sharks & re-verifying Blue Shark fixes |
| 5 | **Blue Shark** (`blue_shark` / `fixer`) | القرش الأزرق — المُصلِح | Fresh-context scoped-write fixer (max 3 attempts -> escalates to Orca) |
| 6 | **Dolphin** (`dolphin`) | الدلفين — البحث والمهام المتوسطة | Fast research, verification, and small/medium scoped tasks |
| 7 | **White Dolphin** (`white_dolphin`) | الدلفين الأبيض — ناقل الأخطاء والحلول | Strictly read-only lesson broadcaster briefing Sharks on past failures & verified fixes |
| 8 | **Shrimp** (`shrimp`) | الروبيان — مراسل الشركة | Strictly read-only verbatim courier relaying messages to/from Blue Whale |
| 9 | **Ancient Whale** (`ancient_whale`) | الحوت القديم — كاشف التناقضات | Isolated frontier read-only claim/contradiction verifier (**2-of-3 quorum** required) |
| 10 | **Consultants** (`consultants`) | الاستشاريون (مجلس الـ 3) | 3 frontier read-only advisors auditing & scoring the plan before execution |

---

## Supported Environments (Honest Compatibility Matrix)

| Environment | Enforcement Level | What Works | Known Limits |
|---|---|---|---|
| **Google Antigravity** | **Full** (MCP + `PreToolUse` Hook + Plugin) | Plan approval gate, scope lock, Evidence Court, Time Machine, 40% estimated context cap, 11 Oceanic subagents | Open a **new chat** (or reload MCP) after `krakenseal init` so the 7 MCP tools attach |
| **Claude Code** | **Full** (MCP + `PreToolUse` Hook) | Plan approval gate, scope lock, Evidence Court, Time Machine, **exact** 40% token context cap | Auto-configured via `.mcp.json` + `.claude/settings.json` |
| **Hermes Agent** | **Full Gate + Court** (MCP + `pre_tool_call` Hook) | Plan approval gate, cross-CWD secret & terminal guard, Evidence Court, Time Machine | Hermes does not pass `transcript_path` to hooks yet, so automatic 40% metering relies on manual handoff |
| **Other MCP-only IDEs** *(Cursor, Windsurf, Cline, Copilot, etc.)* | **Partial** (MCP tools only — no built-in `PreToolUse` lock yet) | Gate UI, Evidence Court, Time Machine, `PASSPORT.md` via stdio MCP | Without a native `PreToolUse` hook adapter, file-edit locking depends on agent compliance rather than hard blocking |

**OS Support:** Python **3.10+** on **Windows**, **macOS**, and **Linux** (stdlib-only, OS-native shadow cache paths, CI-tested across all 3 OSes via GitHub Actions).

---

## Quick Install

### Not a developer? Let your AI install it for you
Open your AI coding assistant (**Antigravity**, **Claude Code**, or **Hermes**), paste this repository's GitHub URL, and send:

```text
Install krakenseal from https://github.com/duck1044/krakenseal on my machine, initialize it in my current project folder (`krakenseal init`), and run `krakenseal doctor` to confirm all checks pass.
```

Or click the green **`<> Code` -> `Download ZIP`** button on GitHub, unzip it, open a terminal inside the unzipped folder, and run one line (standalone install — safe to delete the ZIP folder afterward):

- **Windows (PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\install.ps1
  ```
- **macOS & Linux:**
  ```bash
  bash ./install.sh
  ```

### For Developers (1-Command CLI Install)

Requires **Python 3.10+** (zero third-party runtime dependencies).

```bash
# Install directly from GitHub with uv (recommended — isolated CLI tool):
uv tool install git+https://github.com/duck1044/krakenseal.git

# Or with pipx:
pipx install git+https://github.com/duck1044/krakenseal.git

# Or from a local git clone (pass --editable / -Editable for local development):
git clone https://github.com/duck1044/krakenseal.git
cd krakenseal
bash ./install.sh --editable                                        # macOS / Linux
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Editable    # Windows
```

---

## Initialize Any Project (1 Command)

```bash
cd /path/to/your-project
krakenseal init          # sets up Antigravity + Claude Code + Hermes snippet
krakenseal doctor        # runs live cross-platform MCP, Hook, Time Machine & Gate UI checks
```

Want to preview the **TOP SECRET Dossier** Gate UI & collapsible 11-Role Oceanic Crew picker right away without initializing a project?
```bash
krakenseal ui --demo
```

> **Important for Google Antigravity:** After running `krakenseal init` in a workspace, **open a NEW chat** (or reload MCP servers) in that workspace so Antigravity connects all 7 KrakenSeal MCP tools alongside the PreToolUse hook.

Use `--target antigravity`, `--target claude`, or `--target hermes` to target a single environment. For **Hermes Agent**, merge the generated `.krakenseal/hermes_config_snippet.yaml` block (`matcher: ".*"`) into your Hermes `config.yaml` and approve the hook once (`hermes chat --accept-hooks`).

---

## Everyday Commands

| Command | What it does |
|---|---|
| `krakenseal init` | Configures `.krakenseal/`, Shadow Git Time Machine, Antigravity plugin, Claude Code hooks/MCP, 11 Oceanic roles, and Hermes snippet |
| `krakenseal doctor` | Self-tests Python, UTF-8, Time Machine, MCP stdio handshake, Antigravity/Claude/Hermes + Cross-CWD Hook Guard, and Gate UI |
| `krakenseal status` | Displays the live `.krakenseal/PASSPORT.md` summary |
| `krakenseal ui` | Opens (or prints for headless Linux/SSH) the authenticated local **TOP SECRET Dossier** Gate UI (`127.0.0.1`) |
| `krakenseal ui --demo` | Opens a safe temporary demo dossier without needing an initialized project |
| `krakenseal approve` | Human terminal fallback to cryptographically sign a plan or delivery approval |
| `krakenseal reject` | Human terminal fallback to reject a plan or request fixes |
| `krakenseal rollback [id]` | Undo-safe human rollback (always creates a `pre-rollback` safety snapshot first!) |

---

## Key Architecture & Honest Security Boundaries

1. **Out-of-Band Human Approval (`security.py` + `gate_ui.py` + `hook_guard.py`):**
   - Per-project HMAC-SHA256 secret and SHA-256 hashed single-use CSRF nonces are stored **outside the workspace** (`~/.krakenseal/secrets/`, `0o600` on macOS/Linux) with cross-platform file locking (`msvcrt` / `flock`), purpose binding, and `plan_sha256` bait-and-switch protection.
   - Unconditional pre-workspace Hook Guard blocks cross-CWD reads of secrets/shadows, `terminal`/`execute_code` scope bypasses, direct `localhost` Gate UI calls, and agent attempts to invoke internal human-only signing APIs or CLI commands (`approve`, `reject`, `rollback`, `ui`).
   - Separated offline **TOP SECRET Dossier** Gate UI (`templates/ui/`) includes user-controlled **Arabic / English**, **Simple / Technical**, and a collapsible **Oceanic Crew & Agent Limit** picker.
   - *Honest boundary:* PreToolUse hooks + HMAC keys are a strong engineering guardrail against hasty, hallucinating, or shortcut-taking agents; they are not an OS-level sandbox against intentionally adversarial code running under the same OS user account.
2. **Evidence Court (`court.py`):**
   - Diff-only inspection: checks `allowed_paths` scope creep, Python AST stubs & trivial tests, single- and multi-line JS/TS empty stubs with exact line numbers, comment-only `TODO`/`FIXME`, deleted assertions, locked `shell=False` verification commands (blocking shell chains and flagged `-c`/`-e` inline evals), honest `SYNTAX_ONLY` amber badge whenever `0` automated tests run, and fail-closed SHA-256 **TOCTOU** verification.
3. **Time Machine (`timemachine.py`):**
   - Never touches your real `.git` folder, `HEAD`, branches, or hooks.
   - Uses batched `git cat-file --batch` (O(1) git processes regardless of repo size), excludes `.next`/`target`/`vendor`/`node_modules`/`.venv`, prunes old snapshots automatically, and falls back to pure-Python ZIP snapshots if `git` is unavailable.
4. **Enforced Presets & 40% Context Cap (`mcp_server.py` + `hook_guard.py`):**
   - `quick_fix`: 1 human plan stamp + passing Court + TOCTOU -> auto-delivers with zero second popup (instant undo still ready via Time Machine).
   - `fast` / `balanced` / `full_ocean`: enforces mandatory read-only **Whale Shark** review before final delivery and 3-strike escalation to **Orca**.

---

## Single-File Brand Renaming (`< 2 minutes`)

All identifiers (`APP_NAME`, `DISPLAY_NAME`, `STATE_DIR`, `CLI_COMMAND`, `MCP_SERVER_NAME`, `HOOK_KEY`, `USER_CONFIG_DIR`, `ENV_PREFIX`) live in a single file:

- [`src/krakenseal/brand.py`](src/krakenseal/brand.py)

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
