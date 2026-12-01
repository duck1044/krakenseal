# KrakenSeal v2.0.0 — Security Boundaries, Language Matrix & Crew Contracts

This document maps every claim in KrakenSeal directly to the Python module that enforces it, and states explicitly what KrakenSeal **does** and **does not** enforce.

---

## 1. Threat Model & Non-Goals

- **What KrakenSeal IS:** A local cryptographic approval gate, PreToolUse hook enforcer, structured Evidence Court, and isolated Shadow Git Time Machine protecting developers against shortcut-taking, hallucinating, context-polluted, or out-of-scope AI coding agents.
- **What KrakenSeal IS NOT:** An OS-level kernel sandbox, container, or VM. Code executed under the same OS user account outside PreToolUse hooks (for example, arbitrary child processes spawned during approved test execution when `strict_terminal_mode` is disabled) runs with the user's OS privileges. The ultimate post-execution guarantee for shell side effects is `TimeMachine.diff_since(plan_baseline_snapshot_id)` inside `court.py` + 1-click undo-safe rollback.

---

## 2. Hook Call Tickets (`FULL_ENFORCEMENT` vs `ASSISTED_ORCHESTRATION`)

- **`FULL_ENFORCEMENT` (`hook_guard.py` + `security.py`):**
  When running in **Google Antigravity**, **Claude Code** (`matcher` covering `Write|Edit|...|Task|Agent|mcp__.*`), or **Hermes Agent** (`pre_tool_call` `matcher: ".*"`), `hook_guard.py` intercepts every KrakenSeal MCP call, blocks `blocked_conversation_ids` and `halted_3_strikes` sessions, and writes a single-use, 30-second HMAC-signed **Hook Call Ticket** bound to `(tool_suffix, args_sha256)` inside `~/.krakenseal/secrets/`. `mcp_server.py` consumes that ticket to obtain the unforgeable host `conversation_id`. Once `hook_seen == True`, `mcp_server.py` fails closed if a sensitive role tool (`submit_review`, `submit_plan_audit`, `submit_quorum_vote`) is invoked without a valid Hook Call Ticket.
- **`ASSISTED_ORCHESTRATION` (MCP-only clients without PreToolUse hooks):**
  When no Hook Call Ticket is present, KrakenSeal sets `enforcement_mode = "ASSISTED_ORCHESTRATION"`, displays an explicit warning badge in Gate UI, disables `quick_fix` auto-delivery (requiring human Gate UI acceptance), and never claims verified session independence.

---

## 3. Language & Test Verification Matrix (`court.py` + `verification.py`)

| Language / Runner | Syntax / Static Check | Anti-Cheat Inspection | Automated Test Counting |
|---|---|---|---|
| **Python (`unittest` / `pytest`)** | `ast.parse` (always enforced) | Full Python AST diff-only stub check, trivial assertion check, `tokenize` comment `TODO`/`FIXME`, and AST before/after `ASSERTIONS_DELETED` | **Structured:** stdlib `unittest_runner.py` JSON or `pytest --junitxml` written outside workspace |
| **JavaScript (`.js`, `.mjs`, `.cjs`)** | `node --check` when `node` is installed (`checked` vs `tool_not_installed`) | Diff-scoped heuristics for empty functions, `throw new Error("not implemented")`, `.skip`/`.todo`, comment `TODO`/`FIXME`, and non-blocking `ASSERTION_COUNT_WARNING` | **Structured** via `jest`/`vitest` `--json` when configured; otherwise `CUSTOM_CMD_PASSED` (`tests_detected = 0`) |
| **TypeScript (`.ts`, `.tsx`)** | Via `tsc --noEmit` in `verify_commands` | Same diff-scoped heuristics as JS (not a full TS AST parser) | **Structured** via `jest`/`vitest` `--json`; `tsc --noEmit` alone records `CUSTOM_CMD_PASSED` (`SYNTAX_ONLY`) |
| **Dart / Flutter (`.dart`)** | Via `dart analyze` in `verify_commands` | Scope & deliverable verification + non-blocking assertion warning | **Structured** via `dart test` / `flutter test` `--reporter=json` event stream |
| **Go / Rust** | Compiler via `go test` / `cargo test` | Scope & deliverable verification | **Structured** via `go test -json` event stream and cross-checked `cargo test` harness output |
| **Custom scripts / linters** | Exit code check (`shell=False`) | Metacharacters and inline `-c`/`-e` evals rejected | Never trusted for test counts (`CUSTOM_CMD_PASSED`, `tests_detected = 0`, `verdict = "SYNTAX_ONLY"`) |

---

## 4. The 11 Oceanic Crew Roles: Code-Enforced vs Prompt Coordination

### Code-Enforced Roles (9)
1. **Kraken (`manager`):** Read-only; proposes hashed plans (`propose_plan`) and opens final human delivery Gate UI (`finalize_delivery`).
2. **Consultants (`consultants` — conditional):** Enters `awaiting_plan_audit`; requires 3 blind independent `submit_plan_audit` artifacts from 3 distinct sessions before opening Gate UI (human override requires an explicit note if board verdict is `REVISE`).
3. **Dolphin (`dolphin`):** Dual-mode per-session lock: `mode="research"` (read-only + signed `submit_research_brief`) or `mode="task"` (disjoint `scoped_paths` checked against active parallel writers).
4. **White Dolphin (`white_dolphin`):** Zero-cost automatic postmortem memory (`lessons.json`) capturing fail->pass Court/Review transitions and injecting concise lessons into `PASSPORT.md` and `start_task`.
5. **Sharks (`implementer`):** Scoped write within `allowed_paths`; pins `plan_baseline_snapshot_id` once per approved plan.
6. **Whale Shark (`reviewer`):** Read-only; requires signed `submit_review` bound to `court_sha256` from a session distinct from all Implementer/Fixer sessions.
7. **Blue Shark (`fixer` — conditional):** Fresh-session surgical fixer; cumulative `fixer_attempts` increments on both Court failures and Reviewer `CHANGES_REQUIRED` verdicts (`max 3 -> Orca`).
8. **Orca (`orca` — conditional):** Fresh-session escalation specialist after 3 strikes or for complex tasks; records root cause via `submit_orca_resolution`.
9. **Ancient Whale (`ancient_whale` — conditional):** Dispute & contradiction arbiter (`open_contradiction_claim` + 3 blind independent `submit_quorum_vote` sessions; 2-of-3 quorum computed in code).

### Honest Prompt Coordination Roles (2)
10. **Blue Whale (`blue_whale`):** Read-only prompt-level executive coordinator, with optional programmatic DAG & parallel scope validation via `submit_execution_map`.
11. **Shrimp (`shrimp`):** Read-only prompt-level lightweight context summarizer/courier (write-blocked by `hook_guard.py`; does not claim cryptographic semantic equivalence of natural-language summaries).

- **`model_tier`:** Displayed as a recommended model tier; KrakenSeal does not claim to force host IDEs to switch model providers.
- **`agent_limit` & `max_delegations_per_task`:** Enforced on subagent delegation tool calls in `hook_guard.py` using auto-expiring 30-minute seat leases (released early on artifact submission or handoff so crashed subagents never deadlock a project).
