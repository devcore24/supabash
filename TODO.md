# Supabash Release Checklist

The immediate goal is a credible, bounded Beta release of the existing audit-and-report workflow. We are not treating every past idea as a requirement for completion.

The [release scope and known limitations](docs/release-scope.md) define what is included and what remains unvalidated.

## Active priorities

- [ ] **Validate one clean-install workflow.** Record the Linux/WSL setup, selected tool versions, Doctor results, authorized lab command, and generated reports. Include a separate standalone-terminal check for the experimental Codex backend.
- [ ] **Close report-trust gaps in the advertised coverage.** Distinguish observations from verified findings and failed/skipped checks from clean results. Review framework-version references. Fix NetExec installation/authentication interpretation before advertising that optional path as validated, or keep it explicitly outside release coverage.
- [ ] **Publish a small reproducible benchmark.** Include vulnerable, protected, and tool-error cases; independent expected outcomes; false positives and missed findings; and runtime/cost measurements where applicable. Existing report fixtures alone do not satisfy this.
- [ ] **Package and demonstrate the release.** Pass offline tests and CI, test a wheel in a fresh environment, publish sanitized sample evidence/reports and exact reproduction instructions, then choose a release version/tag.

These boxes are release acceptance checks, not a list of missing implementations: several building blocks already exist but still need end-to-end validation.

### Completed slice: result correctness and local lab safety

- [x] Reject malformed Trivy output instead of turning it into a successful empty scan.
- [x] Parse NetExec host-prefixed authentication/admin markers and share permissions; keep accepted access informational rather than automatically HIGH or a compliance gap.
- [x] Assign report-local result IDs and link findings to the exact producing run, preserving provenance when duplicate observations are suppressed.
- [x] Expose completed/partial/failed/skipped execution states in reports and reject mismatched evidence references in lint.
- [x] Pin lab images by digest, bind published ports to loopback, and lower integration-test Nuclei defaults to 20 requests/second.
- [x] Add offline positive, negative, malformed-output, provenance, persistence/hash, and lab-configuration regressions.

Local validation: **907 tests passed, 6 opt-in tests skipped**; strict report lint, the existing fixture benchmark gate, and a loopback-only mock smoke check passed. See the [validation snapshot and reproduction commands](docs/report-quality.md#validation-snapshot-result-correctness-and-lab-safety-slice). CI and broader live coverage are separate acceptance checks.

This slice does not close the broader release gates above. Next: a small live vulnerable/protected/error benchmark with independent expectations and sanitized reports; framework-version cleanup and NetExec installation/live AD validation remain open.

## Scope freeze

No new arsenal, provider expansion, UI rewrite, plugin/MCP layer, autonomous code patching, or hosted SaaS is required to finish this release. New proposals should justify why they are necessary for the validated workflow before entering the active checklist.

Commercial next step, if pursued: test a fixed-scope, reviewed technical-readiness service with real customer demand before building multi-tenant infrastructure. No claim of automated certification or unattended compliance assurance.

## Historical notes and deferred ideas

The notes below preserve previous implementation history and ideas. Their original “Current”, “Next”, and “Planned” labels are historical; they do not override the active priorities above or imply that every unchecked item will ship.

<details>
<summary>Previous phases and tool wishlist</summary>

## 🎯 Phase 11: Autonomous Agentic Audit Kernel (Current)
*Goal: make `ai-audit` behave like a true iterative security analyst loop (observe → reason → act → reassess), prioritizing adaptive autonomy over fixed list execution.*

- [x] **Iterative best-next-action loop (single-step planning)**
    - [x] Change planner behavior to select one highest-value next action per cycle (instead of broad batches).
    - [x] Re-plan after each action using newly collected evidence.
    - [x] Prevent repetitive low-yield actions with explicit duplicate/saturation guards.
- [x] **Hypothesis-driven action schema**
    - [x] Extend planner action schema with `hypothesis`, `expected_evidence`, and `priority`.
    - [x] Capture these fields in stored agentic actions for audit reasoning transparency.
    - [x] Add parsing/validation fallbacks so older planner responses continue to work.
- [x] **Decision Trace + Replay JSON artifact**
    - [x] Persist an `ai_audit.decision_trace` in report JSON (planner candidates, chosen action, outcome signal, critique).
    - [x] Emit sidecar replay file per run (`<slug>-replay.json`) with ordered steps and run context.
    - [x] Link replay artifact in report output for easy rerun/reconstruction.
- [x] **Autonomous post-action critique**
    - [x] Add deterministic post-action signal extraction (new findings count, target expansion, skip/failure reason class).
    - [x] Feed critique summary back into next planning cycle.
    - [x] Stop early when evidence gain saturates or planner explicitly signals stop.
- [x] **Shared runtime path for `ai-audit` and chat `/audit`**
    - [x] Ensure both entry points use the same iterative agent loop implementation.
    - [x] Keep status events/progress messaging aligned across CLI and chat.
- [x] **Regression tests for autonomous loop**
    - [x] Unit tests for action normalization with new schema fields.
    - [x] Tests for replay artifact creation and markdown visibility.
    - [x] Tests for iteration behavior (one primary action per cycle + replan).

---

## 🎯 Phase 12: Agentic Reliability & Traceability (Current)
*Goal: harden real-world LLM/tool behavior while keeping reports reviewer-friendly and auditable.*

- [x] **LLM provider/model compatibility fallback**
    - [x] Auto-retry LLM completion/tool-calls without `temperature` when model/provider rejects that parameter.
    - [x] Add tests for normal chat and tool-calling fallback behavior.
- [x] **Replay + reasoning artifacts parity**
    - [x] Add human-readable replay sidecar (`<slug>-replay.md`) in addition to JSON.
    - [x] Add explicit LLM trace sidecars (`<slug>-llm-trace.json` and `<slug>-llm-trace.md`).
    - [x] Link both traces in the main report.
- [x] **Planner replan robustness**
    - [x] Replan once with exclusions when only already-covered actions are proposed.
    - [x] Expand exclusion set to include baseline + prior agentic covered web actions.
    - [x] Surface replan decision details in report decision-trace highlights.
- [x] **Summary/report consistency fixes**
    - [x] Reconcile summary severity with detailed findings (prevent CRITICAL mismatch).
    - [x] Ensure CRITICAL tool findings are represented in summary findings when missing.
    - [x] Improve summary notes to include direct agentic `ffuf` activity (not fallback-only).
- [ ] **Next hardening step (high ROI)**
    - [ ] Generalize summary notes for all agentic tools (`tool`, `target`, `delta`) so operator gets consistent per-action change summaries beyond `ffuf`.
    - [x] Add report consistency test that asserts Summary/Detailed severity tables cannot diverge on CRITICAL presence.
    - [ ] Add planner regression test for “second replan still covered” to ensure graceful stop without noisy repeat loops.

---

## 🎯 Phase 13: Signal Economy & Coverage Quality (Current)
*Goal: keep broad reconnaissance coverage while reducing redundant low-yield actions and improving target prioritization for any host/domain.*

- [x] **Fast discovery before service detection**
    - [x] Add optional fast open-port stage (`rustscan`, `masscan` fallback) before nmap `-sV`.
    - [x] Scope nmap service detection to discovered ports when signal is present.
    - [x] Fall back to full nmap when fast-targeted nmap fails.
- [x] **Broad-first web vulnerability strategy**
    - [x] Run one broad nuclei pass over deduplicated live web targets (multi-target input).
    - [x] Tag broad pass results and preserve traceability in report artifacts.
    - [x] Keep per-target deep scans focused on prioritized top web targets.
- [x] **Agentic anti-repeat hardening**
    - [x] Add repeat-policy filtering by tool/target/low-signal history.
    - [x] Add diminishing-returns stopping when recent novelty is low.
    - [x] Replan once with exclusions when candidates are blocked/covered.
- [x] **Domain expansion chain strengthening**
    - [x] Bound `subfinder` candidate intake and promotion caps.
    - [x] Validate promoted hosts with optional DNS resolution checks.
    - [x] Keep promoted targets in-scope before feeding `httpx`/web tooling.
- [ ] **Next hardening step (high ROI)**
    - [x] Add canonical finding dedup key (`tool/template/host/path/severity + normalized evidence`) and expose duplicate-rate metrics in run metadata.
    - [x] Add novelty scoring based on risk-class gain (not raw finding count) to improve stop/continue decisions.
    - [x] Add coverage-debt pivots that synthesize endpoint-level `httpx` / `browser_use` / `nuclei` follow-ups from unresolved high-risk clusters.
    - [x] Add browser-use validation/fallback scoring so discovery-only or incomplete browser runs do not over-close risk.
    - [x] Add post-closure early-stop + TLS-only `sslscan` gating to reduce low-value tail actions.
    - [x] Reduce duplicate report noise by suppressing repeated low-signal `INFO` nuclei findings while preserving raw evidence artifacts.
    - [x] Collapse closely related endpoint-level high-risk findings into coarser planner clusters so one exposed surface does not inflate coverage debt.
    - [x] Add a reusable SOC2/PCI-aware quality-gate evaluator for lint errors, duplicate rate, action count, high-risk yield, expected risk classes/titles, and open-cluster budgets.
    - [ ] Add benchmark quality gates (time, actions, duplicate rate, CRITICAL/HIGH yield) across SOC2 + PCI regression runs.
    - [ ] Extend planner-cluster merge heuristics across adjacent surfaces when they share the same exposure family but differ by path/scheme/product fingerprint.

---

## 🎯 Phase 14: AI / LLM Security Expansion (Planned)
*Goal: evolve `ai-audit` into a universal AI security workflow for GenAI, agent, RAG, browser-agent, and MCP targets without adding command clutter.*

- [ ] **Keep one main AI audit workflow**
    - [ ] Reuse `ai-audit` and chat as the main operator interface instead of adding many new AI-specific commands.
    - [ ] Let the planner infer whether a run is acting in a red-team, blue-team, benchmark, or regression role.
    - [ ] Keep AI security work modular internally, not command-heavy externally.
- [ ] **Add AI target modeling**
    - [ ] Identify target classes such as chatbot, RAG app, tool-using agent, browser agent, coding agent, API wrapper, and MCP-connected system.
    - [ ] Capture target capabilities, sinks, trust boundaries, and retrieval/tool context in run metadata.
- [ ] **Add AI attack corpus ingestion**
    - [ ] Ingest external prompt / jailbreak corpora such as L1B3RT4S as payload sources and mutation seeds.
    - [ ] Normalize payloads by tactic family instead of storing them as one-off prompt files.
    - [ ] Keep this layer provider-aware but framework-agnostic.
- [ ] **Add sink-aware exploit validation**
    - [ ] Evaluate whether model output reaches real sinks such as shell, SQL, browser/HTML, markdown, tool calls, secrets, or data exfiltration paths.
    - [ ] Score impact based on exploitability, not only model compliance with a prompt.
- [ ] **Cover current OWASP GenAI risk families**
    - [ ] Prioritize prompt injection, improper output handling, sensitive information disclosure, tool misuse, and retrieval/memory poisoning.
    - [ ] Map findings to current OWASP GenAI 2025 terminology instead of older naming.
- [ ] **Expand into agent / MCP security**
    - [ ] Add scenarios for tool-call hijacking, approval bypass, unsafe autonomous actions, MCP misuse, and agent runtime abuse.
    - [ ] Add replayable evidence for tool invocation chains and downstream effects.
- [ ] **Build blue-team validation and regression**
    - [ ] Replay successful attacks after prompt, policy, or application changes.
    - [ ] Validate guardrails such as prompt isolation, schema enforcement, auth gating, output sanitization, and secret redaction.
- [ ] **Track modern reference frameworks**
    - [ ] Keep strategy aligned with OWASP GenAI, OWASP agentic guidance, and MITRE ATLAS.
    - [ ] Benchmark ideas and payload sources against projects like PyRIT, garak, promptfoo, Inspect, LLM Guard, and PurpleLlama.

---

## 🎯 Phase 15: Agentic Audit QA, Chat Control Plane, and Benchmarks (Planned)
*Goal: make Supabash smarter at the decision and report layers while keeping raw evidence deterministic and making chat/TUI the primary operator interface.*

- [ ] **Fix deterministic evidence and report hygiene bugs first**
    - [ ] Remove malformed URL artifacts before they reach persisted findings or summaries.
    - [ ] Reconcile summary/detail severity mismatches from canonical finding clusters.
    - [ ] Suppress or down-rank speculative discovery noise such as validated `404` paths and synthetic same-origin dead endpoints.
    - [ ] Improve browser fallback normalization so observations and discoveries are clearly separated.
- [ ] **Add deterministic report lint**
    - [x] Build a post-run lint layer that validates summary/detail consistency, malformed URLs, cluster closure correctness, broken evidence references, and likely-noise discoveries.
    - [x] Emit dedicated lint artifacts such as `report_lint.json` and `report_lint.md`.
    - [x] Fail benchmark scenarios when critical lint violations are present.
- [ ] **Add structured LLM report QA overlay**
    - [ ] Add an LLM review step that critiques summaries, prioritization, wording, and likely missed top findings.
    - [ ] Restrict the LLM to structured patch output only; do not allow it to rewrite raw evidence directly.
    - [ ] Build final reports from raw evidence + deterministic normalization + approved QA overlays.
- [ ] **Build a SOC2 benchmark matrix first**
    - [x] Add initial SOC2 positive and PCI protected report/expectations fixtures and execute them in CI.
    - [ ] Define positive vulnerable scenarios for secret exposure, unauthenticated data-plane access, monitoring/config exposure, metrics exposure, object-store exposure, and debug leakage.
    - [ ] Define negative protected scenarios for the same service families.
    - [ ] Define mixed multi-service scenarios to catch cross-service closure and target-selection bugs.
    - [ ] Add report-quality fixture scenarios containing known malformed/noisy artifacts.
- [ ] **Define run quality thresholds**
    - [ ] Score high-risk cluster recall, false-positive high-risk rate, closure correctness, summary fidelity, malformed artifact rate, duplicate rate, action efficiency, and stability impact.
    - [x] Emit machine-readable benchmark score artifacts.
    - [x] Use benchmark thresholds to gate future changes for SOC2 first, then extend to PCI and other profiles.
- [ ] **Rework chat/TUI into the main operator control plane**
    - [ ] Add natural-language intent routing so users can request audits without knowing exact commands.
    - [ ] Make chat infer workflow, target, compliance profile, and mode where possible, then propose a concrete run for confirmation.
    - [ ] Keep chat and CLI on the exact same underlying audit runtime and result artifacts.
    - [ ] Add analyst-style post-run review in chat: strongest findings, confidence, QA issues, and next steps.
- [ ] **Move toward a more Codex-like internal agent loop**
    - [ ] Keep the current deterministic execution core, but strengthen planner -> executor -> critic -> replan behavior.
    - [ ] Add internal modules such as `intent_router`, `audit_planner`, `audit_critic`, `report_lint`, `report_qa`, `benchmark_runner`, and `chat_control_plane`.
    - [ ] Borrow agent patterns from Codex-like systems at the architecture level, not by replacing the scanner runtime.

---

## 🎯 Phase 9: Readiness Report Clarity Sprint (Current)
*Goal: make Supabash readiness reports clearer and more auditor-usable than manual experimental reports while staying deterministic.*

- [x] **Correlate and de-duplicate key findings in summary**
    - [x] Merge equivalent findings from multiple tools into one canonical summary finding.
    - [x] Preserve tool corroboration as merged evidence bullets (instead of repeating findings).
    - [x] Add deterministic grouping rules and keep stable ordering.
- [x] **Attach explicit evidence references to key findings**
    - [x] Include direct artifact references (`evidence/...`) where available.
    - [x] Include manifest linkage guidance for each key finding.
- [x] **Improve compliance coverage matrix evidence attribution**
    - [x] Ensure matrix rows cite tools that actually produced evidence in the run.
    - [x] Avoid stale/default evidence sources in compliance rows.
    - [x] Prevent false-positive evidence attribution when a tool run is successful but has no meaningful exposure signal.
- [x] **Tighten SOC2 mapping quality**
    - [x] Add mapping rationale + confidence for summary-level findings.
    - [x] Continue using softened wording (`Potential Gap`, `Requires Validation`).
    - [x] Remove duplicate compliance label rendering (`Potential Gap: Potential Gap: ...`).
- [x] **Add explicit “Not Assessable Automatically” section**
    - [x] List SOC2 areas that network/web scans cannot validate automatically.
    - [x] Keep this section deterministic and profile-aware.
- [x] **Add action-oriented closure section**
    - [x] Add deterministic `Recommended Next Actions` to improve audit-readability and remediation handoff.
- [x] **Reduce detailed findings noise while preserving traceability**
    - [x] Add correlated-view hints for repeated findings with same endpoint/control signal.
    - [x] Keep full raw evidence in manifest artifacts.
- [x] **Maintain format parity (MD/HTML/PDF)**
    - [x] Ensure summary + matrix sections render identically across formats.
    - [x] Keep table readability and avoid wrapped header/word splitting regressions.
- [x] **CI regression tests for report clarity**
    - [x] Snapshot tests for summary correlation and matrix attribution.
    - [x] Keep deterministic order and counts across repeated runs.

---

## 🎯 Phase 10: Readiness Depth Sprint (Next)
*Goal: improve control-depth signal without sacrificing deterministic output quality.*

- [x] **Expand compliance mapping breadth**
    - [x] Add deterministic control-family mappings for common service-exposure findings across all profiles.
    - [x] Keep mapping confidence explicit and avoid hard non-compliance wording.
- [x] **Add deterministic next-actions by profile**
    - [x] Extend `Recommended Next Actions` with profile-aware ordering (SOC2/PCI/ISO/…).
    - [x] Add unit tests for action generation stability.
- [x] **Coverage matrix quality improvements**
    - [x] Add optional `coverage_basis` field to make evidence-source decisions explicit in JSON.
    - [x] Ensure rows fall back to `Not Assessed` when signal is inconclusive.

---

## 🏗️ Phase 1: Foundation & Architecture
*Goal: Set up the project structure, dependency management, and installation scripts.*

- [x] **Project Initialization**
    - [x] Create git repository and standard folder structure (`/src`, `/tests`, `/docs`).
    - [x] Create virtual environment setup (`python -m venv venv`).
    - [x] Initialize `requirements.txt` (Typer, Rich, OpenAI, Subprocess, etc.).
    - [x] **Logging System:** Implement file-based logging for debugging (rotational logs in `~/.supabash/logs`).
        - [x] Honor `core.log_level` from `config.yaml`.
        - [x] Use a shared rotating handler to avoid duplicate log entries.
- [x] **The "One-Command" Installer (`install.sh`)**
    - [x] Write Bash script to detect OS (Debian/Ubuntu/Kali).
    - [x] Implement `apt-get` logic for system binaries (nmap, nikto, sqlmap, etc.).
    - [x] Add specific installation logic for external tools (Nuclei, Trivy).
    - [x] Update Nuclei templates post-install (best-effort, non-root user).
    - [x] Install Trivy repository key via `/etc/apt/keyrings` (no `apt-key`).
    - [x] Add Python dependency installation step.
    - [x] Create the global entry point (symlink `supabash` to `/usr/local/bin`).
- [x] **CLI Skeleton (Python)**
    - [x] Set up `Typer` application entry point.
    - [x] Design the ASCII Art Banner (The "Bashing" theme).
    - [x] Create placeholder commands: `scan`, `audit`, `config`, `chat`.
- [x] **Configuration Manager**
    - [x] Create a config handler (YAML/JSON) to store API Keys and default settings.
    - [x] Implement `supabash config` command to set keys interactively.
    - [x] Allow managing `core.allowed_hosts` and `core.consent_accepted` via CLI flags.

---

## 🛠️ Phase 2: The "Hands" (Tool Wrappers)
*Goal: Enable Python to execute Linux security binaries and capture their output.*

- [x] **Command Execution Engine**
    - [x] Create a `CommandRunner` class to handle `subprocess` calls safely.
    - [x] Implement timeout handling (so Nmap doesn't hang forever).
    - [x] Implement robust error handling and output decoding.
- [x] **Recon Module Wrappers**
    - [x] **Nmap:** Parse XML/Greppable output into JSON.
    - [x] **Masscan/Rustscan:** Wrapper for high-speed port discovery.
        - [x] Masscan wrapper with list-output parser.
        - [x] Rustscan wrapper with greppable parser.
    - [x] **CLI Integration:** Allow selecting Nmap/Masscan/Rustscan via `--scanner`.
    - [x] **Subfinder:** Subdomain discovery (opt-in; best results with provider API keys).
    - [x] **HTTP Probing:** Add `httpx` wrapper to validate live web URLs before web tools run.
    - [x] **Tech Detection:** Integrate `WhatWeb` or simple HTTP header analysis.
    - [x] **TLS Checks:** Add `sslscan` wrapper (runs on TLS candidate ports from discovery, including non-standard ports).
    - [x] **DNS Enum:** Add `dnsenum` wrapper (runs for domain targets).
    - [x] **SMB Enum:** Add `enum4linux-ng` wrapper (runs when 139/445 detected).
- [x] **Web Module Wrappers**
    - [x] **Nikto:** Wrapper for server config scanning.
    - [x] **Nuclei:** Wrapper for template-based scanning (Crucial for modern CVEs).
    - [x] **Gobuster:** Wrapper for directory brute-forcing.
    - [x] **ffuf:** Wrapper for content discovery (opt-in; can be used as a fallback when Gobuster fails).
    - [x] **Katana:** Wrapper for crawling/spidering (opt-in; expands attack surface beyond brute-force).
    - [x] **Searchsploit:** Wrapper for offline exploit reference lookup (opt-in; informational only, no exploitation).
- [x] **SQL & Auth Wrappers**
    - [x] **Sqlmap:** Wrapper for automated SQL injection detection.
    - [x] **Hydra:** Wrapper for service authentication brute-forcing.
- [x] **Container Module**
    - [x] **Trivy:** Wrapper to scan local Docker images.
- [x] **Supabase Specific Module**
    - [x] Implement the RLS (Row Level Security) checker for Supabase URLs.
    - [x] Wire into audit aggregation (report.json output).
    - [x] Consolidate Supabase checks (RLS + URL/key/RPC exposure).
    - [ ] Harden Supabase audit coverage (expand test matrix; reduce false negatives/positives).
- [ ] **Firebase Specific Module (Planned)**
    - [ ] Detect exposed Firebase project URLs and API keys in web content.
    - [ ] Probe public Firestore/Realtime Database rules (read/write exposure).
    - [ ] Check Storage bucket access policies for public exposure signals.
- [x] **Wireless Module (Experimental)**
    - [x] **Aircrack-ng:** Basic wrapper for monitoring and capturing (requires hardware access).

---

## 🧠 Phase 3: The "Brain" (AI Integration)
*Goal: Connect the tools to the LLM so it can reason about the results.*

- [x] **LLM Client Setup**
    - [x] Integrate litellm client with provider/model selection from config.
    - [x] (Optional) Add support for local models (Ollama/LM Studio/Mistral) for offline privacy.
- [x] **Prompt Engineering**
    - [x] Design the "Analyzer" prompt: Input = Tool Output -> Output = Vulnerability Summary.
    - [x] Design the "Planner" prompt: Input = Current State -> Output = Next Tool to run.
    - [x] Design the "Remediator" prompt: Input = Vulnerability -> Output = Code Fix.
- [x] **Interactive Chat Interface**
    - [x] Implement `supabash chat` command with slash commands (/scan, /details, /report, /test).
    - [x] Add `/audit` slash command (runs the same audit pipeline as CLI).
    - [x] Support `/details <tool>` to inspect per-tool audit output.
    - [x] Add LLM-backed summary and remediation commands (/summary, /fix).
    - [x] Enable the agent to ask clarifying questions to the user.
    - [x] Make chat `/audit` write timestamped reports to `reports/` by default (JSON + Markdown).
    - [x] Accept `target=...` style tokens in slash commands (e.g., `/audit target=localhost`).
    - [x] Chat workflow:
        - Single session as control plane; acknowledge and confirm scope before running tools.
        - [x] Support slash commands (e.g., `/scan`, `/audit`, `/stop`, `/status`, `/details`, `/report`, `/test`) without leaving chat.
        - [x] Run tools/tests in background workers and stream progress via `/status` (chat remains responsive).
            - `/stop` sends a cancel request and terminates running tool processes (best-effort).
        - [x] Stream progress for long-running tools (checkpoints/heartbeats) via `/status --watch`; offer `/details <tool>` for full output.
        - Keep safety checks in-line: enforce allowed-hosts/rate limits; block out-of-scope requests.
    - [x] Allow resume if disconnected (reload last scan/audit state from disk).
    - [x] Show progress feedback in chat for long-running actions (LLM “Thinking…” + job running hints).
    - [x] **Chat Memory & Context Awareness**
        - [x] Conversation history: persist `messages[]` (user/assistant/tool events) in chat state.
        - [x] Include the last N turns in every LLM call (configurable via `chat.llm_history_turns`).
        - [x] Rolling summary memory: maintain `conversation_summary` updated every few turns to stay context-aware.
        - [x] Tool-context weaving: attach current target + scope + last results + current plan into prompts.
        - [x] Agent loop UX: freeform chat proposes a command; runs only after explicit confirmation (`y/yes`).
        - [x] Safety/privacy: redact secrets in chat history; optional local-only LLM mode (`llm.local_only=true`).
        - [x] Show context window usage (%) for each LLM call (best-effort; set `llm.max_input_tokens` for local models).
- [x] **AI Audit (Baseline + Agentic Expansion)**
    - [x] Add `supabash ai-audit` command (and `audit --agentic` alias).
    - [x] Run baseline audit without LLM for determinism.
    - [x] Add bounded agentic expansion phase (covers additional discovered web targets).
    - [x] Report includes run type + agentic expansion section.
    - [x] Add unit tests for `ai-audit` and the alias flags.
- [x] **Context & Cost Management**
    - [x] Implement a token limiter to ensure tool output doesn't crash the LLM context window (truncate large Nmap results).
    - [x] Implement token usage tracking and cost estimation.
    - [x] Implement basic prompt caching to save costs.

---

## 🛡️ Phase 4: Safety & Logic
*Goal: Ensure the agent behaves ethically and doesn't break things.*

- [x] **Scope Control (CRITICAL)**
    - [x] Implement a strict "Allowed Hosts" check.
        - [x] Support CIDR and wildcard host patterns; accept URL inputs (hostname extraction).
    - [x] Prevent the agent from scanning unverified public IPs.
        - [x] Block IP-literal targets by default when they are public/global.
        - [x] Opt-in via `core.allow_public_ips` or `--allow-public`.
- [x] **Legal & Consent**
    - [x] Implement consent prompt for scan/audit (with override flag).
    - [x] Persist consent acceptance in config (`core.consent_accepted`).
- [x] **Traffic Control**
    - [x] Add flags for "Stealth Mode" vs "Aggressive Mode".
    - [x] Implement rate limiting options (masscan/rustscan/nuclei/gobuster tuning flags).

---

## 📊 Phase 5: Reporting & Audit
*Goal: Turn scan data into a valuable document for developers.*

- [x] **Data Aggregation**
    - [x] Create a standard JSON schema for findings (Severity, Description, Evidence, Fix).
- [x] **Report Generators**
    - [x] **JSON Report:** For machine integration.
    - [x] **Markdown Report:** A pretty, readable audit file with sections.
    - [x] Auto-generate Markdown alongside JSON (same timestamped filename).
- [x] **Code Fix Generator**
    - [x] Ensure the AI provides specific code snippets (e.g., "Change line 40 in Dockerfile to...").

---

## 🧪 Phase 6: Testing & Polish
*Goal: Quality assurance.*

- [x] **Unit Testing**
    - [x] Test the parsers (Does the Nmap parser actually catch open ports?).
    - [x] Test the argument builders.
- [x] **Integration Testing**
    - [x] Add docker-based harness (`docker-compose.integration.yml`) and docs.
    - [x] Spin up a deliberately vulnerable container (e.g., `dvwa` or `juiceshop`) (opt-in).
    - [x] Run Supabash against it to verify the web toolchain executes (opt-in).
- [x] **Performance Tuning**
    - [x] Optimize async execution (can we run Gobuster and Nmap at the same time?).

---

## 📚 Phase 7: Documentation
- [x] Write `README.md` (Done).
- [x] Create a `CONTRIBUTING.md`.
- [x] Document the tool requirements for users who don't use the installer.

---

## 🚧 Phase 8: Hardening & UX (Post-MVP)
*Goal: Make Supabash safer, more predictable, and easier to operate at scale.*

- [x] Add `supabash doctor` environment checks (binaries + config).

- [x] Add plugin/tool registry (enable/disable tools in `config.yaml`).
- [x] Add per-tool timeouts in config (e.g. `tools.nmap.timeout_seconds`).
- [x] Make parallel tool results deterministic (stable ordering in reports).
- [x] Include exact commands executed in reports (auditability).
- [x] Add report schema versioning + validation.
- [x] Add safety caps for aggressive mode (global rate limits).
- [x] Add CI workflow to run unit tests automatically.
- [x] Add packaging/release guide (pip/standalone binary).
- [x] Improve Markdown report styling (anchors, tables, collapsible sections).
- [x] Add explicit offline/no-LLM mode (graceful degradation).
- [x] Add more opt-in integration targets beyond Juice Shop.
- [x] Add OSINT/LAN CLI flags for theHarvester + netdiscover.
- [x] Add opt-in CLI flags for Medusa + CrackMapExec with report findings.
- [x] Add cloud posture tooling (ScoutSuite + Prowler) with opt-in flags and report findings.
- [ ] Harden cloud posture coverage (beta today; expand checks, validate findings).
- [x] Add tool-calling agentic planning for AI audit (structured schema with profile + graceful fallback).
- [x] Map compliance profiles (PCI, SOC2, ISO, DORA, NIS2, GDPR, BSI) to agentic tool settings.
    - [x] Add compliance profiles to agentic schema and enforce audit-grade reasoning.
    - [x] Apply profile-driven tool settings and compliance annotations in reports.
    - [x] Surface compliance focus in report methodology for audit traceability.

### Next Tool Additions (Planned)
- [x] **sslscan:** TLS configuration checks (run on TLS candidate ports from discovery, not only standard HTTPS ports).
- [x] **dnsenum:** DNS enumeration (run only for domain targets).
- [x] **enum4linux-ng:** SMB enumeration helper (run only when 445/139 are open).
- [x] Wire **Nikto** into the audit flow (opt-in via `--nikto`, runs on discovered web targets).
- [x] Wire **Hydra** into the workflow (opt-in; requires explicit user-provided credential lists).
- [x] Add **ffuf** (opt-in content discovery; fallback when Gobuster refuses wildcard/soft-404 targets).
- [x] Add **subfinder** (opt-in subdomain discovery; feeds additional web targets into probing).
- [x] Add **katana** (opt-in crawl/spider to expand discovered endpoints).
- [x] Add **Searchsploit** (opt-in offline exploit reference lookup derived from service fingerprints).
- [x] Add **WPScan** (WordPress security scanner; runs when WordPress is detected via WhatWeb).
- [x] Add **theHarvester** (OSINT reconnaissance; harvests emails, subdomains, hosts from public sources).
- [x] Add **Netdiscover** (ARP reconnaissance for local network host discovery).
- [x] Add **CrackMapExec/NetExec** (AD/Windows post-exploitation; SMB enumeration, pass-the-hash).
- [x] Add **Medusa** (parallel network login brute-forcer; alternative to Hydra).
- [x] Add **ScoutSuite** (multi-cloud posture assessment; AWS/Azure/GCP).
- [x] Add **Prowler** (AWS security best-practice checks).
- [ ] Expand cloud posture validation (baseline coverage is beta/WIP).
- [x] Add **Aircrack-ng:** WiFi security auditing (requires hardware; experimental).

### Future Tool Additions (Backlog)
- [ ] **Recon-ng:** Web reconnaissance framework with modular OSINT capabilities.
- [ ] **Shodan CLI:** Query Shodan for exposed services (requires API key).
- [ ] **Impacket Tools:** Network protocol manipulation for Windows/AD environments.
- [ ] **John the Ripper:** Offline password cracking for captured hashes.
- [ ] **Hashcat:** GPU-accelerated password recovery.

</details>
