# Supabash
<img src="docs/images/supabash_mouse_mascot_transparentbg_200x227.png" alt="Supabash mascot" width="180" align="left" />

```text

   _____                   _               _     
  / ____|                 | |             | |    
 | (___  _   _ _ __   __ _| |__   __ _ ___| |__  
  \___ \| | | | '_ \ / _` | '_ \ / _` / __| '_ \ 
  ____) | |_| | |_) | (_| | |_) | (_| \__ \ | | |
 |_____/ \__,_| .__/ \__,_|_.__/ \__,_|___/_| |_|
              | |   AGENTIC   SECURITY   AUDIT                         
              |_|      
```

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-AGPLv3-blue)
![Status](https://img.shields.io/badge/Status-Beta-orange)

**Supabash** is a security-audit CLI that orchestrates scanners, optionally uses AI to plan follow-up checks, and produces evidence-backed reports with remediation guidance.

It helps with **technical security and compliance readiness**; it does not certify compliance or replace an independent assessment. See the [release scope and known limitations](docs/release-scope.md).

Example: [reports](example_reports/)

Requirements:
Supabash requires Linux (Kali, Ubuntu, Debian) or WSL2.  
macOS: manual/experimental setup only, untested.  


---

## 🚀 Key Features

*   **🤖 Autonomous Reasoning (Beta):** Iterative tool-calling planning proposes one best-next action at a time, critiques outcome signal, and replans.
*   **🛡️ Assessment Coverage:** Infrastructure, web apps, containers, and wireless (experimental) with scope controls.
*   **📋 Compliance Context:** Optional profiles (PCI, SOC2, ISO 27001, DORA, NIS2, GDPR, BSI) tune tool settings and add preliminary control references. Mappings require review against the applicable framework version.
*   **📝 Assessment Reporting + Evidence Packs:** Structured JSON/Markdown/HTML/PDF outputs with severity, evidence, compliance coverage matrix, and recommended next actions.
*   **📉 Signal Economy Controls:** Repeat-policy filtering + diminishing-returns stopping reduce redundant low-yield agentic actions.
*   **⚡ Performance:** Combines fast scanners (Rust/Go) with deep-dive frameworks (Python/Ruby).
*   **🔌 Shared Tool Registry:** Wrapper aliases, tested versions, startup probes, datasets, and credential requirements are recorded centrally.

---

## Tool Coverage

Supabash has **28 implemented wrappers** covering network discovery, web checks, image vulnerabilities, and selected cloud, credential, OSINT, and wireless workflows. See the [implemented-tool table](#implemented-tools) for triggers and coverage.

An implemented wrapper is not a guarantee that every upstream feature is integrated or that every installation is healthy. Specialist tools remain opt-in; Cloud/Supabase coverage and the Codex planner need additional real-world validation. NetExec has [known installation and live-validation gaps](docs/release-scope.md#known-limitations); accepted authentication and administrative access are reported as observations, not automatic vulnerabilities.

The immediate priority is reliable evidence and reports from the existing tools. Additional tools and larger platform ideas are deferred in [TODO.md](TODO.md), not requirements for using Supabash.

---

## 📥 Installation

Supabash requires **Linux** (Kali, Ubuntu, Debian) or **WSL2**.

### Quick Setup
We provide a bootstrap script to install Python dependencies and system binaries automatically.

```bash
git clone https://github.com/devcore24/supabash.git
cd supabash
chmod +x install.sh
./install.sh
```

or

```bash
git clone https://github.com/devcore24/supabash.git && cd supabash && chmod +x install.sh && ./install.sh
```


Notes:
- Run the installer as your normal user; it requests `sudo` only for system-level steps and keeps pipx/uv tools plus the project venv in your account.
- Tool versions come from Supabash's ToolSpec registry. Healthy existing tools are left untouched by default; run `./install.sh --upgrade-tools` to install the tested versions and verify them with deep health checks.
- Python CLIs use isolated, invoking-user environments. Upgrades recreate the named pipx environment with a verified, fixed Python 3.12 interpreter before installing the pinned package; there is no `pip --user` fallback. Existing conflicting user-bin launchers are preserved in a private `.supabash-*-launchers.*` backup directory.
- Installation success requires the tool's startup probe and version check, not just an executable on `PATH`. The final summary separates required/core health from optional installation failures. `--upgrade-tools` returns nonzero when a requested upgrade or its runtime assets cannot be verified, but still finishes setting up the Supabash command.
- Codex CLI authentication is intentionally not installed or modified. The installer only detects it and directs you to `codex login` / `supabash doctor --codex` when setup is incomplete.
- The installer refreshes **Nuclei templates** for your user on every run (recommended). Disable with `SUPABASH_UPDATE_NUCLEI_TEMPLATES=0 ./install.sh`.
- If Nuclei ever fails due to missing templates, run `nuclei -update-templates`.
- The installer attempts to install **browser-use** in an isolated Python 3.12 environment and runs `browser-use install` (best effort). Guarded scans launch that environment's Python library directly so browser-level origin restrictions are active.
- The installer also installs a PostgreSQL client (`psql` / `pg_isready`) so Supabash can perform safe Postgres readiness/auth-posture checks during audits.
- If browser-use is missing or stale after install, run `./install.sh --upgrade-tools`; the installer uses an isolated Python 3.12 runtime and then installs the browser assets.
- `browser-use` may not support `--version`; `supabash doctor --deep` reads its isolated package metadata and checks its startup probe.
- For agentic browser tasks, configure a Browser-Use key in one of these ways:
  - export it in the same shell: `export BROWSER_USE_API_KEY=your_browser_use_cloud_key`
  - or set `tools.browser_use.api_key` in `config.yaml`
  - or set `tools.browser_use.api_key_env` to another env var name and let Supabash export it into `BROWSER_USE_API_KEY` before invoking `browser-use`
- If guarded browser scans report a missing LLM/API key, check the configured key source in the same shell and inspect `supabash doctor --deep`. Doctor does not perform live key validation. Named sessions and direct/custom CLI commands are intentionally not used by guarded scans.

### Optional: WPScan with Docker

WPScan 4.x needs Ruby 3.3 or newer; Ubuntu 24.04's system Ruby is too old.
If Docker is already installed and accessible **without sudo**, opt into its official image:

```bash
./install.sh --upgrade-tools --wpscan-docker
```

This installs `wpscan-docker` alongside any native `wpscan`; Supabash selects a healthy,
compatible candidate through ToolSpec. The image tag follows the tested registry version,
and the launcher uses its resolved digest with automatic runtime pulls disabled. The
installer never installs Docker or changes Docker group membership.

The Linux launcher uses host networking (including localhost lab targets), runs as your
UID/GID, and persists only WPScan's database/cache. It does not mount your project or home
directory. The installer initializes/refreshes its dedicated database explicitly and
reports an update failure separately from a healthy CLI. Native file-input/output options are intentionally restricted in this mode;
Supabash captures JSON stdout for its own reports. See [system requirements](docs/system-requirements.md)
for details. Startup/version checks do not establish database freshness, credential validity,
or scan coverage; those remain runtime checks.

Existing legacy Trivy APT entries are migrated to the current official scoped signing key
**before** package-list updates. On fresh installs, Trivy uses a checksummed release without
creating an additional APT repository. A key download/validation failure preserves the old
configuration and stops the installer; signature verification is never bypassed.

### Optional: PDF/HTML Report Export (WeasyPrint)

If you want Supabash to export reports to **HTML/PDF** (in addition to JSON/Markdown), you’ll need extra dependencies.

- **System libraries (Ubuntu/Debian):**
  - `libcairo2`, `libpango-1.0-0`, `libpangocairo-1.0-0`, `libpangoft2-1.0-0`, `libgdk-pixbuf-2.0-0`, `shared-mime-info`, `fonts-dejavu-core`
- **Python packages (installed into the project venv, not system Python):**
  - `weasyprint`, `markdown`

- **Project extra:** install with `pip install -e ".[report]"`.

Installer support:
- Interactive install: run `./install.sh` and answer **yes** to the optional PDF prompt
- Non-interactive: `SUPABASH_PDF_EXPORT=1 ./install.sh --yes`

Enable exports:
- Set `core.report_exports.html=true` and/or `core.report_exports.pdf=true` in `config.yaml`

### Quick Environment Check
```bash
supabash doctor
supabash doctor --json
supabash doctor --verbose
# Run safe local startup probes and compare installed tools with tested versions.
supabash doctor --deep
# Include Codex CLI installation and ChatGPT-login checks for the experimental backend.
supabash doctor --codex
```

### Manual Installation
1.  Install system dependencies:
    - Quick list: `requirements_system.txt`
    - Full manual guide (APT): `docs/system-requirements.md`
2.  Install Python libraries:
    ```bash
    pip install -e .
    ```
3.  (Recommended for agentic authenticated web workflows) install browser-use:
    ```bash
    pipx install uv
    uv python install 3.12
    pipx install --python "$(uv python find 3.12)" "browser-use==0.13.7"
    pipx ensurepath
    browser-use install
    ```
    Then either export a key:
    ```bash
    export BROWSER_USE_API_KEY=your_browser_use_cloud_key
    ```
    or set it in `config.yaml` under `tools.browser_use.api_key`.

## 🧪 Integration Testing (Optional)

- Docker-based harness: `docker-compose.integration.yml`
- Guide: [Integration Testing](docs/integration-testing.md)
  - Targets: OWASP Juice Shop (`:3002`) + DVWA (`:3001`) + Supabase mock (`:4001`) + WebGoat (`:3003`/`:9093`)

Start only WebGoat for focused benchmarking:
```bash
docker compose -f docker-compose.integration.yml up -d webgoat
# optional timezone (for some lessons)
WEBGOAT_TZ=America/Boise docker compose -f docker-compose.integration.yml up -d webgoat
```
Open WebGoat at `http://127.0.0.1:3003/WebGoat` and WebWolf at `http://127.0.0.1:9093/WebWolf` (root `/` returns `404` by design).

Enable the opt-in integration tests (skipped unless `SUPABASH_INTEGRATION=1`):
```bash
SUPABASH_INTEGRATION=1 venv/bin/python -m pytest -q tests/test_integration_dvwa.py
SUPABASH_INTEGRATION=1 venv/bin/python -m pytest -q tests/test_integration_juiceshop.py
SUPABASH_INTEGRATION=1 venv/bin/python -m pytest -q tests/test_integration_supabase.py
```

---

## Documentation

- [Audit workflow and Codex planner boundaries](docs/ai-audit-workflow.md)
- [Report quality and benchmark gates](docs/report-quality.md)
- [Result-correctness slice: local validation results](docs/report-quality.md#validation-snapshot-result-correctness-and-lab-safety-slice)
- [System requirements and troubleshooting](docs/system-requirements.md)
- [Release scope, limitations, and validation requirements](docs/release-scope.md)
- [Bounded release checklist](TODO.md)
- [Packaging and release guide](docs/release.md)

Earlier GenAI, chat/TUI, and agent-expansion roadmaps are retained as deferred research, not active release commitments.

## 💻 Usage

Once installed, the `supabash` command is available globally.

### 1. Basic Recon Scan
Launch a basic recon scan against a target.
```bash
# Replace this example with a target you own or have explicit permission to test.
supabash config --allow-host 192.168.1.10
supabash scan 192.168.1.10 --yes
```
Note: when running without `sudo`, Supabash will automatically skip Nmap root-only flags (like `-O` OS detection) and fall back to non-root-safe scans.

### 2. Technical Security Audit
Run a scoped baseline including recon, web checks, and optional container scanning, then generate a report.
```bash
# Replace this example with a target you own or have explicit permission to test.
supabash config --allow-host 192.168.1.10
supabash audit 192.168.1.10 --yes
# include container image scan
supabash audit 192.168.1.10 --container-image my-app:latest --yes
# write markdown report too
supabash audit 192.168.1.10 --yes --output reports/my-audit.json   # also writes reports/my-audit.md
# run web tools in parallel (and overlap with recon when a URL is provided)
supabash audit "http://192.168.1.10" --yes --parallel-web --max-workers 3
# run sqlmap only when providing a parameterized URL
supabash audit "http://192.168.1.10/?id=1" --yes
# generate LLM remediation steps + code samples (costs tokens)
supabash audit 192.168.1.10 --yes --remediate --max-remediations 5 --min-remediation-severity HIGH
# opt-in: run nikto too (slow)
supabash audit "http://192.168.1.10" --yes --nikto
```
Note: Supabash writes JSON + Markdown by default; HTML/PDF exports are optional via `core.report_exports`. Avoid running `supabash audit` with `sudo` unless you need root-only scan modes; otherwise your report files may be owned by root.
If web tools show `Executable not found`, install system requirements via `install.sh` or `docs/system-requirements.md`.
Credential testing, LAN discovery, wireless capture, and cloud checks are specialist opt-ins documented in the CLI reference below; they are not part of this quick start. Cloud posture checks and Supabase audits are not comprehensive. Review the [known limitations](docs/release-scope.md#known-limitations) before using their findings.

### 2b. AI Audit (Baseline + Agentic Expansion)
AI audit combines the deterministic `audit` pipeline with a bounded planning and expansion phase for additional evidence collection (useful when Nmap finds multiple web ports). It produces one unified report. The existing `legacy` planner remains the default.
```bash
supabash ai-audit 192.168.1.10 --yes
supabash audit 192.168.1.10 --agentic --yes   # alias
supabash ai-audit "http://192.168.1.10" --yes --llm-plan --max-actions 8

# Agentic audit with PCI profile
supabash ai-audit 192.168.1.10 --yes --compliance pci

# Agentic audit with SOC2 profile
supabash ai-audit 192.168.1.10 --yes --compliance soc2

# Agentic audit with ISO 27001 profile
supabash ai-audit 192.168.1.10 --yes --compliance iso

# Agentic audit with DORA profile
supabash ai-audit 192.168.1.10 --yes --compliance dora

# Agentic audit with NIS2 profile
supabash ai-audit 192.168.1.10 --yes --compliance nis2

# Agentic audit with GDPR profile
supabash ai-audit 192.168.1.10 --yes --compliance gdpr

# Agentic audit with BSI profile
supabash ai-audit 192.168.1.10 --yes --compliance bsi


```
Notes:
- The default `legacy` backend uses provider tool-calling to plan additional evidence collection. If tool-calling is unsupported, Supabash logs a warning, skips the agentic phase, and still produces the baseline report.
- Agentic planning uses a `profile` field (`fast|standard|aggressive|compliance_*`) to guide assessment intensity and compliance posture.
- Baseline pipeline uses fast port discovery (`rustscan` and `masscan` fallback) before nmap service detection when applicable.
- Baseline web coverage runs one broad nuclei pass across deduplicated live targets, then deep scans on prioritized top targets.
- Broad baseline `nuclei` and targeted follow-up `nuclei` are handled separately. `tools.nuclei.rate_limit` applies normally; an optional `tools.nuclei.normal_mode_broad_rate_limit` can cap only the broad baseline pass. Set it to `0` to fully honor the configured `rate_limit`.
- Agentic loop applies repeat-policy and low-novelty guards to avoid noisy loops and stop on diminishing returns.
- Domain expansion can use `subfinder` (when enabled), with in-scope filtering, optional DNS resolve validation, and bounded promotion to web probing.
- Compliance profiles tune tool settings and annotate findings with control references when evidence supports a requirement.
- Reports include compliance profile/focus in methodology, scope assumptions, a compliance coverage matrix, not-assessable areas, and deterministic recommended next actions.
- Each AI-audit run writes trace sidecars:
  - `<slug>-replay.json` + `<slug>-replay.md` (step-by-step reproducibility trace)
  - `<slug>-llm-trace.json` + `<slug>-llm-trace.md` (explicit planner/decision event stream)
- Live terminal status includes planner decisions (candidate selection, replan, selected action, critique).
- LLM trace captures explicit planner messages and decisions only; hidden model-internal reasoning is not exposed by API providers.
- AI audit writes JSON + Markdown by default; HTML/PDF exports are optional via `core.report_exports`.

### 2c. Experimental Codex CLI Planner

The opt-in Codex backend uses the locally installed Codex CLI as the reasoning layer while keeping Supabash as the audit controller:

```bash
# Authenticate Codex once with your ChatGPT subscription, then verify readiness.
codex login
supabash doctor --codex

# The legacy planner is still the default; select Codex explicitly.
supabash ai-audit TARGET --agent-backend codex
```

Run these commands from a standalone WSL/Linux terminal. This backend intentionally refuses to start inside a Codex or ChatGPT app task because ambient task instructions could cross the planner boundary. In an app task, `supabash doctor --codex` reports `codex.context` as failed while still showing the installed version, capabilities, and authentication status; rerun it in a standalone terminal for the final readiness check.

The effective Codex home must also have no non-empty or symlinked `AGENTS.md`/`AGENTS.override.md`; Codex loads those independently of `--ignore-user-config`. `supabash doctor --codex` reports this as `codex.instructions`. You can leave those files absent/empty in your normal Codex home, or set `codex.codex_home` to a dedicated auth-only directory and authenticate that home separately with `CODEX_HOME=/path/to/home codex login`.

This backend is **experimental**. It reuses the Codex CLI's existing ChatGPT login, so a separate OpenAI API key is not required in Supabash configuration. With the safe default `codex.require_chatgpt=true`, Supabash requires ChatGPT-backed Codex authentication rather than silently falling back to API-key billing.

The integration is deliberately narrow:

- Codex receives bounded, redacted audit context and proposes the next structured action.
- Supabash validates target scope and action policy, invokes only its registered tool wrappers, evaluates the result, and generates the final report and evidence pack.
- Codex is not given a direct scanner shell. Planner mode requires the `read-only` sandbox and isolated user configuration; unsafe overrides are rejected before scanning.
- Planner turns run in an owner-only empty workspace, ignore user configuration and exec-policy rules, reject global Codex AGENTS instructions, and suppress generated environment, permission, app, collaboration, and skill context.
- Codex web search, shell, plugin, app, browser, computer-use, image, and multi-agent features are disabled for planner turns. Required protections may not be removed from `codex.disabled_features`; additional features may be disabled. Unknown configuration fields fail closed.
- No MCP server is required. Supabash communicates with the local Codex CLI through its non-interactive JSONL interface.
- Codex JSONL must contain a complete successful lifecycle. Malformed, oversized, truncated, unknown-action, or direct-tool events fail the operation instead of being silently accepted.
- When enabled, a sanitized `<report-stem>-codex-trace.jsonl` is written beside the normal report, replay, evidence, and lint artifacts. It contains allowlisted structural metadata only—no raw model messages or tool output—and is bounded to 4 MiB and 4,000 records per engagement. The trace does not expose hidden model reasoning.
- Planner turns are ephemeral by default (`codex.persistent_thread=false`), so target context is not retained in Codex's session store. Opting into persistent threads improves conversational continuity but stores the engagement thread under Codex's own retention controls.
- The initial Codex preflight checks the executable, required non-interactive capabilities, login mode, global-instruction boundary, and launch context before baseline scanners. If Codex becomes unavailable later, Supabash preserves collected evidence, marks the report failed, and exits nonzero.

Run this backend only against systems you are authorized to assess. A successful Codex preflight does not bypass Supabash consent, allowed-host, public-IP, rate, or tool-specific safety controls.

### 3. Container Image Scan
Scan a container image for known package vulnerabilities via Trivy. Supabash currently exposes image scanning, not Trivy's filesystem/repository or misconfiguration-scanning modes.
```bash
supabash config --allow-host 127.0.0.1
supabash audit 127.0.0.1 --container-image my-app:latest --yes
```

### 4. Interactive Mode
Talk to the agent directly to plan a custom engagement (slash commands supported).
```bash
supabash chat
# inside chat:
/scan 192.168.1.10 --profile fast --scanner nmap  # add --allow-public only if authorized
/scan 192.168.1.10 --profile fast --scanner nmap --bg
/ai-audit 192.168.1.10 --compliance soc2   # chat alias for /audit ... --agentic
/audit 192.168.1.10 --mode normal --remediate  # writes reports/report-YYYYmmdd-HHMMSS/report-YYYYmmdd-HHMMSS.{json,md}
/audit 192.168.1.10 --mode normal --output reports/custom.json --remediate
/audit 192.168.1.10 --mode normal --nikto --remediate --bg
/audit "http://192.168.1.10" --mode normal --parallel-web --max-workers 3 --bg
/audit target=localhost   # also accepted
/status
/status --watch --interval 1 --verbose
/stop   # sends a cancel request; running tool processes are terminated (best-effort)
/clear-state
/details      # show last scan
/details nuclei  # show per-tool output from last audit
/report out.json
/test         # run unit tests
/summary      # LLM summary (requires configured provider/key)
/fix "SQL Injection" "param id injectable"  # LLM remediation
/plan         # heuristic next steps
# freeform text (no auto-scans): the agent asks clarifying questions and suggests next commands
I want to audit my staging app for common web vulns
```

Notes:
- Chat slash parsing supports a focused subset of `audit`/`ai-audit` options for safe interactive use.
- The experimental Codex backend is standalone-terminal-only in this release; use `supabash ai-audit TARGET --agent-backend codex` from WSL/Linux rather than a chat slash command or a nested Codex/ChatGPT app task.
- Use terminal mode (`supabash audit --help` / `supabash ai-audit --help`) for advanced flags such as Hydra/Medusa/CME, ScoutSuite/Prowler, TheHarvester, Netdiscover, Aircrack, and Nuclei tag/severity tuning.
- Chat suggestions intentionally omit `--yes`; consent still applies via `core.consent_accepted` or interactive prompt behavior.

Chat memory & context awareness:
- Chat state is persisted to `.supabash/chat_state.json` (last results + message history + rolling summary).
- Freeform chat may propose a slash command; type `y/yes` to run the proposed command.
- LLM calls print token/cost metadata plus a best-effort context-window estimate (e.g. `context≈1200/8192 (14.6%)`).
- Secrets (API keys/tokens/passwords) are redacted from saved chat history.

---

## 📜 CLI Reference (Commands + Params)

This is a quick, readable snapshot of the current CLI surface area. For the authoritative help (kept in sync with the code), run:
```bash
supabash --help
supabash <command> --help
```

<details>
<summary><strong>scan</strong> — Basic recon scan</summary>

```bash
supabash scan [OPTIONS] TARGET
```

- Arguments: `TARGET` (required)
- Options:
  - `--profile`, `-p` (default: `fast`) — `fast|full|stealth`
  - `--scanner`, `-s` (default: `nmap`) — `nmap|masscan|rustscan`
  - `--force` — bypass allowed-hosts check
  - `--allow-public` — allow public IP targets (authorized only)
  - `--yes` — skip consent prompt
  - `--masscan-rate` — override masscan packets/sec (pps)
  - `--rustscan-batch` — override rustscan batch size
</details>

<details>
<summary><strong>audit</strong> — Full audit pipeline + report</summary>

```bash
supabash audit [OPTIONS] TARGET
```

- Arguments: `TARGET` (required) — IP / hostname / URL / container ID
- Options:
  - `--output`, `-o` — output JSON path (default: `reports/<slug>/<slug>.json`; slug is `report-YYYYmmdd-HHMMSS`, or `ai-audit(-<profile>)-YYYYmmdd-HHMMSS` when `--agentic` is set)
  - `--markdown`, `-m` — output Markdown path (default: derived from `--output`)
  - `--status/--no-status` (default: `--status`) — print live progress
  - `--status-file` — write JSON status updates while running
  - `--container-image`, `-c` — optional container image to scan with Trivy
  - `--force` — bypass allowed-hosts check
  - `--allow-public` — allow public IP targets (authorized only)
  - `--yes` — skip consent prompt
  - `--mode` (default: `normal`) — `normal|stealth|aggressive`
  - `--compliance` — compliance profile (`pci|soc2|iso|dora|nis2|gdpr|bsi`)
  - `--nuclei-rate` (default: `0`) — nuclei rate-limit (requests/sec)
  - `--gobuster-threads` (default: `10`) — gobuster threads
  - `--gobuster-wordlist` — gobuster wordlist path
  - `--parallel-web` — run web tools in parallel (URL targets can overlap recon)
  - `--max-workers` (default: `3`) — max workers for `--parallel-web`
  - `--nikto` — opt-in nikto scan (slow/noisy)
  - `--hydra` — opt-in bruteforce (requires explicit wordlists + authorization)
  - `--hydra-usernames` — usernames file or single username
  - `--hydra-passwords` — passwords file or single password
  - `--hydra-services` (default: `ssh,ftp`) — comma-separated services
  - `--hydra-threads` (default: `4`) — hydra `-t` parallel tasks
  - `--hydra-options` — extra hydra CLI options (advanced)
  - `--medusa` — opt-in Medusa bruteforce (defaults module/port from nmap)
  - `--medusa-usernames` — usernames file or single username
  - `--medusa-passwords` — passwords file or single password
  - `--medusa-module` — explicit module/service (optional)
  - `--medusa-port` — explicit port (optional)
  - `--medusa-threads` (default: `4`) — medusa `-t` threads
  - `--medusa-timeout` (default: `10`) — timeout per connection (seconds)
  - `--medusa-options` — extra medusa CLI options
  - `--crackmapexec`, `--cme` — opt-in CrackMapExec/NetExec
  - `--cme-protocol` (default: `smb`) — protocol (`smb|ssh|ldap|winrm|mssql|rdp`)
  - `--cme-username` — username
  - `--cme-password` — password
  - `--cme-domain` — domain
  - `--cme-hashes` — NTLM hashes (LM:NT or NT)
  - `--cme-module` — module to run
  - `--cme-module-options` — module options
  - `--cme-enum` — enumeration flags (comma-separated)
  - `--cme-args` — extra CME args (allows anonymous runs)
  - `--theharvester` — opt-in OSINT (domain targets only)
  - `--theharvester-sources` — comma-separated data sources
  - `--theharvester-limit` — results per source (default: 500)
  - `--theharvester-start` — start index (default: 0)
  - `--theharvester-args` — extra theHarvester CLI args
  - `--netdiscover` — opt-in LAN discovery (private CIDR only; requires sudo)
  - `--netdiscover-range` — CIDR range (e.g. `192.168.1.0/24`)
  - `--netdiscover-interface` — network interface (e.g. `eth0`)
  - `--netdiscover-passive` — passive sniffing mode
  - `--netdiscover-fast/--netdiscover-no-fast` — fast mode toggle
  - `--netdiscover-args` — extra netdiscover CLI args
  - `--aircrack`, `--aircrack-ng` — opt-in Aircrack-ng suite (WiFi)
  - `--aircrack-interface` — wireless interface for airodump-ng (e.g. `wlan0mon`)
  - `--aircrack-channel` — WiFi channel to lock during capture
  - `--aircrack-args` — extra airodump-ng CLI args
  - `--aircrack-airmon` — auto start/stop monitor mode with airmon-ng
  - `--scoutsuite` — opt-in ScoutSuite (multi-cloud)
  - `--scoutsuite-provider` (default: `aws`) — `aws|azure|gcp`
  - `--scoutsuite-args` — extra ScoutSuite CLI arguments
  - `--prowler` — opt-in Prowler (AWS)
  - `--prowler-args` — extra Prowler CLI arguments
  - `--remediate` — LLM remediation (steps + code snippets)
  - `--no-llm` — disable LLM for this run
  - `--agentic` — agentic audit mode (baseline + bounded expansion)
  - `--agent-backend` (default: `legacy`) — planner backend for agentic mode (`legacy|codex`; Codex is experimental)
  - `--llm-plan/--no-llm-plan` — tool-calling LLM planning for agentic expansion (only with `--agentic`)
  - `--no-browser-use` — disable browser-use actions in agentic phase (enabled by default when available)
  - `--max-actions` (default: `10`) — cap agentic expansion length (only with `--agentic`)
  - `--max-remediations` (default: `5`) — cost control
  - `--min-remediation-severity` (default: `MEDIUM`) — `CRITICAL|HIGH|MEDIUM|LOW|INFO`
</details>

<details>
<summary><strong>ai-audit</strong> — Agentic audit (alias for audit --agentic)</summary>

```bash
supabash ai-audit [OPTIONS] TARGET
```

- Arguments: `TARGET` (required) — IP / hostname / URL / container ID
- Options: same as `audit`, plus:
- default output is `reports/ai-audit-<profile>-YYYYmmdd-HHMMSS/ai-audit-<profile>-YYYYmmdd-HHMMSS.json` when `--compliance` is set, otherwise `reports/ai-audit-YYYYmmdd-HHMMSS/ai-audit-YYYYmmdd-HHMMSS.json` (+ `.md`; html/pdf when enabled)
  - `--compliance` — compliance profile (`pci|soc2|iso|dora|nis2|gdpr|bsi`)
  - `--status/--no-status` (default: `--status`) — print live progress
  - `--status-file` — write JSON status updates while running
  - `--agent-backend` (default: `legacy`) — planner backend (`legacy|codex`; Codex is experimental)
  - `--llm-plan/--no-llm-plan` — tool-calling LLM planning for agentic expansion
  - `--no-browser-use` — disable browser-use actions in agentic phase (enabled by default when available)
  - `--max-actions` (default: `10`) — cap agentic expansion length
</details>

<details>
<summary><strong>chat</strong> — Interactive chat control plane</summary>

```bash
supabash chat
```

- Slash commands are available for `/scan`, `/audit`, `/ai-audit`, `/status`, `/stop`, `/details`, `/report`, `/test`, `/summary`, `/fix`, `/plan`, `/clear-state`.
- `/ai-audit` in chat is an alias for agentic audit execution (`/audit ... --agentic` behavior).
- Chat command parsing intentionally supports a focused subset of audit flags; use terminal commands for full option coverage.
</details>

<details>
<summary><strong>lint-report</strong> — Offline deterministic report validation</summary>

```bash
supabash lint-report REPORT.json [--json] [--strict] [--write-sidecars]
```

- Runs schema, summary/detail, URL, cluster, evidence-reference, discovery-noise, and command/result secret checks.
- Returns exit code `0` when valid, `1` for lint failures (or warnings with `--strict`), and `2` for input/I/O errors.
- Does not run scanners or an LLM and leaves the source report unchanged.
</details>

<details>
<summary><strong>benchmark-report</strong> — Offline deterministic quality gates</summary>

```bash
supabash benchmark-report REPORT.json EXPECTATIONS.json [--json] [--output SCORE.json]
```

- Recomputes lint and duplicate metrics instead of trusting embedded telemetry.
- Supports duration, action-count, duplicate-rate, high-risk yield, open-cluster, required-signal, and protected-scenario false-positive budgets.
- Returns exit code `0` on pass, `1` on gate failure, and `2` for invalid inputs or expectations.
</details>

<details>
<summary><strong>doctor</strong> — Environment readiness checks</summary>

```bash
supabash doctor [--json] [--verbose] [--deep] [--codex]
```

- `--deep` — run short, non-networking startup probes and compare detected versions with ToolSpec baselines
- `--codex` — require Codex CLI availability and compatible authentication in readiness results (ChatGPT subscription by default; governed by `codex.require_chatgpt`)
</details>

<details>
<summary><strong>config</strong> — Configure provider, scope, consent</summary>

```bash
supabash config [OPTIONS]
```

- Options:
  - `--provider`, `-p` — active LLM provider (e.g. `openai|anthropic|gemini|mistral|ollama|lmstudio`)
  - `--key`, `-k` — API key for the selected/active provider
  - `--model`, `-m` — model for the selected/active provider
  - `--api-base` — API base URL (OpenAI-compatible backends)
  - `--allow-host` — add an allowed host/IP/CIDR entry
  - `--remove-host` — remove an allowed host/IP/CIDR entry
  - `--list-allowed-hosts` — show allowed hosts
  - `--accept-consent` — persist `core.consent_accepted=true`
  - `--reset-consent` — set `core.consent_accepted=false`
  - `--allow-public-ips/--no-allow-public-ips` — toggle public-IP guardrail
</details>

### Scanner Engine Selection
Choose your recon engine with `--scanner`:
```bash
supabash scan 192.168.1.10 --scanner nmap     # default
supabash scan 192.168.1.10 --scanner masscan # fast sweep
supabash scan 192.168.1.10 --scanner rustscan # rustscan+nmap greppable output
# tuning for speed/stealth (masscan/rustscan)
supabash scan 192.168.1.10 --scanner masscan --profile full --masscan-rate 2000
supabash scan 192.168.1.10 --scanner rustscan --profile stealth --rustscan-batch 500
```

---

## ⚙️ Configuration

- Config resolution order: `SUPABASH_CONFIG`, an existing `./config.yaml`, a source-checkout `config.yaml`, then `$XDG_CONFIG_HOME/supabash/config.yaml` (or `~/.config/supabash/config.yaml`) (legacy `~/.supabash/config.yaml` is migrated).
- Control verbosity via `core.log_level` (`INFO`, `DEBUG`, etc.); logs are written to `./debug.log` by default (override with `SUPABASH_LOG_DIR`).
- Enable/disable tools globally via `tools.<tool>.enabled` (see `config.yaml.example`).
- Experimental Codex planner settings live under `codex`: executable (`command`), optional model override (`model`), process timeout and event/input caps, ChatGPT-auth requirement, and thread persistence. Leave `codex.model: null` to let Codex use its available default. Planner safety requires a standalone terminal, read-only sandboxing, isolated user config and rules, disabled generated context and web/tool features, an owner-only empty workspace, and a minimal child environment that does not inherit ambient credentials.
- Set per-tool timeouts via `tools.<tool>.timeout_seconds` (0 disables the timeout).
- Fast discovery tuning: `tools.nmap.fast_discovery`, `tools.nmap.fast_discovery_ports`, `tools.nmap.fast_discovery_max_ports`.
- Set a default Nuclei throttling rate via `tools.nuclei.rate_limit` (overridden by `--nuclei-rate`).
- Optionally cap only the broad multi-target baseline Nuclei pass in normal mode via `tools.nuclei.normal_mode_broad_rate_limit`. Use `0` to disable that cap and fully respect `rate_limit`.
- Optionally scope Nuclei templates with `tools.nuclei.tags` or `tools.nuclei.severity` for faster audits.
- `katana` is enabled by default and participates in baseline deep web coverage unless you disable `tools.katana.enabled`.
- Domain expansion tuning (when enabled): `tools.subfinder.max_candidates`, `tools.subfinder.max_promoted_hosts`, `tools.subfinder.resolve_validation`.
- Keep `tools.browser_use.auth.include_secrets_in_task=false` on shared systems: enabling it embeds login secrets in the local browser-use process arguments even though Supabash redacts persisted output.
- Browser-use tuning: `tools.browser_use.enabled`, `tools.browser_use.timeout_seconds`, `tools.browser_use.max_steps`, `tools.browser_use.min_steps_success`, `tools.browser_use.require_done`, `tools.browser_use.headless`, `tools.browser_use.profile`, `tools.browser_use.model`, and `tools.browser_use.auth.{enabled,login_url,notes,username_env,password_env,cookie_env,include_secrets_in_task}`. The legacy `auto_session`, `session`, `command`, and deterministic-fallback settings are retained only for config compatibility and are rejected or ignored by guarded scans.
- Browser-use credentials: set `tools.browser_use.api_key`, or set `tools.browser_use.api_key_env`, or export `BROWSER_USE_API_KEY` in the shell running Supabash. A private, Git-ignored, owner-only `config.yaml` may contain an inline key; prefer env vars for shared machines, repositories, and deployments.
- Agentic browser-use tasks are evidence-aware: Supabash now passes prior findings + rationale/hypothesis into each browser run, then feeds browser observations back into planner context for the next step.
- Browser-use scope safety is preventive: execution requires the Python-library path with `Browser.allowed_domains`; native CLI, named-session, and custom-command paths fail closed. The old deterministic CLI fallback is disabled because prompt instructions and post-run URL checks cannot prevent an out-of-scope request.
- Agentic planner quality controls: Supabash tracks duplicate-rate, unique findings, open high-risk cluster count, and post-action gain to decide whether to continue, pivot, or stop.
- Coverage-debt behavior: unresolved HIGH/CRITICAL clusters are prioritized first, and endpoint-level evidence such as `/api/v1/status/config` or `/rest/v1/` is preserved instead of being collapsed back to host root.
- SQLMap harvesting is conservative by design: Supabash strips evidence suffixes from discovered URLs and blocks object-store style query candidates such as `list-type`, `prefix`, and `delimiter` from becoming automatic SQLMap targets.
- Object-store readiness checks no longer treat `HTTP 200 /` alone as a confirmed HIGH anonymous bucket listing; HIGH requires listing-style proof such as S3/MinIO listing markers.
- Disable the legacy LLM with `llm.enabled=false` or `--no-llm` on `audit`/`ai-audit`. This does not make network scanning offline; the explicitly selected Codex backend rejects `--no-llm`.
- Local-only legacy LLM mode: `llm.local_only=true` permits only `ollama`/`lmstudio` providers in the legacy client. It is not a global network/privacy switch and does not govern the separate Codex or browser-use integrations.
- LLM credentials: a private, Git-ignored, owner-only `config.yaml` may store keys directly in `llm.<provider>.api_key`; no `.env` file is required, and the Doctor reports this only as an advisory warning. For shared or deployed configs, use `llm.<provider>.api_key_env` and export the named variable. OpenAI, Anthropic, Gemini, and Mistral default to `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, and `MISTRAL_API_KEY`. A real inline value takes precedence; empty values and placeholders such as `YOUR_OPENAI_KEY` or `${OPENAI_API_KEY}` are never sent as credentials.
- Restrict scope via `core.allowed_hosts` (IPs/hosts/CIDRs/wildcards like `*.corp.local`); add only authorized targets. `--force` on `scan`/`audit` bypasses this check; it does not grant permission to assess a target.
- Public IP guardrail: IP-literal public targets are blocked by default; enable with `core.allow_public_ips=true`, `supabash config --allow-public-ips`, or per-run `--allow-public` (only if authorized).
- Edit allowed hosts via CLI: `supabash config --allow-host 10.0.0.0/24`, `supabash config --remove-host 10.0.0.0/24`, `supabash config --list-allowed-hosts`.
- Manage providers, API keys, and models with `supabash config`.
- Switching a provider/model does not require re-entering its existing key: `supabash config --provider openai --model MODEL_NAME`. Avoid passing live keys with `--key` on shared shells because command arguments may be retained in shell history.
- Local models (Ollama): `supabash config --provider ollama --model ollama/llama3.1 --api-base http://localhost:11434` (no API key required).
- Local models (LM Studio): `supabash config --provider lmstudio --model local-model --api-base http://localhost:1234/v1` (no API key required; uses OpenAI-compatible API).
- Manage scan safety: consent prompts are remembered in `core.consent_accepted` after the first interactive acceptance (use `supabash config --reset-consent` to re-prompt); `--yes` skips prompting for a single run.
- LLM context/cost controls: set `llm.max_input_chars` to cap tool output sent to the LLM; LLM token usage + estimated USD cost are recorded in audit reports.
- Chat memory controls: `chat.llm_history_turns`, `chat.summary_every_turns`, `chat.history_max_messages`. For local models, set `llm.max_input_tokens` if you want accurate context % reporting.
- LLM caching (optional): enable with `llm.cache_enabled=true` (and optionally set `llm.cache_ttl_seconds`, `llm.cache_max_entries`, `llm.cache_dir`) to reuse identical LLM responses and reduce cost.
- Model compatibility fallback: if a provider/model rejects `temperature`, Supabash automatically retries LLM calls without `temperature` (useful for stricter model APIs).
- LLM payload + caching knobs (advanced):
  - `llm.max_input_chars` — hard cap (characters) on what gets sent to the LLM per request (higher = more context/cost).
  - `llm.max_input_tokens` — fallback token window size used only for showing chat “context %” when the model limit can’t be detected (common for local servers); `0` disables the fallback.
  - `llm.cache_enabled` — enable/disable caching of identical LLM calls.
  - `llm.cache_ttl_seconds` / `llm.cache_max_entries` — cache retention controls (time-to-live and max number of entries).
- Tune web tooling: `supabash audit ... --nuclei-rate 10 --gobuster-threads 20` (and optionally `--gobuster-wordlist /path/to/list`).
- Parallelize web tools: `supabash audit ... --parallel-web --max-workers 3` (URL targets can overlap recon with web tooling).
- Safety caps (aggressive mode): Supabash enforces global caps (rate limits / concurrency) in `--mode aggressive`; configure via `core.aggressive_caps` in `config.yaml`.
- Agentic profiles: AI audit planning uses `profile` (`fast|standard|aggressive|compliance_*`) to drive compliance-oriented tool settings and reporting.

---

<a id="implemented-tools"></a>

## ✅ Implemented Wrappers (28 Tools)

This lists integrated adapters, not a claim of exhaustive coverage or successful live validation. Check the selected tools with `supabash doctor --deep` and review failed/skipped checks in each report.

### Core Audit Pipeline (runs by default)
Fast discovery (rustscan/masscan) → targeted Nmap service detection → httpx probing → broad Nuclei pass (deduped live targets) → prioritized deep web scans (WhatWeb/Gobuster/Katana) (+ conditional Dnsenum/sslscan/enum4linux-ng, and optional Sqlmap/Supabase Audit/Trivy/WPScan)

### Recon & Discovery (9 tools)
| Tool | Purpose | Trigger |
|------|---------|---------|
| **Nmap** | Port scanning & service detection | Default recon |
| **Masscan** | High-speed port scanning | `--scanner masscan` |
| **Rustscan** | Fast port scanner | `--scanner rustscan` |
| **httpx** | HTTP probing / alive endpoints | Auto (web ports) |
| **subfinder** | Subdomain discovery | `tools.subfinder.enabled=true` |
| **Dnsenum** | DNS enumeration | Auto (domain targets) |
| **Sslscan** | SSL/TLS analysis | Auto (TLS candidate ports from discovery, including non-standard ports) |
| **Enum4linux-ng** | SMB/Samba enumeration | Auto (139/445 ports) |
| **Netdiscover** | ARP network discovery | `--netdiscover` (private LAN) |

### Web & Vulnerability (10 tools)
| Tool | Purpose | Trigger |
|------|---------|---------|
| **WhatWeb** | Technology detection | Auto (web ports) |
| **Nuclei** | Template-based vuln scanning | Default pipeline |
| **Gobuster** | Directory brute-forcing | Default pipeline |
| **ffuf** | Content discovery (fallback) | `tools.ffuf.enabled=true` |
| **Nikto** | Web server scanning | `--nikto` flag |
| **Sqlmap** | SQL injection detection | Auto (parameterized URLs) |
| **katana** | Web crawling/spidering | `tools.katana.enabled=true` |
| **browser-use** | Browser-driven workflow checks (unauth/auth-context) | Agentic phase (default on; disable with `--no-browser-use`) |
| **Searchsploit** | Offline exploit references | `tools.searchsploit.enabled=true` |
| **WPScan** | WordPress security scanner | Auto (WordPress detected) |

### Credentials & Post-Exploitation (4 tools)
| Tool | Purpose | Trigger |
|------|---------|---------|
| **Hydra** | Login brute-forcing | `--hydra` + wordlists |
| **Medusa** | Parallel login brute-forcing | `--medusa` |
| **NetExec / legacy CrackMapExec aliases** | AD/Windows enumeration and authentication checks; [known limitations](docs/release-scope.md#known-limitations) | `--crackmapexec` |
| **TheHarvester** | OSINT (emails, subdomains) | `--theharvester` (domain targets) |

### Wireless (1 tool)
| Tool | Purpose | Trigger |
|------|---------|---------|
| **Aircrack-ng** | WiFi discovery (airodump-ng capture) | `--aircrack` |

### Container & Cloud (4 tools)
| Tool | Purpose | Trigger |
|------|---------|---------|
| **ScoutSuite** | Multi-cloud posture assessment (beta coverage) | `--scoutsuite` |
| **Prowler** | AWS security best-practice checks (beta coverage) | `--prowler` |
| **Trivy** | Container image CVE scanning | `--container-image` |
| **Supabase Audit** | RLS, URL/key/RPC exposure checks (beta heuristics) | Auto (web targets) |

### AI & Orchestration
- **AI audit (agentic):** `supabash ai-audit ...` (or `supabash audit --agentic ...`) runs the baseline audit + a bounded expansion phase and writes one unified report.
- **Codex planner (experimental):** `--agent-backend codex` reuses local Codex CLI ChatGPT authentication for reasoning while Supabash validates and executes registered wrappers; no MCP server or Codex-controlled scanner shell is involved.
- **LLM integration:** litellm-based client with config-driven provider/model selection (OpenAI, Anthropic, Gemini, Mistral, Ollama, LM Studio)
- **Chat mode:** slash commands `/scan`, `/audit`, `/ai-audit`, `/status`, `/stop`, `/details`, `/report`, `/test`, `/summary`, `/fix`, `/plan`, `/clear-state` with a focused interactive option subset.
- **Planner robustness:** one-time automatic replan with exclusions when candidates are already baseline-covered.
- **Repeat/novelty guards:** tool-target reuse caps and low-signal penalties reduce redundant agentic retries.
- **Coverage-debt prioritization:** open HIGH/CRITICAL clusters are followed with concrete endpoint-level `browser_use` / `httpx` / `nuclei` candidates before normal low-value exploration.
- **Run-quality metrics:** reports expose duplicate-rate, unique findings, net-new agentic signal, and open high-risk cluster counts for regression tracking.

### Reporting
- **Formats:** Timestamped run folders under `reports/` containing JSON + Markdown reports (and optional HTML/PDF) with command traces for auditability
- **Schema:** JSON reports include `schema_version` + `schema_validation` for validation and forward compatibility
- **Styling:** Markdown reports include TOC + summary tables for readability
- **Compliance context:** Reports capture compliance profile/focus and annotate relevant findings with control references
- **Traceability:** AI-audit includes replay and LLM reasoning trace sidecars (`-replay.{json,md}`, `-llm-trace.{json,md}`) plus decision-trace highlights in the main report
- **Report lint:** Every persisted audit emits deterministic `*-lint.json` and `*-lint.md` sidecars covering summary consistency, URL hygiene, cluster state, and evidence references.
- **Execution and finding provenance:** Reports distinguish completed, partial, failed, and skipped runs. Findings link to their producing report-local result IDs and matching evidence artifacts, not merely the first artifact from the same tool. Scanner-reported findings are not labeled independently verified. See [report quality](docs/report-quality.md#execution-status-and-evidence-provenance).
- **Secret handling:** Credential-bearing commands, scanner results, logs, LLM-bound JSON, URL query tokens, evidence, and replay traces pass through central redaction; sensitive config/report/trace/state/cache/log files are written atomically with owner-only permissions.
- **Benchmark gates:** `supabash.benchmark_quality.evaluate_report_quality` provides reusable SOC2/PCI-aware thresholds for regression fixtures.
- **Export:** Optional HTML/PDF export via WeasyPrint

---

## 📊 Example Report Output
Example: [reports](example_reports/)  

When Supabash detects an issue, it provides evidence-based findings and remediation guidance:

```json
{
  "severity": "HIGH",
  "title": "SQL injection detected",
  "tool": "sqlmap",
  "evidence": "Parameter `user` appears vulnerable to boolean-based blind SQLi on /login.php?user=.",
  "recommendation": "Use parameterized queries (PDO prepared statements) and validate input.",
  "remediation": {
    "steps": [
      "Replace string concatenation with parameterized queries.",
      "Add server-side input validation for `user`."
    ],
    "code_sample": "$stmt = $pdo->prepare('SELECT * FROM users WHERE user = :user');"
  }
}
```

---

## ⚖️ Assurance Disclaimer (SOC/ISO/PCI)

Supabash Audit is **not** an independent attestation. Supabash is **not** a CPA firm or certification body and does **not** perform independent attestation engagements. Outputs are **not** SOC 1/2/3 reports and are **not** ISO certifications. Supabash is intended for **readiness, internal review, and evidence collection** to support third‑party assessments.

## ⚠️ Legal Disclaimer

**Supabash is for educational purposes and authorized security assessment/testing only.**

Usage of Supabash for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state, and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this program.

---

## 📄 License

Supabash is licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).

---

## 🤝 Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, safety expectations, and pull-request requirements.

CI runs unit tests automatically via GitHub Actions (`.github/workflows/ci.yml`).

Release/packaging guide: [docs/release.md](docs/release.md).

1.  Fork the repository
2.  Create your feature branch (`git checkout -b feature/AmazingFeature`)
3.  Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4.  Push to the branch (`git push origin feature/AmazingFeature`)
5.  Open a Pull Request
