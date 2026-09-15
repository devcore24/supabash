# Contributing to Supabash

Supabash is a security automation tool. Contributions must preserve safety defaults and should not make it easier to misuse the project.

## Current priorities

The active scope is the [bounded release checklist](TODO.md): reliable existing workflows, trustworthy reports, reproducible validation, and packaging. Historical roadmaps are not an approved queue of new features. Please discuss broad integrations, UI/platform changes, or new scanners before implementing them.

## Development setup

### 1) Clone + venv
```bash
git clone <your-fork-url>
cd supabash
python3 -m venv venv
source venv/bin/activate
pip install -e ".[dev]"
```

### 2) Run tests
```bash
venv/bin/python -m pytest -q
```

## Safety expectations

- Do not remove or weaken scope controls (`core.allowed_hosts`, public-IP guardrails, consent checks) without a clear alternative.
- Any new scanner/tool wrapper must be opt-in and must respect cancellation (`/stop`) when feasible.
- Do not log or print API keys. Keep secrets in `config.yaml` (gitignored) or environment variables. Commands, scanner results, logs, and LLM-bound payloads containing credential material must pass through central redaction before transmission or persistence.

## Code style

- Prefer small, testable functions and predictable return shapes (`{"success": ..., "error": ...}`).
- Wrappers must return a boolean `success`. Malformed output must fail explicitly; incomplete usable results must signal `coverage_complete: false` or `execution_status: partial`. An empty finding list is not a substitute for reporting execution or parsing failures.
- Supabash assigns report-local result IDs and finding provenance. Preserve those IDs when reordering/appending results, never infer evidence links by tool name, and do not let scanner/model payloads self-assign verified status. See the [result contract and evidence rules](docs/report-quality.md#execution-status-and-evidence-provenance).
- Update `README.md` and `TODO.md` when you land meaningful functionality.
- Add unit tests for new logic; keep tests fast and offline by mocking subprocess/network calls.
- Keep vulnerable lab images digest-pinned and published ports bound to loopback. Review fixture expectations with image updates and use conservative request rates.

## Pull request checklist

- Offline tests pass locally; any live integration validation is reported separately, including skips and missing prerequisites.
- Docs updated (if behavior or flags changed).
- New flags include sane defaults and help text.
- Changes do not break existing CLI commands (`scan`, `audit`, `chat`, `config`).
