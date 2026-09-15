# Integration Testing (Optional)

These live tests are **opt-in** and require the relevant system tools plus Docker. Keep deliberately vulnerable targets local and isolated; only test systems you own or are explicitly authorized to assess. They are separate from the default offline regression suite.

The Compose file pins all four images by digest and binds published ports to `127.0.0.1`. Pinning records the lab baseline, not that an image is secure or current. Review and test digest updates alongside fixture expectations. Existing containers need recreation to pick up port/image changes; inspect their actual bindings before use. Do not forward these ports publicly.

Validate the resolved configuration without starting containers:

```bash
docker compose -f docker-compose.integration.yml config
venv/bin/python -m pytest -q tests/test_integration_config.py
```

## 1) Start a vulnerable target (OWASP Juice Shop / DVWA)

```bash
docker compose -f docker-compose.integration.yml up -d
```

Open: `http://127.0.0.1:3001`
Open: `http://127.0.0.1:3002`
Open: `http://127.0.0.1:4001` (Supabase mock; minimal fixtures, not full coverage)
Open: `http://127.0.0.1:3003/WebGoat` (WebGoat HTTP)
Open: `http://127.0.0.1:9093/WebWolf` (WebGoat auxiliary service)
Note: `http://127.0.0.1:3003/` and `http://127.0.0.1:9093/` return `404` by design because both apps run under context paths.

Stop:
```bash
docker compose -f docker-compose.integration.yml down
```

### Start only WebGoat (recommended for focused benchmarking)

```bash
docker compose -f docker-compose.integration.yml up -d webgoat
```

Set timezone (needed for some lessons):

```bash
WEBGOAT_TZ=America/Boise docker compose -f docker-compose.integration.yml up -d webgoat
```

## 2) Run Supabash against it

Use a URL target so web tooling runs on the correct port. Add the lab host to scope first; the baseline examples disable the optional legacy LLM summary:

```bash
supabash config --allow-host 127.0.0.1
supabash audit "http://127.0.0.1:3001" --no-llm --yes
supabash audit "http://127.0.0.1:3002" --no-llm --yes
supabash audit "http://127.0.0.1:3003/WebGoat" --no-llm --yes
# or agentic mode
export BROWSER_USE_API_KEY=your_browser_use_cloud_key
supabash ai-audit "http://127.0.0.1:3003/WebGoat" --compliance soc2 --mode normal --yes
```

You can also store the Browser-Use key in `config.yaml` under `tools.browser_use.api_key` instead of exporting `BROWSER_USE_API_KEY` each time.
An owner-only, gitignored `config.yaml` is supported; no `.env` file is required. Never share that private file or copy real keys into `config.yaml.example`. Environment variables are an alternative.

If `browser_use` reports missing API/LLM configuration, verify the selected key setting in the shell that runs Supabash, then use `supabash doctor --deep` and inspect the reported error. A present key is not proof that the provider accepted it. For missing browser assets, follow the [browser-use setup notes](system-requirements.md#browser-use-browser-driven-agentic-validation).

Do not troubleshoot guarded runs by switching to the native browser-use CLI or named sessions: Supabash uses the Python-library path with exact-origin enforcement, and those alternatives do not satisfy its execution boundary. Rerun the scoped Supabash workflow after correcting the underlying failure.

## 2b) Compare report coverage against WebGoat baseline

After an `ai-audit` run, compare the generated report JSON against:
`tests/fixtures/webgoat/webgoat-main-exploits.json`

```bash
./venv/bin/python -m supabash.webgoat_compare \
  --report reports/ai-audit-soc2-YYYYmmdd-HHMMSS/ai-audit-soc2-YYYYmmdd-HHMMSS.json
```

This writes:
- `...-webgoat-compare.json`
- `...-webgoat-compare.md`

in the same report folder.

To apply a deterministic pass/fail expectations file to any completed report, run:

```bash
supabash benchmark-report path/to/report.json path/to/expectations.json --json --output benchmark-score.json
```

Use the comparator as a benchmark aid, not a strict pass/fail oracle. WebGoat is intentionally vulnerable and useful for measuring coverage gaps, but the generic localhost engine should still be validated on mixed targets (for example WebGoat + DVWA + Juice Shop + Supabase mock) so behavior does not overfit to one lab application.

## 2c) Stability notes for fragile lab apps

- Very high `tools.nuclei.rate_limit` values can destabilize memory-fragile demo apps during the broad baseline pass.
- If you want a separate safety ceiling only for the broad multi-target baseline in `normal` mode, set `tools.nuclei.normal_mode_broad_rate_limit` to a positive number.
- Set `tools.nuclei.normal_mode_broad_rate_limit: 0` to fully respect `tools.nuclei.rate_limit`.
- If a target becomes unavailable after baseline probes, Supabash can now skip deeper per-target web follow-up instead of continuing to pressure it.
- For fragile targets, prefer smaller labs, `light` mode, or a lower `tools.nuclei.rate_limit` while doing stability-focused regression testing.

## 3) Optional automated test

```bash
SUPABASH_INTEGRATION=1 venv/bin/python -m pytest -q tests/test_integration_juiceshop.py
```

Run DVWA integration test:
```bash
SUPABASH_INTEGRATION=1 venv/bin/python -m pytest -q tests/test_integration_dvwa.py
```

Run Supabase mock integration test:
```bash
SUPABASH_INTEGRATION=1 venv/bin/python -m pytest -q tests/test_integration_supabase.py
```

These tests skip when `SUPABASH_INTEGRATION=1` is absent or required binaries are unavailable. Record skipped tests as missing validation, not as successful live coverage.

The three integration tests default to a Nuclei rate limit of **20 requests/second**, configurable with `SUPABASH_NUCLEI_RATE` (for example `5` for slower runs). They are not load tests. Their existing teardown stops the Compose project's lab services; do not run them against a project whose containers you need to keep running.

For faster iteration, the integration tests default to minimal Nuclei templates:
`tests/fixtures/nuclei/juiceshop-min.yaml`, `tests/fixtures/nuclei/dvwa-min.yaml`, and
`tests/fixtures/nuclei/supabase-min.yaml`, `tests/fixtures/nuclei/webgoat-min.yaml`.  
Override with `SUPABASH_NUCLEI_TEMPLATES=/path/to/templates`.

Example (explicitly selecting the minimal template):
```bash
SUPABASH_INTEGRATION=1 SUPABASH_NUCLEI_TEMPLATES=tests/fixtures/nuclei/juiceshop-min.yaml \
  venv/bin/python -m pytest -q tests/test_integration_juiceshop.py
```

DVWA example:
```bash
SUPABASH_INTEGRATION=1 SUPABASH_NUCLEI_TEMPLATES=tests/fixtures/nuclei/dvwa-min.yaml \
  venv/bin/python -m pytest -q tests/test_integration_dvwa.py
```

Supabase example:
```bash
SUPABASH_INTEGRATION=1 SUPABASH_NUCLEI_TEMPLATES=tests/fixtures/nuclei/supabase-min.yaml \
  venv/bin/python -m pytest -q tests/test_integration_supabase.py
```

## 4) What to publish with a benchmark

A report fixture passing `benchmark-report` verifies the expectations encoded in that fixture; it does not by itself prove a live vulnerability was found. The current WebGoat comparator is a coverage aid, not an independent exploit oracle.

For the bounded release, add a small set of vulnerable, protected, and tool-error scenarios with independently checked expected outcomes. Publish the commit, target image/version, tool versions, backend/model settings when used, scope, commands, and sanitized reports. Count false positives, expected findings that were missed, and failed/skipped checks separately; include runtime and model cost where available.

Do not claim a CTF pass rate, full compliance coverage, or superiority to another agent from report-shape checks or one local demo. The [release checklist](../TODO.md) remains open until this validation is reproducible.
