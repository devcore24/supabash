# Report Quality and Benchmark Gates

Supabash applies deterministic quality checks after final findings, evidence-pack metadata, and agentic cluster state have been assembled. Raw scanner evidence is not rewritten by lint.

## Report lint

Persisted `audit` and `ai-audit` runs include an embedded `report_lint` object and atomic sidecars next to the report:

- `<report-stem>-lint.json` for automation
- `<report-stem>-lint.md` for reviewers

Lint checks core report schema, CRITICAL/HIGH summary consistency, malformed URLs, contradictory cluster state, likely 404/501 discovery noise, concrete evidence references, and unredacted credentials in command traces or persisted result data. An `ERROR` makes the lint invalid; warnings remain visible but do not invalidate it unless strict mode is requested.

```bash
supabash lint-report reports/example.json
supabash lint-report reports/example.json --json
supabash lint-report reports/example.json --strict --write-sidecars
```

Exit codes are `0` for valid, `1` for lint failure (or strict warnings), and `2` for malformed input or I/O failure. The source report file is never rewritten.

The Python API remains available:

```python
from supabash.report_lint import lint_report

result = lint_report(report)
assert result["valid"], result["issues"]
```

## Execution status and evidence provenance

New reports retain the existing `success`/`skipped` fields and add `result_id`, `execution_status`, and report-level `execution_summary` counts:

| Execution status | Meaning |
|---|---|
| `completed` | The wrapper completed and accepted the result format; not proof of security or compliance. |
| `partial` | Usable results exist, but the wrapper or run explicitly reports incomplete coverage. |
| `failed` | Execution, parsing, or the wrapper contract failed; never count this as a clean scan. |
| `skipped` | The check did not execute, for example because of scope or configuration gates. |

Partial results may contribute findings, but partial/failed/skipped runs prevent their mapped area from being labeled fully covered. These statuses reflect available wrapper signals; they do not detect every upstream coverage limitation. Malformed Trivy JSON fails explicitly, while valid empty Trivy reports remain completed executions.

Each normalized finding records `source_result_ids` and a `verification_status` of `scanner_reported` or `observation`. Scanner/model payloads cannot self-assign verified status or provenance. These labels do not assert independent validation. NetExec authentication/admin-access and share-enumeration observations alone do not establish a vulnerability or compliance gap. Known authentication denials remain completed checks; other negative NetExec events mark coverage incomplete.

Evidence manifest version 3 and the report's compact artifact index carry the producing result ID, tool, target, phase, execution status, and artifact hash. Finding links resolve only against those exact executions. Suppressed duplicate INFO observations preserve all contributing result IDs. IDs are stable within a report when results are reordered or appended; they are **not** cross-report vulnerability identifiers.

`evidence_reference_status` is `linked`, `partial`, or `unresolved`. Missing/failed artifact writes cannot produce guessed links. Executive-summary references come from supporting normalized findings, not a second tool-name lookup or model-authored artifact path. Legacy reports without producing IDs still load, but regenerating links will not infer a source from tool names. Lint version 2 rejects unknown source IDs, duplicate artifact paths, stale execution counts, and mismatched source/artifact associations, and warns about incomplete linkage for findings with declared sources. Report schema `1.0` remains backward-compatible with these optional additive fields.

Markdown and its HTML/PDF exports show execution counts, result IDs, verification labels, and finding artifact paths. Inspect the actual evidence and authorization context before relying on a conclusion.

## Benchmark quality gates

`benchmark-report` evaluates an existing report against a validated expectations JSON object. It recomputes lint, finding duplication, and risk classes from report content, and rejects invalid/reversed runtime metadata, so stale embedded telemetry cannot make a fixture pass.

```bash
supabash benchmark-report \
  tests/fixtures/benchmarks/soc2-positive-report.json \
  tests/fixtures/benchmarks/soc2-positive-expectations.json \
  --json --output benchmark-score.json
```

Supported expectations are:

- `max_lint_errors`
- `max_duplicate_rate` (`0` to `1`)
- `max_agentic_actions`
- `min_high_risk_findings`
- `max_high_risk_findings` for protected/negative scenarios
- `max_open_high_risk_clusters`
- `max_duration_seconds`
- `required_risk_classes` / `forbidden_risk_classes`
- `required_title_contains` / `forbidden_title_contains`

SOC2 and PCI profiles provide conservative default duplicate-rate and action-count thresholds. Scenario files should add expected positive and negative signals so the gate measures recall and false-positive behavior rather than merely report shape.

```python
from supabash.benchmark_quality import evaluate_report_quality

result = evaluate_report_quality(report, expectations)
assert result["passed"], result["checks"]
```

## What a passing gate does not establish

Report lint validates structure and selected consistency rules, not the truth of every finding. A passing gate does not establish live tool readiness, fresh vulnerability data, working credentials, exploitability, complete security coverage, or correct/version-specific compliance mappings.

Fixtures exercise report logic. Live vulnerable, protected, and failure scenarios with independent expected outcomes are still required for a defensible performance claim. Failed or skipped checks must not be counted as clean results. See [release validation requirements](release-scope.md#definition-of-a-finished-bounded-release).

## Development verification

```bash
venv/bin/python -m pytest -q \
  tests/test_result_contract.py \
  tests/test_report_finalize.py \
  tests/test_trivy.py \
  tests/test_crackmapexec.py \
  tests/test_integration_config.py \
  tests/test_report_lint.py \
  tests/test_benchmark_quality.py \
  tests/test_lint_report_cli.py \
  tests/test_benchmark_report_cli.py
```

Run the full offline regression suite as well; this is separate from live integration validation:

```bash
venv/bin/python -m pytest -q
```

### Validation snapshot: result-correctness and lab-safety slice

Recorded locally on Ubuntu/WSL with the project virtual environment, Python `3.14.2`:

- Full regression suite: **907 passed, 6 skipped, 65 subtests passed**. The 19 warnings are third-party LiteLLM/Pydantic deprecations, not test failures.
- Strict lint of `tests/fixtures/benchmarks/soc2-positive-report.json`: **0 errors, 0 warnings**.
- The same report passes `soc2-positive-expectations.json`. This is an offline fixture gate, not a live detection-rate benchmark.
- Compose configuration resolves all published lab ports to `127.0.0.1`. A dedicated `supabase-mock` smoke run returned HTTP 200 at `/` and the expected JSON at `/rest/v1/`, with port 80 published as `127.0.0.1:4001`. Its temporary Compose project was removed afterward.

Recheck the fixture commands from the project root:

```bash
venv/bin/python -m supabash lint-report \
  tests/fixtures/benchmarks/soc2-positive-report.json --strict
venv/bin/python -m supabash benchmark-report \
  tests/fixtures/benchmarks/soc2-positive-report.json \
  tests/fixtures/benchmarks/soc2-positive-expectations.json --json
docker compose -f docker-compose.integration.yml config
```

These results validate this slice locally; they do not certify CI, a clean installation, a live Codex engagement, NetExec/AD coverage, or the complete scanner suite. The six opt-in skips remain missing live validation. The next acceptance milestone is the small vulnerable/protected/error benchmark in the [release checklist](../TODO.md).
