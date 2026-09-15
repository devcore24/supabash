# Release Scope and Known Limitations

## What Supabash is for

Supabash is a Linux/WSL security-audit CLI for authorized technical checks, evidence collection, remediation guidance, and compliance-readiness preparation. The user-facing interface remains Supabash. The optional Codex backend supplies structured planning; Supabash enforces scope, runs wrappers, and builds reports.

The next milestone is a small, reproducibly validated **Beta release**, not a complete compliance platform or a hands-off commercial service. The active checklist is [TODO.md](../TODO.md).

## Included today

- A baseline network/web audit with optional agentic follow-up.
- 28 tool wrappers, plus a shared registry and installer/startup checks for external tools.
- Allowlisted target handling, rate/action limits, and tool-specific opt-ins.
- JSON and Markdown reports, optional HTML/PDF, evidence packs, redaction, report lint, and report-level benchmark gates.
- Report-local execution IDs, explicit completion/partial/failure/skip states, and finding-to-producing-run evidence linkage.
- An experimental, explicitly selected Codex CLI planner and the existing legacy LLM backend.
- Local Docker lab targets and opt-in integration tests.

These describe implemented capabilities, not evidence that every tool, target type, provider, or report claim has passed live end-to-end validation.

## Known limitations

- **Findings still need judgment.** Scanner observations, successful authentication, and references to known exploits are not automatically confirmed vulnerabilities. A clean report is not proof that the target is secure.
- **NetExec is not live-validated for unattended client findings.** The latest recorded local install attempt failed while building its `aardwolf` dependency without Rust/Cargo; the installer does not yet provision that prerequisite. Offline regressions now cover host-prefixed authentication, administrative-access markers, and share permissions. Accepted authentication, administrative access, and share enumeration are informational observations with no automatic compliance-gap mapping; other negative execution events leave coverage incomplete. Installation and authorized AD-lab end-to-end validation remain open; keep this optional path outside the validated baseline.
- **Compliance mappings are preliminary.** Existing ISO references mix legacy Annex A numbering with 2022-style references. Framework/version-specific mapping and a review of what each piece of evidence actually demonstrates remain open. Technical scanning cannot establish organizational controls, legal compliance, or certification.
- **Integrated coverage is narrower than upstream products.** Prowler's wrapper selects AWS; Trivy exposes image vulnerability scanning, not repository/filesystem, secret, or misconfiguration scanning. ScoutSuite and Supabase checks are partial.
- **Doctor is a preflight, not a completed assessment.** Startup/version checks do not validate every credential, browser asset, cloud permission, vulnerability database, or live scan. Credential presence may be reported as validation deferred. Review runtime failures and skipped checks separately.
- **Codex support is experimental.** It requires a standalone WSL/Linux terminal, compatible CLI capabilities and authentication, and the documented instruction-isolation boundaries. A passing local regression suite does not establish compatibility with every future CLI release.
- **Browser execution is deliberately constrained.** The Python-library path enforces exact allowed origins; native browser-use CLI runs, custom commands, and named sessions are not supported in guarded execution.
- **Benchmarks are not yet a published performance claim.** Existing report fixtures test report logic. Lab tests and the WebGoat comparator do not establish a verified detection rate, a CTF pass rate, or parity with another agent's benchmark.
- **Reproducibility is not vulnerability remediation.** Lab images are digest-pinned and published ports bind to IPv4 loopback; the images are intentionally vulnerable fixtures, not production recommendations. Changes apply when containers are recreated. Use an isolated environment and review image updates explicitly.
- **Platform and operational coverage are limited.** Linux/WSL is the supported setup path; macOS is experimental and untested. No supported multi-tenant hosted service, billing workflow, or service-level agreement is provided.

## Definition of a finished, bounded release

1. **One documented workflow works from a clean setup.** On a recorded Linux/WSL environment, install the selected baseline tools, run Doctor, assess an explicitly authorized local lab, and generate readable JSON/Markdown plus any advertised optional exports. Record missing tools and manual prerequisites. Validate Codex separately in a standalone terminal if advertising that backend as tested.
2. **Reports distinguish evidence from conclusions.** Critical/high findings need traceable evidence and actionable remediation. Failed, skipped, and not-assessable checks must remain visible. Fix misleading normalization and framework references in the advertised workflow, or explicitly exclude the affected capability from validated coverage.
3. **A small benchmark is reproducible.** Use vulnerable, protected, and error scenarios with independent expectations. Record true/false positives, missed expected findings, runtime failures, and operating cost where applicable. A check that did not run must not count as a clean pass.
4. **The release can be reproduced and understood.** Offline tests and CI pass; a built wheel installs in a fresh environment; a sanitized sample report and exact validation commands are published with the commit, tool versions, model/backend settings when used, and limitations.

These are acceptance criteria, not a statement that all four have already been met. See [integration testing](integration-testing.md), [report quality](report-quality.md), and the [release guide](release.md).

## Explicitly deferred

Additional scanner integrations, broader AD/wireless/cloud coverage, source analysis and autonomous patching, a GUI/TUI rewrite, plugins/MCP, universal GenAI red teaming, and a hosted SaaS are not prerequisites for this release. Earlier design notes remain available as research rather than an unlimited delivery commitment:

- [AI / LLM security research](ai-llm-security-roadmap.md)
- [Agentic audit, chat, and QA research](agentic-audit-chat-roadmap.md)

For commercial validation, the narrower starting point is an authorized, fixed-scope technical-readiness assessment with reviewed findings, prioritized fixes, and a retest. Supabash assists delivery; it does not replace the engagement owner, independent assurance provider, or expert review of consequential conclusions.
