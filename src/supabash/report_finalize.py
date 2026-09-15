from __future__ import annotations

from collections import Counter
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from supabash.report import (
    build_compliance_coverage_matrix,
    build_recommended_next_actions,
    normalize_report_summary,
)
from supabash.result_contract import execution_status, prepare_results, valid_result_id


FindingMetricsBuilder = Callable[[List[Dict[str, Any]]], Dict[str, Any]]


def finalize_report_content(
    report: Dict[str, Any],
    findings: List[Dict[str, Any]],
    compliance_profile: Optional[str],
    *,
    finding_metrics_builder: Optional[FindingMetricsBuilder] = None,
    finished_at: Optional[float] = None,
) -> Dict[str, Any]:
    """Apply shared deterministic post-processing to audit and AI-audit reports."""
    report["execution_summary"] = prepare_results(report.get("results") or [])
    normalized_findings = [item for item in (findings or []) if isinstance(item, dict)]
    report["findings"] = normalized_findings
    had_structured_summary = isinstance(report.get("summary"), dict)
    llm_calls = report.get("llm", {}).get("calls") if isinstance(report.get("llm"), dict) else []
    llm_summary_error = any(
        isinstance(call, dict) and str(call.get("error") or "").strip()
        for call in (llm_calls if isinstance(llm_calls, list) else [])
    )

    normalized_summary, summary_meta = normalize_report_summary(
        report.get("summary"),
        normalized_findings,
        finding_clusters=report.get("finding_clusters")
        if isinstance(report.get("finding_clusters"), list)
        else None,
    )
    if isinstance(normalized_summary, dict):
        report["summary"] = normalized_summary
        if llm_summary_error and not had_structured_summary:
            fallback_note = "Deterministic summary fallback used because the LLM summary was unavailable or invalid."
            notes = report.setdefault("summary_notes", [])
            if isinstance(notes, list) and fallback_note not in notes:
                notes.append(fallback_note)
    if isinstance(summary_meta, dict) and summary_meta:
        report["summary_normalization"] = summary_meta
    else:
        report.pop("summary_normalization", None)

    if callable(finding_metrics_builder):
        try:
            report["finding_metrics"] = finding_metrics_builder(normalized_findings)
        except Exception:
            pass

    summary_findings: List[Dict[str, Any]] = []
    summary = report.get("summary")
    if isinstance(summary, dict):
        summary_findings = [
            item for item in (summary.get("findings") or []) if isinstance(item, dict)
        ]
    try:
        report["recommended_next_actions"] = build_recommended_next_actions(
            summary_findings,
            normalized_findings,
            compliance_profile,
        )
    except Exception:
        pass

    if isinstance(compliance_profile, str) and compliance_profile.strip():
        try:
            report["compliance_coverage_matrix"] = build_compliance_coverage_matrix(report)
        except Exception:
            pass

    report["finished_at"] = float(finished_at if finished_at is not None else time.time())
    return report


def attach_evidence_artifact_references(report: Dict[str, Any]) -> None:
    """Link only explicit producing result IDs; never infer provenance by tool.

    Legacy findings without IDs remain unlinked. This is preferable to linking
    the first run of a scanner, which may belong to a different target or phase.
    Existing auto-generated links are cleared before each resolution attempt.
    """
    evidence_pack = report.get("evidence_pack")
    artifacts = evidence_pack.get("artifacts") if isinstance(evidence_pack, dict) else []
    if report.get("evidence_pack_error") or report.get("artifact_write_error"):
        artifacts = []
    raw_results = report.get("results")
    results_by_id = {
        entry["result_id"]: entry
        for entry in (raw_results if isinstance(raw_results, list) else [])
        if isinstance(entry, dict) and valid_result_id(entry.get("result_id"))
    }
    by_result: Dict[str, List[Dict[str, Any]]] = {}
    artifacts = artifacts if isinstance(artifacts, list) else []
    path_counts = Counter(str(item.get("path") or "").strip() for item in artifacts if isinstance(item, dict))
    for artifact in artifacts:
        if not isinstance(artifact, dict) or str(artifact.get("status") or "").lower() not in {
            "success",
        }:
            continue
        if artifact.get("execution_status") in ("failed", "skipped"):
            continue
        identifier = artifact.get("result_id")
        path = str(artifact.get("path") or "").strip()
        entry = results_by_id.get(identifier) if valid_result_id(identifier) else None
        if not entry or execution_status(entry) not in {"completed", "partial"}:
            continue
        if any(artifact.get(key) != entry.get(key) for key in ("tool", "target", "phase") if key in artifact):
            continue
        if "execution_status" in artifact and artifact["execution_status"] != execution_status(entry):
            continue
        if path and path_counts[path] == 1:
            by_result.setdefault(identifier, []).append(artifact)

    raw_findings = report.get("findings")
    findings = list(raw_findings) if isinstance(raw_findings, list) else []
    summary = report.get("summary")
    if isinstance(summary, dict) and isinstance(summary.get("findings"), list):
        findings.extend(summary["findings"])
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        finding.pop("evidence_artifacts", None)
        tools: List[str] = []
        primary = str(finding.get("tool") or "").strip().lower()
        if primary:
            tools.append(primary)
        corroborating = finding.get("corroborating_tools")
        for tool in corroborating if isinstance(corroborating, list) else []:
            normalized = str(tool or "").strip().lower()
            if normalized and normalized not in tools:
                tools.append(normalized)
        refs: List[str] = []
        raw_sources = finding.get("source_result_ids")
        sources = raw_sources if isinstance(raw_sources, list) else []
        matched = set()
        for identifier in sources:
            if not valid_result_id(identifier):
                continue
            for artifact in by_result.get(identifier, []):
                if str(artifact.get("tool") or "").strip().lower() not in tools:
                    continue
                path = artifact["path"]
                if path not in refs:
                    refs.append(path)
                matched.add(identifier)
        if refs:
            finding["evidence_artifacts"] = refs
        finding["evidence_reference_status"] = (
            "linked" if sources and all(valid_result_id(identifier) and identifier in matched for identifier in sources)
            else ("partial" if refs else "unresolved")
        )


def atomic_write_report_json(report: Dict[str, Any], output: Path) -> None:
    """Atomically replace the main JSON report after complete serialization."""
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{output.name}.", suffix=".tmp", dir=str(output.parent))
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        temp_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        os.replace(temp_path, output)
    finally:
        try:
            temp_path.unlink(missing_ok=True)
        except Exception:
            pass
