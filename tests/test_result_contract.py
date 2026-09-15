from copy import deepcopy
import hashlib
import json
from unittest.mock import patch

import pytest

from supabash.audit import AuditOrchestrator
from supabash.report import (
    _build_tool_signal_index,
    _build_tool_status_index,
    _coverage_status_details,
    generate_markdown,
)
from supabash.report_finalize import attach_evidence_artifact_references, finalize_report_content
from supabash.report_lint import lint_report
from supabash.report_schema import validate_report
from supabash.result_contract import execution_status, prepare_results


@pytest.mark.parametrize(("entry", "expected"), [
    ({"success": True}, "completed"),
    ({"success": False}, "failed"),
    ({"success": "true"}, "failed"),
    ({"skipped": True}, "skipped"),
    ({"success": False, "skipped": True}, "skipped"),
    ({"success": True, "data": {"success": False}}, "failed"),
    ({"success": True, "data": {"parse_status": "invalid"}}, "failed"),
    ({"success": True, "data": {"execution_status": "failed"}}, "failed"),
    ({"success": True, "data": {"coverage_complete": False}}, "partial"),
    ({"success": True, "data": {"scan_data": {"coverage_complete": False}}}, "partial"),
    ({"success": True, "execution_status": "partial"}, "partial"),
    ({"success": False, "execution_status": "completed"}, "failed"),
])
def test_execution_outcomes_do_not_imply_security(entry, expected):
    assert execution_status(entry) == expected


def test_result_ids_survive_reordering_and_appending():
    results = [{"success": True}, {"success": False}]
    assert prepare_results(results) == {"completed": 1, "partial": 0, "failed": 1, "skipped": 0}
    first, second = results
    reordered = [second, first, {"skipped": True}]
    prepare_results(reordered)
    assert [item["result_id"] for item in reordered] == ["result-000001", "result-000000", "result-000002"]


@pytest.mark.parametrize("results", [
    [{"result_id": "bad", "success": True}],
    [{"result_id": "result-000001"}, {"result_id": "result-000001"}],
    [{"result_id": ["result-000001"]}],
])
def test_invalid_or_ambiguous_result_ids_are_rejected(results):
    with pytest.raises(ValueError):
        prepare_results(results)


def test_reused_execution_object_is_rejected_before_mutation():
    entry = {"success": True}
    with pytest.raises(ValueError, match="distinct execution"):
        prepare_results([entry, entry])
    assert "result_id" not in entry


def orchestrator():
    return AuditOrchestrator(scanners={"dummy": object()}, llm_client=object())


def nuclei_entry(target, *, phase="baseline", severity="high", findings=True):
    return {
        "tool": "nuclei", "success": True, "target": target, "phase": phase,
        "data": {"success": True, "findings": [{
            "name": "Fixture exposure", "severity": severity,
            "matched_at": target, "type": "http",
        }] if findings else []},
    }


def report_with_sources():
    results = [nuclei_entry(f"https://target-{i}.example", findings=i == 2) for i in range(3)]
    report = {"schema_version": "1.0", "target": "fixture", "results": results}
    report["findings"] = orchestrator()._collect_findings(report)
    report["evidence_pack"] = {"artifacts": [{
        "result_id": entry["result_id"], "tool": "nuclei", "status": "success",
        "execution_status": "completed", "target": entry["target"], "phase": entry["phase"],
        "path": f"evidence/{i}.json",
    } for i, entry in enumerate(results)]}
    return report


def test_same_tool_different_targets_never_share_accidental_evidence():
    report = report_with_sources()
    attach_evidence_artifact_references(report)
    finding = report["findings"][0]
    assert finding["source_result_ids"] == ["result-000002"]
    assert finding["evidence_artifacts"] == ["evidence/2.json"]
    assert finding["verification_status"] == "scanner_reported"
    assert finding["evidence_reference_status"] == "linked"
    assert lint_report(report)["valid"]


def test_summary_uses_producing_ids_not_the_first_artifact_for_a_tool():
    report = report_with_sources()
    report["summary"] = {"summary": "Fixture only", "findings": [{
        "title": "Fixture exposure", "severity": "HIGH", "source_result_ids": ["result-000000"],
        "evidence_artifacts": ["evidence/0.json"],
    }]}
    finalize_report_content(report, report["findings"], None)
    attach_evidence_artifact_references(report)
    item = report["summary"]["findings"][0]
    assert item["source_result_ids"] == ["result-000002"]
    assert item["evidence_artifacts"] == ["evidence/2.json"]
    assert lint_report(report)["valid"]
    text = generate_markdown(report)
    summary_text = text[text.index("\n### Findings"):text.index("\n## Methodology")]
    assert "evidence/2.json" in summary_text
    assert "evidence/0.json" not in summary_text
    assert "evidence/1.json" not in summary_text


def test_legacy_summary_does_not_guess_artifact_provenance():
    report = report_with_sources()
    report["findings"][0].pop("source_result_ids")
    report["summary"] = {"summary": "Fixture only", "findings": [{"title": "Fixture exposure", "severity": "HIGH"}]}
    text = generate_markdown(report)
    assert "Evidence Artifacts:" not in text


@pytest.mark.parametrize("payload", [None, [], {}, {"success": "true"}, {"success": 1}])
def test_wrapper_contract_failures_are_explicit(payload):
    entry = orchestrator()._run_tool("dummy", lambda: payload)
    assert entry["success"] is False
    assert entry["execution_status"] == "failed"
    assert "boolean success" in entry["error"]


def test_wrapper_parse_failure_overrides_its_success_boolean():
    entry = orchestrator()._run_tool("dummy", lambda: {
        "success": True, "parse_status": "invalid", "error": "Fixture parse failure",
    })
    assert entry["success"] is False
    assert entry["execution_status"] == "failed"
    assert entry["error"] == "Fixture parse failure"


def test_same_target_different_phases_keep_exact_source_ids():
    report = {"results": [nuclei_entry("https://fixture.example", phase=phase) for phase in ("baseline", "validation")]}
    findings = orchestrator()._collect_findings(report)
    assert [(item["phase"], item["source_result_ids"]) for item in findings] == [
        ("baseline", ["result-000000"]), ("validation", ["result-000001"]),
    ]


def test_scanner_payload_cannot_claim_verified_status_or_choose_provenance():
    report = {"results": [{
        "tool": "readiness_probe", "success": True, "data": {"findings": [{
            "title": "Fixture exposure", "severity": "HIGH", "tool": "readiness_probe",
            "verification_status": "verified", "source_result_ids": ["result-999999"],
        }]},
    }]}
    finding = orchestrator()._collect_findings(report)[0]
    assert finding["source_result_ids"] == ["result-000000"]
    assert finding["verification_status"] == "scanner_reported"


def test_suppressed_duplicate_observations_preserve_all_producing_runs():
    report = {"results": [nuclei_entry("https://fixture.example", severity="info") for _ in range(2)]}
    findings = orchestrator()._collect_findings(report)
    assert len(findings) == 1
    assert findings[0]["source_result_ids"] == ["result-000000", "result-000001"]


@pytest.mark.parametrize("failure", ["success", "nested_failure", "invalid_parser", "skipped"])
def test_failed_or_skipped_results_cannot_generate_findings(failure):
    entry = nuclei_entry("https://fixture.example")
    if failure == "success":
        entry["success"] = False
    elif failure == "nested_failure":
        entry["data"]["success"] = False
    elif failure == "invalid_parser":
        entry["data"]["parse_status"] = "invalid"
    else:
        entry["skipped"] = True
    assert orchestrator()._collect_findings({"results": [entry]}) == []


def test_partial_results_keep_findings_but_not_complete_coverage():
    entry = nuclei_entry("https://fixture.example")
    entry["data"]["coverage_complete"] = False
    findings = orchestrator()._collect_findings({"results": [entry]})
    assert len(findings) == 1
    status = _coverage_status_details(["nuclei"], _build_tool_status_index([entry]), _build_tool_signal_index([entry], findings))
    assert status["status"] == "Partial"
    assert status["coverage_basis"] == "incomplete_execution"


def test_one_successful_target_does_not_hide_another_failed_target():
    entries = [nuclei_entry("https://one.example"), nuclei_entry("https://two.example")]
    entries[1]["success"] = False
    status = _coverage_status_details(["nuclei"], _build_tool_status_index(entries), _build_tool_signal_index(entries, []))
    assert status["status"] == "Partial"


@pytest.mark.parametrize("mutation", ["legacy", "failed", "wrong_target", "wrong_phase", "wrong_tool", "write_error", "unknown_source"])
def test_unresolvable_provenance_is_never_guessed(mutation):
    report = report_with_sources()
    finding = report["findings"][0]
    finding["evidence_artifacts"] = ["evidence/0.json"]  # stale link must be cleared
    artifact = report["evidence_pack"]["artifacts"][2]
    if mutation == "legacy":
        finding.pop("source_result_ids")
    elif mutation == "failed":
        report["results"][2]["success"] = False
    elif mutation == "wrong_target":
        artifact["target"] = "https://wrong.example"
    elif mutation == "wrong_phase":
        artifact["phase"] = "other"
    elif mutation == "wrong_tool":
        artifact["tool"] = "nmap"
    elif mutation == "write_error":
        report["evidence_pack_error"] = "fixture write failure"
    else:
        finding["source_result_ids"] = ["result-999999"]
    attach_evidence_artifact_references(report)
    assert "evidence_artifacts" not in finding
    assert finding["evidence_reference_status"] == "unresolved"


def test_incomplete_multi_run_linkage_is_explicit():
    report = report_with_sources()
    report["findings"][0]["source_result_ids"].append("result-000001")
    report["evidence_pack"]["artifacts"].pop(1)
    attach_evidence_artifact_references(report)
    assert report["findings"][0]["evidence_reference_status"] == "partial"
    assert "unresolved_evidence_source" in {issue["code"] for issue in lint_report(report)["issues"]}


def test_lint_rejects_same_tool_wrong_run_reference():
    report = report_with_sources()
    report["findings"][0]["evidence_artifacts"] = ["evidence/0.json"]
    result = lint_report(report)
    assert not result["valid"]
    assert "evidence_source_mismatch" in {issue["code"] for issue in result["issues"]}


def test_duplicate_artifact_paths_are_ambiguous_not_linked():
    report = report_with_sources()
    report["evidence_pack"]["artifacts"][2]["path"] = "evidence/0.json"
    attach_evidence_artifact_references(report)
    assert "evidence_artifacts" not in report["findings"][0]
    assert "ambiguous_artifact_path" in {issue["code"] for issue in lint_report(report)["issues"]}


def test_schema_rejects_a_stale_all_completed_execution_summary():
    report = report_with_sources()
    report["execution_summary"] = {"completed": 3, "partial": 0, "failed": 0, "skipped": 0}
    assert validate_report(report)[0]
    report["results"][0]["success"] = False
    assert any("execution_summary" in error for error in validate_report(report)[1])


def test_schema_rejects_unknown_sources_duplicate_ids_and_false_completion():
    report = report_with_sources()
    assert validate_report(report)[0]
    report["results"][0]["result_id"] = report["results"][1]["result_id"]
    report["results"][2]["success"] = False
    report["findings"][0]["source_result_ids"] = ["result-999999"]
    valid, errors = validate_report(report)
    assert not valid
    assert any("duplicated" in error for error in errors)
    assert any("unknown result" in error for error in errors)
    assert any("contradicts" in error for error in errors)


def test_persisted_artifacts_have_matching_ids_and_hashes(tmp_path):
    report = report_with_sources()
    report.pop("evidence_pack")
    orch = orchestrator()
    with patch.object(orch, "_collect_runtime_metadata", return_value={}):
        persisted = orch._persist_final_report(report, tmp_path / "report.json")
    assert persisted["schema_validation"]["valid"]
    assert persisted["evidence_pack"]["manifest_version"] == 3
    finding = persisted["findings"][0]
    assert len(finding["evidence_artifacts"]) == 1
    for artifact in persisted["evidence_pack"]["artifacts"]:
        path = tmp_path / artifact["path"]
        payload = json.loads(path.read_text())
        assert payload["result_id"] == artifact["result_id"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == artifact["sha256"]
    linked = json.loads((tmp_path / finding["evidence_artifacts"][0]).read_text())
    assert linked["target"] == "https://target-2.example"
    assert lint_report(persisted)["valid"]


def test_markdown_shows_execution_gaps_and_exact_evidence_without_mutation():
    report = report_with_sources()
    attach_evidence_artifact_references(report)
    report["results"][0]["success"] = False
    report["results"][1]["data"]["coverage_complete"] = False
    report["results"].append({"tool": "nmap", "skipped": True})
    before = deepcopy(report)
    text = generate_markdown(report)
    assert "1 completed, 1 partial, 1 failed, 1 skipped" in text
    assert "Source results: `result-000002`" in text
    assert "Evidence artifact: `evidence/2.json`" in text
    assert "not independently validated" in text
    assert "not proof of security or compliance" in text
    assert report == before
