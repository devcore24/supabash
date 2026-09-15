from unittest.mock import MagicMock, patch
import json
import pytest

from supabash.audit import AuditOrchestrator
from supabash.redaction import redact_sensitive_data
from supabash.report import normalize_report_summary
from supabash.runner import CommandResult
from supabash.tools.crackmapexec import CrackMapExecScanner


def test_scan_executes_registry_fallback_candidate():
    runner = MagicMock()
    runner.run.return_value = CommandResult(
        command="",
        return_code=0,
        stdout="SMB 10.0.0.5 445 LAB [*] Windows (domain:LAB)",
        stderr="",
        success=True,
    )
    scanner = CrackMapExecScanner(runner=runner)

    with patch(
        "supabash.tools.crackmapexec.resolve_tool_executable",
        return_value="/home/test/.local/bin/nxc",
    ) as resolve:
        result = scanner.scan("10.0.0.5", protocol="smb")

    assert result["success"] is True
    resolve.assert_called_once_with("crackmapexec", require_healthy=True)
    command = runner.run.call_args.args[0]
    assert command[:3] == ["/home/test/.local/bin/nxc", "smb", "10.0.0.5"]


def test_scan_fails_before_runner_when_no_healthy_candidate_exists():
    runner = MagicMock()
    scanner = CrackMapExecScanner(runner=runner)

    with patch(
        "supabash.tools.crackmapexec.resolve_tool_executable",
        return_value=None,
    ):
        result = scanner.scan("10.0.0.5")

    assert result["success"] is False
    assert "No compatible NetExec/CrackMapExec executable" in result["error"]
    runner.run.assert_not_called()


AUTH_OUTPUT = r"SMB 192.0.2.10 445 LAB [+] LAB\fixture:dummy-password (Pwn3d!)"


def test_host_prefix_does_not_hide_authentication_or_admin_marker():
    parsed = CrackMapExecScanner(runner=MagicMock())._parse_output(AUTH_OUTPUT, "smb")
    assert len(parsed["hosts"]) == 1
    assert parsed["hosts"][0]["info"] == ""
    assert parsed["credentials"] == [{
        "domain": "LAB", "username": "fixture", "password": "dummy-password",
        "host": "192.0.2.10", "admin_access": True,
    }]
    assert parsed["findings"][0]["type"] == "admin_access"
    assert "dummy-password" not in parsed["findings"][0]["message"]
    assert parsed["parsed_line_count"] == 1


@pytest.mark.parametrize(("credential", "domain", "password", "admin"), [
    (r"LAB\fixture:secret", "LAB", "secret", False),
    ("fixture:secret:with:colons", "", "secret:with:colons", False),
    ("fixture:space in password", "", "space in password", False),
    ("fixture:", "", "", False),
    ("fixture: (Pwn3d!)", "", "", True),
])
def test_authentication_field_variants(credential, domain, password, admin):
    output = f"\x1b[1;32mSMB host.example 445 LAB [+] {credential}\x1b[0m"
    parsed = CrackMapExecScanner(runner=MagicMock())._parse_output(output, "smb")
    result = parsed["credentials"][0]
    assert result["domain"] == domain
    assert result["password"] == password
    assert result["admin_access"] is admin
    assert result["host"] == "host.example"


def test_multihost_shares_keep_correct_permissions_and_host():
    output = "\n".join([
        "SMB 192.0.2.10 445 LAB [*] Windows (domain:LAB)",
        "SMB 192.0.2.10 445 LAB Share Permissions Remark",
        "SMB 192.0.2.10 445 LAB DATA READ,WRITE Shared files",
        "SMB 192.0.2.11 445 SERVER [*] Windows",
        "SMB 192.0.2.11 445 SERVER PUBLIC READ Public files",
        "SECRET NO ACCESS Restricted",
        "SMB 192.0.2.10 445 LAB BACKUP WRITE Backup files",
    ])
    parsed = CrackMapExecScanner(runner=MagicMock())._parse_output(output, "smb")
    assert len(parsed["hosts"]) == 2
    assert [(share["host"], share["permissions"]) for share in parsed["shares"]] == [
        ("192.0.2.10", "READ,WRITE"), ("192.0.2.11", "READ"),
        ("192.0.2.11", "NO ACCESS"), ("192.0.2.10", "WRITE"),
    ]
    assert parsed["shares"][0]["remark"] == "Shared files"


def test_failed_authentication_is_not_a_scanner_failure_or_vulnerability():
    runner = MagicMock()
    runner.run.return_value = CommandResult(
        command="nxc smb fixture", return_code=0,
        stdout=r"SMB 192.0.2.10 445 LAB [-] LAB\fixture:dummy-password STATUS_LOGON_FAILURE",
        stderr="", success=True,
    )
    scanner = CrackMapExecScanner(runner=runner)
    scanner._executable = "nxc"
    result = scanner.scan("192.0.2.10")
    assert result["success"] is True
    assert result["scan_data"]["authentication_failures"] == [{"host": "192.0.2.10", "status": "rejected"}]
    assert result["scan_data"]["credentials"] == []
    assert result["scan_data"]["findings"] == []
    assert "dummy-password" not in json.dumps(result)


@pytest.mark.parametrize("output", ["", "initializing database", "SMB result", "SMB fixture 99999 LAB [*] invalid"])
def test_unrecognized_output_cannot_be_a_clean_scan(output):
    runner = MagicMock()
    runner.run.return_value = CommandResult(command="nxc", return_code=0, stdout=output, stderr="", success=True)
    scanner = CrackMapExecScanner(runner=runner)
    scanner._executable = "nxc"
    result = scanner.scan("fixture")
    assert result["success"] is False
    assert result["parse_status"] == "invalid"


def test_expected_netexec_access_stays_informational_without_compliance_gap():
    scanner = CrackMapExecScanner(runner=MagicMock())
    parsed = scanner._parse_output(AUTH_OUTPUT, "smb")
    orch = AuditOrchestrator(scanners={"dummy": object()}, llm_client=object())
    entry = orch._run_tool("crackmapexec", lambda: {"success": True, "scan_data": parsed})
    report = {"results": [entry]}
    findings = orch._collect_findings(report)
    findings = orch._apply_compliance_tags(report, findings, "compliance_soc2")
    assert len(findings) == 2
    assert all(item["severity"] == "INFO" for item in findings)
    assert all(item["verification_status"] == "observation" for item in findings)
    assert all(item["target"] == "192.0.2.10" for item in findings)
    assert all(not item.get("compliance_mappings") for item in findings)
    assert "dummy-password" not in json.dumps(redact_sensitive_data({"results": [entry], "findings": findings}))
    normalized, _ = normalize_report_summary({"summary": "Fixture only", "findings": [{
        "title": findings[0]["title"], "severity": "HIGH",
    }]}, findings)
    assert normalized["findings"][0]["severity"] == "INFO"


def test_connection_error_is_incomplete_coverage_not_a_credential_rejection():
    runner = MagicMock()
    runner.run.return_value = CommandResult(
        command="nxc smb fixture", return_code=0,
        stdout="SMB 192.0.2.10 445 LAB [-] Connection error: timed out", stderr="", success=True,
    )
    scanner = CrackMapExecScanner(runner=runner)
    scanner._executable = "nxc"
    result = scanner.scan("192.0.2.10")
    assert result["execution_status"] == "partial"
    assert result["scan_data"]["coverage_complete"] is False
    assert result["scan_data"]["authentication_failures"] == []
    assert result["scan_data"]["execution_errors"] == [{"host": "192.0.2.10", "status": "incomplete"}]
