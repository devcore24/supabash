import unittest
from unittest.mock import MagicMock
import sys
import os
import json
import pytest

# Add src to python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from supabash.tools.trivy import TrivyParseError, TrivyScanner
from supabash.runner import CommandResult

SAMPLE_JSON = """
{
  "Results": [
    {
      "Target": "alpine:3.18 (alpine 3.18.4)",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "CVE-2025-0001",
          "PkgName": "openssl",
          "InstalledVersion": "3.1.2-r0",
          "FixedVersion": "3.1.3-r0",
          "Severity": "HIGH",
          "Title": "openssl vulnerability"
        }
      ]
    }
  ]
}
"""


class TestTrivyScanner(unittest.TestCase):
    def setUp(self):
        self.mock_runner = MagicMock()
        self.scanner = TrivyScanner(runner=self.mock_runner)

    def test_parse_json(self):
        findings = self.scanner._parse_json(SAMPLE_JSON)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["id"], "CVE-2025-0001")
        self.assertEqual(findings[0]["pkg"], "openssl")

    def test_scan_command_construction(self):
        self.mock_runner.run.return_value = CommandResult(
            command="", return_code=0, stdout=SAMPLE_JSON, stderr="", success=True
        )
        self.scanner.scan("alpine:3.18", severity="CRITICAL")
        args, kwargs = self.mock_runner.run.call_args
        cmd = args[0]
        self.assertEqual(cmd[0], "trivy")
        self.assertIn("image", cmd)
        self.assertIn("--format", cmd)
        self.assertIn("json", cmd)
        self.assertIn("--severity", cmd)
        self.assertIn("CRITICAL", cmd)
        self.assertIn("alpine:3.18", cmd)

    def test_scan_failure(self):
        self.mock_runner.run.return_value = CommandResult(
            command="trivy", return_code=1, stdout="", stderr="error", success=False
        )
        result = self.scanner.scan("bad")
        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "error")


@pytest.mark.parametrize("output", [
    "", "{broken json", "plain error text", "null", "true", "42", '"report"',
    "{}", '{"error":"database unavailable"}', '{"Results":null}',
    '{"Results":{}}', '{"Results":[null]}', '{"Results":[{}]}',
    '{"Results":[{"Target":"image","Vulnerabilities":{}}]}',
    '{"Results":[{"Target":"image","Vulnerabilities":[null]}]}',
    '{"Results":[{"Target":"image","Vulnerabilities":[{}]}]}',
    '{"ArtifactName":"image","ArtifactType":"container_image","SchemaVersion":true}',
])
def test_invalid_output_never_becomes_a_successful_empty_scan(output):
    runner = MagicMock()
    runner.run.return_value = CommandResult(
        command="trivy image fixture", return_code=0, stdout=output, stderr="", success=True,
    )
    scanner = TrivyScanner(runner=runner)
    result = scanner.scan("fixture")
    assert result["success"] is False
    assert result["execution_status"] == "failed"
    assert result["parse_status"] == "invalid"
    assert result["findings"] == []
    assert result["raw_output"] == output
    with pytest.raises(TrivyParseError):
        scanner._parse_json(output)


@pytest.mark.parametrize("payload", [
    [], {"Results": []},
    {"Results": [{"Target": "image"}]},
    {"Results": [{"Target": "image", "Vulnerabilities": None}]},
    {"Results": [{"Target": "image", "Vulnerabilities": []}]},
    {"SchemaVersion": 2, "ArtifactName": "fixture:tag", "ArtifactType": "container_image"},
])
def test_valid_empty_trivy_reports_are_not_parse_failures(payload):
    runner = MagicMock()
    runner.run.return_value = CommandResult(
        command="trivy image fixture", return_code=0, stdout=json.dumps(payload), stderr="", success=True,
    )
    result = TrivyScanner(runner=runner).scan("fixture")
    assert result["success"] is True
    assert result["execution_status"] == "completed"
    assert result["findings"] == []


@pytest.mark.parametrize("bad_vulnerability", [
    {"VulnerabilityID": "CVE-fixture", "Severity": "HIGH"},
    {"VulnerabilityID": "CVE-fixture", "PkgName": "pkg", "Severity": "BOGUS"},
    {"VulnerabilityID": "CVE-fixture", "PkgName": "pkg", "Severity": 10},
    {"VulnerabilityID": "", "PkgName": "pkg", "Severity": "HIGH"},
])
def test_mixed_valid_invalid_vulnerabilities_fail_without_silent_row_loss(bad_vulnerability):
    payload = json.loads(SAMPLE_JSON)
    payload["Results"][0]["Vulnerabilities"].append(bad_vulnerability)
    with pytest.raises(TrivyParseError):
        TrivyScanner(runner=MagicMock())._parse_json(json.dumps(payload))


def test_invalid_quoting_does_not_start_trivy():
    runner = MagicMock()
    result = TrivyScanner(runner=runner).scan("fixture", arguments='--cache-dir "unclosed')
    assert result["success"] is False
    runner.run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
