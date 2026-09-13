from unittest.mock import Mock, patch

import pytest

from supabash.runner import CommandResult
from supabash.tools.wpscan import WPScanScanner


def test_wpscan_uses_resolved_container_and_preserves_quoted_arguments():
    runner = Mock()
    runner.run.return_value = CommandResult("wpscan", 0, '{"target_url":"http://lab.test"}', "", True)
    with patch("supabash.tools.wpscan.resolve_tool_executable", return_value="/usr/local/bin/wpscan-docker"):
        result = WPScanScanner(runner).scan("http://lab.test", arguments='--user-agent "Supabash validation"')
    assert result["success"]
    argv = runner.run.call_args.args[0]
    assert argv[0] == "/usr/local/bin/wpscan-docker"
    assert argv[-2:] == ["--user-agent", "Supabash validation"]


def test_wpscan_missing_healthy_installation_does_not_scan():
    runner = Mock()
    with patch("supabash.tools.wpscan.resolve_tool_executable", return_value=None):
        result = WPScanScanner(runner).scan("http://lab.test")
    assert not result["success"]
    runner.run.assert_not_called()


def test_wpscan_bad_quoting_is_a_structured_failure():
    runner = Mock()
    with patch("supabash.tools.wpscan.resolve_tool_executable", return_value="/usr/bin/wpscan"):
        result = WPScanScanner(runner).scan("http://lab.test", arguments='--user-agent "unterminated')
    assert not result["success"]
    runner.run.assert_not_called()


@pytest.mark.parametrize("output", ["not json", "[]", "{}", '{"scan_aborted":"unreachable"}'])
def test_wpscan_invalid_stdout_is_not_reported_as_a_successful_scan(output):
    runner = Mock()
    runner.run.return_value = CommandResult("wpscan", 0, output, "", True)
    with patch("supabash.tools.wpscan.resolve_tool_executable", return_value="/usr/bin/wpscan"):
        result = WPScanScanner(runner).scan("http://lab.test")
    assert not result["success"]
    assert result["raw_output"] == output
