import json
import shlex
from typing import Dict, Any, List, Optional
from supabash.runner import CommandRunner, CommandResult
from supabash.logger import setup_logger
from supabash.tool_settings import resolve_timeout_seconds

logger = setup_logger(__name__)


class TrivyParseError(ValueError):
    """The output is not a structurally valid Trivy vulnerability report."""


class TrivyScanner:
    """
    Wrapper for Trivy container image scanning.
    """

    def __init__(self, runner: CommandRunner = None):
        self.runner = runner if runner else CommandRunner()

    def scan(
        self,
        image: str,
        severity: str = "HIGH,CRITICAL",
        arguments: str = None,
        cancel_event=None,
        timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Run Trivy against a container image and return parsed JSON results.

        Args:
            image (str): Image name/tag.
            severity (str): Comma-separated severities to include.
            arguments (str, optional): Extra CLI args.
        """
        logger.info(f"Starting Trivy scan on {image}")

        command = [
            "trivy",
            "image",
            "--format",
            "json",
            "--severity",
            severity,
            image,
        ]

        if arguments:
            try:
                command.extend(shlex.split(arguments))
            except ValueError:
                return {"success": False, "error": "Invalid Trivy argument quoting", "findings": []}

        timeout = resolve_timeout_seconds(timeout_seconds, default=1800)
        kwargs = {"timeout": timeout}
        if cancel_event is not None:
            kwargs["cancel_event"] = cancel_event
        result: CommandResult = self.runner.run(command, **kwargs)

        if not result.success:
            logger.error(f"Trivy scan failed: {result.stderr}")
            err = result.stderr
            if not err:
                err = result.stdout or ""
            if not err:
                err = f"Command failed (RC={result.return_code}): {result.command}"
            return {
                "success": False,
                "error": err,
                "canceled": bool(getattr(result, "canceled", False)),
                "raw_output": result.stdout,
                "command": result.command,
                "execution_status": "failed",
            }

        try:
            parsed = self._parse_json(result.stdout)
        except TrivyParseError as exc:
            return {
                "success": False,
                "execution_status": "failed",
                "parse_status": "invalid",
                "error": f"Invalid Trivy JSON report: {exc}",
                "findings": [],
                "raw_output": result.stdout,
                "command": result.command,
            }
        return {
            "success": True,
            "execution_status": "completed",
            "parse_status": "valid",
            "findings": parsed,
            "command": result.command,
        }

    def _parse_json(self, output: str) -> List[Dict[str, Any]]:
        """
        Return vulnerabilities, or raise without silently dropping invalid rows.

        Trivy's Results and Vulnerabilities fields use Go's omitempty. A report
        with an image identity may legitimately omit Results when it is empty.
        """
        try:
            data = json.loads(output)
        except (json.JSONDecodeError, TypeError) as exc:
            raise TrivyParseError("output is not JSON") from exc

        if isinstance(data, list):
            # Preserve the legacy array format, including a valid empty array.
            results = data
        elif isinstance(data, dict):
            if "Results" not in data:
                if not (
                    isinstance(data.get("ArtifactName"), str)
                    and data["ArtifactName"].strip()
                    and data.get("ArtifactType") == "container_image"
                    and type(data.get("SchemaVersion")) is int
                    and data["SchemaVersion"] > 0
                ):
                    raise TrivyParseError("missing Results and image report identity")
                results = []
            else:
                results = data["Results"]
        else:
            raise TrivyParseError("expected a report object or legacy result array")
        if not isinstance(results, list):
            raise TrivyParseError("Results must be an array")

        findings = []
        for index, res in enumerate(results):
            if not isinstance(res, dict):
                raise TrivyParseError(f"Results[{index}] must be an object")
            target = res.get("Target")
            if not isinstance(target, str) or not target.strip():
                raise TrivyParseError(f"Results[{index}].Target is required")
            vulns = res.get("Vulnerabilities", [])
            if vulns is None:
                vulns = []
            if not isinstance(vulns, list):
                raise TrivyParseError(f"Results[{index}].Vulnerabilities must be an array")
            for vuln_index, v in enumerate(vulns):
                if not isinstance(v, dict) or not all(
                    isinstance(v.get(key), str) and v[key].strip()
                    for key in ("VulnerabilityID", "PkgName", "Severity")
                ):
                    raise TrivyParseError(f"Results[{index}].Vulnerabilities[{vuln_index}] is invalid")
                if v["Severity"].upper() not in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                    raise TrivyParseError(f"Results[{index}].Vulnerabilities[{vuln_index}] has invalid severity")
                findings.append(
                    {
                        "target": target,
                        "id": v.get("VulnerabilityID"),
                        "pkg": v.get("PkgName"),
                        "severity": v.get("Severity"),
                        "title": v.get("Title"),
                        "installed": v.get("InstalledVersion"),
                        "fixed": v.get("FixedVersion"),
                    }
                )
        return findings
