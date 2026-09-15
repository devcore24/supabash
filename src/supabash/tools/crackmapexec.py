import json
import re
import shlex
from typing import Dict, List, Any, Optional
from supabash.runner import CommandRunner, CommandResult
from supabash.logger import setup_logger
from supabash.tool_settings import resolve_timeout_seconds
from supabash.tool_registry import resolve_tool_executable

logger = setup_logger(__name__)


class CrackMapExecScanner:
    """
    Wrapper for CrackMapExec (CME/NetExec) - AD/Windows post-exploitation tool.

    Note: CrackMapExec has been renamed to NetExec in newer versions.
    This wrapper supports both 'crackmapexec' and 'netexec' commands.
    """

    def __init__(self, runner: CommandRunner = None):
        self.runner = runner if runner else CommandRunner()
        self._executable = None

    def _get_executable(self) -> Optional[str]:
        """Resolve a healthy NetExec/CrackMapExec candidate from ToolSpec."""
        if self._executable:
            return self._executable
        self._executable = resolve_tool_executable(
            "crackmapexec",
            require_healthy=True,
        )
        return self._executable

    def scan(
        self,
        target: str,
        protocol: str = "smb",
        username: Optional[str] = None,
        password: Optional[str] = None,
        domain: Optional[str] = None,
        hashes: Optional[str] = None,
        module: Optional[str] = None,
        module_options: Optional[str] = None,
        enumerate_options: Optional[List[str]] = None,
        arguments: Optional[str] = None,
        cancel_event=None,
        timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Executes a CrackMapExec scan.

        Args:
            target (str): Target host, IP, or CIDR range.
            protocol (str): Protocol to use (smb, ssh, ldap, winrm, mssql, rdp).
            username (str, optional): Username for authentication.
            password (str, optional): Password for authentication.
            domain (str, optional): Domain for authentication.
            hashes (str, optional): NTLM hash (LM:NT or just NT).
            module (str, optional): Module to run (e.g., 'spider_plus', 'mimikatz').
            module_options (str, optional): Module options.
            enumerate_options (list, optional): Enumeration flags
                                                (e.g., ['--shares', '--users']).
            arguments (str, optional): Additional CLI arguments.

        Returns:
            Dict: Parsed scan results.
        """
        logger.info(f"Starting CrackMapExec ({protocol}) on {target}")

        exe = self._get_executable()
        self.last_executable = exe
        if not exe:
            return {
                "success": False,
                "error": "No compatible NetExec/CrackMapExec executable was found",
                "command": "",
            }
        command = [exe, protocol, target]

        # Authentication options
        if username:
            command.extend(["-u", username])
        if password:
            command.extend(["-p", password])
        if domain:
            command.extend(["-d", domain])
        if hashes:
            command.extend(["-H", hashes])

        # Module execution
        if module:
            command.extend(["-M", module])
            if module_options:
                command.extend(["-o", module_options])

        # Enumeration options
        if enumerate_options:
            command.extend(enumerate_options)

        if arguments:
            try:
                command.extend(shlex.split(arguments))
            except ValueError:
                return {"success": False, "error": "Invalid NetExec argument quoting", "command": ""}

        timeout = resolve_timeout_seconds(timeout_seconds, default=600)
        kwargs = {"timeout": timeout}
        if cancel_event is not None:
            kwargs["cancel_event"] = cancel_event
        result: CommandResult = self.runner.run(command, **kwargs)

        if not result.success:
            logger.error(f"CrackMapExec failed: {result.stderr}")
            err = result.stderr
            if not err:
                err = f"Command failed (RC={result.return_code}): {result.command}"
            return {
                "success": False,
                "error": err,
                "canceled": bool(getattr(result, "canceled", False)),
                "raw_output": result.stdout,
                "command": result.command,
            }

        parsed = self._parse_output(result.stdout, protocol)
        if not parsed["parsed_line_count"]:
            return {
                "success": False,
                "error": "NetExec produced no recognized result lines; coverage is unknown",
                "parse_status": "invalid",
                "scan_data": parsed,
                "command": result.command,
            }
        return {
            "success": True,
            "execution_status": "completed" if parsed["coverage_complete"] else "partial",
            "parse_status": "valid",
            "scan_data": parsed,
            "command": result.command,
        }

    def _parse_output(self, output: str, protocol: str) -> Dict[str, Any]:
        """Parse host prefixes separately from authentication and share events.

        Successful authentication (including an administrative-access marker)
        is an observation, not proof of unintended access or escalation.
        """
        result = {
            "protocol": protocol,
            "hosts": [],
            "credentials": [],
            "authentication_failures": [],
            "execution_errors": [],
            "coverage_complete": True,
            "shares": [],
            "users": [],
            "groups": [],
            "sessions": [],
            "findings": [],
            "parsed_line_count": 0,
        }
        ansi = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
        prefix = re.compile(
            r"^(?P<proto>\w+)\s+(?P<host>\S+)\s+(?P<port>\d+)\s+"
            r"(?P<hostname>\S+)\s+(?P<body>.*)$"
        )
        status_pattern = re.compile(r"^\[(?P<status>[+*!-])\]\s*(?P<body>.*)$")
        credential_pattern = re.compile(
            r"^(?:(?P<domain>[^\\\s:]+)\\)?(?P<user>[^\s:]+):(?P<password>.*)$"
        )
        share_pattern = re.compile(
            r"^(?P<share>\S+)\s+(?P<permissions>READ,WRITE|READ|WRITE|NO ACCESS)"
            r"(?:\s+(?P<remark>.*))?$"
        )
        authentication_denial = re.compile(
            r"STATUS_(?:LOGON_FAILURE|ACCESS_DENIED|ACCOUNT_DISABLED|ACCOUNT_LOCKED_OUT|"
            r"PASSWORD_EXPIRED|PASSWORD_MUST_CHANGE|ACCOUNT_EXPIRED|INVALID_LOGON_HOURS|"
            r"INVALID_WORKSTATION|NO_SUCH_USER)\b|KDC_ERR_(?:PREAUTH_FAILED|CLIENT_REVOKED)\b|"
            r"authentication failed|login failed|invalid credentials",
            re.IGNORECASE,
        )
        hosts = {}
        current_host = None
        for line in (output or "").splitlines():
            body = ansi.sub("", line).strip()
            if not body:
                continue
            match = prefix.match(body)
            prefixed = bool(match and match.group("proto").lower() == protocol.lower())
            if prefixed:
                port = int(match.group("port"))
                if not 1 <= port <= 65535:
                    continue
                host = match.group("host")
                key = (host, port)
                if key not in hosts:
                    hosts[key] = {
                        "ip": host,
                        "port": port,
                        "hostname": match.group("hostname"),
                        "status": "",
                        "info": "",
                    }
                    result["hosts"].append(hosts[key])
                current_host = hosts[key]
                body = match.group("body").strip()
                result["parsed_line_count"] += 1

            status_match = status_pattern.match(body)
            status = status_match.group("status") if status_match else ""
            content = status_match.group("body") if status_match else body
            host = current_host["ip"] if current_host else None
            if prefixed and status == "*":
                # Only discovery lines populate host information. Do not copy
                # authentication passwords into a less structured info field.
                current_host["status"] = status
                current_host["info"] = content

            admin_access = bool(status == "+" and re.search(r"\s+\(Pwn3d!\)\s*$", content))
            auth_content = re.sub(r"\s+\(Pwn3d!\)\s*$", "", content) if admin_access else content
            credential = credential_pattern.match(auth_content) if status == "+" else None
            if credential and current_host is not None:
                result["credentials"].append({
                    "domain": credential.group("domain") or "",
                    "username": credential.group("user"),
                    "password": credential.group("password"),
                    "host": host,
                    "admin_access": admin_access,
                })
                if not prefixed:
                    result["parsed_line_count"] += 1
            if admin_access and current_host is not None:
                result["findings"].append({
                    "type": "admin_access",
                    "message": "NetExec reports administrative access; intended authorization is not assessed",
                    "host": host,
                })
            if status == "-" and current_host is not None:
                # A known denial is a completed authentication check. Other
                # negative events may be connection/module errors, not denials.
                # Neither path retains an unstructured credential-bearing text.
                if authentication_denial.search(content):
                    result["authentication_failures"].append({"host": host, "status": "rejected"})
                else:
                    result["execution_errors"].append({"host": host, "status": "incomplete"})
                    result["coverage_complete"] = False

            if status not in {"+", "-"} and current_host is not None:
                share = share_pattern.match(content)
                if share:
                    result["shares"].append({
                        "name": share.group("share"),
                        "permissions": share.group("permissions"),
                        "remark": (share.group("remark") or "").strip(),
                        "host": host,
                    })
                    if not prefixed:
                        result["parsed_line_count"] += 1

        return result

    def enum_shares(
        self,
        target: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        domain: Optional[str] = None,
        cancel_event=None,
        timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Enumerate SMB shares.
        """
        return self.scan(
            target=target,
            protocol="smb",
            username=username,
            password=password,
            domain=domain,
            enumerate_options=["--shares"],
            cancel_event=cancel_event,
            timeout_seconds=timeout_seconds,
        )

    def enum_users(
        self,
        target: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        domain: Optional[str] = None,
        cancel_event=None,
        timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Enumerate domain users.
        """
        return self.scan(
            target=target,
            protocol="smb",
            username=username,
            password=password,
            domain=domain,
            enumerate_options=["--users"],
            cancel_event=cancel_event,
            timeout_seconds=timeout_seconds,
        )

    def enum_sessions(
        self,
        target: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        domain: Optional[str] = None,
        cancel_event=None,
        timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Enumerate active sessions.
        """
        return self.scan(
            target=target,
            protocol="smb",
            username=username,
            password=password,
            domain=domain,
            enumerate_options=["--sessions"],
            cancel_event=cancel_event,
            timeout_seconds=timeout_seconds,
        )

    def pass_the_hash(
        self,
        target: str,
        username: str,
        ntlm_hash: str,
        domain: Optional[str] = None,
        cancel_event=None,
        timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Attempt pass-the-hash authentication.

        Args:
            target (str): Target host or range.
            username (str): Username.
            ntlm_hash (str): NTLM hash (LM:NT or just NT hash).
            domain (str, optional): Domain.

        Returns:
            Dict: Results including success/failure of authentication.
        """
        return self.scan(
            target=target,
            protocol="smb",
            username=username,
            hashes=ntlm_hash,
            domain=domain,
            cancel_event=cancel_event,
            timeout_seconds=timeout_seconds,
        )
