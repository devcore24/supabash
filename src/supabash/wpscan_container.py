"""Opt-in, stdlib-only Linux launcher for an installer-pinned WPScan image.

Installer shim contract:
    exec /usr/bin/python3 /usr/local/lib/supabash/wpscan_container.py \
        --image wpscanteam/wpscan@sha256:<64-hex-digest> -- "$@"

The installer pulls only after explicit --wpscan-docker opt-in and supplies the
resolved RepoDigest. No image is pulled here, including for help/version; those
run the real image offline and fail if Docker/the pinned image is unavailable.
Launcher options must precede --, so caller arguments cannot replace the image.

The official image uses USER wpscan, home/workdir /wpscan, and entrypoint
/usr/local/bundle/bin/wpscan. This launcher retains that entrypoint, uses the
caller's UID:GID, and sets HOME/TMPDIR to container tmpfs /tmp. The persistent
database is mounted at /tmp/.wpscan/db: old releases use HOME/.wpscan/db and
current XDG-aware releases prefer that existing legacy directory. Host storage
defaults to $XDG_CACHE_HOME/supabash/wpscan/db or ~/.cache/supabash/wpscan/db;
--db-dir or SUPABASH_WPSCAN_DB_DIR overrides it. It must be caller-owned, mode
0700. An empty bind hides the baked-in DB: seed during installation or run the
shim with --update before the first scan. WPScan's DB-update policy is unchanged.

Only reviewed, non-file CLI options are passed, byte-for-byte in argv order.
File options (including output, config and wordlists) are rejected without
reading them. Smart lists accept simple literal names only, not existing files
or path-like values. Redirect stdout on the host for output files.
Host configuration, home/cwd, auth environment variables, sockets and arbitrary
paths are not imported. Use explicit CLI options, as the Supabash wrapper does.
New options/abbreviations/short-option clusters need review before acceptance.
Help/version must be used alone, without targets, credentials or other options.

A local Linux Docker Engine with host networking/bind mounts is required.
exec preserves streams and Docker's exit status. --sig-proxy and --init forward
catchable signals; SIGKILL cannot be forwarded by a killed Docker client.

Official sources checked 2026-09-11:
https://github.com/wpscanteam/wpscan/blob/master/Dockerfile
https://github.com/wpscanteam/wpscan#database-location
https://github.com/wpscanteam/wpscan/blob/master/app/controllers/core/cli_options.rb
https://github.com/wpscanteam/wpscan/blob/master/app/controllers/password_attack.rb
https://github.com/wpscanteam/wpscan/blob/master/app/controllers/enumeration/cli_options.rb
https://docs.docker.com/reference/cli/docker/container/run/
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
from typing import Sequence


IMAGE_PATTERN = re.compile(r"(?:docker\.io/)?wpscanteam/wpscan@sha256:[0-9a-f]{64}")
CONTAINER_DB = "/tmp/.wpscan/db"
PROBE_OPTIONS = frozenset({"--version", "--help", "--hh", "-h"})
BOOLEAN_OPTIONS = PROBE_OPTIONS | frozenset(
    "--force --update --no-update --banner --no-banner --verbose -v "
    "--ignore-main-redirect --follow-redirect --random-user-agent --rua "
    "--disable-tls-checks --clear-cache --stealthy --plugins-version-all "
    "--themes-version-all --stream --no-stream --proxy-target-only".split()
)
VALUE_OPTIONS = frozenset(
    "--url -u --format -f --api-token --server --detection-mode --scope "
    "--exclude-vulns --max-scan-duration --max-log-file-size --http-auth "
    "--user-agent --ua --headers --vhost --max-threads -t --throttle "
    "--request-timeout --connect-timeout --proxy --proxy-auth --cookie-string "
    "--cache-ttl --wp-content-dir --wp-plugins-dir --plugins-detection "
    "--plugins-version-detection --plugins-threshold --themes-detection "
    "--themes-version-detection --themes-threshold --users-detection "
    "--exclude-content-based --exclude-usernames --multicall-max-passwords "
    "--password-attack --login-uri --wordlist-skip --max-retries".split()
)
OPTIONAL_VALUE_OPTIONS = frozenset({"--enumerate", "-e"})
FILE_OPTIONS = frozenset(
    "--output -o --config --config-file -c --cache-dir --cookie-jar "
    "--passwords -P --username --user-agents-list --timthumbs-list --config-backups-list "
    "--db-exports-list --backup-folders-list --log --log-file "
    "--wordlist --wordlists".split()
)
SMART_LIST_OPTIONS = frozenset("--usernames -U --users-list --plugins-list --themes-list".split())
LITERAL_LIST_PATTERN = re.compile(r"[A-Za-z0-9_@+-]+(?:,[A-Za-z0-9_@+-]+)*")


class LauncherError(ValueError):
    def __init__(self, message: str, exit_code: int = 2):
        super().__init__(message)
        self.exit_code = exit_code


def validate_image(image: str) -> None:
    if not IMAGE_PATTERN.fullmatch(image):
        raise LauncherError(
            "--image must be wpscanteam/wpscan@sha256:<64 lowercase hex digits>; "
            "use the installer-resolved official image digest, not a tag"
        )


def validate_arguments(arguments: Sequence[str]) -> bool:
    """Reject file/unknown options without reading files; return whether this is a probe."""
    probe = False
    i = 0
    value_options = VALUE_OPTIONS | OPTIONAL_VALUE_OPTIONS | SMART_LIST_OPTIONS
    while i < len(arguments):
        token = arguments[i]
        if "\0" in token:
            raise LauncherError("WPScan arguments cannot contain NUL characters")
        option, equals, value = (
            token.partition("=") if token.startswith("--") else (token, "", "")
        )
        attached = False
        if not token.startswith("--") and len(token) > 2 and token[:2] in value_options | FILE_OPTIONS:
            option, value, attached = token[:2], token[2:], True
        if option in FILE_OPTIONS:
            raise LauncherError(
                f"{option} is an unsupported file-capable option for Docker WPScan; "
                "redirect stdout on the host, pass settings explicitly, or use native WPScan"
            )
        if option in BOOLEAN_OPTIONS:
            if equals:
                raise LauncherError(f"{option} does not accept a value")
            probe |= option in PROBE_OPTIONS
        elif option in value_options:
            if not (equals or attached):
                if i + 1 < len(arguments) and not arguments[i + 1].startswith("-"):
                    i += 1
                    value = arguments[i]
                elif option in OPTIONAL_VALUE_OPTIONS:
                    i += 1
                    continue
                else:
                    raise LauncherError(f"{option} requires a value (use = for a leading dash)")
            if not value or "\0" in value:
                raise LauncherError(f"{option} requires a nonempty value without NUL characters")
            if option in SMART_LIST_OPTIONS and (
                not LITERAL_LIST_PATTERN.fullmatch(value) or os.path.lexists(value)
            ):
                raise LauncherError(
                    f"{option} accepts simple literal names only; file inputs and path-like "
                    "smart lists are unsupported by Docker WPScan"
                )
        else:
            # Do not echo tokens: an unknown argument may itself contain a secret.
            raise LauncherError(
                "unsupported WPScan option or positional argument; use full reviewed "
                "option names (file options, abbreviations and clusters are not supported)"
            )
        i += 1
    if probe and (len(arguments) != 1 or arguments[0] not in PROBE_OPTIONS):
        raise LauncherError("help/version probes must be used alone, without targets, credentials or other options")
    return probe


def _database_directory(explicit: str | None) -> Path:
    selected = explicit or os.environ.get("SUPABASH_WPSCAN_DB_DIR")
    if selected:
        path = Path(selected).expanduser()
    else:
        cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
        if not cache.is_absolute():
            raise LauncherError("XDG_CACHE_HOME must be absolute")
        path = cache / "supabash" / "wpscan" / "db"
    if path.is_symlink():
        raise LauncherError("database directory must not be a symlink")
    path = path.resolve()
    # --mount is CSV. Never allow a path to inject additional mount options.
    if any(c in str(path) for c in ',"') or any(ord(c) < 32 or ord(c) == 127 for c in str(path)):
        raise LauncherError("database path cannot contain commas, quotes or control characters")
    protected = ("/dev", "/proc", "/sys", "/run", "/var/lib/docker", "/etc", "/usr")
    broad = {Path(p) for p in ("/", "/tmp", "/home", "/root", "/var", "/var/lib")}
    if path in broad | {Path.home().resolve(), Path.cwd().resolve()} or any(
        Path(root) == path or Path(root) in path.parents for root in protected
    ):
        raise LauncherError("database mount must be a dedicated directory, not a host/system directory")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise LauncherError("database directory must belong to the caller and have mode 0700")
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        raise LauncherError("database directory must be readable and writable by the caller")
    return path


def _local_docker() -> tuple[list[str], dict[str, str]]:
    docker = shutil.which("docker")
    if not docker:
        raise LauncherError("Docker CLI not found; install/configure Docker before opting in", 127)
    env = os.environ.copy()
    for key in ("WPSCAN_API_TOKEN", "WPSCAN_ENTERPRISE_DB_TOKEN"):
        env.pop(key, None)
    endpoint = env.get("DOCKER_HOST") if not env.get("DOCKER_CONTEXT") else None
    if not endpoint:
        try:
            context = subprocess.run(
                [docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                capture_output=True, text=True, timeout=5, check=False, env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LauncherError("cannot inspect Docker context; configure a local Linux Docker Engine", 125) from exc
        if context.returncode:
            raise LauncherError("cannot inspect Docker context; configure a local Linux Docker Engine", 125)
        endpoint = context.stdout.strip()
    if not endpoint.startswith("unix:///") or "\n" in endpoint or "\0" in endpoint:
        raise LauncherError(
            "a local unix:// Docker endpoint is required; remote contexts would change "
            "localhost targets and host file paths", 125
        )
    # Pin the inspected endpoint, unaffected by context or TLS environment overrides.
    for key in (
        "DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
    ):
        env.pop(key, None)
    return [docker, "--host", endpoint], env


def build_docker_command(
    prefix: Sequence[str], image: str, arguments: Sequence[str], database: Path | None = None
) -> list[str]:
    validate_image(image)
    probe = validate_arguments(arguments)
    command = [
        *prefix, "run", "--rm", "--pull=never", "--init", "--sig-proxy=true",
        "--interactive", "--network=none" if probe else "--network=host",
        "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--read-only", "--no-healthcheck",
        "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777", "--workdir", "/tmp",
        "--env", "HOME=/tmp", "--env", "TMPDIR=/tmp",
        "--env", "XDG_CACHE_HOME=/tmp/.cache", "--env", "XDG_CONFIG_HOME=/tmp/.config",
    ]
    if not probe:
        if database is None:
            raise LauncherError("a persistent database directory is required for scans")
        command.extend(("--mount", f"type=bind,src={database},dst={CONTAINER_DB}"))
    return [*command, image, *arguments]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wpscan-docker", add_help=False, allow_abbrev=False,
        description="Pinned Docker WPScan launcher; fixed options precede -- and WPScan options follow it.",
    )
    parser.add_argument("--image", required=True)
    parser.add_argument("--db-dir")
    parser.add_argument("--launcher-help", action="help")
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--launcher-help"]:
        parser.print_help()
        return 0
    if "--" not in arguments:
        parser.error("expected -- between fixed launcher options and WPScan arguments")
    separator = arguments.index("--")
    options = parser.parse_args(arguments[:separator])
    wpscan_args = arguments[separator + 1:]
    try:
        if sys.platform != "linux":
            raise LauncherError("Docker WPScan launcher supports Linux hosts only", 125)
        validate_image(options.image)
        probe = validate_arguments(wpscan_args)
        prefix, env = _local_docker()
        database = None if probe else _database_directory(options.db_dir)
        command = build_docker_command(prefix, options.image, wpscan_args, database)
        # Match subprocess's restore_signals behavior before replacing Python.
        for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), signal.SIG_DFL)
        try:
            os.execvpe(command[0], command, env)
        except FileNotFoundError as exc:
            raise LauncherError("Docker executable disappeared before launch", 127) from exc
        except OSError as exc:
            raise LauncherError("Docker executable could not be launched", 126) from exc
    except LauncherError as exc:
        print(f"wpscan-docker: {exc}", file=sys.stderr)
        return exc.exit_code
    except (OSError, RuntimeError) as exc:
        print(f"wpscan-docker: cannot prepare launcher ({type(exc).__name__})", file=sys.stderr)
        return 2
    return 0  # execvpe never returns; allows focused tests to mock it.


if __name__ == "__main__":
    raise SystemExit(main())
