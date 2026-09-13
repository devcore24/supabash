from __future__ import annotations

import ast
from pathlib import Path
import shlex
import subprocess

import pytest


INSTALLER = Path(__file__).resolve().parents[1] / "install.sh"
MANAGED_PYTHON = "/managed/python-3.12.10/bin/python3.12"

# Only Bash builtins and explicit mocks are available. No installer subprocess
# may reach the real PATH, user environment, package managers, Docker, or auth.
SOURCED_FIXTURE = r"""
event() {
    local line
    printf -v line '%q ' "$@"
    printf '%s\n' "$line" >> "$CALL_LOG"
}
unexpected() { event UNEXPECTED "$@"; return 97; }
command_not_found_handle() { unexpected "$@"; }
dirname() {
    if [ "$1" = -- ]; then shift; fi
    printf '%s\n' "${1%/*}"
}
id() { printf '0\n'; }
source "$INSTALLER"
SCRIPT_DIR="$TEST_ROOT"
run_as_invoking_user() { unexpected run_as_invoking_user "$@"; }
run_as_invoking_user_shell() { unexpected run_as_invoking_user_shell "$@"; }
run_invoking_user_command() { unexpected run_invoking_user_command "$@"; }
sudo() { unexpected sudo "$@"; }
docker() { unexpected docker "$@"; }
pipx() { unexpected pipx "$@"; }
uv() { unexpected uv "$@"; }
apt-get() { unexpected apt-get "$@"; }
rm() { event rm "$@"; }
mktemp() {
    event mktemp "$@"
    [ "${LOG_MKTEMP_RC:-0}" = 0 ] || return "$LOG_MKTEMP_RC"
    printf '%s\n' "$TEST_ROOT/pipx-install.log"
}
error() { event error "$@"; printf '%s\n' "$*"; exit 1; }
dump_state() {
    local status=$? tool
    for tool in "${!INSTALL_OUTCOMES[@]}"; do
        event outcome "$tool" "${INSTALL_OUTCOMES[$tool]}"
    done
    for tool in "${!INSTALL_FAILURES[@]}"; do
        event failure "$tool" "${INSTALL_FAILURES[$tool]}"
    done
    event exit "$status"
}
trap dump_state EXIT
"""

ISOLATED_TOOL_MOCKS = r"""
validate_tool_spec_manifest() { event validate-manifest; return "${MANIFEST_RC:-0}"; }
python_tool_entrypoints() { event package-entrypoints "$@"; printf '%s\n' "$PACKAGE_ENTRYPOINTS"; }
python_tool_owns_launcher() {
    event owns-launcher "$@"
    if [ -n "${OWNERSHIP_ONLY:-}" ] && [ "${1##*/}" != "$OWNERSHIP_ONLY" ]; then return 0; fi
    return "${OWNERSHIP_RC:-0}"
}
ensure_invoking_user_pipx() { event ensure-pipx; return 0; }
ensure_managed_python_312() {
    event ensure-python
    MANAGED_PYTHON_312=/managed/python-3.12.10/bin/python3.12
}
managed_python_is_healthy() { event stdlib "$@"; return "${STDLIB_RC:-0}"; }
verify_installed_tool() {
    event verify "$@"
    if [[ "${4:-}" == */browser_use ]]; then return "${ALTERNATE_VERIFY_RC:-0}"; fi
    return "${VERIFY_RC:-0}"
}
resolve_invoking_user_command() {
    event resolve-public "$@"
    [ "${PUBLIC_TARGET:-new}" != missing ] || return 1
    printf '%s\n' "$TEST_ROOT/public bin/$1"
}
readlink() {
    event readlink "$@"
    case "$2" in
        "$TEST_ROOT/public bin/"*)
            if [ "${PUBLIC_TARGET:-new}" = stale ]; then
                printf '%s\n' "$TEST_ROOT/stale env/bin/${2##*/}"
            else
                printf '%s\n' "$TEST_ROOT/pipx envs/$PACKAGE_NAME/bin/${2##*/}"
            fi
            ;;
        "$TEST_ROOT/pipx envs/$PACKAGE_NAME/bin/"*) printf '%s\n' "$2" ;;
        *) unexpected "$@" ;;
    esac
}
jq() {
    event jq "$@"
    printf '%s\n' "$REGISTRY_CANDIDATES"
}
run_invoking_user_command() {
    event user-command "$@"
    case "$1" in
        pipx)
            case "$2" in
                environment)
                    case "$4" in
                        PIPX_LOCAL_VENVS)
                            [ "${PIPX_VENVS_RC:-0}" = 0 ] || return "$PIPX_VENVS_RC"
                            printf '%s\n' "$TEST_ROOT/pipx envs"
                            ;;
                        PIPX_BIN_DIR)
                            [ "${PIPX_BIN_RC:-0}" = 0 ] || return "$PIPX_BIN_RC"
                            printf '%s\n' "$TEST_ROOT/public bin"
                            ;;
                        *) unexpected "$@" ;;
                    esac
                    ;;
                uninstall) return "${UNINSTALL_RC:-0}" ;;
                *) unexpected "$@" ;;
            esac
            ;;
        test)
            case "$2" in
                -d)
                    case "$3" in
                        "$TEST_ROOT/pipx envs/$PACKAGE_NAME") [ "${OLD_ENV:-0}" = 1 ] ;;
                        "$TEST_ROOT/public bin/"*)
                            [ "${LAUNCHER_KIND:-absent}" = directory ] ||
                            [ "${3##*/}" = "${DIRECTORY_LAUNCHER:-}" ]
                            ;;
                        *) unexpected "$@" ;;
                    esac
                    ;;
                -e|-L)
                    case "$3" in
                        "$TEST_ROOT/public bin/"*)
                            { [ "$2" = -e ] && [[ "${LAUNCHER_KIND:-absent}" = regular || "${LAUNCHER_KIND:-absent}" = directory ]]; } ||
                            { [ "$2" = -L ] && [ "${LAUNCHER_KIND:-absent}" = dangling ]; }
                            ;;
                        *) unexpected "$@" ;;
                    esac
                    ;;
                *) unexpected "$@" ;;
            esac
            ;;
        mktemp)
            [ "${BACKUP_MKTEMP_RC:-0}" = 0 ] || return "$BACKUP_MKTEMP_RC"
            printf '%s\n' "$TEST_ROOT/public bin/.supabash-${PACKAGE_NAME}-launchers.saved"
            ;;
        mv) return "${MOVE_RC:-0}" ;;
        env)
            printf 'mock pipx install output\n'
            return "${INSTALL_RC:-0}"
            ;;
        *) unexpected "$@" ;;
    esac
}
"""

# Production callers handle optional failures with conditionals/||, which
# suppress Bash errexit inside the function. Exercise its explicit returns.
INSTALL_CALL = r"""
install_rc=0
install_isolated_python_tool "$TOOL_ID" "$PACKAGE_NAME" "$PACKAGE_SPEC" 9.8.7 || install_rc=$?
exit "$install_rc"
"""

MAIN_MOCKS = r"""
detect_os() { event detect-os; }
install_apt_deps() { event apt; }
load_tool_versions() { event versions; }
install_external_tools() {
    event external-tools
    if [ "${OPTIONAL_FAILURE:-0}" = 1 ]; then
        record_install_failure browser_use pipx 'mock optional installation failure'
    fi
    if [ "${WPSCAN_FAILURE:-0}" = 1 ]; then
        record_install_failure wpscan docker 'mock WPScan Docker installation failure'
    fi
    return 0
}
setup_python_env() { event python-env; }
check_codex_setup() { event codex-check-mocked; }
install_optional_pdf_export() { event pdf-mocked; }
verify_required_tool_health() { event required-health; return 0; }
verify_versioned_tool_upgrades() { event upgrade-health; return "${UPGRADES_RC:-0}"; }
setup_symlink() { event symlink-start; event symlink-complete; }
print_install_summary() { event summary; }
"""


@pytest.fixture
def bash(tmp_path: Path):
    def run(script: str, **overrides: str):
        # Model pipx's post-install entrypoints without invoking them. Old-env
        # detection and public-link resolution remain independently mocked.
        package = overrides.get("PACKAGE_NAME", "browser-use")
        entrypoints = overrides.get("PACKAGE_ENTRYPOINTS", "browser-use\nbrowser_use")
        venv_bin = tmp_path / "pipx envs" / package / "bin"
        venv_bin.mkdir(parents=True, exist_ok=True)
        for candidate in entrypoints.splitlines():
            assert candidate and Path(candidate).name == candidate
            entrypoint = venv_bin / candidate
            entrypoint.write_text("#!/bin/bash\nexit 97\n", encoding="utf-8")
            entrypoint.chmod(0o755)
        call_log = tmp_path / "calls.log"
        result = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-c", SOURCED_FIXTURE + script],
            cwd=tmp_path,
            env={
                "PATH": str(tmp_path / "no-external-commands"),
                "HOME": str(tmp_path),
                "TMPDIR": str(tmp_path),
                "LC_ALL": "C",
                "INSTALLER": str(INSTALLER),
                "TEST_ROOT": str(tmp_path),
                "CALL_LOG": str(call_log),
                "TOOL_ID": "browser_use",
                "PACKAGE_NAME": package,
                "PACKAGE_ENTRYPOINTS": entrypoints,
                "REGISTRY_CANDIDATES": "browser-use\nbrowser_use\n/opt/unmanaged/browser-use",
                "PACKAGE_SPEC": "browser-use==9.8.7",
                **overrides,
            },
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert call_log.exists(), result.stdout + result.stderr
        calls = [shlex.split(line) for line in call_log.read_text().splitlines()]
        assert not _events(calls, "UNEXPECTED"), result.stdout + result.stderr + repr(calls)
        return result, calls

    return run


def _events(calls: list[list[str]], name: str) -> list[list[str]]:
    return [call[1:] for call in calls if call[0] == name]


def _pinned_install(spec: str = "browser-use==9.8.7") -> list[str]:
    return [
        "env", "-u", "PYTHONHOME", "-u", "PYTHONPATH", "-u", "VIRTUAL_ENV",
        "pipx", "install", "--python", MANAGED_PYTHON, spec,
    ]


def test_invalid_manifest_stops_before_provisioning_or_mutation(bash) -> None:
    result, calls = bash(ISOLATED_TOOL_MOCKS + INSTALL_CALL, MANIFEST_RC="17", OLD_ENV="1")

    assert result.returncode == 1, result.stdout + result.stderr
    assert [call[0] for call in calls] == ["validate-manifest", "outcome", "failure", "exit"]
    assert _events(calls, "failure") == [["browser_use", "invalid ToolSpec registry"]]
    assert "FAILED:" in _events(calls, "outcome")[0][1]


@pytest.mark.parametrize(
    "package,expected",
    [
        ("netexec", ["nxc", "netexec", "NetExec", "nxcdb"]),
        ("browser-use", ["browser-use", "browser", "browser-use-tui", "browseruse", "bu"]),
        ("prowler", ["prowler"]),
        ("scoutsuite", ["scout"]),
    ],
)
def test_real_python_tool_entrypoints_list_only_package_owned_scripts(bash, package, expected) -> None:
    # Do not load ISOLATED_TOOL_MOCKS: exercise the real, builtin-only mapping.
    result, calls = bash('python_tool_entrypoints "$PACKAGE_NAME"', PACKAGE_NAME=package)

    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines() == expected
    assert not {"cme", "crackmapexec", "browser_use"}.intersection(result.stdout.splitlines())
    assert calls == [["exit", "0"]]


@pytest.mark.parametrize("old_env", ["0", "1"], ids=["fresh", "recreate-old-env"])
@pytest.mark.parametrize(
    "spec", ["browser-use==9.8.7", "git+https://example.invalid/tool.git@v9.8.7"]
)
def test_isolated_install_uses_new_pinned_spec_and_python_without_force(
    bash, tmp_path: Path, old_env: str, spec: str
) -> None:
    result, calls = bash(ISOLATED_TOOL_MOCKS + INSTALL_CALL, OLD_ENV=old_env, PACKAGE_SPEC=spec)

    assert result.returncode == 0, result.stdout + result.stderr
    assert calls.index(["validate-manifest"]) < calls.index(["ensure-pipx"])
    commands = _events(calls, "user-command")
    install = _pinned_install(spec)
    assert [command for command in commands if "pipx" in command and "install" in command] == [install]
    uninstall = ["pipx", "uninstall", "browser-use"]
    assert [command for command in commands if command[:2] == ["pipx", "uninstall"]] == (
        [uninstall] if old_env == "1" else []
    )
    if old_env == "1":
        assert commands.index(uninstall) < commands.index(install)
    assert all("--force" not in command and "reinstall" not in command for command in commands)
    health = ["stdlib", str(tmp_path / "pipx envs/browser-use/bin/python")]
    assert calls.index(["user-command", *install]) < calls.index(health)
    public_path = str(tmp_path / "public bin/browser-use")
    assert calls.index(health) < calls.index(["verify", "browser_use", "pipx", "9.8.7", public_path])
    assert _events(calls, "readlink") == [
        ["-f", public_path], ["-f", str(tmp_path / "pipx envs/browser-use/bin/browser-use")]
    ]
    assert not _events(calls, "failure")


@pytest.mark.parametrize(
    "overrides,reason",
    [
        ({"OLD_ENV": "1", "UNINSTALL_RC": "23"}, "could not remove old environment"),
        ({"INSTALL_RC": "23"}, "installation failed"),
    ],
    ids=["uninstall-failed", "pinned-install-failed"],
)
def test_failed_pipx_is_recorded_and_never_reported_as_success(bash, overrides, reason) -> None:
    result, calls = bash(ISOLATED_TOOL_MOCKS + INSTALL_CALL, **overrides)

    assert result.returncode == 1, result.stdout + result.stderr
    assert reason in _events(calls, "failure")[0][1]
    assert "FAILED:" in _events(calls, "outcome")[0][1]
    assert not _events(calls, "stdlib")
    assert not _events(calls, "verify")
    assert not _events(calls, "rm")  # Preserve the diagnostic log on failure.
    assert "[SUCCESS]" not in result.stdout
    if "UNINSTALL_RC" in overrides:
        assert _pinned_install() not in _events(calls, "user-command")
    else:
        assert "no user-site fallback" in result.stdout


@pytest.mark.parametrize(
    "phase,overrides,reason",
    [
        ("venvs", {"PIPX_VENVS_RC": "23"}, "could not query pipx environment paths"),
        ("bin-dir", {"PIPX_BIN_RC": "23"}, "could not query pipx environment paths"),
        ("log", {"LOG_MKTEMP_RC": "23"}, "could not create private installation log"),
        (
            "backup-dir",
            {"LAUNCHER_KIND": "regular", "BACKUP_MKTEMP_RC": "23"},
            "could not create private launcher backup directory",
        ),
        (
            "backup-move",
            {"LAUNCHER_KIND": "regular", "MOVE_RC": "23"},
            "could not preserve launcher",
        ),
    ],
    ids=["pipx-venvs-query", "pipx-bin-query", "log-mktemp", "backup-mktemp", "backup-move"],
)
def test_preinstall_failures_are_recorded_and_stop_later_operations(
    bash, tmp_path: Path, phase, overrides, reason
) -> None:
    result, calls = bash(ISOLATED_TOOL_MOCKS + INSTALL_CALL, **overrides)

    assert result.returncode == 1, result.stdout + result.stderr
    (failure,) = _events(calls, "failure")
    assert failure[0] == "browser_use"
    assert reason in failure[1]
    assert "browser_use | pipx | FAILED:" in _events(calls, "outcome")[0][1]
    assert not _events(calls, "stdlib")
    assert not _events(calls, "verify")
    assert not _events(calls, "rm")
    assert "[SUCCESS]" not in result.stdout
    commands = _events(calls, "user-command")
    assert not [command for command in commands if command[0] == "env"]
    assert ["pipx", "uninstall", "browser-use"] not in commands
    if phase in {"venvs", "bin-dir", "log"}:
        expected = [["pipx", "environment", "--value", "PIPX_LOCAL_VENVS"]]
        if phase != "venvs":
            expected.append(["pipx", "environment", "--value", "PIPX_BIN_DIR"])
        if phase == "log":
            for candidate in ("browser-use", "browser_use"):
                path = str(tmp_path / "public bin" / candidate)
                expected.extend([["test", "-e", path], ["test", "-L", path]])
        assert commands == expected
        assert not _events(calls, "owns-launcher")
    else:
        moves = [command for command in commands if command[0] == "mv"]
        assert len(moves) == (1 if phase == "backup-move" else 0)
        # Complete preflight first, then defensively recheck the first launcher
        # before attempting its backup directory or move.
        assert _events(calls, "owns-launcher") == [
            [str(tmp_path / "public bin" / candidate), str(tmp_path / "pipx envs/browser-use"), "browser-use"]
            for candidate in ("browser-use", "browser_use", "browser-use")
        ]
        assert commands[-1][0] == ("mv" if phase == "backup-move" else "mktemp")


def test_failed_standard_library_check_rejects_successful_pipx_install(bash, tmp_path: Path) -> None:
    result, calls = bash(ISOLATED_TOOL_MOCKS + INSTALL_CALL, STDLIB_RC="1")

    assert result.returncode == 1, result.stdout + result.stderr
    assert _pinned_install() in _events(calls, "user-command")
    assert _events(calls, "stdlib") == [[str(tmp_path / "pipx envs/browser-use/bin/python")]]
    assert "Python 3.12 standard-library checks" in _events(calls, "failure")[0][1]
    assert "FAILED:" in _events(calls, "outcome")[0][1]
    assert not _events(calls, "verify")
    assert not _events(calls, "rm")
    assert "[SUCCESS]" not in result.stdout


@pytest.mark.parametrize("probe_rc", ["0", "1"])
def test_managed_python_probe_checks_isolated_python_312_standard_library(bash, probe_rc: str) -> None:
    result, calls = bash(
        r"""
run_as_invoking_user() { event interpreter "$@"; return "$PROBE_RC"; }
managed_python_is_healthy /mock/env/bin/python
""",
        PROBE_RC=probe_rc,
    )

    assert result.returncode == int(probe_rc), result.stdout + result.stderr
    (command,) = _events(calls, "interpreter")
    assert command[:3] == ["/mock/env/bin/python", "-I", "-c"]
    probe = ast.parse(command[3])
    imports = {
        alias.name for node in ast.walk(probe) if isinstance(node, ast.Import) for alias in node.names
    }
    assert {"sys", "_decimal", "_contextvars", "ssl", "sqlite3"} <= imports
    assert "sys.version_info[:2] == (3, 12)" in command[3]


@pytest.mark.parametrize("launcher_kind", ["regular", "dangling"])
@pytest.mark.parametrize("install_rc", ["0", "23"], ids=["install-succeeds", "install-fails"])
def test_stale_public_launchers_are_preserved_in_one_backup_before_install(
    bash, tmp_path: Path, launcher_kind: str, install_rc: str
) -> None:
    result, calls = bash(
        ISOLATED_TOOL_MOCKS + INSTALL_CALL,
        OLD_ENV="1",
        LAUNCHER_KIND=launcher_kind,
        INSTALL_RC=install_rc,
    )

    assert result.returncode == (0 if install_rc == "0" else 1), result.stdout + result.stderr
    commands = _events(calls, "user-command")
    bin_dir = tmp_path / "public bin"
    backup = bin_dir / ".supabash-browser-use-launchers.saved"
    assert [command for command in commands if command[0] == "mktemp"] == [
        ["mktemp", "-d", str(bin_dir / ".supabash-browser-use-launchers.XXXXXX")]
    ]
    moves = [command for command in commands if command[0] == "mv"]
    assert moves == [
        ["mv", "--", str(bin_dir / candidate), f"{backup}/"]
        for candidate in ("browser-use", "browser_use")
    ]
    assert all(commands.index(move) < commands.index(_pinned_install()) for move in moves)
    assert _events(calls, "package-entrypoints") == [["browser-use"]]
    uninstall_index = calls.index(["user-command", "pipx", "uninstall", "browser-use"])
    for move in moves:
        ownership = ["owns-launcher", move[2], str(tmp_path / "pipx envs/browser-use"), "browser-use"]
        checks = [index for index, call in enumerate(calls) if call == ownership]
        assert len(checks) == 2
        assert checks[0] < uninstall_index < checks[1] < calls.index(["user-command", *move])
    assert all("/opt/unmanaged/browser-use" not in argument for command in commands for argument in command)
    assert all(str(bin_dir) not in argument for command in _events(calls, "rm") for argument in command)
    if install_rc != "0":
        assert f"launchers were preserved in {backup}" in result.stdout
        assert not _events(calls, "verify")


@pytest.mark.parametrize("launcher_kind", ["regular", "dangling"])
def test_unrelated_or_non_owned_launcher_is_not_backed_up_or_replaced(
    bash, tmp_path: Path, launcher_kind: str
) -> None:
    result, calls = bash(
        ISOLATED_TOOL_MOCKS + INSTALL_CALL, LAUNCHER_KIND=launcher_kind, OWNERSHIP_RC="1"
    )

    assert result.returncode == 1, result.stdout + result.stderr
    assert "unrelated or non-owned launcher" in _events(calls, "failure")[0][1]
    assert "FAILED:" in _events(calls, "outcome")[0][1]
    assert _events(calls, "owns-launcher") == [[
        str(tmp_path / "public bin/browser-use"), str(tmp_path / "pipx envs/browser-use"), "browser-use"
    ]]
    commands = _events(calls, "user-command")
    assert not [command for command in commands if command[0] in {"mktemp", "mv", "env"}]
    assert not _events(calls, "verify")


@pytest.mark.parametrize("candidate", ["browser-use", "browser_use"], ids=["first-alias", "last-alias"])
@pytest.mark.parametrize("collision", ["ownership", "directory"])
def test_old_environment_is_untouched_when_any_package_launcher_fails_preflight(
    bash, tmp_path: Path, candidate: str, collision: str
) -> None:
    overrides = (
        {"OWNERSHIP_RC": "1", "OWNERSHIP_ONLY": candidate}
        if collision == "ownership" else {"DIRECTORY_LAUNCHER": candidate}
    )
    result, calls = bash(
        ISOLATED_TOOL_MOCKS + INSTALL_CALL, OLD_ENV="1", LAUNCHER_KIND="regular", **overrides
    )

    assert result.returncode == 1, result.stdout + result.stderr
    (failure,) = _events(calls, "failure")
    assert failure[0] == "browser_use"
    assert str(tmp_path / "public bin" / candidate) in failure[1]
    assert ("non-owned launcher" if collision == "ownership" else "directory") in failure[1]
    assert "FAILED:" in _events(calls, "outcome")[0][1]
    commands = _events(calls, "user-command")
    assert not [command for command in commands if command[:2] == ["pipx", "uninstall"]]
    assert not [command for command in commands if command[0] in {"mktemp", "mv", "env"}]
    assert not _events(calls, "mktemp")
    assert not _events(calls, "rm")
    assert not _events(calls, "stdlib")
    assert not _events(calls, "verify")
    if candidate == "browser_use":
        # A safe first alias must not trigger uninstall/move before the later
        # collision is discovered across the complete package launcher list.
        assert _events(calls, "owns-launcher")[0] == [
            str(tmp_path / "public bin/browser-use"), str(tmp_path / "pipx envs/browser-use"), "browser-use"
        ]


def test_netexec_backup_leaves_runtime_alternatives_cme_and_crackmapexec_untouched(bash, tmp_path: Path) -> None:
    entrypoints = ["nxc", "netexec", "NetExec", "nxcdb"]
    result, calls = bash(
        ISOLATED_TOOL_MOCKS + INSTALL_CALL,
        TOOL_ID="crackmapexec",
        PACKAGE_NAME="netexec",
        PACKAGE_SPEC="git+https://example.invalid/NetExec.git@v9.8.7",
        PACKAGE_ENTRYPOINTS="\n".join(entrypoints),
        REGISTRY_CANDIDATES="cme\ncrackmapexec\nnetexec\nnxc",
        LAUNCHER_KIND="regular",
    )

    assert result.returncode == 0, result.stdout + result.stderr
    commands = _events(calls, "user-command")
    bin_dir = tmp_path / "public bin"
    backup = bin_dir / ".supabash-netexec-launchers.saved"
    assert [command for command in commands if command[0] == "mv"] == [
        ["mv", "--", str(bin_dir / candidate), f"{backup}/"] for candidate in entrypoints
    ]
    assert _events(calls, "package-entrypoints") == [["netexec"]]
    untouched = {str(bin_dir / "cme"), str(bin_dir / "crackmapexec")}
    assert not untouched.intersection(argument for command in commands for argument in command)
    assert _events(calls, "verify") == [
        ["crackmapexec", "pipx", "9.8.7", str(bin_dir / "netexec")]
    ]


@pytest.mark.parametrize("public_target", ["stale", "missing"])
def test_new_environment_requires_its_own_public_launcher(bash, public_target: str) -> None:
    result, calls = bash(ISOLATED_TOOL_MOCKS + INSTALL_CALL, PUBLIC_TARGET=public_target)

    assert result.returncode == 1, result.stdout + result.stderr
    assert _pinned_install() in _events(calls, "user-command")
    assert _events(calls, "resolve-public") == [["browser-use"], ["browser_use"]]
    assert not _events(calls, "verify")
    assert "no usable public launcher" in _events(calls, "failure")[0][1]
    assert "FAILED:" in _events(calls, "outcome")[0][1]
    assert "[SUCCESS]" not in result.stdout


def test_broken_new_launcher_cannot_be_hidden_by_healthy_alternate(bash, tmp_path: Path) -> None:
    result, calls = bash(ISOLATED_TOOL_MOCKS + INSTALL_CALL, VERIFY_RC="1", ALTERNATE_VERIFY_RC="0")

    assert result.returncode == 1, result.stdout + result.stderr
    # Verify the exact public path pointing into the new venv. Do not fall back
    # to the alternate's successful assessment after this launcher fails.
    assert _events(calls, "verify") == [
        ["browser_use", "pipx", "9.8.7", str(tmp_path / "public bin/browser-use")]
    ]
    assert _events(calls, "resolve-public") == [["browser-use"]]
    assert "[SUCCESS]" not in result.stdout


def test_public_launcher_directory_is_not_moved_or_replaced(bash) -> None:
    result, calls = bash(ISOLATED_TOOL_MOCKS + INSTALL_CALL, LAUNCHER_KIND="directory")

    assert result.returncode == 1, result.stdout + result.stderr
    assert "refusing to replace directory" in _events(calls, "failure")[0][1]
    commands = _events(calls, "user-command")
    assert not [command for command in commands if command[0] in {"mktemp", "mv", "env"}]
    assert not _events(calls, "verify")


@pytest.mark.parametrize(
    "upgrades_rc,optional_failure", [("1", "0"), ("0", "1"), ("1", "1")],
    ids=["upgrade-health-failed", "optional-install-failed", "both-failed"],
)
def test_main_finishes_symlink_and_summary_before_optional_failure_exit(
    bash, upgrades_rc: str, optional_failure: str
) -> None:
    result, calls = bash(
        MAIN_MOCKS + "main --yes --upgrade-tools",
        UPGRADES_RC=upgrades_rc,
        OPTIONAL_FAILURE=optional_failure,
    )

    assert result.returncode == 1, result.stdout + result.stderr
    stages = [call[0] for call in calls]
    assert stages.index("required-health") < stages.index("symlink-start")
    assert stages.index("upgrade-health") < stages.index("symlink-start")
    assert stages.index("symlink-start") < stages.index("symlink-complete")
    assert stages.index("symlink-complete") < stages.index("summary") < stages.index("error")
    assert "requested optional installs/upgrades failed" in _events(calls, "error")[0][0]
    assert "Installation Complete!" not in result.stdout


@pytest.mark.parametrize("optional_failure", ["0", "1"], ids=["clean", "optional-warning"])
def test_main_without_upgrade_request_keeps_optional_failures_nonfatal(bash, optional_failure: str) -> None:
    result, calls = bash(MAIN_MOCKS + "main --yes", OPTIONAL_FAILURE=optional_failure)

    assert result.returncode == 0, result.stdout + result.stderr
    assert calls.index(["symlink-complete"]) < calls.index(["summary"])
    assert not _events(calls, "error")
    assert "Installation Complete!" in result.stdout
    assert ("optional installation(s) need attention" in result.stdout) == (optional_failure == "1")


def test_explicit_wpscan_docker_failure_exits_after_setup_without_upgrade_flag(bash) -> None:
    result, calls = bash(MAIN_MOCKS + "main --yes --wpscan-docker", WPSCAN_FAILURE="1")

    assert result.returncode == 1, result.stdout + result.stderr
    stages = [call[0] for call in calls]
    assert stages.index("symlink-complete") < stages.index("summary") < stages.index("error")
    assert _events(calls, "failure") == [["wpscan", "mock WPScan Docker installation failure"]]
    assert "explicitly requested WPScan Docker installation failed" in _events(calls, "error")[0][0]
    assert "Installation Complete!" not in result.stdout
