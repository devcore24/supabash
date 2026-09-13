"""Mocked Docker only: no images, downloads, daemon access or scans."""

import ast
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
from unittest.mock import Mock

import pytest

from supabash import wpscan_container as launcher


IMAGE = "wpscanteam/wpscan@sha256:" + "a" * 64
MODULE_PATH = Path(launcher.__file__).resolve()
SCAN_ARGS = [
    "--url", "http://127.0.0.1:8080/a%20b?x=1&y=$literal;still-url",
    "--format", "json", "--no-banner", "--api-token", "token with spaces",
    "--enumerate", "vp,vt,u",
]


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    for key in ("XDG_CACHE_HOME", "SUPABASH_WPSCAN_DB_DIR", "DOCKER_HOST", "DOCKER_CONTEXT"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(launcher.shutil, "which", Mock(return_value="/mock/docker"))
    docker = Mock(return_value=subprocess.CompletedProcess([], 0, "unix:///run/docker.sock\n", ""))
    execute = Mock()
    monkeypatch.setattr(launcher.subprocess, "run", docker)
    monkeypatch.setattr(launcher.os, "execvpe", execute)
    monkeypatch.setattr(launcher.signal, "signal", Mock())
    return docker, execute, home


def invoke(args, *fixed):
    return launcher.main(["--image", IMAGE, *fixed, "--", *args])


def mounts(command):
    return [command[i + 1] for i, arg in enumerate(command) if arg == "--mount"]


def test_scan_preserves_wrapper_argv_and_only_mounts_private_database(runtime, capsys):
    docker, execute, home = runtime
    assert invoke(SCAN_ARGS) == 0
    executable, command, _env = execute.call_args.args
    assert command[:4] == [executable, "--host", "unix:///run/docker.sock", "run"]
    assert command[command.index(IMAGE) + 1:] == SCAN_ARGS
    assert command[command.index("--user") + 1] == f"{os.getuid()}:{os.getgid()}"
    for flag in ("--pull=never", "--network=host", "--rm", "--init", "--sig-proxy=true",
                 "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only", "--no-healthcheck"):
        assert flag in command
    for forbidden in ("--privileged", "--entrypoint", "--pid=host", "--tty", "-t", "--volume", "-v"):
        assert forbidden not in command[:command.index(IMAGE)]
    database = home / ".cache/supabash/wpscan/db"
    assert mounts(command) == [f"type=bind,src={database},dst={launcher.CONTAINER_DB}"]
    assert database.stat().st_mode & 0o777 == 0o700
    assert "docker.sock" not in " ".join(mounts(command))
    assert "HOME=/tmp" in command and "TMPDIR=/tmp" in command
    assert "XDG_CACHE_HOME=/tmp/.cache" in command
    assert command[command.index("--workdir") + 1] == "/tmp"
    assert docker.call_args.args[0][1:3] == ["context", "inspect"]
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("probe", sorted(launcher.PROBE_OPTIONS))
def test_offline_doctor_runs_real_pinned_image_without_mounts_credentials_or_db(runtime, monkeypatch, probe):
    docker, execute, home = runtime
    monkeypatch.setenv("WPSCAN_API_TOKEN", "private-token")
    monkeypatch.setenv("WPSCAN_ENTERPRISE_DB_TOKEN", "private-enterprise-token")
    assert invoke([probe], "--db-dir", "/proc/forbidden") == 0
    command, env = execute.call_args.args[1:]
    assert "--network=none" in command and "--pull=never" in command
    assert mounts(command) == []
    assert command[-2:] == [IMAGE, probe]
    assert "WPSCAN_API_TOKEN" not in env and "WPSCAN_ENTERPRISE_DB_TOKEN" not in env
    assert "WPSCAN_API_TOKEN" not in docker.call_args.kwargs["env"]
    assert "WPSCAN_ENTERPRISE_DB_TOKEN" not in docker.call_args.kwargs["env"]
    assert "private-token" not in " ".join(command)
    assert not (home / ".cache").exists()


@pytest.mark.parametrize("args", [
    ["--version", "--api-token", "secret"], ["--url", "http://localhost", "--help"],
    ["--help", "--no-banner"], ["--version", "--update"], ["--help", "-h"],
    ["--help", "--passwords", "/private/words"], ["--help", "--usernames", "admin"],
])
def test_mixed_probes_fail_before_docker(runtime, args, capsys):
    assert invoke(args) == 2
    runtime[0].assert_not_called()
    runtime[1].assert_not_called()
    assert capsys.readouterr().out == ""


def test_ordinary_values_and_remote_wordpress_paths_are_not_rewritten():
    args = [
        *SCAN_ARGS, "--wp-content-dir=/content", "--wp-plugins-dir", "/custom/plugins",
        "--headers", "X-Value: a;b; Other: c d", "--user-agent=--version",
        "--cookie-string", "session=a; token=with spaces", "-v", "-t3", "-euvp",
    ]
    assert not launcher.validate_arguments(args)
    command = launcher.build_docker_command(["docker"], IMAGE, args, Path("/example/db"))
    assert command[command.index(IMAGE) + 1:] == args


@pytest.mark.parametrize("image", [
    "wpscanteam/wpscan", "wpscanteam/wpscan:latest", "wpscanteam/wpscan:v3.8.28",
    "other/wpscan@sha256:" + "a" * 64, "sha256:" + "a" * 64, IMAGE[:-1],
    IMAGE + "a", IMAGE + "\n", IMAGE.replace("sha256:", "sha512:"),
    IMAGE.replace("a" * 64, "A" * 64), "--privileged",
])
def test_only_installer_resolved_official_digest_is_accepted(runtime, image, capsys):
    assert launcher.main(["--image=" + image, "--", "--version"]) == 2
    runtime[0].assert_not_called()
    runtime[1].assert_not_called()
    assert "installer-resolved" in capsys.readouterr().err


def test_docker_io_qualified_digest_is_accepted():
    launcher.validate_image("docker.io/" + IMAGE)


@pytest.mark.parametrize("fixed", [
    ["--image", IMAGE, "--version"], ["--im", IMAGE, "--", "--version"],
])
def test_cli_requires_separator_and_exact_fixed_options(fixed):
    with pytest.raises(SystemExit) as result:
        launcher.main(fixed)
    assert result.value.code == 2


def test_caller_cannot_override_image_after_separator(runtime):
    assert invoke(["--image", "attacker/image"]) == 2
    runtime[0].assert_not_called()
    runtime[1].assert_not_called()


@pytest.mark.parametrize("option", sorted(launcher.FILE_OPTIONS))
@pytest.mark.parametrize("attached", [False, True])
def test_all_file_options_fail_without_reading_or_mounting_inputs(runtime, option, attached, capsys):
    if attached:
        args = [option + ("=" if option.startswith("--") else "") + "private-file"]
    else:
        args = [option, "private-file"]
    assert invoke([*SCAN_ARGS, *args]) == 2
    runtime[0].assert_not_called()
    runtime[1].assert_not_called()
    output = capsys.readouterr()
    assert output.out == "" and "unsupported file-capable option" in output.err
    assert "private-file" not in output.err and "token with spaces" not in output.err


@pytest.mark.parametrize("option", sorted(launcher.SMART_LIST_OPTIONS))
def test_literal_smart_lists_pass_unchanged(runtime, option):
    args = [*SCAN_ARGS, option, "admin,editor,user_2"]
    assert invoke(args) == 0
    command = runtime[1].call_args.args[1]
    assert command[command.index(IMAGE) + 1:] == args
    assert len(mounts(command)) == 1  # DB only; never an input mount.


@pytest.mark.parametrize("value", [
    "missing.txt", "./missing", "/private/users", "~/missing", "a/b,c", "@users.txt",
    r"C:\words.txt", "two words", "file\nname",
])
def test_path_like_smart_lists_fail_before_docker(runtime, value, capsys):
    assert invoke(["--usernames=" + value]) == 2
    runtime[0].assert_not_called()
    runtime[1].assert_not_called()
    assert "simple literal names only" in capsys.readouterr().err


@pytest.mark.parametrize("kind", ["file", "directory", "broken-link"])
def test_existing_bare_smart_list_path_is_not_silently_treated_as_a_literal(runtime, tmp_path, kind):
    path = tmp_path / "names"
    if kind == "file":
        path.write_text("fixture")
    elif kind == "directory":
        path.mkdir()
    else:
        path.symlink_to(tmp_path / "absent")
    assert invoke(["-Unames"]) == 2
    runtime[1].assert_not_called()


@pytest.mark.parametrize("args", [
    ["--out", "report.json"], ["-vofile"], ["--future-file", "thing"], ["@scan.yml"],
    ["--", "--output", "report"], ["--url"], ["--api-token="], ["--url", "--help"],
    ["--version=false"], ["--url", "a\0b"], ["--password", "words.txt"],
])
def test_unknown_abbreviated_or_malformed_arguments_fail_closed(runtime, args):
    assert invoke(args) == 2
    runtime[0].assert_not_called()
    runtime[1].assert_not_called()


def test_explicit_update_initializes_persistent_db_without_implicit_extra_commands(runtime, tmp_path, monkeypatch):
    docker, execute, _home = runtime
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    assert invoke(["--update"]) == 0
    assert execute.call_args.args[1][-2:] == [IMAGE, "--update"]
    assert (tmp_path / "cache/supabash/wpscan/db").is_dir()
    docker.assert_called_once()  # context inspect only, never pull/update/version.
    monkeypatch.setenv("SUPABASH_WPSCAN_DB_DIR", str(tmp_path / "env-db"))
    assert invoke(SCAN_ARGS) == 0
    assert (tmp_path / "env-db").is_dir()
    explicit = tmp_path / "explicit-db"
    assert invoke(SCAN_ARGS, "--db-dir", str(explicit)) == 0
    (explicit / "fixture.db").write_text("retained")
    assert invoke(SCAN_ARGS, "--db-dir", str(explicit)) == 0
    assert (explicit / "fixture.db").read_text() == "retained"
    assert mounts(execute.call_args.args[1])[0].startswith(f"type=bind,src={explicit},")


@pytest.mark.parametrize("path", [
    "/", "/tmp", "/proc/db", "/dev/db", "/sys/db", "/run/db", "/var/run/db",
    "/var/lib/docker/db", "/etc/db", "/usr/db",
])
def test_broad_or_privileged_database_mounts_fail(runtime, path):
    assert invoke(SCAN_ARGS, "--db-dir", path) == 2
    runtime[1].assert_not_called()


@pytest.mark.parametrize("name", ["comma,file", 'quote"file', "line\nfile", "tab\tfile"])
def test_database_csv_injection_fails_without_creating_directory(runtime, tmp_path, name):
    path = tmp_path / name
    assert invoke(SCAN_ARGS, "--db-dir", str(path)) == 2
    assert not path.exists()
    runtime[1].assert_not_called()


def test_database_requires_dedicated_private_caller_owned_directory(runtime, tmp_path, monkeypatch):
    for path in (runtime[2], tmp_path):
        assert invoke(SCAN_ARGS, "--db-dir", str(path)) == 2
    database = tmp_path / "db"
    database.mkdir(mode=0o755)
    assert invoke(SCAN_ARGS, "--db-dir", str(database)) == 2
    database.chmod(0o700)
    link = tmp_path / "link"
    link.symlink_to(database)
    assert invoke(SCAN_ARGS, "--db-dir", str(link)) == 2
    monkeypatch.setattr(launcher.os, "getuid", lambda: database.stat().st_uid + 1)
    assert invoke(SCAN_ARGS, "--db-dir", str(database)) == 2
    runtime[1].assert_not_called()


def test_unwritable_database_and_relative_xdg_fail(runtime, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", "relative")
    assert invoke(SCAN_ARGS) == 2
    monkeypatch.delenv("XDG_CACHE_HOME")
    database = tmp_path / "db"
    database.mkdir(mode=0o700)
    monkeypatch.setattr(launcher.os, "access", lambda *args: False)
    assert invoke(SCAN_ARGS, "--db-dir", str(database)) == 2
    runtime[1].assert_not_called()


def test_missing_docker_is_not_reported_as_healthy(runtime, monkeypatch, capsys):
    monkeypatch.setattr(launcher.shutil, "which", lambda name: None)
    assert invoke(["--version"]) == 127
    runtime[0].assert_not_called()
    runtime[1].assert_not_called()
    assert "Docker CLI not found" in capsys.readouterr().err


@pytest.mark.parametrize("failure", [
    subprocess.TimeoutExpired("docker", 5), OSError("failed"),
    subprocess.CompletedProcess([], 1, "", "private diagnostic"),
])
def test_context_failures_are_clear_without_leaking_diagnostics(runtime, failure, capsys):
    docker, execute, _home = runtime
    if isinstance(failure, Exception):
        docker.side_effect = failure
    else:
        docker.return_value = failure
    assert invoke(["--version"]) == 125
    execute.assert_not_called()
    output = capsys.readouterr()
    assert output.out == "" and "cannot inspect Docker context" in output.err
    assert "private diagnostic" not in output.err


@pytest.mark.parametrize("endpoint", ["ssh://remote", "tcp://127.0.0.1:2375", "npipe://pipe", "", "unix://relative"])
def test_remote_or_ambiguous_docker_contexts_fail(runtime, endpoint):
    runtime[0].return_value.stdout = endpoint
    assert invoke(SCAN_ARGS) == 125
    runtime[1].assert_not_called()


def test_local_host_override_and_context_precedence(runtime, monkeypatch):
    docker, execute, _home = runtime
    monkeypatch.setenv("DOCKER_HOST", "unix:///run/user/1000/docker.sock")
    assert invoke(["--help"]) == 0
    docker.assert_not_called()
    assert execute.call_args.args[1][2] == "unix:///run/user/1000/docker.sock"
    monkeypatch.setenv("DOCKER_CONTEXT", "selected")
    monkeypatch.setenv("DOCKER_HOST", "ssh://ignored")
    assert invoke(["--help"]) == 0
    docker.assert_called_once()
    assert execute.call_args.args[1][2] == "unix:///run/docker.sock"
    assert "DOCKER_CONTEXT" not in execute.call_args.args[2]
    assert "DOCKER_HOST" not in execute.call_args.args[2]


def test_non_linux_fails_before_docker(runtime, monkeypatch):
    monkeypatch.setattr(launcher.sys, "platform", "darwin")
    assert invoke(["--version"]) == 125
    runtime[0].assert_not_called()


@pytest.mark.parametrize("exception,code", [(FileNotFoundError(), 127), (PermissionError(), 126)])
def test_exec_failures_keep_standard_error_exit_codes(runtime, exception, code, capsys):
    runtime[1].side_effect = exception
    assert invoke(["--version"]) == code
    assert capsys.readouterr().out == ""


@pytest.fixture(params=[
    pytest.param(sys.executable, id="venv"),
    pytest.param("/usr/bin/python3.12", id="python3.12"),
])
def fake_docker(tmp_path, request):
    """Executable double to check real exec, stdio, status and signals."""
    python = request.param
    if not Path(python).is_file():
        pytest.skip("optional system Python 3.12 is not available")
    executable = tmp_path / "docker"
    executable.write_text(
        f"#!{python}\n"
        "import os, signal, sys\n"
        "assert 'run' in sys.argv and '--pull=never' in sys.argv\n"
        "assert '--network=none' in sys.argv and '--mount' not in sys.argv\n"
        "if os.environ.get('FAKE_WAIT'):\n"
        "    signal.signal(signal.SIGTERM, signal.SIG_DFL)\n"
        "    signal.signal(signal.SIGINT, signal.SIG_DFL)\n"
        "    print('ready', flush=True)\n"
        "    while True: signal.pause()\n"
        "os.write(1, b'{\"target_url\":\"http://localhost\"}\\n')\n"
        "os.write(2, b'fake docker diagnostic\\n')\n"
        "sys.exit(int(os.environ.get('FAKE_EXIT', '0')))\n"
    )
    executable.chmod(0o700)
    env = {**os.environ, "PATH": str(tmp_path), "HOME": str(tmp_path),
           "DOCKER_HOST": "unix:///run/fake-docker.sock"}
    env.pop("DOCKER_CONTEXT", None)
    command = [python, "-I", "-S", str(MODULE_PATH), "--image=" + IMAGE, "--", "--version"]
    return command, env


@pytest.mark.parametrize("code", [0, 1, 5, 42, 125, 126, 127, 130, 143])
def test_real_exec_preserves_stdout_stderr_and_docker_exit_status(fake_docker, code):
    command, env = fake_docker
    result = subprocess.run(command, env={**env, "FAKE_EXIT": str(code)}, capture_output=True, timeout=5)
    assert result.returncode == code
    assert json.loads(result.stdout) == {"target_url": "http://localhost"}
    assert result.stderr == b"fake docker diagnostic\n"


@pytest.mark.parametrize("sent_signal", [signal.SIGTERM, signal.SIGINT])
def test_real_exec_keeps_pid_and_preserves_signals(fake_docker, sent_signal):
    command, env = fake_docker
    process = subprocess.Popen(command, env={**env, "FAKE_WAIT": "1"},
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert select.select([process.stdout], [], [], 5)[0], "fake Docker did not start"
        assert process.stdout.readline() == b"ready\n"
        process.send_signal(sent_signal)
        _out, err = process.communicate(timeout=5)
        assert process.returncode == -sent_signal
        assert err == b""
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)


def test_module_has_python_312_syntax_and_only_stdlib_imports():
    tree = ast.parse(MODULE_PATH.read_text(), feature_version=(3, 12))
    for node in ast.walk(tree):
        names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else (
            [node.module] if isinstance(node, ast.ImportFrom) else []
        )
        assert all(name.split(".")[0] in sys.stdlib_module_names for name in names)
