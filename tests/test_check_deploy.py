"""
check_deploy.py's reading of pyinfra's output, without Docker. With one host, pyinfra stops at
the first failed operation and prints no JSON, so failures have to come from its log.
"""

import json
import os
import subprocess
import time
from pathlib import Path

import check_deploy
import pytest


def op(name: str, changed: bool = False, error: bool = False) -> dict:
    host = ["@docker/c"]
    return {
        "name": name,
        "names": [name],
        "success": host if changed and not error else [],
        "error": host if error else [],
        "no_change": [] if changed or error else host,
    }


def results(*ops: dict) -> str:
    return json.dumps({"plan": {}, "results": {"operations": list(ops)}})


PLANNED = (json.dumps({"plan": {}, "results": None}), "", 0)


def failed_log(name: str, kind: str = "") -> str:
    return (
        "--> Beginning operation run...\n"
        "--> Starting operation: Earlier step \n"
        "    [@docker/c] Success\n"
        f"--> Starting {kind}operation: {name} \n"
        "    [@docker/c] sh: 1: sudo: not found\n"
        "    [@docker/c] Error: executed 0 commands\n"
        "Traceback (most recent call last):\n"
        '  File "pyinfra/api/state.py", line 408, in fail_hosts\n'
        "pyinfra.api.exceptions.PyinfraError: No hosts remaining!\n"
        "--> pyinfra error: No hosts remaining!\n"
    )


def fake_runs(monkeypatch, *runs: tuple[str, str, int]) -> list[tuple[list[str], float]]:
    pending = list(runs)
    calls = []

    def run(command, cwd, timeout):
        calls.append((command, timeout))
        return pending.pop(0)

    monkeypatch.setattr(check_deploy, "run_in_session", run)
    return calls


@pytest.fixture
def check(monkeypatch, capsys, tmp_path):
    """Run main() on a deploy with server.shell steps, Docker faked, and these pyinfra runs."""
    deploy = tmp_path / "deploy.py"
    deploy.write_text(
        "from pyinfra.operations import server\n"
        'for n in ("a", "b"):\n'
        '    server.shell(name=f"Say {n}", commands=["echo"])\n'
    )
    monkeypatch.setattr(check_deploy, "start_container", lambda image, name: None)
    monkeypatch.setattr(check_deploy, "docker", lambda *args, **kwargs: None)
    monkeypatch.setattr(check_deploy.shutil, "which", lambda command: command)

    def run(*runs: tuple[str, str, int], plan: tuple[str, str, int] = PLANNED) -> dict:
        fake_runs(monkeypatch, plan, *runs)
        check_deploy.main(["ubuntu:24.04", str(deploy), "--json"])
        return json.loads(capsys.readouterr().out)

    return run


def test_passes_when_only_shell_changes_again(check):
    run = results(op("Make dir", changed=True), op("Say a", changed=True))
    again = results(op("Make dir"), op("Say a", changed=True))
    result = check((run, "", 0), (again, "", 0))
    assert result["ok"]
    assert result["second_run"] == {"failed": [], "not_idempotent": [], "shell": ["Say a"]}


def test_reports_operations_that_change_again(check):
    run = results(op("Make dir", changed=True))
    result = check((run, "", 0), (run, "", 0))
    assert not result["ok"]
    assert result["second_run"]["not_idempotent"] == ["Make dir"]


def test_output_printed_by_the_deploy_is_skipped(check):
    run = "debug output\n" + results(op("Make dir", changed=True)) + "\n"
    result = check((run, "", 0), (results(op("Make dir")), "", 0))
    assert result["ok"]
    assert result["first_run"]["changed"] == 1


@pytest.mark.parametrize("kind", ["", "serial, run once "])
def test_first_run_failure_names_the_operation(check, kind):
    result = check(("", failed_log("Broken step", kind), 1))
    assert not result["ok"]
    assert result["first_run"]["failed"] == ["Broken step"]
    assert "second_run" not in result
    assert result["stderr"] == (
        f"--> Starting {kind}operation: Broken step \n"
        "    [@docker/c] sh: 1: sudo: not found\n"
        "    [@docker/c] Error: executed 0 commands\n"
        "pyinfra.api.exceptions.PyinfraError: No hosts remaining!"
    )


def test_failure_log_keeps_an_exception_from_the_operation(check):
    log = (
        "--> Starting operation: Upload config \n"
        "Traceback (most recent call last):\n"
        '  File "pyinfra/operations/files.py", line 1117, in put\n'
        '    raise OSError(f"No such file: {local_file}")\n'
        "OSError: No such file: /srv/missing.conf\n"
        "2026-11-16T10:30:49Z <Greenlet at 0x1: _run_host_op_with_context> failed with OSError\n"
        "\n"
        "--> Disconnecting from hosts...\n"
        "    [@docker/c] docker build complete, container left running: c\n"
    )
    result = check(("", log, 1))
    assert result["stderr"] == (
        "--> Starting operation: Upload config \nOSError: No such file: /srv/missing.conf"
    )


def test_second_run_failure_fails_the_check(check):
    run = results(op("Create data dir", changed=True))
    result = check((run, "", 0), ("", failed_log("Create data dir"), 1))
    assert not result["ok"]
    assert result["second_run"]["failed"] == ["Create data dir"]


def test_deploy_that_doesnt_load(check):
    log = "--> Loading config...\nRuntimeError: TODO: convert this\n"
    result = check(("", log, 1))
    assert not result["ok"]
    assert "didn't run" in result["error"]
    assert "TODO: convert this" in result["stderr"]


def test_deploy_that_fails_while_planned_isnt_applied(check):
    log = (
        "--> Preparing operations...\n"
        "pyinfra.api.exceptions.OperationError: /srv/app/config.json is missing\n"
        "--> pyinfra error: No hosts remaining!\n"
    )
    result = check(plan=("", log, 1))
    assert not result["ok"]
    assert "planned" in result["error"]
    assert "config.json is missing" in result["stderr"]
    assert "first_run" not in result


def test_plans_with_dry_then_applies_twice_with_yes(monkeypatch, capsys, tmp_path):
    deploy = tmp_path / "deploy.py"
    deploy.write_text("")
    monkeypatch.setattr(check_deploy, "start_container", lambda image, name: None)
    monkeypatch.setattr(check_deploy, "docker", lambda *args, **kwargs: None)
    monkeypatch.setattr(check_deploy.shutil, "which", lambda command: command)
    run = results(op("Make dir", changed=True))
    calls = fake_runs(monkeypatch, PLANNED, (run, "", 0), (results(op("Make dir")), "", 0))
    check_deploy.main(["ubuntu:24.04", str(deploy), "--timeout", "60"])
    plan, *applies = [command for command, _ in calls]
    assert "--dry" in plan and "-y" not in plan
    assert len(applies) == 2 and all("-y" in c and "--dry" not in c for c in applies)
    assert {timeout for _, timeout in calls} == {60}


@pytest.mark.parametrize(
    "stderr, failed",
    [
        ("--> Starting operation: Wait for app \n    [@docker/c] waiting\n", ["Wait for app"]),
        ("--> Preparing operations...\n", []),
    ],
)
def test_run_that_times_out(monkeypatch, tmp_path, stderr, failed):
    fake_runs(monkeypatch, ("", stderr, None))
    result = check_deploy.run_deploy(["pyinfra"], "c", tmp_path / "deploy.py", [], timeout=5)
    assert result["failed"] == failed
    assert result["loaded"] is bool(failed)
    assert result["log"].endswith("pyinfra didn't finish in 5s, so it was stopped")


def test_timeout_stops_everything_the_command_started(tmp_path):
    pidfile = tmp_path / "pid"
    script = f"sleep 30 & echo $! > {pidfile}; echo started >&2; wait"
    stdout, stderr, returncode = check_deploy.run_in_session(["sh", "-c", script], tmp_path, 0.5)
    assert (stdout, stderr, returncode) == ("", "started\n", None)
    pid = int(pidfile.read_text())
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.02)
    else:
        pytest.fail("the background sleep is still running")


def test_json_after_output_without_a_newline(check):
    run = "no newline" + results(op("Make dir", changed=True))
    result = check((run, "", 0), (results(op("Make dir")), "", 0))
    assert result["ok"]
    assert result["first_run"]["changed"] == 1


def test_deploy_that_runs_no_operations_fails(check):
    result = check((results(), "", 0))
    assert not result["ok"]
    assert "--group" in result["error"]


def test_ignored_errors_are_warnings(check):
    run = results(op("Ignored", error=True), op("Make dir", changed=True))
    again = results(op("Ignored", error=True), op("Make dir"))
    result = check((run, "", 0), (again, "", 0))
    assert result["ok"]
    assert result["ignored_errors"] == ["Ignored"]
    assert result["first_run"]["failed"] == []


def test_groups_put_the_container_in_an_inventory(monkeypatch, tmp_path):
    seen = {}

    def run(command, cwd, timeout):
        seen["inventory"] = Path(command[1]).read_text()
        return results(op("Make dir")), "", 0

    monkeypatch.setattr(check_deploy, "run_in_session", run)
    deploy = tmp_path / "deploy.py"
    check_deploy.run_deploy(["pyinfra"], "c", deploy, [], ["web", "prod"])
    assert seen["inventory"] == "web = ['@docker/c']\nprod = ['@docker/c']\n"


@pytest.mark.parametrize(
    "arguments, message",
    [
        (["missing.py"], "isn't a file"),
        (["deploy.py", "--pyinfra", "no-such-pyinfra"], "--pyinfra"),
        (["deploy.py", "--group", "web-servers"], "Python names"),
    ],
)
def test_bad_arguments_stop_before_a_container_starts(
    monkeypatch, capsys, tmp_path, arguments, message
):
    (tmp_path / "deploy.py").write_text("")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(check_deploy, "start_container", lambda *args: pytest.fail("started"))
    with pytest.raises(SystemExit):
        check_deploy.main(["ubuntu:24.04", *arguments])
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(
    "name, expected",
    [
        ("Say a", True),
        ("deploy.py | Say b", True),
        ("server.shell", True),
        ("server.script", True),
        ("python.call", True),
        ("Call it", True),
        ("Echo it | tee /tmp/x", True),
        ("Setup | Echo it | tee /tmp/x", True),
        ("Say", False),
        ("Make dir", False),
    ],
)
def test_names_of_operations_that_always_change(tmp_path, name, expected):
    deploy = tmp_path / "deploy.py"
    deploy.write_text(
        'server.shell(name=f"Say {n}", commands=["echo"])\n'
        'python.call(name="Call it", function=print)\n'
        'server.shell(name="Echo it | tee /tmp/x", commands=["echo it | tee /tmp/x"])\n'
    )
    patterns = check_deploy.shell_operation_patterns(deploy)
    assert check_deploy.is_shell({"name": name, "names": [name]}, patterns) is expected


def test_shell_operations_anywhere_in_the_deploys_directory(tmp_path):
    for path, source in {
        "tasks/app.py": '@deploy("Setup app")\ndef app():\n    server.shell(name="Migrate")\n',
        "tasks/web.py": 'server.shell(name=f"Web {n}", commands=["x"])\n',
        ".venv/lib/x.py": 'server.shell(name="Hidden", commands=["x"])\n',
        "venv/lib/site-packages/y.py": 'server.shell(name="Library", commands=["x"])\n',
    }.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(source)
    (tmp_path / "deploy.py").write_text("from tasks.app import app\napp()\n")
    patterns = check_deploy.shell_operation_patterns(tmp_path / "deploy.py")
    for name, expected in [
        ("Setup app | Migrate", True),
        ("tasks/web.py | Web 1", True),
        ("Hidden", False),
        ("Library", False),
        ("Make dir", False),
    ]:
        assert check_deploy.is_shell({"name": name, "names": [name]}, patterns) is expected


def test_a_name_another_operation_could_have_isnt_shell(tmp_path):
    deploy = tmp_path / "deploy.py"
    deploy.write_text(
        'for tool in ("jq", "yq"):\n'
        '    server.shell(name=f"Install {tool}", commands=["x"])\n'
        'apt.packages(name="Install packages", packages=["nginx"], update=True)\n'
    )
    patterns = check_deploy.shell_operation_patterns(deploy)
    assert check_deploy.is_shell({"name": "Install jq", "names": ["Install jq"]}, patterns)
    packages = {"name": "Install packages", "names": ["Install packages"]}
    assert not check_deploy.is_shell(packages, patterns)


@pytest.mark.parametrize("name", ['f"{step}"', 'f"{action} {service}"', 'f"{a}-{b}"'])
def test_shell_name_without_words_doesnt_match_everything(tmp_path, name):
    deploy = tmp_path / "deploy.py"
    deploy.write_text(f'server.shell(name={name}, commands=["echo"])\n')
    patterns = check_deploy.shell_operation_patterns(deploy)
    for other in ("Make dir", "Install nginx", "set-up"):
        assert not check_deploy.is_shell({"name": other, "names": [other]}, patterns)


def fake_docker(monkeypatch, states: list[tuple[str, str]]) -> list[tuple]:
    present = {"ubuntu:24.04"}
    calls = []

    def docker(*args, stdin=None):
        calls.append((args, stdin))
        returncode, stdout, stderr = 0, "", ""
        if args[:2] == ("image", "inspect"):
            returncode = 0 if args[-1] in present else 1
            stdout = "sha256:base\n"
        elif args[0] == "build":
            present.add(args[2])
        elif args[0] == "exec":
            stdout, stderr = states.pop(0)
        return subprocess.CompletedProcess(args, returncode, stdout, stderr)

    monkeypatch.setattr(check_deploy, "docker", docker)
    monkeypatch.setattr(check_deploy.time, "sleep", lambda seconds: None)
    return calls


def test_systemd_image_is_built_once_per_base_image(monkeypatch):
    calls = fake_docker(monkeypatch, [])
    tag = check_deploy.systemd_image("ubuntu:24.04")
    assert tag.startswith("pyinfra-check/ubuntu-24-04:")
    assert check_deploy.systemd_image("ubuntu:24.04") == tag
    builds = [stdin for args, stdin in calls if args[0] == "build"]
    assert len(builds) == 1 and builds[0].startswith("FROM ubuntu:24.04\n")


def test_start_container_waits_for_systemd(monkeypatch):
    calls = fake_docker(monkeypatch, [("starting", ""), ("degraded", "")])
    check_deploy.start_container("ubuntu:24.04", "c")
    run = next(args for args, _ in calls if args[0] == "run")
    assert {"SYS_ADMIN", "NET_ADMIN"} <= set(run) and "--privileged" not in run
    assert not any(args[0] == "rm" for args, _ in calls)


def test_start_container_that_stops_is_removed(monkeypatch):
    calls = fake_docker(monkeypatch, [("", "Error: container c is not running")])
    with pytest.raises(check_deploy.ContainerError, match="with systemd"):
        check_deploy.start_container("ubuntu:24.04", "c")
    assert ("rm", "-f", "c") in [args for args, _ in calls]
