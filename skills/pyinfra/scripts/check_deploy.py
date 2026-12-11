#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# ///
"""
Test a pyinfra deploy in a throwaway Docker container.

Starts a container from IMAGE with systemd running, like a server, plans the
deploy as --dry does, applies it twice, then removes the container. Reports a
deploy that fails while being planned, operations that failed on either run,
and operations that still changed something on the second run (so aren't
idempotent).

    check_deploy.py ubuntu:24.04 deploy.py
    check_deploy.py debian:12 deploy.py --data app_port=9000 --pyinfra "uvx pyinfra"
    check_deploy.py ubuntu:24.04 deploy.py --group web --group prod

--group puts the container in those inventory groups, for deploys that check
host.groups or have group_data/ files for them.

The first check on an image builds a copy of it with systemd added (Debian,
Ubuntu, or anything with dnf), tagged pyinfra-check/...; later checks reuse it.
Kernel settings (sysctl) changed in the container only change its own copy.

Exits 0 when both runs succeed and only server.shell, server.script and
python.call operations change on the second run (those always report a change;
they're listed as warnings, as are errors in operations with _ignore_errors). A
deploy that runs no operations fails the check.
Needs Docker and pyinfra 3.10+.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

STARTED_OPERATION = re.compile(r"^--> Starting (?:[\w ,]+ )?operation: (.+?)\s*$", re.MULTILINE)
EXCEPTION = re.compile(r"[\w.]+: ")
# Operations that report a change on every run, by the name they're called with
ALWAYS_CHANGES = {"shell": "server.shell", "script": "server.script", "call": "python.call"}
SKIPPED_DIRECTORIES = {"site-packages", "node_modules", "__pycache__"}
DEFAULT_TIMEOUT = 1800

SYSTEMD_DOCKERFILE = """\
FROM {image}
RUN if command -v apt-get >/dev/null; then \\
        apt-get update \\
        && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
            systemd systemd-sysv dbus procps sudo \\
        && rm -rf /var/lib/apt/lists/*; \\
    elif command -v dnf >/dev/null; then \\
        dnf install -y systemd procps-ng sudo && dnf clean all; \\
    else \\
        echo "check_deploy.py needs an image with apt-get or dnf" >&2; exit 1; \\
    fi \\
    && printf '%s\\n' '#!/bin/sh' \\
        'mount -o remount,rw /sys/fs/cgroup' \\
        'mkdir -p /run/sysctl && cp -a /proc/sys/. /run/sysctl/ 2>/dev/null' \\
        'mount --bind /run/sysctl /proc/sys' \\
        'umount /etc/hostname 2>/dev/null' \\
        'exec /sbin/init' > /usr/libexec/pyinfra-check-init \\
    && chmod 755 /usr/libexec/pyinfra-check-init
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/usr/libexec/pyinfra-check-init"]
"""
# systemd needs its cgroup tree writable. CAP_SYS_ADMIN lets the entrypoint remount it inside
# the container's own cgroup namespace; --privileged would also hand over the host's devices
# and kernel settings. CAP_NET_ADMIN only reaches the container's network, for firewall rules.
SYSTEMD_RUN_OPTIONS = [
    *("--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--security-opt", "apparmor=unconfined"),
    *("--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock"),
]


class ContainerError(Exception):
    pass


def docker(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True)


def systemd_image(image: str) -> str:
    """A copy of IMAGE with systemd as its init, built the first time and reused after."""
    inspect = ("image", "inspect", "--format", "{{.Id}}", image)
    base = docker(*inspect)
    if base.returncode != 0:
        pulled = docker("pull", image)
        if pulled.returncode != 0:
            raise ContainerError(f"Couldn't pull {image}:\n{tail(pulled.stderr)}")
        base = docker(*inspect)
    dockerfile = SYSTEMD_DOCKERFILE.format(image=image)
    digest = hashlib.sha256((base.stdout.strip() + dockerfile).encode()).hexdigest()[:12]
    slug = re.sub(r"[^a-z0-9]+", "-", image.lower()).strip("-")
    tag = f"pyinfra-check/{slug}:{digest}"
    if docker("image", "inspect", tag).returncode != 0:
        print(f"Adding systemd to {image} (once per image)...", file=sys.stderr)
        built = docker(
            "build", "-t", tag, "--label", f"pyinfra-check={image}", "-", stdin=dockerfile
        )
        if built.returncode != 0:
            raise ContainerError(f"Couldn't add systemd to {image}:\n{tail(built.stderr)}")
    return tag


def start_container(image: str, name: str, timeout: float = 60) -> None:
    """Start a container from IMAGE with systemd running, and wait for it to finish booting."""
    started = docker("run", "-d", "--name", name, *SYSTEMD_RUN_OPTIONS, systemd_image(image))
    deadline = time.monotonic() + timeout
    while started.returncode == 0 and time.monotonic() < deadline:
        state = docker("exec", name, "systemctl", "is-system-running")
        if state.stdout.strip() in ("running", "degraded"):
            return
        if "is not running" in state.stderr:
            break
        time.sleep(0.5)
    logs = docker("logs", name)
    docker("rm", "-f", name)
    raise ContainerError(
        f"Couldn't start a container from {image} with systemd:\n"
        + tail(started.stderr + logs.stdout + logs.stderr)
    )


def run_deploy(
    pyinfra: list[str],
    container: str,
    deploy: Path,
    data: list[str],
    groups: list[str] | None = None,
    dry: bool = False,
    timeout: float | None = None,
) -> dict:
    """
    Apply the deploy once, or with dry=True only plan it, as --dry does: -y would skip the
    planning pass. "failed" lists the operations that failed; "loaded" is false when pyinfra
    stopped before running any operation (the deploy didn't load or plan, or no connection).
    "log" is the part of pyinfra's output worth showing.
    """
    with tempfile.TemporaryDirectory() as directory:
        inventory = f"@docker/{container}"
        if groups:
            # The file's name becomes a group too, so it's one nobody targets
            inventory_file = Path(directory) / "pyinfra_check.py"
            inventory_file.write_text("".join(f"{g} = [{inventory!r}]\n" for g in groups))
            inventory = str(inventory_file)
        command = [*pyinfra, inventory, deploy.name, "--json", "--dry" if dry else "-y"]
        for item in data:
            command += ["--data", item]
        stdout, stderr, returncode = run_in_session(command, deploy.parent, timeout)
    # pyinfra prints its JSON last, after anything the deploy printed
    start = stdout.rfind('{"plan"')
    try:
        output = json.loads(stdout[start:]) if start != -1 else None
    except ValueError:
        output = None
    run = {"output": output, "stderr": stderr, "returncode": returncode}
    run["log"] = tail(stderr)
    run["ignored"] = [label(op) for op in operations(run) if op.get("error")]
    # With one host, pyinfra stops at the first failure it doesn't ignore, without results
    run["failed"] = [] if output else STARTED_OPERATION.findall(stderr)[-1:]
    if run["failed"]:
        run["log"] = failed_operation_log(stderr)
    run["loaded"] = bool(output) or bool(run["failed"])
    if returncode is None:
        run["log"] += f"\npyinfra didn't finish in {timeout:g}s, so it was stopped"
    return run


def run_in_session(
    command: list[str], cwd: Path, timeout: float | None
) -> tuple[str, str, int | None]:
    """
    Run a command in its own session, so a timeout stops everything it started (pyinfra under
    `uvx`, say), not just the first process. The return code is None after a timeout.
    """
    process = subprocess.Popen(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return stdout, stderr, process.returncode
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        _, stderr = process.communicate()
        return "", stderr, None


def failed_operation_log(stderr: str) -> str:
    """The output of the last operation pyinfra started and its error, without the traceback."""
    start = stderr.rfind("--> Starting")
    end = stderr.find("--> Disconnecting", start)
    started, *output = (stderr[start:end] if end != -1 else stderr[start:]).splitlines()
    shown = [line for line in output if line.startswith("    [@") or EXCEPTION.match(line)]
    return "\n".join([started, *shown])


def operations(run: dict) -> list[dict]:
    output = run["output"] or {}
    return (output.get("results") or {}).get("operations") or []


def label(op: dict) -> str:
    return op.get("name") or ", ".join(op.get("names") or [])


def parse(path: Path) -> ast.Module:
    try:
        return ast.parse(path.read_text())
    except (OSError, SyntaxError, ValueError):
        return ast.Module(body=[], type_ignores=[])


FIELD = "\0"


def string_template(node: ast.expr) -> str | None:
    """A string literal, or an f-string with each field replaced by FIELD."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            str(part.value) if isinstance(part, ast.Constant) else FIELD for part in node.values
        )
    return None


def deploy_sources(deploy: Path) -> list[ast.Module]:
    """
    Every Python file in the deploy's directory, parsed, which covers what it includes or
    imports from there without having to follow either.
    """
    trees = []
    for directory, subdirectories, files in os.walk(deploy.parent):
        subdirectories[:] = [
            d for d in subdirectories if not d.startswith(".") and d not in SKIPPED_DIRECTORIES
        ]
        trees += [parse(Path(directory, name)) for name in files if name.endswith(".py")]
    return trees


def shell_operation_patterns(deploy: Path) -> tuple[set[str], set[str]]:
    """
    Regexes matching the names of operations that change something on every run, and of
    every other named operation, with f-string fields as wildcards. pyinfra's JSON output
    doesn't say which operation a named step is, so read it from the source. A name with no
    words outside its fields (f"{action} {service}") would match nearly anything, so those
    steps are treated like any other.
    """
    shell = {re.escape(name) for name in ALWAYS_CHANGES.values()}
    other: set[str] = set()
    for tree in deploy_sources(deploy):
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            for keyword in node.keywords:
                name = string_template(keyword.value) if keyword.arg == "name" else None
                if name and re.search(r"\w", name.replace(FIELD, "")):
                    pattern = ".*".join(re.escape(part) for part in name.split(FIELD))
                    (shell if node.func.attr in ALWAYS_CHANGES else other).add(pattern)
    return shell, other


def is_shell(op: dict, patterns: tuple[set[str], set[str]]) -> bool:
    """
    Operations in a @deploy or an included file are labelled "Deploy | name". A name another
    kind of operation could have counts as that one, so a mistake fails the check.
    """
    names = {label(op), *(op.get("names") or [])}

    def matches(candidates: set[str]) -> bool:
        return any(re.fullmatch(rf"(?:.* \| )?(?:{p})", n) for n in names for p in candidates)

    shell, other = patterns
    return matches(shell) and not matches(other)


def tail(text: str, lines: int = 30) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    parser.add_argument("image", help="Docker image matching the target servers, eg ubuntu:24.04")
    parser.add_argument("deploy", type=Path, help="Deploy file")
    parser.add_argument(
        "--data",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Inventory data for the run (repeatable)",
    )
    parser.add_argument(
        "--group",
        action="append",
        default=[],
        metavar="NAME",
        help="Inventory group to put the container in (repeatable)",
    )
    parser.add_argument("--pyinfra", default="pyinfra", help="pyinfra command (default: pyinfra)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"Stop a pyinfra run that takes longer (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument("--keep", action="store_true", help="Leave the container running")
    parser.add_argument("--json", action="store_true", help="Print the result as JSON")
    args = parser.parse_args(argv)
    for group in args.group:
        if not group.isidentifier():
            parser.error(f"--group {group!r}: inventory groups are Python names")
    deploy = args.deploy.resolve()
    if not deploy.is_file():
        parser.error(f"{args.deploy} isn't a file")
    pyinfra = shlex.split(args.pyinfra)
    if not shutil.which(pyinfra[0]):
        parser.error(f"{pyinfra[0]} isn't installed: pass --pyinfra, eg --pyinfra 'uvx pyinfra'")

    container = f"pyinfra-check-{secrets.token_hex(4)}"

    try:
        start_container(args.image, container)
    except ContainerError as error:
        print(error, file=sys.stderr)
        return 2

    def run(dry: bool = False) -> dict:
        return run_deploy(
            pyinfra, container, deploy, args.data, args.group, dry=dry, timeout=args.timeout
        )

    try:
        plan = run(dry=True)
        first = run() if plan["output"] else None
        succeeded = first and first["loaded"] and not first["failed"] and operations(first)
        second = run() if succeeded else None
    finally:
        if args.keep:
            print(f"Container left running: {container}", file=sys.stderr)
        else:
            docker("rm", "-f", container)

    shell = shell_operation_patterns(deploy)
    result = summarise(args.image, str(args.deploy), plan, first, second, shell)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_result(result)
    return 0 if result["ok"] else 1


def summarise(
    image: str,
    deploy: str,
    plan: dict,
    first: dict | None,
    second: dict | None,
    shell: tuple[set[str], set[str]],
) -> dict:
    result: dict = {"image": image, "deploy": deploy, "ok": False}
    if first is None:
        result["error"] = (
            "The deploy didn't run: it failed to load, pyinfra couldn't connect, or it failed "
            "while pyinfra planned it, as --dry and a run without -y do first"
        )
        result["stderr"] = plan["log"]
        return result
    if not first["loaded"]:
        result["error"] = "The deploy didn't run: it failed to load, or pyinfra couldn't connect"
        result["stderr"] = first["log"]
        return result
    if not operations(first) and not first["failed"]:
        result["error"] = (
            "No operations ran. If the deploy checks host.groups, pass --group for each group "
            "it targets."
        )
        return result
    ignored = first["ignored"] + (second["ignored"] if second else [])
    result["ignored_errors"] = list(dict.fromkeys(ignored))
    result["first_run"] = {
        "operations": len(operations(first)),
        "failed": first["failed"],
        "changed": sum(1 for op in operations(first) if op.get("success")),
    }
    if second is None:
        result["stderr"] = first["log"]
        return result
    changed_again = [op for op in operations(second) if op.get("success")]
    result["second_run"] = {
        "failed": second["failed"] if second["loaded"] else ["(the deploy didn't run)"],
        "not_idempotent": [label(op) for op in changed_again if not is_shell(op, shell)],
        "shell": [label(op) for op in changed_again if is_shell(op, shell)],
    }
    if result["second_run"]["failed"]:
        result["stderr"] = second["log"]
    result["ok"] = not result["second_run"]["failed"] and not result["second_run"]["not_idempotent"]
    return result


def print_result(result: dict) -> None:
    print(f"{result['deploy']} on {result['image']}")
    if "error" in result:
        print(f"  FAILED: {result['error']}")
        if result.get("stderr"):
            print("  " + result["stderr"].replace("\n", "\n  "))
        return
    first = result["first_run"]
    if first["failed"]:
        print(f"  first run FAILED: {', '.join(first['failed'])}")
    else:
        print(f"  first run: {first['operations']} operations, {first['changed']} changed")
    second = result.get("second_run", {})
    for name in second.get("failed", []):
        print(f"  second run FAILED (the first run succeeded, so it's not idempotent): {name}")
    for name in second.get("not_idempotent", []):
        print(f"  NOT IDEMPOTENT (changed again on the second run): {name}")
    for name in second.get("shell", []):
        print(f"  warning: changes on every run (shell, script or python.call): {name}")
    for name in result.get("ignored_errors", []):
        print(f"  warning: failed, but it has _ignore_errors: {name}")
    if result.get("stderr"):
        print("  pyinfra output:\n  " + result["stderr"].replace("\n", "\n  "))
    print("  OK" if result["ok"] else "  NOT OK")


if __name__ == "__main__":
    sys.exit(main())
