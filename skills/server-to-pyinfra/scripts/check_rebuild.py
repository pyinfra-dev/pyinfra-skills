#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# ///
"""
Check a deploy from generate_deploy.py rebuilds the server, in a throwaway container.

    check_rebuild.py ubuntu:24.04 pyinfra/deploy.py --original server.tar.gz
    check_rebuild.py ubuntu:24.04 pyinfra/deploy.py --original server.tar.gz \\
        --baseline pyinfra/baseline.tar.gz --save rebuilt.tar.gz

Starts a container from IMAGE with systemd running (as check_deploy.py does), plans the
deploy as --dry does, applies it twice (reporting failures and operations that change
again), snapshots the container
with snapshot.sh, and compares that with the original server's snapshot. Everything the
original has that the rebuild doesn't is listed: that's what the deploy still misses.

Containers have no SELinux, so SELinux settings aren't checked. Exits 0 when the deploy
applies cleanly and nothing is missing. Needs Docker and pyinfra 3.10+.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import secrets
import shlex
import subprocess
import sys
import tarfile
import time
from dataclasses import replace
from pathlib import Path

# check_deploy.py is the pyinfra skill's, installed alongside this one
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pyinfra" / "scripts"))

from check_deploy import (
    DEFAULT_TIMEOUT,
    ContainerError,
    is_shell,
    label,
    operations,
    run_deploy,
    shell_operation_patterns,
    start_container,
)
from redaction import comments_only, deployed_data, redacted_command
from snapshot_lib import PIP_TOOLING, Analysis, Entry, Snapshot, readable

SNAPSHOT_SH = Path(__file__).with_name("snapshot.sh")
# Some minimal images (amazonlinux) lack tools snapshot.sh needs. Only containers get them added.
SNAPSHOT_TOOLS = (
    "command -v tar >/dev/null && command -v find >/dev/null"
    " || ! command -v dnf >/dev/null || dnf install -y -q tar findutils"
)


def container_snapshot(
    image: str,
    output: Path,
    deploy: Path | None = None,
    data: list[str] | None = None,
    pyinfra: list[str] | None = None,
    runs: int = 2,
    keep: bool = False,
    image_packages_command: list[str] | None = None,
    timeout: float | None = DEFAULT_TIMEOUT,
) -> dict:
    """
    Snapshot a fresh container from IMAGE, after applying DEPLOY to it if given. With
    image_packages_command, the snapshot also lists the image's packages from before the
    deploy, as that command prints them.
    """
    container = f"pyinfra-rebuild-{secrets.token_hex(4)}"
    try:
        start_container(image, container)
    except ContainerError as error:
        return {"error": str(error)}

    result: dict = {"image": image, "container": container}
    image_packages = None
    try:
        if image_packages_command:
            image_packages = subprocess.run(
                ["docker", "exec", container, *image_packages_command],
                capture_output=True,
            ).stdout
        if deploy is not None:
            deploy = deploy.resolve()

            def apply(dry: bool = False) -> dict:
                command = pyinfra or ["pyinfra"]
                return run_deploy(command, container, deploy, data or [], dry=dry, timeout=timeout)

            plan = apply(dry=True)
            if not plan["output"]:
                result["error"] = (
                    "The deploy didn't run: it failed to load, couldn't connect, or failed while "
                    "pyinfra planned it, as --dry does"
                )
                result["stderr"] = plan["log"]
                return result
            first = apply()
            if not first["loaded"]:
                result["error"] = "The deploy didn't run: it failed to load, or couldn't connect"
                result["stderr"] = first["log"]
                return result
            shell = shell_operation_patterns(deploy)
            result["operations"] = len(operations(first))
            result["changed"] = [label(op) for op in operations(first) if op.get("success")]
            result["failed"] = first["failed"]
            if result["failed"]:
                result["stderr"] = first["log"]
            if runs > 1 and not result["failed"]:
                second = apply()
                failed_again = second["failed"] if second["loaded"] else ["(the deploy didn't run)"]
                if failed_again:
                    result["failed"] = [f"{name} (on the second run)" for name in failed_again]
                    result["stderr"] = second["log"]
                again = [op for op in operations(second) if op.get("success")]
                result["not_idempotent"] = [label(op) for op in again if not is_shell(op, shell)]
                result["shell"] = [label(op) for op in again if is_shell(op, shell)]
        tools = ["docker", "exec", container, "sh", "-c", SNAPSHOT_TOOLS]
        subprocess.run(tools, capture_output=True)
        with SNAPSHOT_SH.open("rb") as script, output.open("wb") as out:
            taken = subprocess.run(
                ["docker", "exec", "-i", container, "sh", "-s"],
                stdin=script,
                stdout=out,
                stderr=subprocess.PIPE,
                text=False,
            )
        if taken.returncode != 0:
            result["error"] = f"snapshot.sh failed: {taken.stderr.decode(errors='replace')}"
        else:
            result["snapshot"] = str(output)
            if image_packages is not None:
                add_to_snapshot(output, "snapshot/packages/image-before.txt", image_packages)
    finally:
        if keep:
            print(f"Container left running: {container}", file=sys.stderr)
        else:
            subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    return result


def add_to_snapshot(path: Path, name: str, data: bytes) -> None:
    buffer = io.BytesIO()
    with tarfile.open(path) as source, tarfile.open(fileobj=buffer, mode="w") as target:
        for member in source:
            target.addfile(member, source.extractfile(member) if member.isfile() else None)
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mtime = int(time.time())
        target.addfile(info, io.BytesIO(data))
    path.write_bytes(gzip.compress(buffer.getvalue()))


def describe(expected, actual) -> str:
    if actual is None:
        return "missing"
    if expected.kind != actual.kind:
        return f"is a {actual.kind}, not a {expected.kind}"
    if expected.kind == "link":
        return f"points at {actual.target}, not {expected.target}"
    problems = []
    if expected.kind == "file" and expected.digest != actual.digest:
        problems.append("content differs")
    if expected.mode & 0o7777 != actual.mode & 0o7777:
        problems.append(f"mode {actual.mode & 0o7777:o}, not {expected.mode & 0o7777:o}")
    if (expected.user, expected.group) != (actual.user, actual.group):
        problems.append(f"owner {actual.user}:{actual.group}, not {expected.user}:{expected.group}")
    return ", ".join(problems)


def deployed(entry: Entry) -> Entry:
    """ENTRY as the deploy copies it, when the only values redacted in it were in comments: with
    a secret outside them, there's a TODO to put the original value back."""
    if not entry.redacted or not comments_only(entry):
        return entry
    return replace(entry, data=deployed_data(entry))


def id_taken(name: str, kind: str, number: int, image_owners: dict[int, str]) -> str:
    return f"the {kind} of {name}: a fresh image gives {number} to {image_owners[number]}"


def compare(analysis: Analysis, rebuilt: Snapshot) -> dict:
    """What the analysis says the server has, that the rebuilt snapshot doesn't."""
    missing: dict[str, list[str]] = {}
    not_checked = []

    def add(kind: str, text: str) -> None:
        missing.setdefault(kind, []).append(readable(text))

    plan = analysis.package_plan
    rebuilt_packages = rebuilt.distro.packages
    for name in plan["added"] + plan["image"] + plan["held"] + plan["local"]:
        if name not in rebuilt_packages:
            add("packages", f"{name} isn't installed")
    for name in plan["held"]:
        package = rebuilt_packages.get(name)
        if package and not package.held:
            add("packages", f"{name} isn't held")
    for name in analysis.removed_packages:
        if name in rebuilt_packages:
            add("packages", f"{name} is installed, but was removed on the server")

    for change in analysis.file_changes:
        actual = rebuilt.file(change.path)
        if change.removed:
            if actual is not None:
                add("files", f"{change.path} exists, but was removed on the server")
            continue
        if change.path in analysis.snapshot.large_paths and actual is not None:
            continue
        if change.entry.same_as(actual) or deployed(change.entry).same_as(actual):
            continue
        if problem := describe(change.entry, actual):
            add("files", f"{change.path}: {problem}")
    for entry in analysis.config_directories + analysis.app_directories:
        actual = rebuilt.file(entry.path) or rebuilt.listing.get(entry.path)
        if not entry.same_as(actual):
            add("directories", f"{entry.path}: {describe(entry, actual)}")
    for entry in analysis.secret_files:
        if rebuilt.file(entry.path) is None:
            add("secrets", f"{entry.path} is missing (it wasn't captured: upload it)")

    image_uids, image_gids = analysis.image_ids
    for group in analysis.group_changes:
        actual = rebuilt.groups.get(group.name)
        if actual is None:
            add("groups", f"{group.name} doesn't exist")
        elif group.gid >= analysis.snapshot.login_defs["GID_MIN"] and actual.gid != group.gid:
            if group.gid in image_gids:
                not_checked.append(id_taken(f"group {group.name}", "gid", group.gid, image_gids))
            else:
                add("groups", f"{group.name} has gid {actual.gid}, not {group.gid}")
    for change in analysis.user_changes:
        account, actual = change.account, rebuilt.accounts.get(change.account.name)
        if actual is None:
            add("users", f"{account.name} doesn't exist")
            continue
        if change.pin_uid and actual.uid != account.uid:
            if account.uid in image_uids:
                not_checked.append(id_taken(f"user {account.name}", "uid", account.uid, image_uids))
            else:
                add("users", f"{account.name} has uid {actual.uid}, not {account.uid}")
        for attribute in ("home", "shell"):
            wanted = getattr(change, attribute)
            if wanted and getattr(actual, attribute) != wanted:
                add(
                    "users",
                    f"{account.name} has {attribute} {getattr(actual, attribute)}, not {wanted}",
                )
        groups = {g.name for g in rebuilt.groups.values() if account.name in g.members}
        if set(change.groups) - groups:
            add(
                "users", f"{account.name} isn't in {', '.join(sorted(set(change.groups) - groups))}"
            )
        keys = set(analysis.authorized_keys(actual, rebuilt))
        if set(change.keys) - keys:
            add("users", f"{account.name} is missing {len(set(change.keys) - keys)} SSH key(s)")
    for entry, _user in analysis.dotfiles:
        actual = rebuilt.file(entry.path)
        if actual is None or actual.digest not in (entry.digest, deployed(entry).digest):
            add("files", f"{entry.path}: {describe(entry, actual)}")

    entries, _env = analysis.cron_entries
    rebuilt_cron = {
        (user, " ".join(line.split()))
        for user, text in rebuilt.crontabs.items()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    for entry in entries:
        if (entry.user, " ".join([*entry.schedule, *entry.command.split()])) not in rebuilt_cron:
            command = redacted_command(entry.command)
            add("cron", f"{entry.user}: {' '.join(entry.schedule)} {command}")

    for unit in analysis.unit_changes["masked"]:
        actual = rebuilt.file(f"/etc/systemd/system/{unit}")
        if actual is None or actual.target != "/dev/null":
            add("units", f"{unit} isn't masked")
    if rebuilt.systemd_running:
        rebuilt_links = set(Analysis(rebuilt).unit_links.values())
        for unit in analysis.unit_changes["enabled"]:
            if unit not in rebuilt_links:
                add("units", f"{unit} isn't enabled")
        for unit in analysis.unit_changes["disabled"]:
            if unit in rebuilt_links:
                add("units", f"{unit} is enabled, but was disabled on the server")

    rebuilt_analysis = Analysis(rebuilt)
    if rebuilt.selinux_enabled:
        expected, actual = analysis.selinux, rebuilt.selinux
        if expected.mode and actual.mode != expected.mode:
            add("selinux", f"SELinux is {actual.mode or 'not set up'}, not {expected.mode}")
        for name, on in expected.booleans.items():
            if actual.booleans.get(name, not on) != on:
                add("selinux", f"boolean {name} isn't {'on' if on else 'off'}")
        for (protocol, port), se_type in expected.ports.items():
            if actual.ports.get((protocol, port)) != se_type:
                add("selinux", f"{protocol} port {port} isn't labelled {se_type}")
        for target, se_type in expected.file_contexts.items():
            if actual.file_contexts.get(target) != se_type:
                add("selinux", f"{target} isn't labelled {se_type}")
    if analysis.timezone and rebuilt_analysis.timezone != analysis.timezone:
        add(
            "settings", f"timezone is {rebuilt_analysis.timezone or 'UTC'}, not {analysis.timezone}"
        )
    enabled_locales = {
        line.split()[0]
        for line in (rebuilt.read_text("/etc/locale.gen") or "").splitlines()
        if line.strip() and not line.startswith("#")
    }
    for locale in analysis.locales:
        if locale not in enabled_locales:
            add("settings", f"locale {locale} isn't enabled")
    for name, target in analysis.alternatives.items():
        if rebuilt.alternatives.get(name) != ("manual", target):
            add("settings", f"alternative {name} isn't set to {target}")
    hosts = rebuilt_analysis.hosts_entries
    for ip, names in analysis.hosts_entries:
        if (ip, names) not in hosts:
            add("settings", f"/etc/hosts has no {ip} {' '.join(names)}")

    for path, venv in analysis.snapshot.venvs.items():
        if analysis.baseline and path in analysis.baseline.venvs:
            continue
        actual = rebuilt.venvs.get(path)
        if actual is None:
            add("applications", f"virtualenv {path} doesn't exist")
            continue
        for name, version in venv.packages.items():
            if name not in PIP_TOOLING and actual.packages.get(name) != version:
                add("applications", f"{path} doesn't have {name}=={version}")
    rebuilt_repos = {(r.path, r.origin) for r in rebuilt.git_repos}
    for repo in analysis.snapshot.git_repos:
        if repo.origin and (repo.path, repo.origin) not in rebuilt_repos:
            add("applications", f"git checkout {repo.path} ({repo.origin}) doesn't exist")
    for name, version in analysis.snapshot.pip_global.items():
        if name not in PIP_TOOLING and rebuilt.pip_global.get(name) != version:
            add("applications", f"pip package {name}=={version} isn't installed system-wide")
    for name, version in analysis.snapshot.npm_global.items():
        if rebuilt.npm_global.get(name) != version:
            add("applications", f"npm package {name}@{version} isn't installed globally")
    scripts, links, _skipped = analysis.usr_local_files
    for entry in scripts:
        actual = rebuilt.file(entry.path)
        if actual is None or actual.digest not in (entry.digest, deployed(entry).digest):
            add("applications", f"{entry.path}: {describe(entry, actual)}")
    for entry in links:
        actual = rebuilt.listing.get(entry.path)
        if actual is None or actual.target != entry.target:
            add("applications", f"{entry.path} doesn't link to {entry.target}")
    for entry in analysis.unknown_binaries:
        actual = rebuilt.binaries.get(entry.path)
        if actual is None or actual.sha256 != entry.sha256:
            add("applications", f"{entry.path} is missing or a different binary")

    not_converted = []
    for group in analysis.not_converted:
        absent = [path for path in group["paths"] if path not in rebuilt.listing]
        if absent:
            example = ", ".join(absent[:3]) + (", ..." if len(absent) > 3 else "")
            not_converted.append(
                f"{group['path']}: {len(absent)} of {group['files']} files aren't in the rebuild "
                f"({example})"
            )

    extra = sorted(
        name
        for name, package in rebuilt_packages.items()
        if package.manual
        and name not in analysis.distro.packages
        and name not in analysis.platform_packages
        and not (analysis.baseline and name in analysis.baseline.distro.packages)
    )
    if not rebuilt.systemd_running:
        not_checked.append("units enabled or disabled (no systemd)")
    if analysis.selinux and not rebuilt.selinux_enabled:
        not_checked.append("SELinux settings (containers have no SELinux)")
    return {
        "missing": missing,
        "not_converted": not_converted,
        "extra_packages": extra,
        "not_checked": not_checked,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    parser.add_argument("image", help="Docker image with the server's OS release, eg ubuntu:24.04")
    parser.add_argument("deploy", type=Path, help="deploy.py from generate_deploy.py")
    parser.add_argument("--original", type=Path, required=True, help="The server's snapshot")
    parser.add_argument(
        "--baseline", type=Path, help="Baseline snapshot (default: next to the deploy)"
    )
    parser.add_argument("--save", type=Path, help="Keep the rebuilt container's snapshot here")
    parser.add_argument("--data", action="append", default=[], metavar="KEY=VALUE")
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

    baseline_path = args.baseline or args.deploy.parent / "baseline.tar.gz"
    baseline = Snapshot(baseline_path) if baseline_path.exists() else None
    analysis = Analysis(Snapshot(args.original), baseline)

    output = args.save or args.deploy.parent / ".rebuilt.tar.gz"
    run = container_snapshot(
        args.image,
        output,
        deploy=args.deploy,
        data=args.data,
        pyinfra=shlex.split(args.pyinfra),
        keep=args.keep,
        timeout=args.timeout,
    )
    result: dict = {"image": args.image, "deploy": str(args.deploy), "run": run, "ok": False}
    if "snapshot" in run:
        result["compare"] = compare(analysis, Snapshot(output))
        if not args.save:
            output.unlink()
        result["ok"] = not (
            run.get("failed") or run.get("not_idempotent") or result["compare"]["missing"]
        )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_result(result)
    return 0 if result["ok"] else 1


def print_result(result: dict) -> None:
    run = result["run"]
    print(f"{result['deploy']} on {result['image']}")
    if "error" in run:
        print(f"  FAILED: {run['error']}")
        if run.get("stderr"):
            print("  " + run["stderr"].replace("\n", "\n  "))
        return
    print(f"  applied: {run.get('operations', 0)} operations")
    for name in run.get("failed", []):
        print(f"  FAILED: {name}")
    if run.get("failed") and run.get("stderr"):
        print("  pyinfra output:\n  " + run["stderr"].replace("\n", "\n  "))
    for name in run.get("not_idempotent", []):
        print(f"  NOT IDEMPOTENT (changed again on the second run): {name}")
    for name in run.get("shell", []):
        print(f"  warning: server.shell runs every time: {name}")
    compare = result.get("compare")
    if compare:
        for kind, items in compare["missing"].items():
            for item in items:
                print(f"  MISSING ({kind}): {item}")
        for item in compare["not_converted"]:
            print(f"  not converted: {item}")
        if compare["extra_packages"]:
            print(f"  extra packages in the rebuild: {', '.join(compare['extra_packages'])}")
        for item in compare["not_checked"]:
            print(f"  not checked: {item}")
    print("  OK" if result["ok"] else "  NOT OK")


if __name__ == "__main__":
    sys.exit(main())
