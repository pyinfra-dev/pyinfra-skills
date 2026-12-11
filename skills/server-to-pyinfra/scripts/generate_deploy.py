#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# ///
"""
Turn a server snapshot (from snapshot.sh) into a pyinfra deploy that rebuilds the server.

    generate_deploy.py server.tar.gz --image ubuntu:24.04 --output-dir pyinfra/
    generate_deploy.py server.tar.gz --baseline pyinfra/baseline.tar.gz --output-dir pyinfra/
    generate_deploy.py server.tar.gz --output-dir pyinfra/

Only the mechanical part is done here. Packages, config files, users, cron jobs, units and
settings with a clear pyinfra equivalent become operations, with the files copied into
OUTPUT/files/. Anything that needs a decision (secrets, private keys, unknown binaries,
Docker containers, extra mounts) becomes a call to `TODO(...)`, which raises, so the deploy
can't run until a person or an agent has dealt with it.

With --image, a fresh container from IMAGE gets the server's packages installed and is
snapshotted as a baseline (saved as OUTPUT/baseline.tar.gz), so files that packages and the
image create aren't mistaken for hand changes. That needs Docker and pyinfra. Without a
baseline the result is noisier, and changes to files created at install can't be seen.

A summary goes to stderr, and the full report to OUTPUT/report.json.
"""

from __future__ import annotations

import argparse
import json
import posixpath
import re
import shlex
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from distros.base import FollowUp
from redaction import (
    REDACTED,
    deployed_data,
    redact,
    redacted_command,
    secret_file,
    secret_key_options,
    unparsed_secret,
)
from snapshot_lib import (
    PIP_TOOLING,
    SYSTEMD_FILES,
    Analysis,
    Entry,
    FileChange,
    Snapshot,
    mode_str,
    readable,
    utf8,
)

WIDTH = 100
RELOADABLE = re.compile(
    r"(nginx|ssh|sshd|apache2|httpd|haproxy|postfix|php[\d.]*-fpm|rsyslog|caddy)\.service"
)
DEFAULT_SNAPS = re.compile(r"core\d*|snapd|bare|gtk-common-themes|gnome-[\w-]+|lxd")
# iptables rules that services add each time they start: Docker, Podman, fail2ban, libvirt,
# Tailscale, Kubernetes and its network plugins. Docker's own include the MASQUERADE for each
# published port. DOCKER-USER is where people put their own rules, apart from its RETURN.
MANAGED_FIREWALL_RULE = re.compile(
    r"-A DOCKER-USER -j RETURN$"
    r"|-A (?:DOCKER(?!-USER)|f2b-|fail2ban-|NETAVARK|CNI-|LIBVIRT_|ts-|KUBE-|cali-|FLANNEL)"
    r"|-[jg] (?:DOCKER|f2b-|fail2ban-|NETAVARK|CNI-|LIBVIRT_|ts-|KUBE-|cali-|FLANNEL)"
    r"|-[io] (?:docker\d+|br-[0-9a-f]{12}|virbr\d+|cni\d+|podman\d+|tailscale\d+)\b"
    r"|-A POSTROUTING -s (?P<ip>\S+) -d (?P=ip) .*-j MASQUERADE"
)
# The first byte of an OpenPGP public-key packet, old or new format: a dearmored public keyring
PUBLIC_KEY_PACKETS = {0x98, 0x99, 0x9A, 0x9B, 0xC6}
# Each distro adds its own
FOLLOW_UPS: tuple[FollowUp, ...] = (
    (re.compile(r"/etc/sysctl\.(conf|d/.*)"), "Apply sysctl settings", "sysctl --system", True),
    (
        re.compile(r"/etc/modules-load\.d/.*|/etc/modules"),
        "Load kernel modules",
        "systemctl restart systemd-modules-load",
        True,
    ),
    (
        re.compile(r"/etc/aliases"),
        "Rebuild the aliases database",
        "if command -v newaliases >/dev/null; then newaliases; fi",
        False,
    ),
)


class Raw(str):
    """Python source to emit as-is, not as a string literal."""


class Changed(list):
    """Operation variables, rendered as any_changed(...)."""


def py(value, indent: str = "") -> str:
    """Render a value as a Python literal, one item per line if it's too long."""
    if isinstance(value, Raw):
        return str(value)
    if isinstance(value, Changed):
        flat = f"any_changed({', '.join(value)})"
        if len(indent) + len(flat) < WIDTH - 10:
            return flat
        return "any_changed(\n" + "".join(f"{indent}    {v},\n" for v in value) + f"{indent})"
    if value is None or isinstance(value, (bool, int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        flat = "[" + ", ".join(py(v) for v in value) + "]"
        if len(indent) + len(flat) < WIDTH - 10:
            return flat
        return "[\n" + "".join(f"{indent}    {py(v)},\n" for v in value) + f"{indent}]"
    raise TypeError(f"Can't render {value!r}")


class Code:
    def __init__(self, **defaults):
        """defaults are global arguments for every operation, eg _ignore_errors."""
        self.lines: list[str] = []
        self.modules: set[str] = set()
        self.names: set[str] = set()
        self.todos: list[str] = []
        self.defaults = defaults

    def blank(self) -> None:
        if self.lines and self.lines[-1] != "":
            self.lines.append("")

    def section(self, title: str) -> None:
        self.blank()
        self.lines += ["", f"# {title}", ""]

    def comment(self, text: str, indent: str = "") -> None:
        self.lines.append(f"{indent}# {text}")

    def op(self, call: str, assign: str | None = None, indent: str = "", **kwargs) -> str | None:
        self.modules.add(call.split(".")[0])
        prefix = f"{assign} = " if assign else ""
        kwargs = {k: v for k, v in {**kwargs, **self.defaults}.items() if v is not None}
        one_line = f"{indent}{prefix}{call}(" + ", ".join(f"{k}={py(v)}" for k, v in kwargs.items())
        if len(one_line) < WIDTH and "\n" not in one_line:
            self.lines.append(one_line + ")")
            return assign
        self.lines.append(f"{indent}{prefix}{call}(")
        for key, value in kwargs.items():
            self.lines.append(f"{indent}    {key}={py(value, indent + '    ')},")
        self.lines.append(f"{indent})")
        return assign

    def todo(self, note: str, indent: str = "") -> None:
        self.todos.append(note)
        self.lines.append(f"{indent}TODO(")
        words, line = note.split(" "), ""
        for word in words:
            if len(indent) + len(line) + len(word) > WIDTH - 12:
                self.lines.append(f"{indent}    {json.dumps(line, ensure_ascii=False)}")
                line = ""
            line += word + " "
        self.lines.append(f"{indent}    {json.dumps(line.rstrip(), ensure_ascii=False)}")
        self.lines.append(f"{indent})")

    def var(self, hint: str) -> str:
        base = re.sub(r"[^a-z0-9]+", "_", hint.lower()).strip("_") or "op"
        # A single word could be a module (files) or a keyword; the others are deploy.py's
        if base[0].isdigit() or "_" not in base or base in ("any_changed", "selinux_enabled"):
            base = f"op_{base}"
        name, n = base, 2
        while name in self.names:
            name, n = f"{base}_{n}", n + 1
        self.names.add(name)
        return name


def docstring_text(text: str) -> str:
    return re.sub(r'["\\\x00-\x1f\x7f]', "", text)


def owner_kwargs(entry: Entry) -> dict:
    return {"user": entry.user, "group": entry.group}


def duration(seconds: int) -> str:
    days, rest = divmod(seconds, 86400)
    return f"{days}d" if days else f"{rest // 3600}h"


class Generator:
    def __init__(self, analysis: Analysis, output_dir: Path):
        self.analysis = analysis
        self.snapshot = analysis.snapshot
        self.distro = analysis.distro
        self.output_dir = output_dir
        self.files_dir = output_dir / "files"
        # The sha256 of each file the deploy needs but doesn't copy. It stays in the report:
        # deploy.py goes in git, and a short password's hash is easily guessed.
        self.report: dict = {"notes": [], "todos": [], "not_copied": {}}
        # Copies of files that not everyone could read: where a password redaction can't
        # recognise, one with no key naming it, is most likely, so the first to review
        self.not_world_readable: set[str] = set()
        self.service_triggers: dict[str, list[str]] = defaultdict(list)
        # Unit settings in drop-ins only take effect on a restart, never a reload
        self.restarts: set[str] = set()
        self.follow_ups: dict[tuple[str, str, bool], list[str]] = defaultdict(list)
        self.file_count = 0

    def note(self, text: str) -> None:
        self.report["notes"].append(text)

    def stash(self, entry: Entry) -> str:
        """Copy a captured file into OUTPUT/files/, with secrets redacted and only readable by
        you if only its owner could read it, and return its path relative to OUTPUT."""
        relative = posixpath.normpath(entry.path.lstrip("/"))
        data = entry.data if self.public_keyring(entry) else deployed_data(entry)
        if relative.startswith("..") or data is None or self.secret_file(entry):
            raise ValueError(f"Can't stash {entry.path}")
        target = self.files_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        if not entry.mode & 0o044:
            target.chmod(0o600)
        if not entry.mode & 0o004:
            self.not_world_readable.add(f"files/{relative}")
        self.file_count += 1
        return f"files/{relative}"

    def baseline_sources(self) -> list[FileChange]:
        """The package sources packages.py writes when it builds the baseline: all but those
        with a TODO."""
        return [
            c
            for c in self.analysis.file_changes
            if self.distro.source_files.fullmatch(c.path) and not self.needs_todo(c)
        ]

    def public_keyring(self, entry: Entry) -> bool:
        return (
            entry.binary
            and entry.data[0] in PUBLIC_KEY_PACKETS
            and bool(self.distro.repository_files.fullmatch(entry.path))
        )

    def secret_file(self, entry: Entry) -> str | None:
        return secret_file(entry, self.snapshot.accounts)

    def not_copied(self, entry: Entry) -> None:
        self.report["not_copied"][entry.path] = entry.digest

    def secret_todos(self, code: Code, path: str, hits: list[tuple[int, str]], indent="") -> None:
        for line, key in hits:
            code.todo(
                f"{path} line {line} looks like it holds a secret ({key}). The value was replaced "
                f"with {REDACTED} in files/. Put it in host data or the environment and use "
                "files.template, or restore it if it isn't a secret.",
                indent,
            )

    @property
    def title(self) -> str:
        hostname = self.snapshot.info.get("hostname") or "the server"
        return docstring_text(f"{hostname} ({self.snapshot.os_label})")

    # packages.py

    def packages_py(self, for_baseline: bool = False) -> str:
        """packages.py, or with for_baseline, a version for the baseline container that doesn't
        raise, and installs what it can when some packages fail."""
        a, distro = self.analysis, self.distro
        code = Code(_ignore_errors=True) if for_baseline else Code()
        install = f"{distro.package_tool}.packages"
        common = distro.install_arguments(a)
        source_changes = (
            self.baseline_sources()
            if for_baseline
            else [c for c in a.file_changes if distro.source_files.fullmatch(c.path)]
        )
        https = any(b"https://" in (c.entry.data or b"") for c in source_changes if c.entry)
        if https and distro.https_packages:
            code.section("Certificates, so the package manager can reach https sources")
            code.op(
                install,
                name="Install CA certificates for https sources",
                packages=list(distro.https_packages),
                **common,
            )
        if source_changes:
            code.section(distro.sources_section)
            ops = [op for op in (self.file_op(code, c) for c in source_changes) if op]
            if ops and distro.refresh_operation:
                code.blank()
                code.op(
                    distro.refresh_operation,
                    name=f"Update {distro.package_tool} after source changes",
                    _if=Changed(ops),
                )

        plan = a.package_plan
        packages = distro.packages
        repository_packages = [n for n in plan["added"] if n in distro.repository_packages]
        added = [n for n in plan["added"] if n not in repository_packages]
        if repository_packages:
            code.section("Packages that add repositories, which the others may come from")
            var = code.op(
                install,
                code.var("repository packages"),
                name="Install packages that add repositories",
                packages=repository_packages,
                **common,
            )
            if distro.refresh_operation:
                code.op(
                    distro.refresh_operation,
                    name=f"Update {distro.package_tool} after adding repositories",
                    _if=Changed([var]),
                )
        image = plan["image"] + (plan["image_kept"] if for_baseline else [])
        if image:
            code.section("Packages the original image came with, missing from a minimal image")
            self.install(code, "Install packages from the original image", image, for_baseline)
        if added:
            code.section("Packages installed by hand")
            for name in added:
                if name in a.third_party:
                    code.comment(f"{name} comes from {a.third_party[name]}")
            self.install(code, "Install packages added by hand", added, for_baseline)
        if plan["held"]:
            code.section("Held packages, at the versions the server had")
            pinned = [distro.pinned(packages[n]) for n in plan["held"]]
            code.op(install, name="Install held packages", packages=pinned, **common)
            for name in plan["held"]:
                if command := distro.hold_command(name):
                    code.op("server.shell", name=f"Hold {name}", commands=[command])
        if a.removed_packages:
            code.section(f"Packages removed by hand (from {distro.package_tool}'s history)")
            code.op(
                install,
                name="Remove packages removed by hand",
                packages=a.removed_packages,
                present=False,
            )

        base_snaps = {s.get("Name") for s in a.baseline.snaps} if a.baseline else set()
        snaps = [
            s
            for s in a.snapshot.snaps
            if not DEFAULT_SNAPS.fullmatch(s.get("Name", "")) and s.get("Name") not in base_snaps
        ]
        if snaps:
            code.section("Snaps")
            groups: dict[tuple[str, bool], list[str]] = defaultdict(list)
            for s in snaps:
                channel = s.get("Tracking", "latest/stable")
                groups[(channel, "classic" in s.get("Notes", ""))].append(s["Name"])
            for (channel, classic), names in sorted(groups.items()):
                code.op(
                    "snap.package",
                    name=f"Install snaps from {channel}",
                    packages=names,
                    channel=channel,
                    classic=True if classic else None,
                )

        if not for_baseline:
            self.report["todos"] += code.todos
        header = [
            '"""',
            f"Packages for {self.title}, from server-to-pyinfra.",
            "",
            "deploy.py includes this file. It also runs on its own: generate_deploy.py --image",
            "applies it to a fresh container to build the baseline snapshot.",
            '"""',
            "",
        ]
        return self.render(header, code)

    # deploy.py

    def deploy_py(self) -> str:
        a, code = self.analysis, Code()
        code.lines += ['local.include("packages.py")']
        if a.package_plan["local"]:
            code.blank()
            for name in a.package_plan["local"]:
                code.todo(self.distro.local_package_todo(self.distro.packages[name]))
        if self.distro.foreign_packages:
            code.blank()
            code.todo(
                "These packages are for another architecture, so they aren't in the deploy: "
                f"{', '.join(self.distro.foreign_packages)}. Add the architecture (dpkg "
                "--add-architecture) and install them by hand."
            )

        self.users(code)
        self.config_files(code)
        self.settings(code)
        self.selinux(code)
        self.applications(code)
        self.cron(code)
        self.services(code)
        self.not_converted(code)

        date = docstring_text(self.snapshot.info.get("date", "")[:10]) or "an unknown date"
        header = [
            '"""',
            f"Rebuilds {self.title} as it was on {date}.",
            "",
            "Made by server-to-pyinfra from a snapshot of the server. Apply it to a fresh server",
            "with the same OS release. Comments say why each operation is here.",
        ]
        self.report["todos"] += code.todos
        if self.report["todos"]:
            header += [
                "",
                f"{len(self.report['todos'])} item(s) need attention: search for TODO( here and in "
                "packages.py. Each TODO(...)",
                "call raises, so the deploy won't run until they're dealt with.",
            ]
        header += ['"""', ""]
        return self.render(header, code, local=True)

    def render(self, header: list[str], code: Code, local: bool = False) -> str:
        body = "\n".join(code.lines).strip("\n")
        uses_selinux = "selinux_enabled" in body
        uses_host = uses_selinux or "host." in body
        names = (["host"] if uses_host else []) + (["local"] if local else [])
        lines = list(header)
        if names:
            lines.append(f"from pyinfra import {', '.join(names)}")
        if uses_selinux:
            lines.append("from pyinfra.facts.files import File")
        if code.modules:
            lines.append(f"from pyinfra.operations import {', '.join(sorted(code.modules))}")
        if "any_changed(" in body:
            lines.append("from pyinfra.operations.util import any_changed")
        if uses_selinux:
            lines += [
                "",
                'selinux_enabled = bool(host.get_fact(File, path="/sys/fs/selinux/enforce"))',
            ]
        if code.todos:
            lines += [
                "",
                "",
                "def TODO(note: str) -> None:  # TODO(reverse): remove once nothing calls it",
                '    raise NotImplementedError(f"Unresolved: {note}")',
            ]
        text = "\n".join(lines) + "\n\n\n" + body + "\n"
        return re.sub(r"\n{4,}", "\n\n\n", text)

    def install(self, code: Code, name: str, packages: list[str], one_by_one: bool) -> None:
        """With one_by_one, packages are installed separately when installing them together
        fails, so one that isn't available doesn't stop the rest."""
        install = f"{self.distro.package_tool}.packages"
        common = self.distro.install_arguments(self.analysis)
        var = code.op(
            install, code.var(name) if one_by_one else None, name=name, packages=packages, **common
        )
        if one_by_one:
            code.lines.append(f"for package in {py(packages)}:")
            code.op(
                install,
                indent="    ",
                name=Raw('f"Install {package} on its own"'),
                packages=Raw("[package]"),
                _if=Raw(f"{var}.did_error"),
                **common,
            )

    def needs_todo(self, change: FileChange) -> bool:
        entry = change.entry
        if entry is None or entry.kind == "link":
            return False
        return (
            bool(change.secrets)
            or entry.data is None
            or (entry.binary and not self.public_keyring(entry))
            or bool(self.secret_file(entry))
        )

    def file_op(self, code: Code, change: FileChange, indent: str = "") -> str | None:
        path, entry = change.path, change.entry
        code.blank()
        code.comment(change.reason, indent)
        var = code.var(path)
        if entry is None:
            previous = self.analysis.baseline.file(path) if self.analysis.baseline else None
            call = (
                "files.link" if previous is not None and previous.kind == "link" else "files.file"
            )
            return code.op(call, var, indent, name=f"Remove {path}", path=path, present=False)
        if entry.kind == "link":
            return code.op(
                "files.link", var, indent, name=f"Link {path}", path=path, target=entry.target
            )
        return self.upload(code, entry, var, indent)

    def put_captured(self, code: Code, entry: Entry) -> None:
        code.blank()
        self.upload(code, entry)

    def upload(
        self, code: Code, entry: Entry, var: str | None = None, indent: str = ""
    ) -> str | None:
        path = entry.path
        src = f"files{path}"
        if reason := self.secret_file(entry):
            self.not_copied(entry)
            code.todo(
                f"{path} {reason}, so it wasn't copied into files/. Upload it from your secret "
                "store, or copy it from the server if it isn't a secret.",
                indent,
            )
        elif entry.data is None:
            self.not_copied(entry)
            code.todo(
                f"{path} wasn't captured: it's over 1 MiB. Copy it from the server into files/ "
                "if the deploy should manage it.",
                indent,
            )
        elif entry.binary and not self.public_keyring(entry):
            self.not_copied(entry)
            code.todo(
                f"{path} is a binary file, so it can't be checked for secrets and wasn't copied. "
                "Copy it from the server into files/ if it holds none, or have the new server "
                "generate it (eg postmap for Postfix maps).",
                indent,
            )
        else:
            self.secret_todos(code, path, entry.secrets, indent)
            src = self.stash(entry)
        return code.op(
            "files.put",
            var,
            indent,
            name=f"Upload {path}",
            src=src,
            dest=path,
            mode=mode_str(entry.mode),
            **owner_kwargs(entry),
        )

    def users(self, code: Code) -> None:
        a = self.analysis
        if not (a.group_changes or a.user_changes or a.dotfiles):
            return
        code.section("Groups and users")
        gid_min = self.snapshot.login_defs["GID_MIN"]
        image_uids, image_gids = a.image_ids
        for group in a.group_changes:
            if not utf8(group.name):
                code.todo(
                    f"{readable(group.name)}'s entry in /etc/group isn't UTF-8, so the group "
                    "isn't in the deploy: add it by hand."
                )
                continue
            pinned = group.gid >= gid_min
            if pinned and group.gid in image_gids:
                owner = image_gids[group.gid]
                self.id_taken_todo(code, f"group {group.name}", "gid", group.gid, owner)
            code.op(
                "server.group",
                name=f"Create group {group.name}",
                group=group.name,
                gid=group.gid if pinned else None,
                system=None if pinned else True,
            )
        homeless = []
        for change in a.user_changes:
            account = change.account
            code.blank()
            if not all(map(utf8, [account.name, account.home, account.shell, *change.groups])):
                code.todo(
                    f"{readable(account.name)}'s entry in /etc/passwd isn't UTF-8, so the user "
                    "isn't in the deploy: add it by hand."
                )
                continue
            comment = account.comment
            if not utf8(comment):
                code.todo(
                    f"{account.name}'s comment in /etc/passwd ({readable(comment)}) isn't UTF-8, "
                    "so the deploy doesn't set it: add comment= in the encoding the server used."
                )
                comment = ""
            keys = [key for key in change.keys if not secret_key_options(key)]
            if len(keys) < len(change.keys):
                code.todo(
                    f"{account.name}'s authorized_keys has {len(change.keys) - len(keys)} key(s) "
                    "whose options may hold a secret (environment=, or a command with a password "
                    "or token), so they're left out. Add them from your secret store."
                )
            if change.new:
                create_home = account.home.startswith("/home/")
                home = self.snapshot.listing.get(account.home) or self.snapshot.file(account.home)
                owns_home = home is not None and home.kind == "dir" and home.user == account.name
                if not (create_home or owns_home or account.home in ("/", "/nonexistent")):
                    homeless.append(f"{account.name} ({account.home})")
                if change.pin_uid and account.uid in image_uids:
                    owner = image_uids[account.uid]
                    self.id_taken_todo(code, f"user {account.name}", "uid", account.uid, owner)
                code.op(
                    "server.user",
                    name=f"Create user {account.name}",
                    user=account.name,
                    uid=account.uid if change.pin_uid else None,
                    group=change.group,
                    groups=change.groups or None,
                    home=account.home,
                    shell=account.shell,
                    comment=comment or None,
                    system=None if change.pin_uid else True,
                    create_home=True if create_home else None,
                    ensure_home=None if create_home or owns_home else False,
                    public_keys=keys or None,
                )
                if change.password == "set":
                    code.todo(
                        f"{account.name} has a password on the original server. Hashes aren't in "
                        "the snapshot: set one from a secret with server.user(password=...), or "
                        "leave the account without one."
                    )
            elif change.groups or change.shell or change.home:
                code.op(
                    "server.user",
                    name=f"Update user {account.name}",
                    user=account.name,
                    groups=change.groups or None,
                    append=True if change.groups else None,
                    shell=change.shell,
                    home=change.home,
                    ensure_home=False,
                    public_keys=keys or None,
                )
            elif keys:
                code.op(
                    "server.user_authorized_keys",
                    name=f"Add SSH keys for {account.name}",
                    user=account.name,
                    public_keys=keys,
                )
        for entry, _user in a.dotfiles:
            self.put_captured(code, entry)
        if homeless:
            self.note(
                "The snapshot doesn't show these users' home directories, so the deploy doesn't "
                f"create them: {', '.join(homeless)}. Add files.directory if they need one."
            )

    def id_taken_todo(self, code: Code, name: str, kind: str, number: int, owner: str) -> None:
        image = self.analysis.baseline.os_label
        code.todo(
            f"{name} has {kind} {number} on the server, but a fresh {image} already has {owner} "
            f"at {kind} {number}, so creating it fails. If the {kind} matters "
            f"(files restored with numeric owners, NFS), renumber or remove {owner} first, if "
            f"nothing logs in as it. Otherwise drop {kind}= and let the system choose, and "
            "check_rebuild.py lists the number as not checked."
        )

    def config_files(self, code: Code) -> None:
        a = self.analysis
        sources = self.distro.source_files
        changes = [
            c
            for c in a.file_changes
            if not sources.fullmatch(c.path) and not SYSTEMD_FILES.fullmatch(c.path)
        ]
        letsencrypt = any(p.startswith("/etc/letsencrypt/") for p in self.snapshot.secret_paths)
        if not (
            changes or a.config_directories or a.secret_files or a.password_backups or letsencrypt
        ):
            return
        code.section("Config files")
        for entry in a.config_directories:
            code.op(
                "files.directory",
                name=f"Create {entry.path}",
                path=entry.path,
                mode=mode_str(entry.mode),
                **owner_kwargs(entry),
            )
        synced = self.sync_directories(code, changes)
        for change in changes:
            if any(change.path.startswith(d + "/") for d in synced):
                continue
            var = self.file_op(code, change)
            if var:
                self.track(change, var)
        for entry in a.secret_files:
            self.not_copied(entry)
            code.blank()
            code.todo(
                f"{entry.path} holds a private key or password, so it wasn't captured (mode "
                f"{mode_str(entry.mode)}, {entry.user}:{entry.group}). Upload it from your "
                "secret store, or generate a new one."
            )
        for entry in a.password_backups:
            self.not_copied(entry)
            code.blank()
            code.todo(
                f"{entry.path} looks like a backup of the password database (/etc/shadow), so it "
                "wasn't captured. Don't recreate it: tell the user it's on the old server, then "
                "remove this."
            )
        if letsencrypt:
            code.blank()
            code.todo(
                "/etc/letsencrypt has certificates and keys, which weren't captured. Copy "
                "/etc/letsencrypt from the old server (keeps the account and renewal config), or "
                "install certbot and issue new certificates once DNS points at the new server."
            )
        # Before the applications, whose downloads may need an added CA certificate
        for (name, command, late), ops in self.follow_ups.items():
            if not late:
                code.blank()
                code.op("server.shell", name=name, commands=[command], _if=Changed(ops))

    def sync_directories(self, code: Code, changes: list[FileChange]) -> set[str]:
        """Directories made entirely by hand become one files.sync instead of a put per file.
        files.sync gives every directory and file in it the same owner, so they must agree."""
        roots = ("/etc/", "/usr/local/etc/", *self.distro.config_roots)
        by_dir: dict[str, list[FileChange]] = defaultdict(list)
        for change in changes:
            root = next((r for r in roots if change.path.startswith(r)), "")
            parts = change.path[len(root) :].split("/")
            if root and len(parts) > 1:
                by_dir[root + parts[0]].append(change)
        files = self.snapshot.files
        synced = set()
        for directory, members in sorted(by_dir.items()):
            paths = {c.path for c in members}
            entries = [c.entry for c in members]
            inside = [e for p, e in files.items() if p.startswith(directory + "/")]
            directories = [files.get(directory)] + [e for e in inside if e.kind == "dir"]
            if (
                len(members) < 3
                or directory in self.distro.owned
                or any(e is None or e.kind != "dir" for e in directories)
                or any(c.kind != "added" or self.needs_todo(c) for c in members)
                or any(e.kind != "file" for e in entries)
                or len({e.mode & 0o7777 for e in entries}) != 1
                or len({d.mode & 0o7777 for d in directories}) != 1
                or len({(e.user, e.group) for e in entries + directories}) != 1
                or any(e.path not in paths and e.kind != "dir" for e in inside)
            ):
                continue
            for change in members:
                self.stash(change.entry)
            code.blank()
            code.comment(f"added by hand: {len(members)} files, no package owns any of them")
            var = code.op(
                "files.sync",
                code.var(directory),
                name=f"Upload {directory}",
                src=f"files{directory}",
                dest=directory,
                mode=mode_str(entries[0].mode),
                dir_mode=mode_str(directories[0].mode),
                **owner_kwargs(entries[0]),
            )
            for change in members:
                self.track(change, var)
            synced.add(directory)
        return synced

    def track(self, change: FileChange, var: str) -> None:
        for service in self.analysis.services_for(change.path, change.package):
            self.service_triggers[service].append(var)
            if SYSTEMD_FILES.fullmatch(change.path):
                self.restarts.add(service)
        for pattern, name, command, late in (*FOLLOW_UPS, *self.distro.follow_ups):
            if pattern.fullmatch(change.path):
                self.follow_ups[(name, command, late)].append(var)

    def settings(self, code: Code) -> None:
        a = self.analysis
        if not (
            a.timezone or a.locales or a.alternatives or a.hosts_entries or a.own_address_hosts
        ):
            return
        code.section("System settings")
        if a.timezone:
            code.op(
                "files.link",
                name=f"Set the timezone to {a.timezone}",
                path="/etc/localtime",
                target=f"/usr/share/zoneinfo/{a.timezone}",
            )
            timezone_file = self.snapshot.file("/etc/timezone")
            if timezone_file is not None and timezone_file.kind == "file":
                self.upload(code, timezone_file)
        # Not server.locale: it raises while planning when /etc/locale.gen doesn't exist yet,
        # before the locales package is installed
        locale_lines = [
            code.op(
                "files.line",
                code.var(f"locale {name}"),
                name=f"Enable the {name} locale",
                path="/etc/locale.gen",
                line="^" + re.sub(r"([.*\[\]^$\\])", r"\\\1", line) + "$",
                replace=line,
            )
            for name, line in a.locale_lines.items()
        ]
        if locale_lines:
            code.op(
                "server.shell",
                name="Generate the enabled locales",
                commands=["locale-gen"],
                _if=Changed(locale_lines),
            )
        for name, target in a.alternatives.items():
            code.op(
                "server.shell",
                name=f"Set the {name} alternative to {target}",
                commands=[f"update-alternatives --set {shlex.quote(name)} {shlex.quote(target)}"],
            )
        for ip, names in a.hosts_entries:
            code.op("server.etc_hosts", name=f"Add {ip} to /etc/hosts", ip=ip, hostnames=names)
        for ip, names in a.own_address_hosts:
            code.todo(
                f"/etc/hosts gives {ip}, the server's own address, these names too: "
                f"{' '.join(names)}. The new server's address will differ: add them with "
                "server.etc_hosts once you know it, or leave them out."
            )

    def selinux(self, code: Code) -> None:
        changes = self.analysis.selinux
        if not changes:
            return
        code.section("SELinux settings (setsebool -P and semanage)")
        ports = {k: v for k, v in changes.ports.items() if v is not None and k[1].isdigit()}
        contexts = {k: v for k, v in changes.file_contexts.items() if v is not None}
        for (protocol, port), se_type in sorted(changes.ports.items()):
            if (protocol, port) not in ports:
                code.todo(
                    f"SELinux labels {protocol} port {port} {se_type or '<<none>>'} on the "
                    "server, which selinux.port can't express (it takes one port and a type). "
                    "Add it with semanage port."
                )
        for target in sorted(changes.file_contexts):
            if target not in contexts:
                code.todo(
                    f"SELinux file context {target} is <<none>> on the server, which "
                    "selinux.file_context_mapping can't express. Add it with semanage fcontext."
                )
        if not (changes.mode or changes.booleans or ports or contexts):
            return
        code.blank()
        code.comment("Servers without SELinux, and containers, skip these")
        code.lines.append("if selinux_enabled:")
        indent = "    "
        if changes.mode:
            code.comment("takes effect on the next boot", indent)
            code.op(
                "files.line",
                indent=indent,
                name=f"Set SELinux to {changes.mode}",
                path="/etc/selinux/config",
                line="^SELINUX=.*",
                replace=f"SELINUX={changes.mode}",
            )
        for name, on in sorted(changes.booleans.items()):
            code.op(
                "selinux.boolean",
                indent=indent,
                name=f"Set the SELinux boolean {name}",
                bool_name=name,
                value="on" if on else "off",
                persistent=True,
            )
        for (protocol, port), se_type in sorted(ports.items()):
            code.op(
                "selinux.port",
                indent=indent,
                name=f"Label {protocol} port {port} {se_type}",
                protocol=protocol,
                port_num=int(port),
                se_type=se_type,
            )
        for target, se_type in sorted(contexts.items()):
            var = code.op(
                "selinux.file_context_mapping",
                code.var(target),
                indent,
                name=f"Label {target} {se_type}",
                target=target,
                se_type=se_type,
            )
            directory = re.sub(r"\(/\.\*\)\?$", "", target)
            if not re.search(r"[\\()\[\]{}*+?|^$]", directory):
                code.op(
                    "server.shell",
                    indent=indent,
                    name=f"Relabel {directory}",
                    commands=[f"restorecon -R {shlex.quote(directory)}"],
                    _if=Changed([var]),
                )

    def applications(self, code: Code) -> None:
        a, snapshot = self.analysis, self.snapshot
        scripts, links, skipped = a.usr_local_files
        base = a.baseline
        venvs = [v for p, v in sorted(snapshot.venvs.items()) if not (base and p in base.venvs)]
        base_repos = {r.path for r in base.git_repos} if base else set()
        repos = [r for r in snapshot.git_repos if r.path not in base_repos]
        pip_global = {
            n: v
            for n, v in snapshot.pip_global.items()
            if n not in PIP_TOOLING and not (base and n in base.pip_global)
        }
        npm_global = {
            n: v for n, v in snapshot.npm_global.items() if not (base and n in base.npm_global)
        }
        if not any(
            (a.app_directories, venvs, repos, pip_global, npm_global, scripts, links)
        ) and not (a.unknown_binaries or skipped or snapshot.gems):
            return
        code.section("Applications")
        for entry in a.app_directories:
            code.op(
                "files.directory",
                name=f"Create {entry.path}",
                path=entry.path,
                mode=mode_str(entry.mode),
                **owner_kwargs(entry),
            )
        for repo in repos:
            code.blank()
            if not repo.origin:
                code.todo(
                    f"{repo.path} is a git checkout with no origin remote. Where does its code "
                    "come from?"
                )
                continue
            if re.match(r"(ssh://|[\w.-]+@)", repo.origin):
                code.comment("Cloning over SSH needs a deploy key on the new server")
            code.comment(f"The server was at commit {repo.commit[:12]}")
            owner = repo.owner if repo.owner != "root" else None
            group = repo.group if repo.group not in ("", "root") else None
            code.op(
                "git.repo",
                name=f"Clone {repo.path}",
                src=repo.origin,
                dest=repo.path,
                branch=repo.branch or None,
                user=owner,
                group=group,
            )
        for venv in venvs:
            code.blank()
            python = "python" + ".".join(venv.python.split(".")[:2]) if venv.python else "python3"
            run_as = self.run_as(venv.owner)
            code.op(
                "pip.venv",
                name=f"Create the virtualenv {venv.path}",
                path=venv.path,
                python=python,
                **run_as,
            )
            packages = sorted(f"{n}=={v}" for n, v in venv.packages.items() if n not in PIP_TOOLING)
            if packages:
                code.op(
                    "pip.packages",
                    name=f"Install Python packages in {venv.path}",
                    packages=packages,
                    virtualenv=venv.path,
                    **run_as,
                )
        if pip_global:
            code.blank()
            code.op(
                "pip.packages",
                name="Install Python packages system-wide",
                packages=sorted(f"{n}=={v}" for n, v in pip_global.items()),
                pip="pip3",
                extra_install_args="--break-system-packages" if self.distro.pep668 else None,
            )
        if npm_global:
            code.blank()
            code.op(
                "npm.packages",
                name="Install global npm packages",
                packages=sorted(f"{n}@{v}" for n, v in npm_global.items()),
            )
        for entry in scripts:
            self.put_captured(code, entry)
        for entry in links:
            code.op("files.link", name=f"Link {entry.path}", path=entry.path, target=entry.target)
        for entry in a.unknown_binaries:
            code.blank()
            code.todo(
                f"{entry.path} is a binary no package installed ({entry.size} bytes, sha256 "
                f"{entry.sha256}). Find where it came from, eg a release download, and use "
                "files.download with sha256sum, or a package if there is one now."
            )
        for item in skipped:
            self.note(f"Skipped {item}: installing the package recreates it")
        if snapshot.gems:
            gems = ", ".join(snapshot.gems[:10])
            self.note(f"Ruby gems are installed ({gems}): add gem.packages if they matter")

    def run_as(self, user: str) -> dict:
        if user == "root":
            return {}
        account = self.snapshot.accounts.get(user)
        no_login = account is None or account.shell.endswith(("nologin", "false"))
        return {"_su_user": user, "_su_shell": "/bin/sh" if no_login else None}

    def cron(self, code: Code) -> None:
        entries, env = self.analysis.cron_entries
        for line in env:
            user, _, variable = line.partition(": ")
            variable = redact(variable, self.distro.crontab_dir + user)[0]
            if unparsed_secret(variable):
                variable = variable.split("=", 1)[0] + "=(left out: it may hold a secret)"
            self.note(
                f"crontab sets {user}: {variable}: crontab.crontab can't set variables, so add "
                "it to the commands that need it"
            )
        if not entries:
            return
        code.section("Cron jobs (users' crontabs)")
        keys = ("minute", "hour", "day_of_month", "month", "day_of_week")
        # crontab.crontab finds entries by command, so a command that repeats needs a name
        repeats = Counter((e.user, e.command) for e in entries)
        numbers: Counter = Counter()
        for entry in entries:
            if entry.schedule[0].startswith("@"):
                fields = {"special_time": entry.schedule[0]}
            else:
                fields = dict(zip(keys, entry.schedule, strict=True))
            name = None
            if repeats[(entry.user, entry.command)] > 1:
                numbers[entry.user] += 1
                name = f"{entry.user}-{numbers[entry.user]}"
            command, secrets = redact(entry.command)
            if unparsed_secret(command):
                code.blank()
                code.todo(
                    f"A cron job for {entry.user} ({' '.join(entry.schedule)}) may hold a secret "
                    "that redaction couldn't parse, so it isn't in the deploy: see "
                    f"{(self.distro.crontab_dir + entry.user).lstrip('/')} in the snapshot. Add "
                    "it by hand, with the secret in host data or the environment, or in a file the "
                    "job reads."
                )
                continue
            if secrets:
                code.blank()
            for _line, key in secrets:
                code.todo(
                    f"The cron job for {entry.user} '{command}' holds a secret ({key}), replaced "
                    f"with {REDACTED}. Put it in host data or the environment, or in a file the "
                    "job reads."
                )
            code.op(
                "crontab.crontab",
                name=f"Cron for {entry.user}: {command[:60]}",
                command=command,
                user=entry.user,
                cron_name=name,
                **fields,
            )

    def services(self, code: Code) -> None:
        a = self.analysis
        unit_files = [c for c in a.file_changes if SYSTEMD_FILES.fullmatch(c.path)]
        units = a.unit_changes
        late = [(k, v) for k, v in self.follow_ups.items() if k[2]]
        if not (unit_files or any(units.values()) or self.service_triggers or late):
            return
        code.section("Services")
        unit_ops = []
        for change in unit_files:
            if var := self.file_op(code, change):
                unit_ops.append(var)
                self.track(change, var)
        for unit in units["masked"]:
            code.blank()
            code.comment("masked by hand")
            code.op(
                "files.link",
                name=f"Mask {unit}",
                path=f"/etc/systemd/system/{unit}",
                target="/dev/null",
            )

        if not (unit_ops or any(units.values()) or self.service_triggers or late):
            return
        code.blank()
        if unit_ops:
            code.op("systemd.daemon_reload", name="Reload systemd units", _if=Changed(unit_ops))
        for unit in units["enabled"]:
            code.op(
                "systemd.service",
                name=f"Enable and start {unit}",
                service=unit,
                running=True,
                enabled=True,
            )
        for unit in units["disabled"]:
            code.comment("enabled by its package, disabled by hand")
            code.op(
                "systemd.service",
                name=f"Disable {unit}",
                service=unit,
                running=False,
                enabled=False,
            )
        for unit in units["masked"]:
            code.op("systemd.service", name=f"Stop {unit}", service=unit, running=False)
        for (name, command, _late), ops in late:
            code.op("server.shell", name=name, commands=[command], _if=Changed(ops))
        for service, ops in sorted(self.service_triggers.items()):
            reload = bool(RELOADABLE.fullmatch(service)) and service not in self.restarts
            code.op(
                "systemd.service",
                name=f"{'Reload' if reload else 'Restart'} {service} when its config changes",
                service=service,
                reloaded=True if reload else None,
                restarted=None if reload else True,
                _if=Changed(dict.fromkeys(ops)),
            )

    def not_converted(self, code: Code) -> None:
        a = self.analysis
        items = []
        for container in a.snapshot.docker_containers:
            config = container.get("Config", {})
            host_config = container.get("HostConfig", {})
            ports = ", ".join(sorted((host_config.get("PortBindings") or {}).keys())) or "none"
            mounts = [m.get("Source") or m.get("Name") for m in container.get("Mounts", [])]
            restart = (host_config.get("RestartPolicy") or {}).get("Name") or "no"
            items.append(
                f"Docker container {container.get('Name', '').lstrip('/')} runs "
                f"{config.get('Image')} (ports {ports}, mounts "
                f"{', '.join(m for m in mounts if m) or 'none'}, restart {restart}). Recreate it "
                "with docker.container or a compose file. Its full config is in the snapshot, "
                "in snapshot/runtime/docker-inspect.json."
            )
        if a.snapshot.podman_containers:
            items.append(
                "Podman containers: "
                + ", ".join(
                    f"{c['name']} ({c['image'] or 'unknown image'})"
                    for c in a.snapshot.podman_containers
                )
                + ". Recreate them (a Quadlet .container file, or a unit that runs podman), "
                "unless a unit in this deploy already does. The snapshot only has their names and "
                "images: `podman inspect NAME` on the server shows the rest."
            )
        if a.fstab_extra:
            items.append(
                "/etc/fstab mounts more than the system disks: "
                + "; ".join(map(redacted_command, a.fstab_extra))
                + ". Add them (server.mount, files.line) once the new machine's disks exist."
            )
        if a.snapshot.unreadable_names:
            items.append(
                "These files' names aren't valid UTF-8, have a newline in them or end in "
                "whitespace, so they aren't in the deploy: "
                + ", ".join(a.snapshot.unreadable_names)
                + ". Rename them, or copy them by hand."
            )
        if items:
            code.section("Not converted: needs a decision")
            for item in items:
                code.todo(item)
                code.blank()

    def build_report(self, source: str) -> dict:
        a, snapshot = self.analysis, self.snapshot
        plan = a.package_plan
        report = self.report
        report.update(
            {
                "source": source,
                "os": snapshot.os_label,
                "hostname": snapshot.info.get("hostname"),
                "snapshot_date": snapshot.info.get("date"),
                "baseline": str(a.baseline.path) if a.baseline else None,
                "packages": {
                    "added": plan["added"],
                    "from_image_missing_in_baseline": plan["image"],
                    "from_image": plan["image_kept"],
                    "held": plan["held"],
                    "local": plan["local"],
                    "removed": a.removed_packages,
                    "third_party": a.third_party,
                },
                "files": [
                    {"path": c.path, "change": c.kind, "why": c.reason} for c in a.file_changes
                ],
                "secrets_in_files": [
                    {"path": c.path, "line": line, "key": key}
                    for c in a.file_changes
                    for line, key in c.secrets
                ],
                "users": [c.account.name for c in a.user_changes],
                "units": a.unit_changes,
                "not_converted": [
                    {
                        "path": group["path"],
                        "files": group["files"],
                        "bytes": group["bytes"],
                        "newest": datetime.fromtimestamp(group["newest"], timezone.utc)
                        .date()
                        .isoformat(),
                    }
                    for group in a.not_converted
                ],
                "listening": self.listening(),
                "package_history": [
                    {**c, "command": redacted_command(c["command"])}
                    for c in a.human_package_commands()
                ],
                "shell_history_hints": a.history_hints(),
                "files_written": self.file_count,
                "not_world_readable": sorted(self.not_world_readable),
            }
        )
        if not a.baseline:
            if plan["image_kept"]:
                self.note(
                    f"{len(plan['image_kept'])} manual packages look like they came with the OS "
                    "image and aren't in the deploy. Run with --image to find the ones a minimal "
                    "image lacks."
                )
            if a.unchecked:
                self.note(
                    "Created at install, so not checked without a baseline: "
                    + ", ".join(a.unchecked)
                )
        if a.origins_unknown and self.distro.packages:
            self.note(self.distro.origins_unknown_note)
        outdated = [n for n in plan["added"] if self.distro.packages[n].outdated]
        if outdated:
            self.note(
                "The package lists no longer have the versions of these the server has, so the "
                f"deploy installs the current ones: {', '.join(outdated)}"
            )
        if a.modified_outside_etc:
            paths = a.modified_outside_etc
            self.note(
                f"{len(paths)} files from packages were changed outside /etc, which a deploy "
                "shouldn't recreate: patch them properly or reinstall the package. "
                + ", ".join(paths[:20])
                + (" ..." if len(paths) > 20 else "")
            )
        if self.distro.network_config:
            self.note(
                "Network config that isn't from cloud-init: "
                + ", ".join(self.distro.network_config)
                + ". It's specific to this machine, so it's not in the deploy."
            )
        for unit in a.running_not_enabled:
            self.note(f"{unit} is running but not enabled, so it won't start after a reboot")
        for process in a.manual_processes:
            self.note(
                f"Started by hand, outside systemd, running for {duration(process['seconds'])}: "
                f"{redacted_command(process['command'])[:120]} (user {process['user']})"
            )
        held_platform = sorted(n for n in a.platform_packages if self.distro.packages[n].held)
        if held_platform:
            self.note(f"Held platform packages (not in the deploy): {', '.join(held_platform)}")
        if any(p.startswith("/etc/ssh/ssh_host_") for p in snapshot.secret_paths):
            self.note(
                "The new server gets new SSH host keys, so clients will see a host key change"
            )
        saved_rules = any(p.startswith(self.distro.saved_firewall_paths) for p in snapshot.files)
        rules = snapshot.lines("runtime/iptables.rules")
        if not saved_rules and any(
            r.startswith("-A ") and not MANAGED_FIREWALL_RULE.search(r) for r in rules
        ):
            self.note(
                "iptables has rules that aren't saved anywhere, so they're lost on reboot: see "
                "snapshot/runtime/iptables.rules"
            )
        report["notes"] = list(dict.fromkeys(report["notes"] + a.notes))
        report["counts"] = {
            "packages": len(plan["added"]) + len(plan["image"]) + len(plan["held"]),
            "files": len(a.file_changes),
            "users": len(a.user_changes),
            "todo": len(report["todos"]),
        }
        return report

    def listening(self) -> list[dict]:
        cgroups = {p["pid"]: p["cgroup"] for p in self.snapshot.processes}
        result = []
        for socket in self.snapshot.listening:
            unit = re.search(r"/([^/]+\.service)$", cgroups.get(socket["pid"], ""))
            result.append({**socket, "unit": unit.group(1) if unit else None})
        return result


def build_baseline(snapshot_path: Path, output_dir: Path, image: str, pyinfra: str) -> Path:
    import check_rebuild

    output_dir.mkdir(parents=True, exist_ok=True)
    first = Generator(Analysis(Snapshot(snapshot_path)), output_dir)
    (output_dir / "packages.py").write_text(first.packages_py(for_baseline=True), "utf-8")
    baseline = output_dir / "baseline.tar.gz"
    print(f"Building a baseline: {image} with the server's packages...", file=sys.stderr)
    result = check_rebuild.container_snapshot(
        image,
        baseline,
        deploy=output_dir / "packages.py",
        pyinfra=shlex.split(pyinfra),
        runs=1,
        image_packages_command=first.distro.installed_packages_command,
    )
    if not result.get("snapshot"):
        raise SystemExit(
            f"Couldn't build the baseline: {result.get('error')}\n{result.get('stderr', '')}"
        )
    # Sources the image already had, unchanged, are the image's, not the server's
    changed = set(result.get("changed", []))
    sources = [c.path for c in first.baseline_sources() if f"Upload {c.path}" in changed]
    listing = "".join(f"{path}\n" for path in sources)
    check_rebuild.add_to_snapshot(baseline, "snapshot/baseline-sources.txt", listing.encode())
    if result.get("failed"):
        print(
            f"  warning: package operations failed in the baseline: {result['failed']}\n"
            f"  {result.get('stderr', '')}",
            file=sys.stderr,
        )
    return baseline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    parser.add_argument("snapshot", type=Path, help="Snapshot from snapshot.sh (.tar.gz)")
    parser.add_argument("--output-dir", type=Path, default=Path("pyinfra"))
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument(
        "--image", help="Build a baseline from this Docker image, eg ubuntu:24.04"
    )
    baseline.add_argument("--baseline", type=Path, help="Use an existing baseline snapshot")
    parser.add_argument("--pyinfra", default="pyinfra", help="pyinfra command (default: pyinfra)")
    args = parser.parse_args(argv)

    output_dir = args.output_dir.resolve()
    snapshot_path = args.snapshot.resolve()
    baseline_path = args.baseline
    if args.image:
        baseline_path = build_baseline(snapshot_path, output_dir, args.image, args.pyinfra)

    snapshot = Snapshot(snapshot_path)
    analysis = Analysis(snapshot, Snapshot(baseline_path) if baseline_path else None)
    if analysis.baseline and analysis.baseline.release != snapshot.release:
        print(
            f"warning: the baseline is {analysis.baseline.os_label} but the server runs "
            f"{snapshot.os_label}, so much of what it shows is noise: use the server's release",
            file=sys.stderr,
        )
    generator = Generator(analysis, output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "packages.py").write_text(generator.packages_py(), "utf-8")
    (output_dir / "deploy.py").write_text(generator.deploy_py(), "utf-8")
    (output_dir / ".gitignore").write_text("baseline.tar.gz\n.rebuilt.tar.gz\nreport.json\n")
    report = generator.build_report(str(args.snapshot))
    (output_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", "utf-8")

    counts = report["counts"]
    print(
        f"Wrote {args.output_dir}/deploy.py and packages.py for {snapshot.os_label}: "
        f"{counts['packages']} packages, {counts['files']} files, {counts['users']} users, "
        f"{counts['todo']} TODO",
        file=sys.stderr,
    )
    for todo in report["todos"]:
        print(f"  TODO {todo}", file=sys.stderr)
    if report["not_world_readable"]:
        print(
            "  review for secrets first: these files weren't world-readable on the server: "
            + ", ".join(report["not_world_readable"]),
            file=sys.stderr,
        )
    for group in report["not_converted"]:
        print(
            f"  not converted: {group['path']} ({group['files']} files, {group['bytes']} bytes)",
            file=sys.stderr,
        )
    for note in report["notes"]:
        print(f"  note: {note}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
