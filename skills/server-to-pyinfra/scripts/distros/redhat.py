from __future__ import annotations

import fnmatch
import posixpath
import re
import sqlite3
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING

from distros.base import Distro, HistoryEntry, Package

if TYPE_CHECKING:
    from snapshot_lib import Analysis

RPM_PLATFORM_PACKAGES = re.compile(
    r"kernel([-.][\w.+-]*)?|linux-firmware[\w.+-]*|[\w.+-]+-firmware(-[\w.+-]+)?|microcode_ctl"
    r"|grub2[\w.+-]*|shim[\w.+-]*|efibootmgr|efi-filesystem|mokutil|os-prober|grubby|kexec-tools"
    r"|dracut[\w.+-]*|plymouth[\w.+-]*"
    r"|basesystem|filesystem|setup|bash|coreutils(-single|-common)?|glibc|rpm|dnf5?|yum|systemd"
    r"|procps-ng|util-linux(-core)?|shadow-utils|passwd|crypto-policies|selinux-policy[\w-]*"
    r"|(rocky|almalinux|centos-stream|centos|fedora|redhat|oraclelinux)-(release|repos|gpg-keys"
    r"|logos)[\w.+-]*|system-release|amazon-linux-[\w-]+"
    r"|cloud-init|cloud-utils-growpart|qemu-guest-agent|open-vm-tools[\w-]*|hyperv-daemons[\w-]*"
    r"|WALinuxAgent[\w-]*|google-(guest-agent|osconfig-agent|compute-engine[\w-]*)"
    r"|amazon-ssm-agent|amazon-ec2-net-utils|ec2-(utils|instance-connect[\w-]*|hibinit-agent)"
    r"|oracle-cloud-agent|rh-amazon-rhui-client[\w-]*|rhui-[\w-]+|insights-client|rhc[\w-]*"
    r"|subscription-manager[\w-]*|dnf-plugin-subscription-manager|python3-subscription-manager-rhsm"
)
# Transactions this soon after the oldest package was installed are the ones that built the
# image (an installer or image builder can take a few)
IMAGE_WINDOW = 600
USER_REASONS = {"user", "group", "external user"}
UNKNOWN_REASONS = {"", "unknown", "none"}
RICH_CONDITIONS = {"if", "unless"}
RICH_OPERATORS = {"and", "or", "with", "without", "else"}
VERSION_COMPARISONS = {"=", "<", ">", "<=", ">="}
DNF4_ACTIONS = {1: "install", 8: "remove"}


@dataclass
class RpmPackage(Package):
    install_time: int = 0
    reason: str = ""


@dataclass
class Transaction:
    id: int
    begin: int
    user_id: int
    commandline: str
    items: list[tuple[str, str]] = field(default_factory=list)


def requirement_names(requirement: str) -> list[str]:
    """Capabilities a requirement asks for, including the parts of rich dependencies like
    (a or b) that apply unconditionally."""
    if not requirement.startswith("("):
        return [requirement]
    names, version_next = [], False
    for word in requirement.split():
        word = word.lstrip("(")
        while word.endswith(")") and word.count(")") > word.count("("):
            word = word[:-1]
        if word in RICH_CONDITIONS:
            break
        if word in VERSION_COMPARISONS:
            version_next = True
        elif version_next:
            version_next = False
        elif word and word not in RICH_OPERATORS:
            names.append(word)
    return names


def read_history(db: sqlite3.Connection) -> list[Transaction]:
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if "pkg_name" in tables:
        transactions = db.execute(
            "SELECT t.id, t.dt_begin, t.user_id, coalesce(t.description, '') FROM trans t"
            " JOIN trans_state s ON s.id = t.state_id WHERE s.name = 'Ok' ORDER BY t.id"
        )
        items = db.execute(
            "SELECT ti.trans_id, n.name, lower(a.name) FROM trans_item ti"
            " JOIN rpm ON rpm.item_id = ti.item_id JOIN pkg_name n ON n.id = rpm.name_id"
            " JOIN trans_item_action a ON a.id = ti.action_id"
        )
    else:
        transactions = db.execute(
            "SELECT id, dt_begin, user_id, coalesce('dnf ' || cmdline, '') FROM trans"
            " WHERE state = 1 ORDER BY id"
        )
        items = (
            (trans_id, name, DNF4_ACTIONS.get(action, ""))
            for trans_id, name, action in db.execute(
                "SELECT ti.trans_id, rpm.name, ti.action FROM trans_item ti"
                " JOIN rpm ON rpm.item_id = ti.item_id"
            )
        )
    by_id = {row[0]: Transaction(*row) for row in transactions}
    for trans_id, name, action in items:
        if trans_id in by_id:
            by_id[trans_id].items.append((name, action))
    return list(by_id.values())


class RedHat(Distro):
    """RHEL and its rebuilds (Rocky, AlmaLinux, CentOS Stream, Oracle Linux), Fedora and Amazon
    Linux 2023: rpm and dnf."""

    family = "redhat"
    package_manager = "rpm"
    package_tool = "dnf"
    installed_packages_command = ["rpm", "-qa", "--qf", "%{NAME}\\n"]
    crontab_dir = "/var/spool/cron/"
    machine_files = re.compile(
        r"/etc/(sysconfig/network-scripts/ifcfg-[\w.:-]+|NetworkManager/system-connections/.*"
        r"|pki/ca-trust/extracted/.*|pki/tls/certs/postfix\.pem|selinux/.*|sysconfig/selinux"
        r"|crypto-policies/(back-ends|state)/.*"
        r"|machine-info|sysconfig/kernel|kernel/cmdline"
        r"|yum\.repos\.d/redhat\.repo|rhsm/.*|insights-client/.*|lvm/devices/.*"
        r"|[\w./-]+\.rpm(new|save|orig))"
    )
    install_files = re.compile(
        r"/etc/(locale\.conf|sysconfig/(network|anaconda)|X11/xorg\.conf\.d/00-keyboard\.conf"
        r"|crypttab|default/grub|tuned/(active_profile|profile_mode|post_loaded_profile))"
    )
    source_files = re.compile(r"/etc/(yum\.repos\.d|dnf|yum|pki/rpm-gpg)/.*|/etc/yum\.conf")
    repository_files = re.compile(r"/etc/(yum\.repos\.d|pki/rpm-gpg)/.*")
    automatic_commands = re.compile(r"dnf-automatic|packagekit", re.I)
    history_commands = (
        r"(dnf5?|yum)( -\S+)* (install|remove|erase|module|config-manager|versionlock)"
        r"|rpm -[iU]|setsebool|semanage|firewall-cmd"
    )
    no_recommends_flag = re.compile(r"install_weak_deps=(0|false|no)\b", re.I)
    saved_firewall_paths = ("/etc/sysconfig/iptables", "/etc/sysconfig/ip6tables")
    follow_ups = (
        (
            re.compile(r"/etc/pki/ca-trust/source/anchors/.*"),
            "Update CA certificates",
            "update-ca-trust",
            False,
        ),
        (
            re.compile(r"/etc/crypto-policies/(config|policies/.*)"),
            "Apply the crypto policy",
            "update-crypto-policies --no-reload",
            False,
        ),
        (
            re.compile(r"/etc/default/grub"),
            "Update the GRUB config",
            "if command -v grub2-mkconfig >/dev/null; then"
            " grub2-mkconfig -o /boot/grub2/grub.cfg; fi",
            True,
        ),
    )

    sources_section = "Repositories, keys and dnf settings"
    origins_unknown_note = (
        "dnf had no record of where packages came from (its history database was missing or "
        "empty), so packages installed from .rpm files can't be told apart from ones from a "
        "repository: check the hand-installed list"
    )

    @cached_property
    def install_times(self) -> dict[str, int]:
        return {
            row[0]: int(row[5])
            for row in self.snapshot.tsv("packages/rpm.tsv")
            if len(row) == 6 and row[0] != "gpg-pubkey" and row[5].isdigit()
        }

    @cached_property
    def dnf_records(self) -> dict[str, tuple[str, str]]:
        """Why dnf says each package is installed, and the repository it came from."""
        return {
            row[0]: (row[1].lower(), row[2] if len(row) > 2 else "")
            for row in self.snapshot.tsv("packages/dnf.tsv")
            if len(row) >= 2
        }

    @cached_property
    def providers(self) -> dict[str, set[str]]:
        providers: dict[str, set[str]] = {}
        for row in self.snapshot.tsv("packages/provides.tsv"):
            if len(row) == 2:
                providers.setdefault(row[1], set()).add(row[0])
        return providers

    @cached_property
    def relations(self) -> dict[str, dict[str, list[set[str]]]]:
        """Each package's requires and recommends, as the installed packages that provide them."""
        relations: dict[str, dict[str, list[set[str]]]] = {}
        for kind in ("requires", "recommends"):
            for row in self.snapshot.tsv(f"packages/{kind}.tsv"):
                if len(row) != 2:
                    continue
                for capability in requirement_names(row[1]):
                    providers = self.providers.get(capability, set()) - {row[0]}
                    relations.setdefault(row[0], {}).setdefault(kind, []).append(providers)
        return relations

    @cached_property
    def transactions(self) -> list[Transaction]:
        data = self.snapshot.data.get("snapshot/packages/dnf-history/history.sqlite")
        if not data:
            return []
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "history.sqlite")
            path.write_bytes(data)
            wal = self.snapshot.data.get("snapshot/packages/dnf-history/history.sqlite-wal")
            if wal:
                Path(tmp, "history.sqlite-wal").write_bytes(wal)
            db = sqlite3.connect(path)
            try:
                return read_history(db)
            except sqlite3.DatabaseError:
                return []
            finally:
                db.close()

    @cached_property
    def image_transactions(self) -> set[int]:
        if not self.install_times:
            return set()
        end = min(self.install_times.values()) + IMAGE_WINDOW
        return {t.id for t in self.transactions if t.begin <= end}

    @cached_property
    def initial_packages(self) -> set[str]:
        """Packages the OS image or installer put there: installed by its transactions, or
        before dnf's history starts."""
        first_install: dict[str, int] = {}
        recorded = set()
        for transaction in self.transactions:
            for name, action in transaction.items:
                recorded.add(name)
                if action == "install":
                    first_install.setdefault(name, transaction.id)
        end = min(self.install_times.values(), default=0) + IMAGE_WINDOW
        initial = set()
        for name, installed in self.install_times.items():
            if name in first_install:
                if first_install[name] in self.image_transactions:
                    initial.add(name)
            elif installed <= end or name in recorded:
                initial.add(name)
        return initial

    @cached_property
    def version_locked(self) -> set[str]:
        names = set()
        text = self.snapshot.read_text("/etc/dnf/plugins/versionlock.list") or ""
        for line in text.splitlines():
            match = re.match(r"^([^#!\s][^\s]*)-(\d+:)?[^-\s]+-[^-\s]+$", line.strip())
            if match:
                names.add(match.group(1))
        text = self.snapshot.read_text("/etc/dnf/versionlock.toml") or ""
        names.update(re.findall(r'^\s*name\s*=\s*"([^"]+)"', text, re.M))
        return names

    @cached_property
    def packages(self) -> dict[str, RpmPackage]:
        packages = {}
        for row in self.snapshot.tsv("packages/rpm.tsv"):
            if len(row) != 6 or row[0] not in self.install_times:
                continue
            name, _epoch, version, release, arch, _installed = row
            relations = self.relations.get(name, {})
            recommends = relations.get("recommends", [])
            reason, repo = self.dnf_records.get(name, ("", ""))
            packages[name] = RpmPackage(
                name=name,
                version=f"{version}-{release}",
                arch=arch,
                # A capability several packages provide (glibc-langpack) doesn't tie any one
                # of them to the package that needs it
                depends=set().union(*(g for g in relations.get("requires", []) if len(g) == 1)),
                recommends=set().union(*recommends),
                recommends_groups=recommends,
                held=name in self.version_locked,
                origins=[repo] if repo and not repo.startswith(("@", "<")) else [],
                local=repo == "@commandline",
                install_time=self.install_times[name],
                reason=reason,
            )
        required = set().union(*(p.depends for p in packages.values()))
        for name, package in packages.items():
            # Installed with rpm rather than dnf, by someone, after the image. dnf5 records
            # those as "External User".
            outside_dnf = package.reason == "external user" or (
                package.reason in UNKNOWN_REASONS
                and name not in self.initial_packages
                and name not in required
            )
            package.manual = package.reason in USER_REASONS or outside_dnf
            package.local = package.local or outside_dnf or not self.installable(package)
        return packages

    @cached_property
    def repositories(self) -> dict[str, bool]:
        """The repositories configured on the server, and whether each is enabled, after
        dnf5's overrides (dnf config-manager setopt). Overrides apply as dnf5 applies them: the
        files of both override directories in name order, /etc's when both have one, and the
        last setting wins."""

        def repo_files(*directories: str) -> list[str]:
            by_name = {}
            for directory in reversed(directories):
                for path in self.snapshot.files:
                    if re.fullmatch(rf"{re.escape(directory)}/[^/]+\.repo", path):
                        by_name[posixpath.basename(path)] = path
            return [by_name[name] for name in sorted(by_name)]

        def settings(paths: list[str]) -> Iterator[tuple[str, bool | None]]:
            for path in paths:
                repo = None
                for line in (self.snapshot.read_text(path) or "").splitlines():
                    if header := re.fullmatch(r"\s*\[([^\]]+)\]\s*", line):
                        repo = header[1]
                        yield repo, None
                    elif repo and (enabled := re.fullmatch(r"\s*enabled\s*=\s*(\S+)\s*", line)):
                        yield repo, enabled[1].lower() in ("1", "true", "yes", "on")

        repositories: dict[str, bool] = {}
        for directory in ("/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d"):
            for repo, enabled in settings(repo_files(directory)):
                repositories[repo] = repositories.get(repo, True) if enabled is None else enabled
        overrides = repo_files("/etc/dnf/repos.override.d", "/usr/share/dnf5/repos.override.d")
        for pattern, enabled in settings(overrides):
            for repo in repositories:
                if enabled is not None and fnmatch.fnmatchcase(repo, pattern):
                    repositories[repo] = enabled
        return repositories

    def installable(self, package: RpmPackage) -> bool:
        """dnf can install PACKAGE from a repository the server has enabled. Repositories of
        the base system count, as their files may live outside /etc."""
        if not package.origins or not self.repositories:
            return True
        repo = package.origins[0]
        if repo in self.repositories:
            return self.repositories[repo]
        return repo in self.distro_repos

    @cached_property
    def verify(self) -> dict[str, tuple[str, bool]]:
        result = {}
        for line in self.snapshot.lines("packages/verify.txt"):
            match = re.match(r"^(\S+)\s+([cdglr]?)\s+(/.*)$", line)
            if match:
                result[self.snapshot.canonical(match.group(3))] = (
                    match.group(1),
                    match.group(2) == "c",
                )
        return result

    @cached_property
    def history(self) -> list[HistoryEntry]:
        users = {a.uid: a.name for a in self.snapshot.accounts.values()}
        return [
            HistoryEntry(
                date=datetime.fromtimestamp(t.begin, timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                commandline=t.commandline,
                requested_by=users.get(t.user_id, str(t.user_id)) if t.user_id >= 0 else "",
                installed=[name for name, action in t.items if action == "install"],
                removed=[name for name, action in t.items if action == "remove"],
            )
            for t in self.transactions
            if t.id not in self.image_transactions
        ]

    @cached_property
    def preset_rules(self) -> list[tuple[str, str, list[str]]]:
        """systemd preset rules, in the order systemd applies them: the first match wins."""
        files: dict[str, str] = {}
        for path in sorted(self.snapshot.files, key=lambda p: p.startswith("/etc/")):
            match = re.fullmatch(r"/(?:etc|usr/lib)/systemd/system-preset/([^/]+\.preset)", path)
            if match:
                files[match.group(1)] = path
        rules = []
        for name in sorted(files):
            for line in (self.snapshot.read_text(files[name]) or "").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ("enable", "disable", "ignore"):
                    rules.append((parts[0], parts[1], parts[2:]))
        return rules

    def preset(self, unit: str) -> tuple[str, list[str]]:
        for action, pattern, instances in self.preset_rules:
            if fnmatch.fnmatchcase(unit, pattern):
                return action, instances
        return "enable", []

    @cached_property
    def unit_install(self) -> dict[str, dict[str, list[str]]]:
        install: dict[str, dict[str, list[str]]] = {}
        for line in self.snapshot.lines("systemd/install.txt"):
            path, _, setting = line.partition(":")
            key, _, value = setting.partition("=")
            unit = install.setdefault(path.rsplit("/", 1)[-1], {})
            unit.setdefault(key, []).extend(value.split())
        return install

    def install_links(self, unit: str, instances: list[str], seen: set[str]) -> set[str]:
        settings = self.unit_install.get(unit, {})
        names = [unit]
        if "@." in unit:
            chosen = instances or settings.get("DefaultInstance", [])
            names = [unit.replace("@.", f"@{instance}.") for instance in chosen]
        links = set()
        for name in names:
            links.update(f"{target}.wants/{name}" for target in settings.get("WantedBy", []))
            links.update(f"{target}.requires/{name}" for target in settings.get("RequiredBy", []))
        for also in settings.get("Also", []):
            if also not in seen:
                seen.add(also)
                links |= self.install_links(also, [], seen)
        return links

    @cached_property
    def package_enabled_units(self) -> set[str]:
        """Links package scripts make: systemctl preset, following the preset policy."""
        links = set()
        for unit in self.unit_install:
            if f"/usr/lib/systemd/system/{unit}" not in self.owned:
                continue
            action, instances = self.preset(unit)
            if action == "enable":
                links |= self.install_links(unit, instances, {unit})
        return links

    @cached_property
    def package_masked_units(self) -> set[str]:
        return set()

    @cached_property
    def network_config(self) -> list[str]:
        paths = []
        for path, entry in self.snapshot.files.items():
            if re.fullmatch(r"/etc/sysconfig/network-scripts/ifcfg-(?!lo$)[\w.:-]+", path):
                text = entry.text() or ""
                static = re.search(r"^\s*BOOTPROTO=[\"']?(none|static)", text, re.M | re.I)
                if static and "cloud-init" not in text:
                    paths.append(path)
        for path in self.snapshot.secret_paths:
            connection = path.startswith("/etc/NetworkManager/system-connections/")
            if connection and "cloud-init" not in path:
                paths.append(path)
        return sorted(paths)

    def is_platform(self, package: Package) -> bool:
        return bool(RPM_PLATFORM_PACKAGES.fullmatch(package.name))

    def is_image(self, package: Package) -> bool:
        return package.name in self.initial_packages

    @cached_property
    def distro_repos(self) -> set[str]:
        repos = {
            repo
            for name, (_reason, repo) in self.dnf_records.items()
            if name in self.initial_packages
        }
        for path in self.snapshot.files:
            if not re.fullmatch(r"/etc/yum\.repos\.d/[^/]+\.repo", path):
                continue
            owners = self.owned.get(path, set())
            if path.endswith("/redhat.repo") or any(map(RPM_PLATFORM_PACKAGES.fullmatch, owners)):
                text = self.snapshot.read_text(path) or ""
                repos.update(re.findall(r"^\[([^\]]+)\]", text, re.M))
        return repos

    def is_distro_origin(self, origin: str) -> bool:
        return origin in self.distro_repos

    def install_arguments(self, analysis: Analysis) -> dict:
        weak = "--setopt=install_weak_deps=False" if analysis.no_recommends else None
        return {"extra_install_args": weak}

    def pinned(self, package: Package) -> str:
        # The versionlock list, uploaded with the dnf settings, holds the version
        return package.name

    def hold_command(self, name: str) -> str | None:
        return None

    def local_package_todo(self, package: Package) -> str:
        if package.origins and not self.installable(package):
            repo = package.origins[0]
            state = "disabled" if repo in self.repositories else "no longer configured"
            return (
                f"{package.name} {package.version} came from the {repo} repository, which is "
                f"{state} on the server, so dnf can't install it. Add or enable the repository "
                f"in packages.py, install it with --enablerepo={repo}, or find another source."
            )
        return (
            f"{package.name} {package.version} was installed from a .rpm file, not a repository. "
            "Find where it came from: a vendor's repository (add its .repo file to packages.py) "
            "or a download (files.download, then dnf.rpm)."
        )
