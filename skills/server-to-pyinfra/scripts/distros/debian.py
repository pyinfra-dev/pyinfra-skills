from __future__ import annotations

import gzip
import re
import shlex
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING

from distros.base import Distro, HistoryEntry, ManagedConfig, Package

if TYPE_CHECKING:
    from snapshot_lib import Analysis


@dataclass
class DebPackage(Package):
    priority: str = ""
    essential: bool = False
    section: str = ""


DEBIAN_PLATFORM_PACKAGES = re.compile(
    r"(linux-(image|headers|modules|generic|virtual|aws|azure|gcp|oracle|kvm|raspi|firmware|"
    r"tools|cloud-tools|base|signed|hwe|lowlatency|ibm|nvidia|objects|restricted)[\w.+-]*"
    r"|grub[\w.+-]*|shim(-signed)?|efibootmgr|mokutil|os-prober|sbsigntool"
    r"|intel-microcode|amd64-microcode|firmware-[\w.+-]+|linux-firmware[\w.+-]*"
    r"|cloud-init|cloud-guest-utils|cloud-initramfs-[\w.+-]+|cloud-utils|ec2-instance-connect"
    r"|amazon-ec2-utils|ec2-hibinit-agent|hibagent|google-guest-agent|google-compute-engine[\w-]*"
    r"|google-osconfig-agent|walinuxagent|waagent|qemu-guest-agent|open-vm-tools|hyperv-daemons"
    r"|xe-guest-utilities|droplet-agent|do-agent|linode-[\w-]+|oracle-cloud-agent"
    r"|ubuntu-(minimal|standard|server|server-minimal|cloud-minimal|minimal-cloud|desktop|"
    r"desktop-minimal|restricted-addons|restricted-extras|advantage-tools|pro-client|"
    r"pro-client-l10n|release-upgrader-core|drivers-common|kernel-accessories|wsl)"
    r"|task-[\w-]+|tasksel(-data)?|installation-report|popularity-contest|discover"
    r"|initramfs-tools[\w-]*|dracut[\w-]*|busybox-initramfs|klibc-utils|libklibc"
    r"|lxd-agent-loader|lxd-installer|landscape-common|motd-news-config|unminimize|usrmerge|usr-is-merged)"
)
DEBIAN_METAPACKAGES = re.compile(r"ubuntu-[\w-]+|task-[\w-]+")
DEBIAN_HOSTS = re.compile(
    r"([\w-]+\.)*(archive|security|ports)\.ubuntu\.com|([\w-]+\.)*debian\.org"
    r"|mirrors?\.[\w.-]+|[\w.-]*mirror[\w.-]*"
)


def parse_relations(text: str) -> set[str]:
    names = set()
    for part in re.split(r"[,|]", text):
        name = part.strip().split(" ")[0].split(":")[0]
        if name:
            names.add(name)
    return names


def history_packages(text: str) -> list[str]:
    return [m.split(":")[0] for m in re.findall(r"(?:^|\), )([^\s(,]+) \(", text)]


class Debian(Distro):
    """Debian, Ubuntu and their derivatives: dpkg and apt."""

    family = "debian"
    package_manager = "dpkg"
    package_tool = "apt"
    installed_packages_command = ["dpkg-query", "-W", "-f", "${Package}\\n"]
    crontab_dir = "/var/spool/cron/crontabs/"
    config_roots = ("/usr/share/keyrings/", "/usr/local/share/ca-certificates/")
    machine_files = re.compile(
        r"/etc/(netplan/.*|network/interfaces(\.d/.*)?|locale\.gen|ca-certificates\.conf(\.dpkg-old)?"
        r"|default/grub\.d/[\w.-]*cloudimg[\w.-]*|update-motd\.d/60-unminimize"
        r"|dpkg/dpkg\.cfg\.d/(excludes|docker-[\w-]+)|apt/apt\.conf\.d/docker-[\w-]+"
        r"|ssl/private/ssl-cert-snakeoil\.key|ld\.so\.conf\.d/.*\.conf-old"
        r"|[\w./-]+\.(dpkg-old|dpkg-dist|dpkg-new|dpkg-bak|ucf-old|ucf-dist|ucf-new))"
    )
    install_files = re.compile(
        r"/etc/(pam\.d/common-[\w-]+|default/locale|default/keyboard|default/console-setup"
        r"|apt/sources\.list|apt/sources\.list\.d/(ubuntu|debian)\.sources|dpkg/origins/default"
        r"|kernel/postinst\.d/.*|initramfs-tools/conf\.d/resume|mailname|papersize|debconf\.conf)"
    )
    source_files = re.compile(r"/etc/apt/.*|/usr/share/keyrings/.*")
    repository_files = re.compile(
        r"/etc/apt/(sources\.list\.d|trusted\.gpg\.d|keyrings)/.*|/usr/share/keyrings/.*"
    )
    automatic_commands = re.compile(r"unattended-upgrade|^/usr/bin/unattended")
    history_commands = r"apt(-get)? (install|remove|purge)|dpkg -i|add-apt-repository"
    no_recommends_flag = re.compile(r"--no-install-recommends")
    saved_firewall_paths = ("/etc/iptables/", "/etc/ufw/user")
    https_packages = ("ca-certificates",)
    follow_ups = (
        (
            re.compile(r"/usr/local/share/ca-certificates/.*"),
            "Update CA certificates",
            "update-ca-certificates",
            False,
        ),
        (
            re.compile(r"/etc/default/grub(\.d/.*)?"),
            "Update the GRUB config",
            "if command -v update-grub >/dev/null; then update-grub; fi",
            True,
        ),
        (
            re.compile(r"/etc/iptables/rules\.v[46]"),
            "Reload firewall rules",
            "netfilter-persistent reload",
            True,
        ),
        (re.compile(r"/etc/ufw/.*"), "Reload ufw", "ufw reload", True),
    )

    sources_section = "Apt sources, keys and settings"
    refresh_operation = "apt.update"
    origins_unknown_note = (
        "apt's package lists were empty on the server (apt-get update hadn't run, or they were "
        "deleted), so packages installed from .deb files can't be told apart from ones from a "
        "repository: check the hand-installed list"
    )

    @cached_property
    def installed_rows(self) -> list[list[str]]:
        rows = []
        for row in self.snapshot.tsv("packages/dpkg.tsv"):
            row = (row + [""] * 10)[:10]
            if len(row[0]) >= 2 and row[0][1] == "i":
                rows.append(row)
        return rows

    def foreign(self, arch: str) -> bool:
        native = self.snapshot.info.get("arch")
        return bool(native) and arch not in (native, "all")

    @cached_property
    def foreign_packages(self) -> list[str]:
        return [f"{row[1]}:{row[3]}" for row in self.installed_rows if self.foreign(row[3])]

    @cached_property
    def packages(self) -> dict[str, DebPackage]:
        manual = set(self.snapshot.lines("packages/manual.txt"))
        held = set(self.snapshot.lines("packages/hold.txt"))
        packages = {}
        for row in self.installed_rows:
            status, name, version, arch, priority, essential, section, pre, deps, recs = row
            if self.foreign(arch):
                continue
            packages[name] = DebPackage(
                name=name,
                version=version,
                arch=arch,
                priority=priority,
                essential=essential == "yes",
                section=section,
                depends=parse_relations(pre) | parse_relations(deps),
                recommends=parse_relations(recs),
                recommends_groups=[
                    parse_relations(group) for group in recs.split(",") if group.strip()
                ],
                manual=name in manual or name.split(":")[0] in manual,
                held=name in held,
            )
        # Origins that are paths are dpkg's own state: a package found only there, with no other
        # version in a repository, was installed from a .deb file
        for name, (installed, others) in self.policy.items():
            bare, _, arch = name.partition(":")
            package = None if self.foreign(arch or "all") else packages.get(bare)
            if package:
                repositories = [o for o in installed if not o.startswith("/")]
                elsewhere = [o for o in others if not o.startswith("/")]
                only_dpkg = bool(installed) and not repositories
                package.outdated = only_dpkg and bool(elsewhere)
                package.local = only_dpkg and not elsewhere
                package.origins = repositories or elsewhere
        return packages

    @cached_property
    def policy(self) -> dict[str, tuple[list[str], list[str]]]:
        """The origins of each package's installed version, and of its other versions."""
        origins: dict[str, tuple[list[str], list[str]]] = {}
        name = None
        installed = False
        for line in self.snapshot.text("packages/policy.txt").splitlines():
            if line and not line.startswith(" "):
                name = line.rstrip(":")
                origins[name] = ([], [])
                installed = False
            elif re.match(r"^ {5}\S", line):
                installed = False
            elif line.startswith(" *** "):
                installed = True
            elif name and re.match(r"^ {8}\s*\d+ ", line):
                origins[name][0 if installed else 1].append(line.split(None, 1)[1].strip())
        return origins

    @cached_property
    def initial_packages(self) -> set[str]:
        raw = self.snapshot.data.get("snapshot/packages/initial-status.gz")
        if not raw:
            return set()
        text = gzip.decompress(raw).decode(errors="replace")
        return set(re.findall(r"^Package: (\S+)", text, re.MULTILINE))

    @cached_property
    def verify(self) -> dict[str, tuple[str, bool]]:
        result = {}
        for line in self.snapshot.lines("packages/verify.txt"):
            match = re.match(r"^(\S+)\s+(c?)\s*(/.*)$", line)
            if match:
                result[self.snapshot.canonical(match.group(3))] = (
                    match.group(1),
                    match.group(2) == "c",
                )
        return result

    @cached_property
    def managed_configs(self) -> dict[str, ManagedConfig]:
        hashes = {}
        for line in self.snapshot.text("packages/hashfile").splitlines():
            parts = line.split()
            if len(parts) == 2:
                hashes[parts[1]] = parts[0]
        registry = {}
        for line in self.snapshot.text("packages/registry").splitlines():
            parts = line.split()
            if len(parts) == 2:
                registry[parts[1]] = parts[0]
        return {
            path: ManagedConfig(registry.get(path, ""), digest, "ucf")
            for path, digest in hashes.items()
        }

    @cached_property
    def diversions(self) -> set[str]:
        text = self.snapshot.text("packages/diversions.txt")
        return set(re.findall(r"^local diversion of (\S+)", text, re.M))

    @cached_property
    def package_enabled_units(self) -> set[str]:
        return set(self.snapshot.lines("systemd/helper-enabled.txt"))

    @cached_property
    def package_masked_units(self) -> set[str]:
        return set(self.snapshot.lines("systemd/helper-masked.txt"))

    @cached_property
    def history(self) -> list[HistoryEntry]:
        texts = []
        for name, raw in self.snapshot.data.items():
            if name.startswith("snapshot/packages/apt-history/"):
                texts.append(gzip.decompress(raw) if name.endswith(".gz") else raw)
        entries = []
        for text in texts:
            for block in text.decode(errors="replace").split("\n\n"):
                fields = {}
                for line in block.strip().splitlines():
                    key, _, value = line.partition(": ")
                    fields[key] = value
                if "Start-Date" not in fields:
                    continue
                entries.append(
                    HistoryEntry(
                        date=fields["Start-Date"],
                        commandline=fields.get("Commandline", ""),
                        requested_by=fields.get("Requested-By", ""),
                        installed=history_packages(fields.get("Install", "")),
                        removed=history_packages(fields.get("Remove", ""))
                        + history_packages(fields.get("Purge", "")),
                    )
                )
        return sorted(entries, key=lambda e: e.date)

    @cached_property
    def network_config(self) -> list[str]:
        paths = []
        for path in self.snapshot.files:
            if re.fullmatch(r"/etc/netplan/.*\.ya?ml", path) and "cloud-init" not in path:
                paths.append(path)
        interfaces = self.snapshot.read_text("/etc/network/interfaces") or ""
        if re.search(r"^\s*iface\s+(?!lo\b)\S+\s+inet6?\s+static", interfaces, re.M):
            paths.append("/etc/network/interfaces")
        return sorted(paths)

    @property
    def pep668(self) -> bool:
        os_id, version = self.snapshot.os_version
        return (os_id == "ubuntu" and version >= 23.04) or (os_id == "debian" and version >= 12)

    def is_platform(self, package: DebPackage) -> bool:
        return (
            package.essential
            or package.priority == "required"
            or bool(DEBIAN_PLATFORM_PACKAGES.fullmatch(package.name))
        )

    def is_image(self, package: DebPackage) -> bool:
        return (
            self.is_metapackage(package.name)
            or package.priority in ("important", "standard")
            or package.name in self.initial_packages
        )

    def is_metapackage(self, name: str) -> bool:
        return bool(DEBIAN_METAPACKAGES.fullmatch(name))

    @cached_property
    def sources(self) -> set[str]:
        uris = set()
        for path in ("/etc/apt/sources.list",) + tuple(
            p
            for p in self.snapshot.files
            if re.fullmatch(r"/etc/apt/sources\.list\.d/(ubuntu|debian)\.sources", p)
        ):
            text = self.snapshot.read_text(path) or ""
            uris.update(
                re.findall(r"(?:^deb(?:-src)?(?:\s+\[[^\]]*\])?\s+|^URIs:\s*)(\S+)", text, re.M)
            )
        return {uri.rstrip("/") for uri in uris}

    def is_distro_origin(self, origin: str) -> bool:
        url = origin.split()[0].rstrip("/")
        if url in self.sources:
            return True
        host = re.sub(r"^\w+://", "", url).split("/")[0]
        return bool(DEBIAN_HOSTS.fullmatch(host))

    def install_arguments(self, analysis: Analysis) -> dict:
        return {
            "update": True,
            "cache_time": 3600,
            "no_recommends": True if analysis.no_recommends else None,
        }

    def pinned(self, package: Package) -> str:
        return f"{package.name}={package.version}"

    def hold_command(self, name: str) -> str:
        quoted = shlex.quote(name)
        return f"apt-mark showhold | grep -qx {quoted} || apt-mark hold {quoted}"

    def local_package_todo(self, package: Package) -> str:
        return (
            f"{package.name} {package.version} was installed from a .deb file, not a repository. "
            "Find where it came from: a vendor's apt repository (add it to packages.py) or a "
            "download (files.download, then apt.deb)."
        )
