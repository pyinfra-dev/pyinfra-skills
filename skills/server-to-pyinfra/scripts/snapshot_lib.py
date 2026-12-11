"""
Read server snapshots made by snapshot.sh, and work out what was changed by hand.

The package database is the main source of truth: which packages were installed on purpose,
which config files differ from what their package shipped, which units package scripts
enabled and which files no package owns. How each distribution family records those is in
distros/. A baseline snapshot, of a fresh container from the same image with the same
packages installed, removes what package scripts and the image generate. What's left is
what someone did.

generate_deploy.py turns an Analysis into a deploy. check_rebuild.py checks a rebuilt server
against the same Analysis, so the two agree on what counts.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import tarfile
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from distros import DISTROS, Distro
from redaction import redact, unparsed_secret

# Files the OS creates for each machine or keeps up to date itself. Never part of a deploy.
# Each distro adds its own.
MACHINE_FILES = re.compile(
    r"/etc/(machine-id|hostname|mtab|ld\.so\.cache|\.pwd\.lock|adjtime|resolv\.conf"
    r"|\.resolv\.conf\.systemd-resolved\.bak|passwd-?|group-?|shadow-?|gshadow-?|subuid-?|subgid-?"
    r"|shells|ssh/ssh_host_[\w]+_key(\.pub)?|ssl/certs/.*|alternatives/.*|rc[0-6S]\.d/.*"
    r"|init\.d/\.depend\..*|apparmor\.d/cache/.*|lvm/(archive|backup)/.*|iscsi/initiatorname\.iscsi"
    r"|udev/rules\.d/70-persistent-[\w-]+\.rules|cloud/.*"
    r"|ssh/sshd_config\.d/50-cloud-init\.conf|sudoers\.d/90-cloud-init-users"
    r"|systemd/system/.*\.wants/.*|systemd/system/.*\.requires/.*"
    r"|localtime|timezone|fstab|hosts|security/opasswd|\.updated|udev/hwdb\.bin|aliases\.db"
    r"|python3[\w.]*/__pycache__/.*|ssh/moduli\.\w+|\.etckeeper)"
)
# Created when the OS is installed. Hand edits to them only show up against a baseline.
INSTALL_FILES = re.compile(
    r"/etc/(nsswitch\.conf|profile|environment|networks|vconsole\.conf|issue(\.net)?|motd)"
)
SYSTEMD_FILES = re.compile(r"/(etc|usr/lib|lib)/systemd/system/[^/]+(\.d/[^/]+)?")
PASSWORD_BACKUP = re.compile(r"/etc/\.?n?g?shadow(?:[-+~.][^/]*)?")
GENERIC_TOKENS = set(
    "etc conf d default config systemd service local server daemon lib usr".split()
)
PIP_TOOLING = {"pip", "setuptools", "wheel", "pkg-resources", "pkg_resources", "distribute"}
# Files that cron, the kernel, logrotate, udev or PAM read, not a service, whatever their name
OTHER_PROGRAMS_CONFIGS = re.compile(
    r"/etc/(?:cron\.\w+|sysctl\.d|logrotate\.d|modules-load\.d|modprobe\.d|tmpfiles\.d|udev"
    r"|sudoers\.d|security|profile\.d)/.+|/etc/(?:sysctl\.conf|crontab|environment)"
)
NOISE_PROCESSES = re.compile(
    r"(-?(ba|da|z|fi|tc|c|k)?sh|sshd:.*|sudo|su|login|systemd|\(sd-pam\)|ps|sleep|less|more"
    r"|vim?|nano|top|htop|tail|journalctl|tmux:?.*|screen|SCREEN|mosh-server)"
)


def mode_str(mode: int) -> str:
    return f"{mode & 0o7777:o}"


@dataclass
class Entry:
    path: str
    kind: str
    mode: int
    user: str
    group: str
    size: int = 0
    mtime: float = 0
    target: str | None = None
    sha256: str | None = None
    data: bytes | None = None

    @property
    def digest(self) -> str | None:
        if self.data is not None:
            return hashlib.sha256(self.data).hexdigest()
        return self.sha256

    def same_as(self, other: Entry | None) -> bool:
        if other is None or other.kind != self.kind:
            return False
        if self.kind == "link":
            return self.target == other.target
        if (self.mode & 0o7777, self.user, self.group) != (
            other.mode & 0o7777,
            other.user,
            other.group,
        ):
            return False
        return self.kind == "dir" or self.digest == other.digest

    @property
    def binary(self) -> bool:
        return self.data is not None and b"\0" in self.data[:8192]

    def text(self, lenient: bool = False) -> str | None:
        """The contents as UTF-8, or with lenient, as Latin-1 when they aren't UTF-8."""
        if self.data is None or self.binary:
            return None
        try:
            return self.data.decode()
        except UnicodeDecodeError:
            return self.data.decode("latin-1") if lenient else None

    @cached_property
    def redacted(self) -> tuple[str, list[tuple[int, str]]] | None:
        """The text with secrets redacted, and (line, key) for each, or None for binary files."""
        text = self.text(lenient=True)
        return None if text is None else redact(text, self.path)

    @property
    def secrets(self) -> list[tuple[int, str]]:
        return self.redacted[1] if self.redacted else []


@dataclass
class Account:
    name: str
    uid: int
    gid: int
    comment: str
    home: str
    shell: str


@dataclass
class Group:
    name: str
    gid: int
    members: list[str]


@dataclass
class Venv:
    path: str
    python: str
    owner: str
    packages: dict[str, str]


@dataclass
class GitRepo:
    path: str
    branch: str
    commit: str
    origin: str
    owner: str
    group: str


@dataclass
class SELinux:
    """The SELinux mode, and local customisations: setsebool -P, semanage port and semanage
    fcontext."""

    mode: str | None = None
    booleans: dict[str, bool] = field(default_factory=dict)
    ports: dict[tuple[str, str], str | None] = field(default_factory=dict)
    file_contexts: dict[str, str | None] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.mode or self.booleans or self.ports or self.file_contexts)


def utf8(text: str) -> bool:
    try:
        text.encode()
    except UnicodeEncodeError:
        return False
    return True


def readable(text: str) -> str:
    """TEXT, decoded with surrogateescape, with the bytes that aren't UTF-8 written as \\xNN."""
    return text.encode(errors="surrogateescape").decode(errors="backslashreplace")


def context_type(context: str) -> str | None:
    parts = context.split(":")
    return parts[2] if len(parts) >= 3 else None


def parse_dist_name(name: str) -> tuple[str, str]:
    stem = re.sub(r"\.(dist|egg)-info$", "", name)
    stem = re.sub(r"-py\d[\d.]*$", "", stem)
    package, _, version = stem.rpartition("-")
    return package.replace("_", "-").lower(), version


class Snapshot:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.data: dict[str, bytes] = {}
        self.members: dict[str, tarfile.TarInfo] = {}
        self.unreadable_names: list[str] = []
        with tarfile.open(self.path, encoding="utf-8", errors="surrogateescape") as tar:
            for member in tar:
                name = posixpath.normpath(member.name)
                if name.startswith(("/", "..")):
                    continue
                if not utf8(name) or "\n" in name:
                    self.unreadable_names.append("/" + readable(name).replace("\n", "\\n"))
                    continue
                # A hard link stands for the file or symlink it links to, which comes first
                if member.islnk():
                    member = self.members.get(posixpath.normpath(member.linkname))
                    if member is None or not (member.isfile() or member.issym()):
                        continue
                self.members[name] = member
                if member.isfile():
                    handle = tar.extractfile(member)
                    if handle is not None:
                        self.data[name] = handle.read()
        if "snapshot/info" not in self.data:
            raise ValueError(f"{self.path} isn't a snapshot made by snapshot.sh")
        self.unreadable_names += self.lines("odd-names.txt")

    def text(self, name: str) -> str:
        return self.data.get(f"snapshot/{name}", b"").decode(errors="replace")

    def lines(self, name: str) -> list[str]:
        return [line for line in self.text(name).splitlines() if line.strip()]

    def tsv(self, name: str) -> list[list[str]]:
        return [line.split("\t") for line in self.lines(name)]

    def path_tsv(self, name: str, fields: int) -> list[list[str]]:
        """Rows of path<TAB>FIELDS..., where the path can hold tabs and carriage returns."""
        rows = [line.rsplit("\t", fields) for line in self.text(name).split("\n")]
        return [row for row in rows if len(row) == fields + 1]

    @cached_property
    def info(self) -> dict[str, str]:
        return dict(line.split("=", 1) for line in self.lines("info") if "=" in line)

    @property
    def merged_usr(self) -> bool:
        return self.info.get("merged_usr") == "yes"

    @property
    def systemd_running(self) -> bool:
        return self.info.get("systemd_running") == "yes"

    @property
    def selinux_enabled(self) -> bool:
        return self.info.get("selinux") == "yes"

    @cached_property
    def distro(self) -> Distro:
        family = self.info.get("family")
        if family not in DISTROS:
            server = f"a {family}" if family else "an unknown"
            raise ValueError(f"{self.path} is from {server} server, which isn't supported")
        return DISTROS[family](self)

    def canonical(self, path: str) -> str:
        if self.merged_usr:
            for old in ("/lib/", "/bin/", "/sbin/", "/lib64/"):
                if path.startswith(old):
                    return "/usr" + path
        return path

    @cached_property
    def files(self) -> dict[str, Entry]:
        files = {}
        for name, member in self.members.items():
            if name == "snapshot" or name.startswith("snapshot/"):
                continue
            kind = "file" if member.isfile() else "link" if member.issym() else "dir"
            if not (member.isfile() or member.issym() or member.isdir()):
                continue
            path = self.canonical("/" + name)
            files[path] = Entry(
                path=path,
                kind=kind,
                mode=member.mode,
                user=member.uname or str(member.uid),
                group=member.gname or str(member.gid),
                size=member.size,
                mtime=member.mtime,
                target=member.linkname if member.issym() else None,
                data=self.data.get(name),
            )
        for path, mode, user, group, size, digest in self.path_tsv("secrets.tsv", 5):
            files[path] = Entry(path, "file", int(mode, 8), user, group, int(size), sha256=digest)
        for path, size, digest in self.path_tsv("large.tsv", 2):
            if path in files:
                files[path].sha256 = digest
            else:
                files[path] = Entry(path, "file", 0o644, "root", "root", int(size), sha256=digest)
        return files

    @cached_property
    def secret_paths(self) -> set[str]:
        return {row[0] for row in self.path_tsv("secrets.tsv", 5)}

    @cached_property
    def large_paths(self) -> set[str]:
        return {row[0] for row in self.path_tsv("large.tsv", 2)}

    def file(self, path: str) -> Entry | None:
        return self.files.get(path)

    def read_text(self, path: str, follow: bool = True) -> str | None:
        entry = self.files.get(path)
        for _ in range(5):
            if entry is None or not follow or entry.kind != "link":
                break
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), entry.target or ""))
            path = self.canonical(target)
            entry = self.files.get(path)
        return entry.text() if entry else None

    def account_lines(self, path: str) -> list[list[str]]:
        """The fields of /etc/passwd or /etc/group, one list per line. Bytes that aren't UTF-8
        stay as surrogates, so one such field doesn't lose the whole file."""
        entry = self.files.get(path)
        if entry is None or entry.data is None or entry.binary:
            return []
        text = entry.data.decode(errors="surrogateescape")
        return [line.split(":") for line in text.splitlines()]

    @cached_property
    def os_release(self) -> dict[str, str]:
        text = self.read_text("/etc/os-release") or self.read_text("/usr/lib/os-release") or ""
        values = {}
        for line in text.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip().strip('"')
        return values

    @property
    def os_label(self) -> str:
        return self.os_release.get("PRETTY_NAME") or "unknown OS"

    @property
    def release(self) -> tuple[str, str]:
        """The distribution family and major version, which a baseline's should match."""
        return self.distro.family, self.os_release.get("VERSION_ID", "").split(".")[0]

    @property
    def os_version(self) -> tuple[str, float]:
        try:
            version = float(self.os_release.get("VERSION_ID", "0"))
        except ValueError:
            version = 0.0
        return self.os_release.get("ID", ""), version

    @cached_property
    def image_packages_before(self) -> set[str] | None:
        """Packages the image had before a deploy ran (only in container snapshots)."""
        name = "snapshot/packages/image-before.txt"
        if name not in self.data:
            return None
        return set(self.data[name].decode().split())

    @cached_property
    def given_sources(self) -> set[str]:
        """In a baseline, the server's package sources that building it copied in, where the
        image didn't already have them."""
        return set(self.lines("baseline-sources.txt"))

    @cached_property
    def alternatives(self) -> dict[str, tuple[str, str]]:
        return {
            row[0]: (row[1], row[2])
            for row in self.tsv("packages/alternatives.tsv")
            if len(row) == 3
        }

    @cached_property
    def selinux(self) -> SELinux:
        config = self.read_text("/etc/selinux/config") or ""
        mode = re.search(r"^\s*SELINUX\s*=\s*(\S+)", config, re.M)
        policy = re.search(r"^\s*SELINUXTYPE\s*=\s*(\S+)", config, re.M)
        store = f"/var/lib/selinux/{policy.group(1) if policy else 'targeted'}/active"

        def lines(kind: str) -> list[list[str]]:
            text = self.read_text(f"{store}/{kind}.local") or ""
            return [line.split() for line in text.splitlines() if line.strip()[:1] not in ("", "#")]

        result = SELinux(mode.group(1) if mode else None)
        for parts in lines("booleans"):
            name, _, value = " ".join(parts).partition("=")
            result.booleans[name.strip()] = value.strip() == "1"
        for parts in lines("ports"):
            if len(parts) == 4 and parts[0] == "portcon":
                result.ports[(parts[1], parts[2])] = context_type(parts[3])
        for parts in lines("file_contexts"):
            result.file_contexts[parts[0]] = context_type(parts[-1])
        return result

    @cached_property
    def snaps(self) -> list[dict[str, str]]:
        lines = self.lines("packages/snap.txt")
        if not lines:
            return []
        header = lines[0].split()
        return [dict(zip(header, line.split(), strict=False)) for line in lines[1:]]

    @cached_property
    def runtime_units(self) -> dict[str, tuple[str, str, str]]:
        units = {}
        for line in self.lines("systemd/units.txt"):
            parts = line.split(None, 4)
            if len(parts) >= 4:
                units[parts[0]] = (parts[1], parts[2], parts[3])
        return units

    @cached_property
    def password_status(self) -> dict[str, str]:
        return {row[0]: row[1] for row in self.tsv("password-status.tsv") if len(row) == 2}

    @cached_property
    def accounts(self) -> dict[str, Account]:
        accounts = {}
        for parts in self.account_lines("/etc/passwd"):
            if len(parts) == 7 and parts[2].isdigit() and parts[3].isdigit():
                accounts[parts[0]] = Account(
                    parts[0], int(parts[2]), int(parts[3]), parts[4], parts[5], parts[6]
                )
        return accounts

    @cached_property
    def groups(self) -> dict[str, Group]:
        groups = {}
        for parts in self.account_lines("/etc/group"):
            if len(parts) == 4 and parts[2].isdigit():
                members = [m for m in parts[3].split(",") if m]
                groups[parts[0]] = Group(parts[0], int(parts[2]), members)
        return groups

    @cached_property
    def login_defs(self) -> dict[str, int]:
        values = {"UID_MIN": 1000, "UID_MAX": 60000, "GID_MIN": 1000, "GID_MAX": 60000}
        for line in (self.read_text("/etc/login.defs") or "").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] in values and parts[1].isdigit():
                values[parts[0]] = int(parts[1])
        return values

    def is_human(self, account: Account) -> bool:
        defs = self.login_defs
        return defs["UID_MIN"] <= account.uid <= defs["UID_MAX"]

    @cached_property
    def crontabs(self) -> dict[str, str]:
        prefix = self.distro.crontab_dir
        return {
            path[len(prefix) :]: entry.text(lenient=True) or ""
            for path, entry in self.files.items()
            if path.startswith(prefix) and entry.kind == "file"
        }

    @cached_property
    def listing(self) -> dict[str, Entry]:
        entries = {}
        for row in self.tsv("apps/listing.tsv"):
            if len(row) < 7:
                continue
            kind = {"f": "file", "d": "dir", "l": "link"}.get(row[0])
            if not kind:
                continue
            try:
                entries[row[6]] = Entry(
                    path=row[6],
                    kind=kind,
                    mode=int(row[1], 8),
                    user=row[2],
                    group=row[3],
                    size=int(row[4]),
                    mtime=float(row[5]),
                    target=row[7] if len(row) > 7 and row[7] else None,
                )
            except ValueError:
                continue
        return entries

    @cached_property
    def git_repos(self) -> list[GitRepo]:
        return [GitRepo(*row) for row in self.tsv("apps/git.tsv") if len(row) == 6]

    @cached_property
    def venvs(self) -> dict[str, Venv]:
        venvs: dict[str, Venv] = {}
        for row in self.tsv("apps/venvs.tsv"):
            if len(row) != 4:
                continue
            venv = venvs.setdefault(row[0], Venv(row[0], row[1], row[2], {}))
            name, version = parse_dist_name(row[3])
            if name:
                venv.packages[name] = version
        return venvs

    @cached_property
    def pip_global(self) -> dict[str, str]:
        return dict(parse_dist_name(line) for line in self.lines("apps/pip-global.txt"))

    @cached_property
    def npm_global(self) -> dict[str, str]:
        return {row[0]: row[1] for row in self.tsv("apps/npm-global.tsv") if len(row) == 2}

    @cached_property
    def gems(self) -> list[str]:
        return self.lines("apps/gems.txt")

    @cached_property
    def binaries(self) -> dict[str, Entry]:
        return {
            path: Entry(path, "file", 0o755, "root", "root", int(size), sha256=digest)
            for path, size, digest in self.path_tsv("apps/binaries.tsv", 2)
        }

    @cached_property
    def processes(self) -> list[dict]:
        cgroups = {row[0]: row[1] for row in self.tsv("runtime/cgroups.tsv") if len(row) == 2}
        processes = []
        for line in self.lines("runtime/ps.txt"):
            parts = line.split(None, 4)
            if len(parts) == 5 and parts[3].isdigit():
                processes.append(
                    {
                        "pid": parts[0],
                        "ppid": parts[1],
                        "user": parts[2],
                        "seconds": int(parts[3]),
                        "command": parts[4],
                        "cgroup": cgroups.get(parts[0], ""),
                    }
                )
        return processes

    @cached_property
    def listening(self) -> list[dict]:
        sockets = []
        for line in self.lines("runtime/listening.txt")[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            local = parts[4]
            process = re.search(r'\(\("([^"]+)",pid=(\d+)', line)
            sockets.append(
                {
                    "protocol": parts[0],
                    "address": local,
                    "process": process.group(1) if process else "",
                    "pid": process.group(2) if process else "",
                }
            )
        return sockets

    @cached_property
    def docker_containers(self) -> list[dict]:
        try:
            return json.loads(self.text("runtime/docker-inspect.json") or "[]")
        except ValueError:
            return []

    @cached_property
    def podman_containers(self) -> list[dict[str, str]]:
        """Podman's containers, from its storage's own list: names and images only."""
        try:
            listed = json.loads(self.text("runtime/podman-containers.json") or "[]")
            containers = []
            for container in listed:
                metadata = json.loads(container.get("metadata") or "{}")
                name = metadata.get("name") or (container.get("names") or [""])[0]
                containers.append({"name": name, "image": metadata.get("image-name", "")})
            return containers
        except (ValueError, AttributeError, TypeError):
            return []

    def history_files(self) -> dict[str, str]:
        return {
            path: entry.text() or ""
            for path, entry in self.files.items()
            if path.endswith(("/.bash_history", "/.zsh_history")) and entry.kind == "file"
        }


@dataclass
class FileChange:
    path: str
    entry: Entry | None
    kind: str
    reason: str
    package: str | None = None

    @property
    def removed(self) -> bool:
        return self.entry is None

    @property
    def secrets(self) -> list[tuple[int, str]]:
        return self.entry.secrets if self.entry else []


@dataclass
class UserChange:
    account: Account
    new: bool
    groups: list[str]
    keys: list[str]
    group: str = ""
    password: str = ""
    pin_uid: bool = False
    shell: str | None = None
    home: str | None = None


@dataclass
class CronEntry:
    user: str
    schedule: list[str]
    command: str


class Analysis:
    def __init__(self, snapshot: Snapshot, baseline: Snapshot | None = None):
        self.snapshot = snapshot
        self.baseline = baseline
        self.distro = snapshot.distro
        self.notes: list[str] = []
        self.unchecked: list[str] = []

    @cached_property
    def platform_packages(self) -> set[str]:
        """The base system: kernels, bootloaders, cloud agents and the packages every install
        has, and everything they depend on."""
        packages = self.distro.packages
        seeds = [name for name, p in packages.items() if self.distro.is_platform(p)]
        closure: set[str] = set()
        while seeds:
            name = seeds.pop()
            if name in closure or name not in packages:
                continue
            closure.add(name)
            if not self.distro.is_metapackage(name):
                seeds.extend(packages[name].depends)
        return closure

    @cached_property
    def image_packages(self) -> set[str]:
        """Packages the OS image brought in, what the distro's metapackages depend on or
        recommend, and their dependencies."""
        packages = self.distro.packages
        seeds = [name for name, p in packages.items() if self.distro.is_image(p)]
        closure: set[str] = set()
        while seeds:
            name = seeds.pop()
            if name in closure or name not in packages:
                continue
            closure.add(name)
            seeds.extend(packages[name].depends)
            if self.distro.is_metapackage(name):
                seeds.extend(packages[name].recommends)
        return closure - self.platform_packages

    @cached_property
    def package_plan(self) -> dict[str, list[str]]:
        plan: dict[str, list[str]] = {
            "added": [],
            "image": [],
            "local": [],
            "held": [],
            "image_kept": [],
        }
        baseline_installed = None
        if self.baseline:
            before = self.baseline.image_packages_before
            baseline_installed = (
                before if before is not None else set(self.baseline.distro.packages)
            )
        for name, package in sorted(self.distro.packages.items()):
            if not package.manual or name in self.platform_packages:
                continue
            if package.held:
                plan["held"].append(name)
            elif name in self.image_packages:
                if baseline_installed is not None and name not in baseline_installed:
                    plan["image"].append(name)
                else:
                    plan["image_kept"].append(name)
            elif package.local and not self.origins_unknown:
                plan["local"].append(name)
            else:
                plan["added"].append(name)
        return plan

    @cached_property
    def origins_unknown(self) -> bool:
        """The package manager couldn't say where any package came from, eg apt without its
        package lists."""
        return not any(p.origins for p in self.distro.packages.values())

    @cached_property
    def third_party(self) -> dict[str, str]:
        result = {}
        for name, package in self.distro.packages.items():
            origins = package.origins
            if package.manual and origins and not any(map(self.distro.is_distro_origin, origins)):
                result[name] = origins[0].split()[0]
        return result

    @cached_property
    def no_recommends(self) -> bool:
        added = set(self.package_plan["added"])
        installs = [
            c["command"]
            for c in self.human_package_commands()
            if re.search(r"\binstall\b", c["command"])
            and added & set(re.split(r"[\s=]+", c["command"]))
        ]
        if installs:
            flag = self.distro.no_recommends_flag
            return sum(bool(flag.search(c)) for c in installs) * 2 > len(installs)
        packages = self.distro.packages
        groups = [g for p in packages.values() for g in p.recommends_groups]
        unsatisfied = sum(1 for g in groups if not g & packages.keys())
        return len(groups) >= 10 and unsatisfied > len(groups) * 0.3

    @cached_property
    def removed_packages(self) -> list[str]:
        removed: dict[str, str] = {}
        ever_installed: set[str] = set()
        for entry in self.distro.history:
            command = entry.commandline
            ever_installed.update(entry.installed)
            for name in entry.installed:
                removed.pop(name, None)
            if (
                not command
                or self.distro.automatic_commands.search(command)
                or " autoremove" in command
            ):
                continue
            words = set(re.split(r"[\s=]+", command))
            for name in entry.removed:
                if name in words:
                    removed[name] = entry.date
        return sorted(
            n for n in removed if n not in self.distro.packages and n not in ever_installed
        )

    def human_package_commands(self) -> list[dict[str, str]]:
        return [
            {"date": e.date, "command": e.commandline, "by": e.requested_by}
            for e in self.distro.history
            if e.commandline and not self.distro.automatic_commands.search(e.commandline)
        ]

    # Files

    def _ignored(self, path: str) -> bool:
        return bool(MACHINE_FILES.fullmatch(path) or self.distro.machine_files.fullmatch(path))

    def _created_at_install(self, path: str) -> bool:
        return bool(INSTALL_FILES.fullmatch(path) or self.distro.install_files.fullmatch(path))

    def _baseline_entry(self, path: str) -> Entry | None:
        if self.baseline is None or path in self.baseline.given_sources:
            return None
        return self.baseline.file(path)

    @cached_property
    def file_changes(self) -> list[FileChange]:
        snapshot, distro = self.snapshot, self.distro
        changes: list[FileChange] = []
        units = ("/usr/lib/systemd/system/", "/lib/systemd/system/")
        roots = ("/etc/", *units, "/usr/local/etc/", *distro.config_roots)
        for path, entry in sorted(snapshot.files.items()):
            if not path.startswith(roots) or entry.kind == "dir" or self._ignored(path):
                continue
            if (
                entry.kind == "link"
                and entry.target == "/dev/null"
                and SYSTEMD_FILES.fullmatch(path)
            ):
                continue
            if path in distro.diversions:
                self.notes.append(
                    f"{path} has a local {distro.package_manager} diversion: check why"
                )
            change = self._classify(path, entry)
            if change:
                changes.append(change)

        for path, (flags, conffile) in distro.verify.items():
            if (
                flags == "missing"
                and conffile
                and path.startswith("/etc/")
                and not self._ignored(path)
            ):
                changes.append(
                    FileChange(
                        path,
                        None,
                        "removed",
                        "deleted by hand: a conffile",
                        distro.owner_package(path),
                    )
                )

        if self.baseline:
            for path, entry in sorted(self.baseline.files.items()):
                if (
                    path.startswith(("/etc/",))
                    and entry.kind != "dir"
                    and path not in snapshot.files
                    and not self._ignored(path)
                    and not self._created_at_install(path)
                    and not SYSTEMD_FILES.fullmatch(path)
                    and path not in distro.verify
                    and path not in self.baseline.secret_paths
                    and self.baseline.distro.owner_package(path) in distro.packages
                ):
                    changes.append(
                        FileChange(
                            path,
                            None,
                            "removed",
                            "deleted by hand: a fresh install has it",
                            distro.owner_package(path),
                        )
                    )

        return changes

    def _classify(self, path: str, entry: Entry) -> FileChange | None:
        distro = self.distro
        base = self._baseline_entry(path)
        if path in self.snapshot.secret_paths:
            return None
        if path in distro.owned:
            flags = distro.verify.get(path, ("", False))[0]
            if len(flags) >= 3 and flags[2] == "5":
                package = distro.owner_package(path)
                kind = "conffile" if distro.verify[path][1] else "file"
                return FileChange(
                    path, entry, "edited", f"edited by hand: a {kind} from {package}", package
                )
            return None
        managed = distro.managed_configs.get(path)
        if managed:
            if entry.data is not None and hashlib.md5(entry.data).hexdigest() != managed.md5:
                return FileChange(
                    path,
                    entry,
                    "edited",
                    f"edited by hand: from {managed.package}, managed by {managed.manager}",
                    managed.package,
                )
            return None
        if base is not None:
            if entry.same_as(base):
                return None
            return FileChange(
                path,
                entry,
                "edited",
                "differs from a fresh install with the same packages",
                distro.owner_package(path),
            )
        if self._created_at_install(path):
            self.unchecked.append(path)
            return None
        return FileChange(
            path, entry, "added", "added by hand: no package owns it", distro.owner_package(path)
        )

    @cached_property
    def modified_outside_etc(self) -> list[str]:
        return sorted(
            path
            for path, (flags, _conffile) in self.distro.verify.items()
            if len(flags) >= 3 and flags[2] == "5" and not path.startswith("/etc/")
        )

    @cached_property
    def config_directories(self) -> list[Entry]:
        result = []
        for path, entry in sorted(self.snapshot.files.items()):
            if entry.kind != "dir" or not path.startswith("/etc/") or path in self.distro.owned:
                continue
            if (entry.user, entry.group, entry.mode & 0o7777) == ("root", "root", 0o755):
                continue
            if entry.same_as(self._baseline_entry(path)) or self._ignored(path + "/x"):
                continue
            result.append(entry)
        return result

    @cached_property
    def left_out_files(self) -> list[Entry]:
        result = []
        for path in sorted(self.snapshot.secret_paths):
            entry = self.snapshot.files.get(path)
            if entry is None or self._ignored(path) or path.startswith("/etc/letsencrypt/"):
                continue
            if self.baseline and path in self.baseline.secret_paths:
                continue
            result.append(entry)
        return result

    @cached_property
    def secret_files(self) -> list[Entry]:
        return [e for e in self.left_out_files if not PASSWORD_BACKUP.fullmatch(e.path)]

    @cached_property
    def password_backups(self) -> list[Entry]:
        """Copies of /etc/shadow (shadow.bak...): leftovers, not something to recreate."""
        return [e for e in self.left_out_files if PASSWORD_BACKUP.fullmatch(e.path)]

    # Accounts

    @cached_property
    def group_changes(self) -> list[Group]:
        snapshot, baseline = self.snapshot, self.baseline
        gid_min = snapshot.login_defs["GID_MIN"]
        used = {u.group for u in self.user_changes if u.new} | self.owners[1]
        used.update(g for u in self.user_changes for g in u.groups)
        result = []
        for name, group in sorted(snapshot.groups.items(), key=lambda g: g[1].gid):
            if baseline is not None:
                if name in baseline.groups:
                    continue
            elif group.gid < 100 or group.gid >= 65534:
                continue
            elif group.gid < gid_min and name not in used:
                continue
            result.append(group)
        return result

    @cached_property
    def user_changes(self) -> list[UserChange]:
        snapshot, baseline = self.snapshot, self.baseline
        gid_names = {g.gid: g.name for g in snapshot.groups.values()}
        result = []
        for name, account in sorted(snapshot.accounts.items(), key=lambda a: a[1].uid):
            groups = sorted(g.name for g in snapshot.groups.values() if name in g.members)
            keys = self.authorized_keys(account)
            base = baseline.accounts.get(name) if baseline else None
            if baseline is not None and base is not None:
                base_groups = {g.name for g in baseline.groups.values() if name in g.members}
                added = sorted(set(groups) - base_groups)
                new_keys = [k for k in keys if k not in self.authorized_keys(base, baseline)]
                shell = account.shell if account.shell != base.shell else None
                home = account.home if account.home != base.home else None
                if added or new_keys or shell or home:
                    result.append(
                        UserChange(account, False, added, new_keys, shell=shell, home=home)
                    )
                continue
            human = snapshot.is_human(account) and account.uid != 65534
            app_home = account.home.startswith(("/home/", "/opt/", "/srv/", "/var/www"))
            # Every install has these. Without a baseline, so do system users that nothing in the
            # deploy belongs to: they're taken to be a package's.
            if (
                account.uid < 100
                or account.uid >= 65534
                or not (baseline or human or app_home or name in self.owners[0])
            ):
                if groups or keys:
                    result.append(UserChange(account, False, groups, keys))
                continue
            result.append(
                UserChange(
                    account=account,
                    new=True,
                    groups=groups,
                    keys=keys,
                    group=gid_names.get(account.gid, str(account.gid)),
                    password=snapshot.password_status.get(name, ""),
                    pin_uid=human,
                    shell=account.shell,
                    home=account.home,
                )
            )
        return result

    @cached_property
    def image_ids(self) -> tuple[dict[int, str], dict[int, str]]:
        if self.baseline is None:
            return {}, {}
        return (
            {a.uid: a.name for a in self.baseline.accounts.values()},
            {g.gid: g.name for g in self.baseline.groups.values()},
        )

    @cached_property
    def owners(self) -> tuple[set[str], set[str]]:
        """The users and groups the deploy's files, directories, applications and cron jobs
        belong to."""
        entries = [c.entry for c in self.file_changes if c.entry and c.entry.kind != "link"]
        entries += self.config_directories + self.app_directories + self.usr_local_files[0]
        repos = self.snapshot.git_repos
        users = {e.user for e in entries} | {e.user for e in self.cron_entries[0]}
        users |= {r.owner for r in repos} | {v.owner for v in self.snapshot.venvs.values()}
        return users, {e.group for e in entries} | {r.group for r in repos}

    def authorized_keys(self, account: Account, snapshot: Snapshot | None = None) -> list[str]:
        snapshot = snapshot or self.snapshot
        keys = []
        for name in (".ssh/authorized_keys", ".ssh/authorized_keys2"):
            text = snapshot.read_text(posixpath.join(account.home, name)) or ""
            keys += [
                line.strip()
                for line in text.splitlines()
                if line.strip() and not line.startswith("#")
            ]
        return keys

    @cached_property
    def dotfiles(self) -> list[tuple[Entry, str]]:
        snapshot, baseline = self.snapshot, self.baseline
        changed = {c.account.name for c in self.user_changes}
        result = []
        for account in sorted(snapshot.accounts.values(), key=lambda a: a.uid):
            existing = baseline is not None and account.name in baseline.accounts
            if account.name not in changed and not existing:
                continue
            home = account.home.rstrip("/")
            if not home or home == "/nonexistent":
                continue
            for path, entry in sorted(snapshot.files.items()):
                if not path.startswith(home + "/") or entry.kind != "file":
                    continue
                if path in snapshot.secret_paths:
                    continue
                name = path[len(home) + 1 :]
                if name.startswith(".ssh/authorized_keys") or name in (
                    ".bash_history",
                    ".zsh_history",
                ):
                    continue
                if existing:
                    reference = baseline.file(path)
                else:
                    reference = snapshot.file(f"/etc/skel/{name}")
                if reference is not None and reference.digest == entry.digest:
                    continue
                result.append((entry, account.name))
        return result

    @cached_property
    def cron_entries(self) -> tuple[list[CronEntry], list[str]]:
        entries, env = [], []
        base_crontabs = self.baseline.crontabs if self.baseline else {}
        for user, text in sorted(self.snapshot.crontabs.items()):
            base_lines = set(base_crontabs.get(user, "").splitlines())
            for line in text.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or line in base_lines:
                    continue
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", stripped):
                    env.append(f"{user}: {stripped}")
                    continue
                if stripped.startswith("@"):
                    special, *command = stripped.split(None, 1)
                    entries.append(CronEntry(user, [special], "".join(command)))
                    continue
                parts = stripped.split(None, 5)
                if len(parts) == 6:
                    entries.append(CronEntry(user, parts[:5], parts[5]))
        return entries, env

    # systemd

    @cached_property
    def unit_links(self) -> dict[str, str]:
        links = {}
        for path, entry in self.snapshot.files.items():
            match = re.fullmatch(r"/etc/systemd/system/([^/]+\.(?:wants|requires))/([^/]+)", path)
            if match and entry.kind == "link":
                links[f"{match.group(1)}/{match.group(2)}"] = match.group(2)
        return links

    def _unit_package(self, unit: str) -> str | None:
        template = re.sub(r"@[^.]+\.", "@.", unit)
        for directory in ("/etc/systemd/system/", "/usr/lib/systemd/system/"):
            for name in (unit, template):
                packages = self.distro.owned.get(directory + name)
                if packages:
                    return sorted(packages)[0]
        return None

    @cached_property
    def unit_changes(self) -> dict[str, list[str]]:
        snapshot, baseline = self.snapshot, self.baseline
        package_enabled = self.distro.package_enabled_units
        enabled, disabled, masked = set(), set(), set()
        base_links = set()
        if baseline is not None:
            base_links = set(Analysis(baseline).unit_links)
        for link, unit in self.unit_links.items():
            if link in package_enabled or link in base_links:
                continue
            package = self._unit_package(unit)
            if (
                baseline is None
                and package
                and (package in self.platform_packages or package in self.image_packages)
            ):
                continue
            if package in self.platform_packages and package not in baseline.distro.packages:
                self.notes.append(
                    f"{unit} was enabled by hand, but {package} is part of the base system, which "
                    "the deploy doesn't install, and a fresh image doesn't have it: enable it on "
                    "servers that do"
                )
                continue
            enabled.add(unit)
        links = set(self.unit_links)
        for link in package_enabled:
            # deb-systemd-helper records aliases (syslog.service) without a target
            if "/" not in link:
                continue
            unit = link.split("/")[-1]
            enabled_fresh = baseline is None or link in base_links
            if link not in links and enabled_fresh and not unit.endswith(".target"):
                disabled.add(unit)
        for path, entry in snapshot.files.items():
            match = re.fullmatch(r"/etc/systemd/system/([^/]+)", path)
            if match and entry.kind == "link" and entry.target == "/dev/null":
                unit = match.group(1)
                base = self._baseline_entry(path)
                package_masked = unit in self.distro.package_masked_units
                if not package_masked and not (base and base.target == "/dev/null"):
                    masked.add(unit)
        return {
            "enabled": sorted(enabled),
            "disabled": sorted(disabled - masked - enabled),
            "masked": sorted(masked),
        }

    @cached_property
    def running_not_enabled(self) -> list[str]:
        enabled = set(self.unit_links.values())
        result = []
        for unit, (_load, active, _sub) in self.snapshot.runtime_units.items():
            if not unit.endswith(".service") or active != "active":
                continue
            path = f"/etc/systemd/system/{unit}"
            if path in self.snapshot.files and unit not in enabled:
                result.append(unit)
        return sorted(result)

    def services_for(self, path: str, package: str | None) -> list[str]:
        enabled = set(self.unit_links.values()) | set(self.unit_changes["enabled"])
        drop_in = re.fullmatch(r"/etc/systemd/system/([^/]+\.service)\.d/[^/]+", path)
        if drop_in:
            unit = drop_in.group(1)
            running = self.snapshot.runtime_units.get(unit, ("", "", ""))[1] == "active"
            return [unit] if unit in enabled or running else []
        if (
            path.startswith("/etc/systemd/")
            or self.distro.source_files.fullmatch(path)
            or OTHER_PROGRAMS_CONFIGS.fullmatch(path)
        ):
            return []
        candidates = []
        if package:
            for owned, packages in self.distro.owned.items():
                if package in packages and re.fullmatch(
                    r"/usr/lib/systemd/system/[^/@]+\.service", owned
                ):
                    unit = owned.rsplit("/", 1)[1]
                    if unit in enabled:
                        candidates.append(unit)
        else:
            for unit in enabled:
                if (
                    unit.endswith(".service")
                    and f"/etc/systemd/system/{unit}" in self.snapshot.files
                ):
                    candidates.append(unit)
        tokens = set(re.split(r"[/._-]+", path.lower())) - GENERIC_TOKENS
        tokens = {t for t in tokens if not t.isdigit() and len(t) > 1}
        matched = []
        for unit in sorted(set(candidates)):
            unit_tokens = (
                set(re.split(r"[._-]+", unit.removesuffix(".service").lower())) - GENERIC_TOKENS
            )
            if tokens & unit_tokens or any(
                t.startswith(u) or u.startswith(t)
                for t in tokens
                for u in unit_tokens
                if len(u) > 2
            ):
                matched.append(unit)
        direct = path in self.distro.owned or path in self.distro.managed_configs
        if not matched and len(set(candidates)) == 1 and direct:
            matched = list(set(candidates))
        return matched

    # Small settings

    @cached_property
    def alternatives(self) -> dict[str, str]:
        base = self.baseline.alternatives if self.baseline else {}
        return {
            name: target
            for name, (mode, target) in sorted(self.snapshot.alternatives.items())
            if mode == "manual" and base.get(name) != (mode, target)
        }

    @cached_property
    def selinux(self) -> SELinux:
        current = self.snapshot.selinux
        base = self.baseline.selinux if self.baseline else SELinux()
        # Enforcing is the default wherever SELinux is
        mode = current.mode if current.mode not in (None, "enforcing", base.mode) else None
        return SELinux(
            mode,
            {k: v for k, v in current.booleans.items() if base.booleans.get(k) != v},
            {k: v for k, v in current.ports.items() if base.ports.get(k, "") != v},
            {k: v for k, v in current.file_contexts.items() if base.file_contexts.get(k, "") != v},
        )

    @cached_property
    def timezone(self) -> str | None:
        entry = self.snapshot.file("/etc/localtime")
        if not entry or entry.kind != "link" or "zoneinfo/" not in (entry.target or ""):
            return None
        zone = entry.target.split("zoneinfo/", 1)[1]
        base = self._baseline_entry("/etc/localtime")
        if base and base.target and "zoneinfo/" in base.target:
            return None if zone == base.target.split("zoneinfo/", 1)[1] else zone
        return None if zone in ("UTC", "Etc/UTC") else zone

    @cached_property
    def locale_lines(self) -> dict[str, str]:
        """Locales enabled by hand, with their /etc/locale.gen lines."""

        def enabled(snapshot: Snapshot | None) -> dict[str, str]:
            text = snapshot.read_text("/etc/locale.gen") if snapshot else None
            return {
                line.split()[0]: " ".join(line.split())
                for line in (text or "").splitlines()
                if line.strip() and not line.startswith("#")
            }

        defaults = set(enabled(self.baseline)) if self.baseline else {"C.UTF-8", "en_US.UTF-8"}
        lines = enabled(self.snapshot)
        return {name: lines[name] for name in sorted(lines) if name not in defaults}

    @property
    def locales(self) -> list[str]:
        return list(self.locale_lines)

    @cached_property
    def hosts_entries(self) -> list[tuple[str, list[str]]]:
        """Names for each address in /etc/hosts. server.etc_hosts sets every name an address
        has, so those on several lines are merged, as pyinfra's EtcHosts fact does."""
        return self._hosts[0]

    @cached_property
    def own_address_hosts(self) -> list[tuple[str, list[str]]]:
        """Other names on the address /etc/hosts gives the server's own name. The new server's
        address will differ, so they need a decision."""
        return self._hosts[1]

    @cached_property
    def _hosts(self) -> tuple[list[tuple[str, list[str]]], list[tuple[str, list[str]]]]:
        def entries(snapshot: Snapshot | None) -> dict[str, list[str]]:
            result: dict[str, list[str]] = {}
            text = snapshot.read_text("/etc/hosts") if snapshot else None
            for line in (text or "").splitlines():
                parts = line.split("#")[0].split()
                if len(parts) >= 2:
                    ip, names = parts[0], result.get(parts[0], [])
                    result[ip] = list(dict.fromkeys(names + parts[1:]))
            return result

        def own(name: str) -> bool:
            return name in (hostname, short) or name.startswith((f"{short}.", "localhost", "ip6-"))

        hostname = self.snapshot.info.get("hostname", "")
        short = hostname.split(".")[0]
        base = entries(self.baseline)
        others, beside_own = [], []
        for ip, names in entries(self.snapshot).items():
            if base.get(ip) == names or ip.startswith(("127.", "::1", "fe00", "ff0", "ff02")):
                continue
            rest = [name for name in names if not own(name)]
            if rest == names:
                others.append((ip, names))
            elif rest:
                beside_own.append((ip, rest))
        return others, beside_own

    @cached_property
    def fstab_extra(self) -> list[str]:
        result = []
        for line in (self.snapshot.read_text("/etc/fstab") or "").splitlines():
            parts = line.split()
            if len(parts) < 3 or line.lstrip().startswith("#"):
                continue
            if parts[1] in ("/", "/boot", "/boot/efi", "none", "swap") or parts[2] == "swap":
                continue
            result.append(line.strip())
        return result

    # Applications

    @cached_property
    def app_directories(self) -> list[Entry]:
        roots = ("/opt", "/srv", "/var/www", "/usr/local/src")
        base = self.baseline.listing if self.baseline else {}
        skip = set(self.snapshot.venvs) | {r.path for r in self.snapshot.git_repos}
        result = []
        for path, entry in sorted(self.snapshot.listing.items()):
            if entry.kind != "dir" or not any(path.startswith(r + "/") for r in roots):
                continue
            depth = max(
                path.count("/") - next(r.count("/") for r in roots if path.startswith(r + "/")), 0
            )
            if depth > 2 or any(path == s or path.startswith(s + "/") for s in skip):
                continue
            if path in base and entry.same_as(base[path]):
                continue
            result.append(entry)
        return result

    @cached_property
    def usr_local_files(self) -> tuple[list[Entry], list[Entry], list[str]]:
        scripts, links, skipped = [], [], []
        base = self.baseline.files if self.baseline else {}
        for path, entry in sorted(self.snapshot.files.items()):
            if not re.fullmatch(r"/usr/local/s?bin/[^/]+", path) or entry.same_as(base.get(path)):
                continue
            if path in self.snapshot.secret_paths:
                continue
            text = entry.text() or ""
            if entry.kind == "file" and "sys.argv[0] = re.sub(" in text:
                skipped.append(f"{path} (a pip entry point)")
                continue
            scripts.append(entry)
        for path, entry in sorted(self.snapshot.listing.items()):
            if not re.fullmatch(r"/usr/local/s?bin/[^/]+", path) or entry.kind != "link":
                continue
            if "node_modules" in (entry.target or ""):
                skipped.append(f"{path} (an npm package's command)")
                continue
            if path in (self.baseline.listing if self.baseline else {}):
                continue
            links.append(entry)
        return scripts, links, skipped

    @cached_property
    def unknown_binaries(self) -> list[Entry]:
        base = self.baseline.binaries if self.baseline else {}
        return [e for p, e in sorted(self.snapshot.binaries.items()) if not e.same_as(base.get(p))]

    @cached_property
    def not_converted(self) -> list[dict]:
        roots = (
            "/opt",
            "/srv",
            "/var/www",
            "/usr/local/lib",
            "/usr/local/share",
            "/usr/local/src",
            "/home",
            "/root",
        )
        covered = (
            set(self.snapshot.venvs)
            | {r.path for r in self.snapshot.git_repos}
            | {"/usr/local/lib/node_modules"}
            | {root.rstrip("/") for root in self.distro.config_roots}
        )
        base = self.baseline.listing if self.baseline else {}
        captured = set(self.snapshot.files)
        groups: dict[str, dict] = {}
        for path, entry in self.snapshot.listing.items():
            if entry.kind == "dir" or path in captured or path in base:
                continue
            if any(path == c or path.startswith(c + "/") for c in covered):
                continue
            if re.match(r"/usr/local/lib/python3[\d.]*/dist-packages/", path):
                continue
            root = next((r for r in roots if path.startswith(r + "/")), None)
            if root is None:
                continue
            parts = path[len(root) + 1 :].split("/")
            depth = 2 if root == "/home" else 1
            if root in ("/home", "/root") and any(
                p.startswith(".") for p in parts[depth - 1 : depth]
            ):
                continue
            key = "/".join([root, *parts[:depth]])
            group = groups.setdefault(
                key, {"path": key, "files": 0, "bytes": 0, "newest": 0.0, "paths": []}
            )
            group["paths"].append(path)
            group["files"] += 1
            group["bytes"] += entry.size
            group["newest"] = max(group["newest"], entry.mtime)
        return sorted(groups.values(), key=lambda g: g["path"])

    @cached_property
    def manual_processes(self) -> list[dict]:
        if not self.snapshot.systemd_running:
            return []
        result = []
        for process in self.snapshot.processes:
            cgroup = process["cgroup"]
            if "/session-" not in cgroup or process["seconds"] < 3600:
                continue
            program = process["command"].split()[0].rsplit("/", 1)[-1]
            if NOISE_PROCESSES.fullmatch(program) or process["command"].startswith("["):
                continue
            result.append(process)
        return result

    def history_hints(self) -> list[str]:
        pattern = re.compile(
            rf"\b({self.distro.history_commands}|curl .*\|\s*(ba)?sh|wget .*\|\s*(ba)?sh"
            r"|make install|pip3? install|npm (install|i) -g|git clone"
            r"|systemctl (enable|disable|mask)"
            r"|useradd|adduser|usermod|crontab -e|certbot|ufw |iptables |update-alternatives"
            r"|ln -s|snap install|docker (run|compose))"
        )
        hints = []
        for path, text in sorted(self.snapshot.history_files().items()):
            for line in text.splitlines():
                if pattern.search(line) and not (redact(line)[1] or unparsed_secret(line)):
                    hints.append(f"{path}: {line.strip()}")
        return hints
