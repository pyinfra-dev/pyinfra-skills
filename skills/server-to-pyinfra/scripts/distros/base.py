from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from snapshot_lib import Analysis, Snapshot


@dataclass
class Package:
    name: str
    version: str
    arch: str
    depends: set[str]
    recommends: set[str]
    recommends_groups: list[set[str]] = field(default_factory=list)
    manual: bool = False
    held: bool = False
    # Repositories the installed version is available from, or failing that, other versions
    origins: list[str] = field(default_factory=list)
    # Not available from the server's enabled repositories: installed from a package file, or
    # from a repository it no longer has
    local: bool = False
    # The repositories only have other versions now
    outdated: bool = False


@dataclass
class HistoryEntry:
    date: str
    commandline: str
    requested_by: str
    installed: list[str]
    removed: list[str]


@dataclass
class ManagedConfig:
    """A config file a package manages outside the package database, as it last wrote it."""

    package: str
    md5: str
    manager: str


# (paths, operation name, command, needs a real machine)
FollowUp = tuple[re.Pattern, str, str, bool]


class Distro:
    family: str
    package_manager: str
    package_tool: str  # the command people run, and the pyinfra operations module
    installed_packages_command: list[str]
    crontab_dir: str
    config_roots: tuple[str, ...] = ()  # beyond /etc, where package and config files live
    machine_files: re.Pattern
    install_files: re.Pattern
    source_files: re.Pattern
    repository_files: re.Pattern
    automatic_commands: re.Pattern
    history_commands: str
    no_recommends_flag: re.Pattern
    saved_firewall_paths: tuple[str, ...] = ()
    # What the package manager needs installed before it can use https sources
    https_packages: tuple[str, ...] = ()
    follow_ups: tuple[FollowUp, ...] = ()

    sources_section: str
    refresh_operation: str | None = None
    origins_unknown_note: str = ""

    # Read from the snapshot by each family
    packages: dict[str, Package]
    verify: dict[str, tuple[str, bool]]
    history: list[HistoryEntry]
    package_enabled_units: set[str]
    package_masked_units: set[str]

    def __init__(self, snapshot: Snapshot):
        self.snapshot = snapshot

    @cached_property
    def owned(self) -> dict[str, set[str]]:
        owned: dict[str, set[str]] = {}
        for row in self.snapshot.tsv("packages/owned.tsv"):
            if len(row) == 2:
                owned.setdefault(self.snapshot.canonical(row[1]), set()).add(row[0])
        return owned

    def owner_package(self, path: str) -> str | None:
        """The package owning PATH, or the only package owning its nearest owned directory."""
        exact = True
        while path not in ("/", ""):
            packages = self.owned.get(path)
            if packages:
                return sorted(packages)[0] if exact or len(packages) == 1 else None
            path = posixpath.dirname(path)
            exact = False
        return None

    @cached_property
    def repository_packages(self) -> set[str]:
        """Packages that add a repository, like epel-release."""
        return {
            package
            for path, packages in self.owned.items()
            if self.repository_files.fullmatch(path)
            for package in packages
        }

    @cached_property
    def managed_configs(self) -> dict[str, ManagedConfig]:
        return {}

    @cached_property
    def diversions(self) -> set[str]:
        return set()

    @cached_property
    def network_config(self) -> list[str]:
        return []

    @cached_property
    def foreign_packages(self) -> list[str]:
        """Installed packages for an architecture other than the server's own, as name:arch."""
        return []

    @property
    def pep668(self) -> bool:
        return False

    def is_platform(self, package: Package) -> bool:
        """Kernels, bootloaders, cloud agents and the like: never part of a deploy."""
        raise NotImplementedError

    def is_image(self, package: Package) -> bool:
        """Came with the OS image rather than being installed by someone."""
        raise NotImplementedError

    def is_metapackage(self, name: str) -> bool:
        return False

    def is_distro_origin(self, origin: str) -> bool:
        raise NotImplementedError

    def install_arguments(self, analysis: Analysis) -> dict:
        return {}

    def pinned(self, package: Package) -> str:
        raise NotImplementedError

    def hold_command(self, name: str) -> str | None:
        raise NotImplementedError

    def local_package_todo(self, package: Package) -> str:
        raise NotImplementedError
