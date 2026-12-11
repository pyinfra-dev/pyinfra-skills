"""
What differs between distribution families, for server-to-pyinfra. One module per family.

A Distro reads the package manager's records from a snapshot: which packages were installed
on purpose, which files packages own and which of those were changed, and what the package
manager did and when. It knows which packages make up the OS itself, which files the OS
manages on its own, and which pyinfra operations and commands manage packages there.

snapshot.sh records the family in snapshot/info and runs that family's <family>_packages
function, which writes the records its class here reads. Everything in snapshot_lib.py works
the same on every family.
"""

from distros.base import Distro, HistoryEntry, ManagedConfig, Package
from distros.debian import Debian
from distros.redhat import RedHat

DISTROS: dict[str, type[Distro]] = {d.family: d for d in (Debian, RedHat)}

__all__ = ["DISTROS", "Distro", "HistoryEntry", "ManagedConfig", "Package"]
