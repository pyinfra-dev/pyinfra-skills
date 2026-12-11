#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml>=6", "jinja2>=3"]
# ///
"""
Convert an Ansible playbook (with its roles, includes, vars, templates and an
INI inventory) into a pyinfra project.

Only the mechanical part is done here: modules with a clear pyinfra operation,
handlers (as `_if=any_changed(...)`), `register` + `when: x.changed` (as `_if`),
`become`, simple loops, simple conditions and plain `{{ var }}` references. Anything
else becomes a call to `TODO(...)`, which raises, so the deploy can't run until a
person or an agent has dealt with it.

    convert_ansible.py site.yml --inventory hosts.ini --output-dir pyinfra/

Writes deploy.py, group_data/*.py, inventory.py, and copies templates and files.
A summary goes to stderr, and to --report as JSON.
"""

from __future__ import annotations

import argparse
import ast
import builtins
import codecs
import json
import keyword
import re
import shlex
import shutil
import sys
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Any

import jinja2
import jinja2.meta
import yaml
from jinja2 import nodes

# Keys on a task that aren't the module
TASK_KEYWORDS = {
    "name", "when", "register", "become", "become_user", "become_method", "loop",
    "loop_control", "notify", "tags", "vars", "ignore_errors", "changed_when", "failed_when",
    "delegate_to", "run_once", "environment", "args", "no_log", "until", "retries", "delay",
    "check_mode", "diff", "listen", "any_errors_fatal", "throttle", "timeout", "module_defaults",
    "debugger", "collections", "connection", "local_action", "become_flags", "ignore_unreachable",
    "with_items", "with_list", "with_dict", "with_fileglob", "with_together", "with_nested",
    "with_subelements", "with_sequence", "with_first_found", "with_lines", "with_indexed_items",
    "block", "rescue", "always", "remote_user",
}  # fmt: skip

# Keywords that blocks, includes, roles and plays pass down to their tasks
INHERITED = (
    "delegate_to", "run_once", "environment", "ignore_errors", "become_method", "check_mode",
    "connection", "module_defaults", "vars", "remote_user",
)  # fmt: skip
PLAY_KEYS = {
    "hosts", "name", "become", "become_user", "vars", "vars_files", "tasks", "pre_tasks",
    "post_tasks", "roles", "handlers", "gather_facts", "tags", "serial", "any_errors_fatal",
    "connection", "remote_user",
}  # fmt: skip
ROLE_KEYWORDS = TASK_KEYWORDS | {"role"}
EXPRESSION_KEYWORDS = ("when", "changed_when", "failed_when", "until")
UNSUPPORTED_LOOPS = (
    "with_dict", "with_fileglob", "with_together", "with_nested", "with_subelements",
    "with_sequence", "with_first_found", "with_lines", "with_indexed_items",
)  # fmt: skip

# Ansible facts with a pyinfra fact that doesn't change during a deploy
FACTS = {
    # Ansible's is the short name, Hostname is `uname -n`, which can be the FQDN
    "ansible_hostname": ("server", "Hostname", "host.get_fact(Hostname).split('.')[0]"),
    "ansible_distribution_major_version": (
        "server",
        "LinuxDistribution",
        "str(host.get_fact(LinuxDistribution)['major'])",
    ),
    "ansible_architecture": ("server", "Arch", "host.get_fact(Arch)"),
    "ansible_kernel": ("server", "KernelVersion", "host.get_fact(KernelVersion)"),
}
# ansible_distribution values that pyinfra's LinuxName fact reports the same way
DISTRIBUTIONS = {"Alpine", "CentOS", "Debian", "Fedora", "Gentoo", "RedHat", "Ubuntu"}
MAGIC_VARS = {
    "inventory_hostname", "inventory_hostname_short", "groups", "group_names", "hostvars",
    "play_hosts", "omit", "item", "role_path", "playbook_dir",
}  # fmt: skip

# Inventory variables with a pyinfra equivalent
INVENTORY_VARS = {
    "ansible_host": "ssh_hostname",
    "ansible_ssh_host": "ssh_hostname",
    "ansible_port": "ssh_port",
    "ansible_ssh_port": "ssh_port",
    "ansible_user": "ssh_user",
    "ansible_ssh_user": "ssh_user",
    "ansible_ssh_private_key_file": "ssh_key",
    "ansible_become": "_sudo",
    "ansible_become_user": "_sudo_user",
}
SECRET_VARS = {
    "ansible_password", "ansible_ssh_pass", "ansible_sudo_pass", "ansible_become_password",
    "ansible_become_pass",
}  # fmt: skip

# The order Ansible tries these in group_vars/ and host_vars/, and in a role's vars/ and defaults/
VARS_EXTENSIONS = ("", ".yml", ".yaml", ".json")
ROLE_VARS_EXTENSIONS = (".yml", ".yaml", ".json", "")

PACKAGE_MODULES = {"apt", "package", "dnf", "yum", "apk", "pip"}
# Module options that decide what the conversion emits, so they can't be left to runtime
FLAGS = {
    "state", "update_cache", "install_recommends", "purge", "autoremove", "upgrade", "force",
    "remote_src", "recurse", "system", "append", "create_home", "createhome", "enabled",
    "daemon_reload", "daemon_reexec", "masked", "accept_hostkey", "recursive", "update",
    "disable_gpg_check",
}  # fmt: skip
ERE_SPECIAL = re.compile(r"([.\[\]()*+?{}|^$\\])")
PYTHON_ONLY_REGEX = re.compile(r"\\[dDAZtnrfvx]|\(\?|[*+?}]\?")
TEMPLATE_ARGUMENTS = {
    "src", "dest", "user", "group", "mode", "create_remote_dir", "jinja_env_kwargs", "name",
    "host", "state", "inventory",
}  # fmt: skip
# Names in deploy.py that a registered variable mustn't shadow
RESERVED_NAMES = {
    "host", "config", "notify", "TODO", "any_changed", "StringIO", "LinuxName", "shlex", "files",
    "server", "apt", "apk", "dnf", "yum", "pip", "git", "systemd",
    *(fact for _, fact, _ in FACTS.values()),
}  # fmt: skip
# Names host.data resolves itself (pyinfra.api.host.HostData), hiding a variable of that name
HOST_DATA_ATTRIBUTES = {"host", "datas", "override_datas", "get", "dict"}
CONNECTION_KEYS = set(INVENTORY_VARS.values())
EVERY_HOST = {"all", "*"}
COMPARISONS = {
    "eq": "==", "ne": "!=", "in": "in", "notin": "not in", "lt": "<", "lteq": "<=", "gt": ">",
    "gteq": ">=",
}  # fmt: skip
RESULT_TESTS = {
    "changed": "did_change", "change": "did_change", "succeeded": "did_succeed",
    "success": "did_succeed", "failed": "did_error", "failure": "did_error",
}  # fmt: skip
RESULT_ATTRIBUTES = {"changed": "did_change", "failed": "did_error"}
NEGATED = {
    "did_change": "did_not_change", "did_not_change": "did_change", "did_succeed": "did_error",
    "did_error": "did_succeed",
}  # fmt: skip
TODO_FUNCTION = [
    "def TODO(note: str) -> None:  # TODO(convert): remove once nothing calls it",
    '    raise NotImplementedError(f"Unresolved conversion: {note}")',
]
CRON_NOTE = (
    "cron: jobs are matched by command, not name, so the entries Ansible made (under "
    "'#Ansible: <name>') are updated instead of duplicated. Changing a job's command adds a new "
    "entry: remove the old one"
)
YUM_NOTE = (
    "yum: update_cache isn't converted: yum refreshes expired metadata itself (yum 3 has no "
    "--refresh, and update=True would upgrade every package)"
)
# Host data pyinfra reads as SSH settings (ConnectorData in pyinfra.connectors.ssh) or as
# global arguments (pyinfra.api.arguments)
PYINFRA_DATA_KEYS = {
    *("ssh_allow_agent", "ssh_config_file", "ssh_connect_retries", "ssh_connect_retry_max_delay"),
    *("ssh_connect_retry_min_delay", "ssh_file_transfer_protocol", "ssh_forward_agent"),
    *("ssh_hostname", "ssh_key", "ssh_key_password", "ssh_known_hosts_file", "ssh_look_for_keys"),
    *("ssh_paramiko_connect_kwargs", "ssh_password", "ssh_port", "ssh_strict_host_key_checking"),
    *("ssh_user", "_chdir", "_continue_on_error", "_doas", "_doas_user", "_dzdo", "_dzdo_user"),
    *("_env", "_get_pty", "_if", "_ignore_errors", "_parallel", "_preserve_su_env"),
    *("_preserve_sudo_env", "_retries", "_retry_delay", "_retry_until", "_run_once", "_serial"),
    *("_shell_executable", "_stdin", "_su_password", "_su_shell", "_su_user"),
    *("_success_exit_codes", "_sudo", "_sudo_password", "_sudo_set_home", "_sudo_user"),
    *("_temp_dir", "_timeout", "_use_su_login", "_use_sudo_login"),
}
GIT_NOTE = (
    "git: Ansible clones submodules unless recursive is false. git.repo's update_submodules "
    "isn't set because it runs on every deploy: add update_submodules=True and "
    "recursive_submodules=True for repos with submodules"
)
APT_CACHE_NOTE = (
    "apt: the deploy updates the apt cache more than once, and cache_time=3600 skips an update "
    "when the lists are less than an hour old. Drop cache_time where an update has to see a "
    "source added earlier in the deploy"
)
TAGS_NOTE = (
    "tags aren't converted: every tagged task runs. Split the deploy into files, or guard the "
    "tasks with host.data flags"
)
NEVER_TAG = (
    "tags: never: Ansible only runs this when one of its tags is asked for. Drop it, or guard "
    "it with a host.data flag"
)
COMMAND_NOTE = (
    "command: {}: Ansible's command module passes *, |, > and the like to the program as they "
    "are, server.shell lets the shell interpret them"
)
LINEINFILE_NOTE = (
    "lineinfile: files.line replaces every line its regexp matches, where Ansible only replaces "
    "the last one. Check each regexp can only match one line"
)
JINJA = jinja2.Environment()
JINJA_BUILTIN_FILTERS = set(JINJA.filters)


class Unsupported(Exception):
    """A task or argument without a mechanical translation."""


class Raw(str):
    """Python source to emit as-is."""


class Vault(str):
    pass


class Unsafe(str):
    """A `!unsafe` string, which Ansible doesn't template."""


class Undefined:
    """What a variable resolves to in a play or role that doesn't define it."""

    def __repr__(self) -> str:
        return "no value"


UNDEFINED = Undefined()


class Loader(yaml.SafeLoader):
    pass


Loader.add_constructor("!vault", lambda loader, node: Vault(loader.construct_scalar(node)))
Loader.add_constructor("!unsafe", lambda loader, node: Unsafe(loader.construct_scalar(node)))


def py(value: Any) -> str:
    if isinstance(value, Raw):
        return str(value)
    if value is None or isinstance(value, bool) or isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(py(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{py(str(k))}: {py(v)}" for k, v in value.items()) + "}"
    return py(str(value))


def truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("yes", "true", "1", "on")
    return bool(value)


def falsy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("no", "false", "0", "off")
    return value is False


def load_yaml(path: Path) -> Any:
    text = path.read_text()
    if text.lstrip().startswith("$ANSIBLE_VAULT"):
        return Vault(text)
    return yaml.load(text, Loader=Loader)


def find_main(directory: Path, name: str = "main") -> Path | None:
    candidates = (directory / f"{name}.yml", directory / f"{name}.yaml", directory / name)
    return next((path for path in candidates if path.is_file()), None)


def find_vars_files(directory: Path, name: str, extensions: tuple[str, ...]) -> list[Path]:
    """Like Ansible's DataLoader.find_vars_files: the first <name><extension> that exists."""
    for extension in extensions:
        path = directory / f"{name}{extension}"
        if path.is_dir():
            return directory_vars_files(path, extensions)
        if path.exists():
            return [path]
    return []


def directory_vars_files(directory: Path, extensions: tuple[str, ...]) -> list[Path]:
    found = []
    for path in sorted(directory.iterdir(), key=lambda path: path.name):
        if path.name.startswith(".") or path.name.endswith("~"):
            continue
        if path.is_dir() and not path.suffix:
            found += directory_vars_files(path, extensions)
        elif path.is_file() and path.suffix in extensions:
            found.append(path)
    return found


def vars_entity(path: Path) -> str | None:
    """The group or host that a file or directory in group_vars/ or host_vars/ is for."""
    if path.name.startswith(".") or path.name.endswith("~"):
        return None
    if path.suffix in VARS_EXTENSIONS:
        return path.stem
    return path.name if path.is_dir() else None


@dataclass
class Scope:
    """Where tasks come from: their file, and the role if any."""

    file: Path
    role: str | None = None
    role_path: Path | None = None


@dataclass
class Context:
    """Keywords inherited from blocks, includes and plays."""

    when: list = field(default_factory=list)
    become: Any = None
    become_user: str | None = None
    loop_vars: tuple[str, ...] = ()
    keywords: dict = field(default_factory=dict)


@dataclass
class PlayVars:
    """A play's variables, and those its public roles give every task in it."""

    hosts: Any = "all"
    vars: dict = field(default_factory=dict)
    role_defaults: dict = field(default_factory=dict)
    role_vars: dict = field(default_factory=dict)


@dataclass
class RoleVars:
    defaults: dict
    vars: dict
    params: dict


@dataclass
class VarScope:
    """Tasks that resolve variables alike: a play's own tasks, or one use of a role."""

    label: str
    play: PlayVars
    role: RoleVars | None = None
    used: set[str] = field(default_factory=set)


@dataclass
class Registered:
    var: str
    always_changes: str | None
    conditions: list[str]
    in_loop: bool
    changed_when: bool = False
    run_once: bool = False


@dataclass
class Mismatch:
    """The value pyinfra reads from one place, and what Ansible uses instead, on which hosts."""

    actual: Any
    expected: dict[tuple[str, str], set[str]] = field(default_factory=dict)

    def note(self, key: str) -> str:
        described = "; ".join(
            f"{value} for {', '.join(sorted(hosts))} in {scope}"
            for (value, scope), hosts in self.expected.items()
        )
        return (
            f"{key}: Ansible uses {described}, where pyinfra reads {self.actual!r} here. Put the "
            "value Ansible uses where pyinfra reads it, or pass it to those tasks as an argument"
        )


class Code:
    """Indentation-aware line buffer."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.level = 0

    def add(self, line: str = "") -> None:
        self.lines.append(("    " * self.level + line) if line else "")

    def comment(self, text: str) -> None:
        for part in text.splitlines() or [""]:
            self.add(f"# {part}".rstrip())


class Converter:
    def __init__(self, playbook: Path, output_dir: Path):
        self.playbook = playbook.resolve()
        self.base = self.playbook.parent
        self.inventory_dir: Path | None = None
        self.output_dir = output_dir.resolve()
        self.code = Code()
        self.vars: dict[str, Any] = {}
        self.role_defaults: dict[str, Any] = {}
        self.var_scopes: list[VarScope] = []
        self.play_scope: VarScope | None = None
        self.var_scope: VarScope | None = None
        self.role_scopes: dict[str, VarScope] = {}
        self.role_contexts: dict[str, Context] = {}
        self.role_metas: dict[Path, dict] = {}
        self.play_hosts: Any = "all"
        # group_vars/ next to the inventory, then next to the playbook: {group: variables}
        self.group_vars: list[dict[str, dict]] = []
        self.inventory_vars: dict[str, dict] = {}
        self.host_data: dict[str, dict] = {}
        self.host_groups: dict[str, list[str]] = {}
        self.group_order: dict[str, int] = {}
        self.local_hosts = {"localhost"}
        self.tagged = False
        self.apt_updates = 0
        self.group_todos: dict[str, list[str]] = {}
        self.registered: dict[str, Registered] = {}
        self.handlers: list[tuple[dict, Scope]] = []
        self.handler_roles: set[str] = set()
        self.notified_handlers: set[int] = set()
        self.hidden_handlers: set[int] = set()
        self.notify_keys: dict[str, str] = {}
        self.all_notify_keys: list[str] = []
        self.roles_converted: set[tuple[str, ...]] = set()
        self.section = "tasks"
        self.play_index = 0
        self.play_condition = "True"
        self.imports: dict[str, set[str]] = {}
        self.operations: set[str] = set()
        self.todos: list[dict] = []
        self.notes: list[str] = []
        self.counts = {"converted": 0, "shell": 0, "skipped": 0, "todo": 0}
        self.copied: dict[Path, str] = {}
        self.op_index = 0
        self.uses_sudo = False

    # Bookkeeping

    def count_todo(self, where: str, note: str) -> None:
        self.todos.append({"where": where, "note": note})
        self.counts["todo"] += 1

    def todo(self, note: str, where: str, original: Any = None) -> None:
        self.count_todo(where, note)
        if self.code.lines and self.code.lines[-1] and not self.code.lines[-1].endswith(":"):
            self.code.add("")
        self.code.comment(f"TODO(convert): {where}")
        if original is not None:
            dumped = yaml.safe_dump(
                json.loads(json.dumps(original, default=str)),
                sort_keys=False,
                default_flow_style=False,
            )
            self.code.comment("Original:\n" + dumped.rstrip())
        self.code.add(f"TODO({py(note)})")

    def todo_task(self, note: str, where: str, task: dict) -> None:
        # Keep what it notifies and registers, so later tasks still treat it as a task
        for handler in listify(task.get("notify")):
            self.notify_key(str(handler))
        register = task.get("register")
        if register:
            self.registered[register] = Registered(self.register_name(register), None, [], False)
        self.todo(note, where, task)

    def use_task_vars(self, task: dict, scope: Scope) -> None:
        """
        Count the variables a task or its template names as used by its scope, also when it
        ends up a TODO (whoever converts it reads them from group_data), and when a later play
        defines them. The tasks of a block count for themselves.
        """
        own = set(task["vars"]) if isinstance(task.get("vars"), dict) else set()
        expressions = [
            "{{ " + str(e) + " }}"
            for key in EXPRESSION_KEYWORDS
            for e in listify(task.get(key))
            if "{{" not in str(e)
        ]
        names = jinja_names([{k: v for k, v in task.items() if k != "block"}, expressions])
        names |= template_names(self.task_templates(task, scope))
        for name in sorted(names - own):
            self.use_var(name)

    def task_templates(self, task: dict, scope: Scope) -> list[tuple[str, Path]]:
        module, args = self.split_module(task)
        src = args.get("src") if module == "template" and isinstance(args, dict) else None
        if not isinstance(src, str) or contains_jinja(src):
            return []
        try:
            return self.template_files(src, scope)
        except Unsupported:
            return []

    def todo_expr(self, note: str) -> str:
        """An expression that raises when evaluated, for use inside arguments."""
        self.count_todo("expression", note)
        return f"TODO({py(note)})"

    def rel(self, path: Path) -> str:
        return str(path.relative_to(self.base)) if path.is_relative_to(self.base) else str(path)

    def need(self, module: str, name: str) -> None:
        self.imports.setdefault(module, set()).add(name)

    # Variables

    def layers(self) -> list[dict]:
        groups = [layer for directory in self.group_vars for layer in directory.values()]
        hosts = list(self.host_data.values())
        return [self.role_defaults, self.vars, *self.inventory_vars.values(), *groups, *hosts]

    def is_var(self, name: str) -> bool:
        return any(name in layer for layer in self.layers())

    def is_list_var(self, item: Any) -> bool | None:
        """Whether a value is a list once templated, None if only the template can tell."""
        if isinstance(item, list) or not contains_jinja(item):
            return isinstance(item, list)
        text = str(item).strip()
        if not (text.startswith("{{") and text.endswith("}}")) or text.count("{{") > 1:
            return False
        match = re.fullmatch(r"{{\s*([A-Za-z_]\w*)\s*}}", text)
        if not match:
            return None
        kinds = {isinstance(layer[match[1]], list) for layer in self.layers() if match[1] in layer}
        return kinds.pop() if len(kinds) == 1 else None

    def load_vars(self, path: Path | None, group: str, play_scoped: bool = False) -> dict:
        if path is None:
            return {}
        data = load_yaml(path)
        if isinstance(data, Vault):
            self.group_todos.setdefault(group, []).append(
                f"{self.rel(path)} is encrypted with ansible-vault: decrypt it and move its "
                "values here, or read them from a secret store"
            )
            return {}
        if data is not None and not isinstance(data, dict):
            self.notes.append(f"{self.rel(path)} isn't a mapping of variables, skipped")
        if not isinstance(data, dict):
            return {}
        if play_scoped:
            return self.play_scoped_vars(data, self.rel(path))
        return self.connection_vars(data, self.rel(path))

    def load_role_vars(self, directory: Path) -> dict:
        variables: dict = {}
        for path in find_vars_files(directory, "main", ROLE_VARS_EXTENSIONS):
            variables.update(self.load_vars(path, "all", play_scoped=True))
        return variables

    def split_vars(self, data: dict, where: str) -> tuple[dict, dict]:
        variables, connection, notes = split_connection_vars(data, where)
        self.notes += notes
        todos = self.group_todos.setdefault("all", [])
        for key in [k for k in variables if k in PYINFRA_DATA_KEYS]:
            note = (
                f"{where}: {key}={variables.pop(key)!r}: pyinfra reads host data named {key} as a "
                "connection setting or global argument. Rename the variable"
            )
            if note not in todos:
                todos.append(note)
        return variables, connection

    def connection_vars(self, data: dict, where: str) -> dict:
        """Variables of a host or group, with Ansible's connection variables as pyinfra's."""
        variables, connection = self.split_vars(data, where)
        return {**variables, **connection}

    def play_scoped_vars(self, data: dict, where: str) -> dict:
        """Variables of a play or role, where connection variables only apply to its hosts."""
        variables, connection = self.split_vars(data, where)
        if connection:
            settings = ", ".join(f"{key}={value!r}" for key, value in connection.items())
            note = (
                f"{where} sets {settings} for the hosts of play {self.play_index} "
                f"({self.play_hosts!r}): pyinfra reads these from host data, so set them in "
                "the data of those hosts or their group"
            )
            todos = self.group_todos.setdefault("all", [])
            if note not in todos:
                todos.append(note)
        return variables

    # Jinja-lite: plain references only, everything else is a TODO

    def reference(
        self, name: str, subscripts: str, local: tuple[str, ...], condition: bool = False
    ) -> str | None:
        if name in local:
            return loop_variable(name) + subscripts
        if name in self.registered:
            return None
        if name == "inventory_hostname" and not subscripts:
            return "host.name"
        if name == "group_names" and not subscripts:
            return "host.groups"
        if name in FACTS and not subscripts:
            module, fact, expr = FACTS[name]
            self.need(f"pyinfra.facts.{module}", fact)
            return expr
        if condition and name == "ansible_distribution" and not subscripts:
            self.need("pyinfra.facts.server", "LinuxName")
            return "host.get_fact(LinuxName)"
        if self.is_var(name) and is_data_attribute(name):
            self.use_var(name)
            return f"host.data.{name}{subscripts}"
        return None

    def use_var(self, name: str) -> None:
        if self.var_scope:
            self.var_scope.used.add(name)

    def ref(self, text: str, local: tuple[str, ...]) -> str | None:
        match = re.fullmatch(
            r"\s*([A-Za-z_]\w*)((?:\.[A-Za-z_]\w*|\[\s*['\"][^'\"]+['\"]\s*\]|\[\d+\])*)\s*",
            text,
        )
        if not match:
            return None
        name, rest = match.groups()
        subscripts = "".join(
            f"[{py_single(part[1:])}]" if part.startswith(".") else part.replace('"', "'")
            for part in re.findall(r"\.[A-Za-z_]\w*|\[[^\]]+\]", rest)
        )
        return self.reference(name, subscripts, local)

    def template(self, text: str, local: tuple[str, ...]) -> str | None:
        if "{%" in text or "{#" in text:
            return None
        if "{{" not in text:
            return py(text)
        reference = single_reference(text)
        if reference is not None:
            return self.ref(reference, local)
        parts = re.split(r"({{.*?}})", text, flags=re.S)
        pieces = []
        for part in parts:
            if part.startswith("{{") and part.endswith("}}"):
                expr = self.ref(part[2:-2], local)
                if expr is None:
                    return None
                pieces.append("{" + expr + "}")
            elif part:
                literal = json.dumps(part, ensure_ascii=False)[1:-1]
                pieces.append(literal.replace("{", "{{").replace("}", "}}"))
        return 'f"' + "".join(pieces) + '"'

    def value(self, value: Any, local: tuple[str, ...]) -> str:
        """Python source for a task argument."""
        if isinstance(value, Raw):
            return str(value)
        if isinstance(value, Vault):
            return self.todo_expr("an ansible-vault encrypted value")
        if isinstance(value, Unsafe):
            return py(str(value))
        if isinstance(value, str):
            return self.template(value, local) or self.todo_expr(f"Jinja: {value}")
        if isinstance(value, list):
            return "[" + ", ".join(self.value(v, local) for v in value) + "]"
        if isinstance(value, dict):
            items = ", ".join(f"{py(str(k))}: {self.value(v, local)}" for k, v in value.items())
            return "{" + items + "}"
        return py(value)

    def label(self, name: Any, local: tuple[str, ...]) -> str:
        return self.template(str(name), local) or py(str(name))

    # Conditions

    def condition(self, cond: Any, local: tuple[str, ...]) -> list[tuple[str, str]]:
        """[("if", expr), ("_if", callable), ...]: Python ifs for what's known before the
        deploy runs, `_if` for results of earlier tasks. Raises Unsupported otherwise."""
        if isinstance(cond, bool):
            return [("if", repr(cond))]
        text = str(cond).strip()
        if text.startswith("{{") and text.endswith("}}"):
            text = text[2:-2]
        try:
            body = JINJA.parse("{{ " + text + " }}").body
        except jinja2.TemplateSyntaxError:
            raise Unsupported() from None
        if len(body) != 1 or not isinstance(body[0], nodes.Output) or len(body[0].nodes) != 1:
            raise Unsupported()
        return self.conditions(body[0].nodes[0], local)

    def conditions(self, node: nodes.Node, local) -> list[tuple[str, str]]:
        if isinstance(node, nodes.And):
            return self.conditions(node.left, local) + self.conditions(node.right, local)
        result = self.result_check(node)
        if result:
            return self.registered_condition(*result)
        return [("if", self.expr(node, local))]

    def result_check(self, node: nodes.Node) -> tuple[str, str] | None:
        if isinstance(node, nodes.Not):
            inner = self.result_check(node.node)
            return (inner[0], NEGATED[inner[1]]) if inner else None
        if isinstance(node, nodes.Getattr) and node.attr in RESULT_ATTRIBUTES:
            target, method = node.node, RESULT_ATTRIBUTES[node.attr]
        elif isinstance(node, nodes.Test) and node.name in RESULT_TESTS and not node.args:
            target, method = node.node, RESULT_TESTS[node.name]
        else:
            return None
        if isinstance(target, nodes.Name) and target.name in self.registered:
            return target.name, method
        return None

    def registered_condition(self, name: str, method: str) -> list[tuple[str, str]]:
        registered = self.registered[name]
        if registered.in_loop:
            raise Unsupported(
                f"{name} is registered in a loop, where Ansible's result covers every item. "
                "Collect the operations in a list and use any_changed(*ops)"
            )
        if registered.run_once:
            raise Unsupported(
                f"{name} is registered with run_once: pyinfra only runs it on the first host, "
                "and reading its result on the others raises"
            )
        if registered.changed_when and method in ("did_change", "did_not_change"):
            raise Unsupported(
                f"{name} sets changed_when, and pyinfra works out changes itself. Base the "
                "condition on something that can tell"
            )
        if registered.conditions and method in ("did_not_change", "did_succeed"):
            raise Unsupported(
                f"{name} is registered under a condition, and Ansible counts a skipped task as "
                "succeeded and not changed"
            )
        # A skipped task hasn't changed or failed: skip the operations that depend on it too
        guards = [("if", condition) for condition in registered.conditions]
        return guards + [("_if", f"{registered.var}.{method}")]

    def expr(self, node: nodes.Node, local) -> str:
        """Python source for a Jinja expression known before the deploy runs."""
        if isinstance(node, nodes.Const) and isinstance(node.value, (str, int, float, type(None))):
            return py(node.value)
        if isinstance(node, (nodes.List, nodes.Tuple)):
            return "[" + ", ".join(self.expr(item, local) for item in node.items) + "]"
        if isinstance(node, (nodes.Name, nodes.Getattr, nodes.Getitem)):
            return self.reference_node(node, local)
        if isinstance(node, nodes.Not):
            return f"not {self.grouped(node.node, local, nodes.And, nodes.Or)}"
        if isinstance(node, nodes.And):
            left = self.grouped(node.left, local, nodes.Or)
            return f"{left} and {self.grouped(node.right, local, nodes.Or)}"
        if isinstance(node, nodes.Or):
            return f"{self.expr(node.left, local)} or {self.expr(node.right, local)}"
        if isinstance(node, nodes.Compare):
            return self.compare(node, local)
        if isinstance(node, nodes.Test):
            return self.test(node, local)
        if isinstance(node, nodes.Filter):
            return self.filter(node, local)
        raise Unsupported()

    def grouped(self, node: nodes.Node, local, *types: type) -> str:
        code = self.expr(node, local)
        return f"({code})" if isinstance(node, types) else code

    def reference_node(self, node: nodes.Node, local) -> str:
        subscripts = ""
        while isinstance(node, (nodes.Getattr, nodes.Getitem)):
            if isinstance(node, nodes.Getattr):
                key = node.attr
            elif isinstance(node.arg, nodes.Const) and isinstance(node.arg.value, (str, int)):
                key = node.arg.value
            else:
                raise Unsupported()
            subscripts = f"[{py_single(key) if isinstance(key, str) else key}]" + subscripts
            node = node.node
        if not isinstance(node, nodes.Name):
            raise Unsupported()
        expr = self.reference(node.name, subscripts, local, condition=True)
        if expr is None:
            raise Unsupported()
        return expr

    def compare(self, node: nodes.Compare, local) -> str:
        if any(op.op not in COMPARISONS for op in node.ops):
            raise Unsupported()
        target = node.ops[0].expr
        membership = len(node.ops) == 1 and node.ops[0].op in ("in", "notin")
        group = None
        if (
            membership
            and is_name(node.expr, "inventory_hostname")
            and isinstance(target, nodes.Getitem)
            and is_name(target.node, "groups")
            and isinstance(target.arg, nodes.Const)
        ):
            group = target.arg.value
        elif membership and is_name(target, "group_names") and isinstance(node.expr, nodes.Const):
            group = node.expr.value
        if group is not None:
            return f"{py(group_identifier(str(group)))} {COMPARISONS[node.ops[0].op]} host.groups"
        operands = [node.expr] + [op.expr for op in node.ops]
        if any(is_name(operand, "ansible_distribution") for operand in operands):
            names = set(constants(o for o in operands if not is_name(o, "ansible_distribution")))
            if not names <= DISTRIBUTIONS:
                raise Unsupported(
                    "pyinfra's LinuxName fact doesn't name every distribution the way Ansible "
                    f'does (eg Rocky is "Rocky Linux"). Check {", ".join(sorted(names))}'
                )
        parts = [self.operand(node.expr, local)]
        for op in node.ops:
            parts += [COMPARISONS[op.op], self.operand(op.expr, local)]
        return " ".join(parts)

    def operand(self, node: nodes.Node, local) -> str:
        code = self.expr(node, local)
        compound = (nodes.Compare, nodes.Not, nodes.And, nodes.Or, nodes.Test)
        is_bool = isinstance(node, nodes.Filter) and node.name == "bool"
        return f"({code})" if isinstance(node, compound) or is_bool else code

    def test(self, node: nodes.Test, local) -> str:
        if node.args or node.kwargs or not isinstance(node.node, nodes.Name):
            raise Unsupported()
        name = node.node.name
        if node.name == "none":
            return f"{self.reference_node(node.node, local)} is None"
        if node.name not in ("defined", "undefined"):
            raise Unsupported()
        if name in self.registered:
            raise Unsupported(f"{name} is registered, so Ansible defines it even on skipped hosts")
        if not self.is_data_name(name, local):
            raise Unsupported()
        negate = "" if node.name == "defined" else "not "
        self.use_var(name)
        return f"{negate}hasattr(host.data, {py(name)})"

    def filter(self, node: nodes.Filter, local) -> str:
        if (
            node.name in ("default", "d")
            and isinstance(node.node, nodes.Name)
            and len(node.args) <= 1
            and not node.kwargs
            and self.is_data_name(node.node.name, local)
        ):
            default = self.expr(node.args[0], local) if node.args else '""'
            self.use_var(node.node.name)
            return f"host.data.get({py(node.node.name)}, {default})"
        if node.args or node.kwargs or node.node is None:
            raise Unsupported()
        inner = self.expr(node.node, local)
        if node.name == "bool":
            return f'str({inner}).lower() in ("1", "on", "true", "yes")'
        if node.name == "int":
            return f"int({inner})"
        if node.name == "length":
            return f"len({inner})"
        raise Unsupported()

    def is_data_name(self, name: str, local) -> bool:
        return is_data_attribute(name) and not (
            name in local
            or name in self.registered
            or name in MAGIC_VARS
            or name.startswith("ansible_")
        )

    # Files

    def find_asset(self, src: str, kind: str, scope: Scope) -> Path:
        if Path(src).is_absolute():
            candidates = [Path(src)]
        else:
            candidates = [scope.role_path / kind / src] if scope.role_path else []
            candidates += [self.base / kind / src, scope.file.parent / src, self.base / src]
        path = next((path for path in candidates if path.exists()), None)
        if path is None:
            raise Unsupported(f"{kind[:-1]} {src} not found")
        return path.resolve()

    def template_files(self, src: str, scope: Scope) -> list[tuple[str, Path]]:
        """(name, path) of a template and of those it includes, imports or extends."""
        found: dict[Path, str] = {}
        pending = [(src, self.find_asset(src, "templates", scope))]
        while pending:
            name, path = pending.pop()
            if path in found:
                continue
            found[path] = name
            with suppress(jinja2.TemplateSyntaxError, UnicodeDecodeError):
                for other in jinja2.meta.find_referenced_templates(JINJA.parse(path.read_text())):
                    with suppress(Unsupported):
                        if other:
                            pending.append((other, self.find_asset(other, "templates", scope)))
        return [(name, path) for path, name in found.items()]

    def copy_asset(self, src: str, kind: str, scope: Scope) -> str:
        """Copy a role or playbook file/template into the output, return its path there."""
        path = self.find_asset(src, kind, scope)
        if path in self.copied:
            return self.copied[path]
        parts = [part for part in PurePath(src).parts if part not in ("/", "..")]
        relative = Path(kind, scope.role or "playbook", *parts)
        target = self.output_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if path.is_dir():
            shutil.copytree(path, target, dirs_exist_ok=True)
        else:
            shutil.copy2(path, target)
        self.copied[path] = str(relative)
        return str(relative)

    def template_kwargs(
        self, files: list[tuple[str, Path]], local: tuple[str, ...]
    ) -> dict[str, str]:
        """Pass the variables a template and those it includes use as keyword arguments."""
        text = "\n".join(path.read_text() for _, path in files)
        try:
            for _, path in files:
                JINJA.parse(path.read_text())
        except jinja2.TemplateSyntaxError as e:
            self.notes.append(f"Template {path.name} doesn't parse as Jinja: {e}")
            return {}
        names = template_names(files)
        reserved = sorted(
            n for n in names if n in TEMPLATE_ARGUMENTS or n.startswith("_") or keyword.iskeyword(n)
        )
        if reserved:
            raise Unsupported(
                f"the template uses {', '.join(reserved)}, which files.template reserves for "
                "itself or Python can't take as an argument: rename them in the template"
            )
        filters = set(re.findall(r"\|\s*([A-Za-z_]\w*)", text)) - JINJA_BUILTIN_FILTERS
        if filters:
            self.notes.append(
                f"Template {files[0][0]} uses Ansible filters pyinfra doesn't have: "
                f"{', '.join(sorted(filters))}",
            )
        # Ansible renders templates with trim_blocks, pyinfra doesn't
        kwargs = {"jinja_env_kwargs": '{"trim_blocks": True}'} if "{%" in text else {}
        for name in sorted(names):
            if name == "ansible_managed":
                kwargs[name] = py("Managed by pyinfra")
                continue
            expr = self.ref(name, local)
            kwargs[name] = expr or self.todo_expr(f"template variable {name}")
        return kwargs

    # Playbook structure

    def convert(self) -> None:
        # Ansible reads group_vars/ and host_vars/ next to the inventory and the playbook, and
        # the playbook's win, so they're loaded last
        for directory in dict.fromkeys(d for d in (self.inventory_dir, self.base) if d):
            self.group_vars.append(self.load_group_vars(directory / "group_vars"))
            if (directory / "host_vars").is_dir():
                self.load_host_vars(directory / "host_vars")
        plays = load_yaml(self.playbook) or []
        if not isinstance(plays, list):
            raise SystemExit(f"{self.playbook} isn't a list of plays")
        real_plays = [p for p in plays if isinstance(p, dict) and "import_playbook" not in p]
        self.uses_sudo = bool(real_plays) and all(truthy(p.get("become")) for p in real_plays)
        for index, play in enumerate(plays):
            if not isinstance(play, dict):
                self.todo("Can't read this play", f"play {index + 1}", play)
                continue
            if "import_playbook" in play:
                path = self.base / play["import_playbook"]
                self.todo(
                    f"import_playbook {path.name}: convert it separately",
                    f"play {index + 1}",
                    play,
                )
                continue
            self.convert_play(play, index)
        if self.tagged:
            self.notes.append(TAGS_NOTE)
        if self.apt_updates > 1:
            self.notes.append(APT_CACHE_NOTE)

    def load_group_vars(self, directory: Path) -> dict[str, dict]:
        groups: dict[str, dict] = {}
        if not directory.is_dir():
            return groups
        names = dict.fromkeys(filter(None, map(vars_entity, sorted(directory.iterdir()))))
        for name in names:
            group = group_identifier(name)
            for file in find_vars_files(directory, name, VARS_EXTENSIONS):
                groups.setdefault(group, {}).update(self.load_vars(file, group))
        return groups

    def load_host_vars(self, directory: Path) -> None:
        if not self.host_data:
            self.group_todos.setdefault("all", []).append(
                f"{self.rel(directory)}/ isn't converted without an INI inventory: put each "
                "host's variables in its data in inventory.py, except those a play or role sets, "
                "which Ansible lets win"
            )
            return
        for name, data in self.host_data.items():
            for file in find_vars_files(directory, name, VARS_EXTENSIONS):
                data.update(self.load_vars(file, "all"))

    def add_inventory(self, inventory: tuple[dict, dict, dict]) -> None:
        groups, group_vars, children = inventory
        for group, data in group_vars.items():
            where = f"inventory [{group}:vars]"
            self.inventory_vars[group_identifier(group)] = self.connection_vars(data, where)
        order = merge_order(list(dict.fromkeys([*groups, *children])), children, group_vars)
        self.group_order = {group_identifier(group): index for index, group in enumerate(order)}
        hosts = {name: data for members in groups.values() for name, data in members}
        local = {name for name, data in hosts.items() if data.get("ansible_connection") == "local"}
        # Ansible's implicit localhost is only used when the inventory doesn't name one
        self.local_hosts = local | ({"localhost"} - set(hosts))
        for name, data in hosts.items():
            if name in local:
                data = {key: value for key, value in data.items() if key != "ansible_connection"}
            self.host_data[name] = self.connection_vars(data, f"inventory host {name}")
        memberships: dict[str, set[str]] = {}
        for group, members in groups.items():
            for name, _ in members:
                memberships.setdefault(name, set()).update(
                    group_identifier(g) for g in (group, *ancestors(group, children))
                )
        for member in memberships.values():
            # Like Ansible, a host is only ungrouped when it's in no other group
            if len(member) > 1:
                member.discard("ungrouped")
        self.host_groups = {
            name: sorted(member, key=lambda group: self.group_order[group])
            for name, member in memberships.items()
        }

    def convert_play(self, play: dict, index: int) -> None:
        self.play_index = index + 1
        hosts = play.get("hosts", "all")
        name = play.get("name") or f"play {index + 1} ({hosts})"
        self.code.add("")
        self.code.comment("-" * 76)
        self.code.comment(f"Play: {name}")
        self.code.comment("-" * 76)

        self.play_hosts = hosts
        play_vars = PlayVars(hosts)
        self.play_scope = self.var_scope = VarScope(f"play {self.play_index}", play_vars)
        self.var_scopes.append(self.play_scope)
        variables = play.get("vars") or {}
        if isinstance(variables, list):
            variables = {
                k: v for item in variables if isinstance(item, dict) for k, v in item.items()
            }
        play_vars.vars.update(self.play_scoped_vars(variables, f"{name!r} vars"))
        if "remote_user" in play:
            self.remote_user(play["remote_user"], hosts, name)
        for file in play.get("vars_files") or []:
            path = self.base / file if isinstance(file, str) else None
            if path and path.exists():
                play_vars.vars.update(self.load_vars(path, "all", play_scoped=True))
            else:
                self.group_todos.setdefault("all", []).append(
                    f"vars_files {file} wasn't found or isn't a plain path: add its variables"
                )
        self.vars.update(play_vars.vars)

        self.tagged |= bool(play.get("tags"))
        own = ("vars", "connection", "remote_user")
        inherited = {k: play[k] for k in INHERITED if k in play and k not in own}
        for key in sorted(set(play) - PLAY_KEYS - set(inherited)):
            self.notes.append(f"Play {name!r}: {key} isn't converted")
        if "serial" in play:
            self.notes.append(
                f"Play {name!r}: serial isn't converted: pyinfra runs each operation on every "
                "host before the next, so for rolling batches run the deploy per batch with --limit"
            )

        # With become on every play, config.SUDO covers it once
        ctx = Context(
            become=None if self.uses_sudo else play.get("become"),
            become_user=play.get("become_user"),
            keywords=inherited,
        )

        hosts_check = self.hosts_condition(hosts)
        if hosts_check is None:
            self.todo(f"Play targets {hosts!r}: limit it with host.groups", name)
            hosts_check = "True"
        self.play_condition = hosts_check
        if hosts_check != "True":
            self.code.add(f"if {hosts_check}:")
            self.code.level += 1
        connection = play.get("connection")
        local = connection == "local" and all(p in self.local_hosts for p in host_patterns(hosts))
        if connection not in (None, "ssh", "smart", "paramiko") and not local:
            note = (
                f"connection: {connection}: pyinfra connects the way the inventory says (eg "
                "@local, @docker/NAME), not per play"
            )
            if connection == "local":
                note += ". Ansible runs these tasks on the machine running it, once for each host"
            self.todo(note, name)

        start = len(self.code.lines)
        self.handlers = []
        self.handler_roles = set()
        self.notified_handlers = set()
        self.hidden_handlers = set()
        self.notify_keys = {}
        self.roles_converted = set()
        self.role_scopes = {}
        self.role_contexts = {}
        for role in play.get("roles") or []:
            self.load_role_handlers(role, ctx)
        play_scope = Scope(file=self.playbook)
        for handler in play.get("handlers") or []:
            self.handlers.append((handler, play_scope))

        self.section = "pre_tasks"
        self.convert_tasks(play.get("pre_tasks"), play_scope, ctx)
        self.flush_handlers(ctx)
        self.section = "tasks"
        for role in play.get("roles") or []:
            self.convert_role(role, ctx)
        self.convert_tasks(play.get("tasks"), play_scope, ctx)
        self.flush_handlers(ctx)
        self.section = "post_tasks"
        self.convert_tasks(play.get("post_tasks"), play_scope, ctx)
        self.flush_handlers(ctx)
        self.skip_unnotified_handlers()

        if hosts_check != "True":
            if not any(is_statement(line) for line in self.code.lines[start:]):
                self.code.add("pass")
            self.code.level -= 1

    def remote_user(self, user: Any, hosts: Any, where: str) -> None:
        """Ansible connects as remote_user to the hosts whose inventory sets no ansible_user."""
        missing = [
            host
            for host, groups, data in self.host_profiles(hosts)
            if not any("ssh_user" in layer for layer in self.inventory_layers(groups, data))
        ]
        if missing:
            self.group_todos.setdefault("all", []).append(
                f"{where!r} sets remote_user={user!r} for the hosts of play {self.play_index} "
                f"that the inventory sets no user for ({', '.join(missing)}): set "
                f"ssh_user={user!r} in their data"
            )

    def host_profiles(self, hosts: Any) -> list[tuple[str, list[str], dict]]:
        """(host, its groups in merge order, its data) for each host a play targets."""
        patterns = split_patterns(hosts)
        if self.host_data:
            implicit = self.local_hosts - set(self.host_data)
            named = [p for p in host_patterns(hosts) if p in implicit]
            return [(p, [], {}) for p in named] + [
                (name, groups, self.host_data[name])
                for name, groups in self.host_groups.items()
                if patterns is None or matches(patterns, name, groups)
            ]
        # Without an inventory, take the hosts of each group the play names, or of any group
        included = patterns[0] if patterns else ["all"]
        if not set(included) & EVERY_HOST:
            return [(f"{p} hosts", [group_identifier(p)], {}) for p in included]
        groups = sorted(self.known_groups() - {"all"})
        return [("all hosts", [], {}), *((f"{group} hosts", [group], {}) for group in groups)]

    def known_groups(self) -> set[str]:
        return {group for layer in (self.inventory_vars, *self.group_vars) for group in layer}

    def inventory_layers(self, groups: list[str], data: dict) -> list[dict]:
        """A host's inventory variables in Ansible's order of precedence, lowest first."""
        return [
            self.inventory_vars.get("all", {}),
            *(self.inventory_vars.get(group, {}) for group in groups),
            *(directory.get("all", {}) for directory in self.group_vars),
            *(directory.get(group, {}) for directory in self.group_vars for group in groups),
            data,
        ]

    def ansible_layers(self, scope: VarScope, groups: list[str], data: dict) -> list[dict]:
        """The variables a play or role sees on a host, lowest precedence first."""
        play, role = scope.play, scope.role
        return [
            play.role_defaults,
            *([role.defaults] if role else []),
            *self.inventory_layers(groups, data),
            play.vars,
            play.role_vars,
            *([role.vars, role.params] if role else []),
        ]

    def hosts_condition(self, hosts: Any) -> str | None:
        patterns = split_patterns(hosts)
        if patterns is None:
            return None
        included, required, excluded = patterns
        conditions = [] if set(included) & EVERY_HOST else [self.matches_any(included)]
        conditions += [self.matches_any([p]) for p in required if p not in EVERY_HOST]
        conditions += [f"not ({self.matches_any([p])})" for p in excluded]
        if len(conditions) > 1:
            conditions = [c if c.startswith("not ") else f"({c})" for c in conditions]
        return " and ".join(conditions) or "True"

    def matches_any(self, patterns: list[str]) -> str:
        groups = ", ".join(py(group_identifier(p)) for p in patterns)
        names = ", ".join(py("@local" if p in self.local_hosts else p) for p in patterns)
        if len(patterns) == 1:
            return f"{groups} in host.groups or host.name == {names}"
        return f"set(host.groups) & {{{groups}}} or host.name in ({names},)"

    def child_context(self, task: dict, ctx: Context) -> Context:
        return Context(
            when=ctx.when + listify(task.get("when")),
            become=task.get("become", ctx.become),
            become_user=task.get("become_user", ctx.become_user),
            loop_vars=ctx.loop_vars,
            keywords=self.keywords(task, ctx),
        )

    def keywords(self, task: dict, ctx: Context) -> dict:
        keywords = {**ctx.keywords, **{key: task[key] for key in INHERITED if key in task}}
        environments = (ctx.keywords.get("environment"), task.get("environment"))
        if all(isinstance(env, dict) for env in environments):
            keywords["environment"] = {**environments[0], **environments[1]}
        return keywords

    def convert_role(
        self,
        entry: Any,
        ctx: Context,
        tasks_from: str = "main",
        allow_duplicates: bool = False,
        public: bool = True,
    ) -> None:
        entry = {"role": entry} if isinstance(entry, str) else entry
        name = entry.get("role") or entry.get("name")
        path = self.base / "roles" / str(name)
        if not path.is_dir():
            self.todo(f"Role {name} not found in {self.base / 'roles'}", f"role {name}")
            return
        self.tagged |= bool(entry.get("tags"))
        if "never" in listify(entry.get("tags")):
            self.todo(NEVER_TAG, f"role {name}", entry)
            return

        meta = self.role_meta(path)
        # The fields of Ansible's role cache key: a role runs once per play for each value
        identity = (str(name), tasks_from) + tuple(
            json.dumps(value, sort_keys=True, default=str)
            for value in (
                {k: v for k, v in entry.items() if k not in ROLE_KEYWORDS},
                entry.get("vars"),
                entry.get("when"),
                entry.get("tags"),
            )
        )
        if identity in self.roles_converted and not (
            allow_duplicates or truthy(meta.get("allow_duplicates"))
        ):
            self.code.add("")
            self.code.comment(f"Role: {name} already ran in this play with these parameters")
            return
        self.roles_converted.add(identity)

        params = self.play_scoped_vars(
            {
                **(entry.get("vars") or {}),
                **{k: v for k, v in entry.items() if k not in ROLE_KEYWORDS},
            },
            f"role {name}",
        )
        defaults = self.load_role_vars(path / "defaults")
        role_vars = self.load_role_vars(path / "vars")
        for key, value in defaults.items():
            self.role_defaults.setdefault(key, value)
        self.vars.update(role_vars)
        self.vars.update(params)
        play = self.play_scope.play
        if public:
            play.role_defaults.update(defaults)
            play.role_vars.update(role_vars)
        label = f"role {name}{' with parameters' if params else ''} (play {self.play_index})"
        scope = VarScope(label, play, RoleVars(defaults, role_vars, params))
        self.var_scopes.append(scope)
        self.role_scopes[str(name)] = scope
        self.load_role_handlers(entry, ctx)

        child = self.role_context(entry, ctx)
        self.role_contexts[str(name)] = child
        for dependency in meta.get("dependencies") or []:
            self.convert_role(dependency, child)

        self.code.add("")
        self.code.comment(f"Role: {name}")
        outer_scope, self.var_scope = self.var_scope, scope
        tasks = find_main(path / "tasks", tasks_from)
        if tasks:
            self.convert_tasks(load_yaml(tasks), Scope(tasks, name, path), child)
        elif tasks_from != "main":
            self.todo(f"Role {name}: tasks/{tasks_from} not found", f"role {name}")
        self.var_scope = outer_scope

    def role_meta(self, path: Path) -> dict:
        if path not in self.role_metas:
            meta = find_main(path / "meta")
            data = load_yaml(meta) if meta else None
            self.role_metas[path] = data if isinstance(data, dict) else {}
        return self.role_metas[path]

    def role_context(self, entry: dict, ctx: Context) -> Context:
        return self.child_context({k: v for k, v in entry.items() if k != "vars"}, ctx)

    def load_role_handlers(self, entry: Any, ctx: Context) -> None:
        """
        Ansible loads the handlers of a play's roles, dependencies first, before any task, with
        the keywords of the role's entry.
        """
        entry = {"role": entry} if isinstance(entry, str) else entry
        name = entry.get("role") or entry.get("name")
        path = self.base / "roles" / str(name)
        if name in self.handler_roles or not path.is_dir():
            return
        self.handler_roles.add(name)
        context = self.role_contexts[str(name)] = self.role_context(entry, ctx)
        for dependency in self.role_meta(path).get("dependencies") or []:
            self.load_role_handlers(dependency, context)
        handlers = find_main(path / "handlers")
        if handlers:
            for handler in load_yaml(handlers) or []:
                self.handlers.append((handler, Scope(handlers, name, path)))

    def convert_tasks(self, tasks: Any, scope: Scope, ctx: Context) -> None:
        if isinstance(tasks, (str, dict)):
            self.todo(f"Can't read the tasks in {self.rel(scope.file)}", self.rel(scope.file))
            return
        for task in tasks or []:
            self.convert_task(task, scope, ctx)

    def convert_task(self, task: Any, scope: Scope, ctx: Context) -> None:
        where = self.rel(scope.file)
        name = task.get("name") if isinstance(task, dict) else None
        where = f"{where}: {name}" if name else where
        if not isinstance(task, dict):
            self.todo("Can't read this task", where, task)
            return
        # A debug task is dropped, so it reads nothing
        if self.split_module(task)[0] != "debug":
            self.use_task_vars(task, scope)
        self.tagged |= bool(task.get("tags"))
        if "never" in listify(task.get("tags")):
            self.todo_task(NEVER_TAG, where, task)
            return

        if "block" in task:
            if name:
                self.code.add("")
                self.code.comment(f"Block: {name}")
            self.convert_tasks(task["block"], scope, self.child_context(task, ctx))
            if task.get("notify"):
                self.todo_task(
                    "notify on a block: notify from the operations in it that should",
                    where,
                    {"notify": task["notify"]},
                )
            if task.get("rescue") or task.get("always"):
                self.todo(
                    "rescue/always: pyinfra has no try/except around operations. Use "
                    "_ignore_errors and _if=op.did_error, or restructure",
                    where,
                    {k: task[k] for k in ("rescue", "always") if k in task},
                )
            return

        module, args = self.split_module(task)
        if module is None:
            self.todo_task("Can't find this task's module", where, task)
            return

        includes = ("include_tasks", "import_tasks", "include", "include_role", "import_role")
        if module in includes and ("loop" in task or any(k.startswith("with_") for k in task)):
            self.todo(f"{module} in a loop: loop inside the included tasks instead", where, task)
            return
        if module in ("include_tasks", "import_tasks", "include"):
            self.include_tasks(task, module, args, scope, ctx, where)
            return
        if module in ("include_role", "import_role"):
            self.include_role(task, module, args, ctx, where)
            return
        if module == "meta":
            self.meta(task, args, where)
            return
        if module == "debug":
            self.counts["skipped"] += 1
            self.code.add("")
            self.code.comment(f"Skipped debug task: {name or args}")
            return

        self.convert_module_task(task, module, args, scope, ctx, where)

    def include_tasks(self, task, module, args, scope, ctx, where) -> None:
        file = args.get("file") if isinstance(args, dict) else args
        if not isinstance(file, str) or contains_jinja(file):
            self.todo(f"{module} with a dynamic file name", where, task)
            return
        if task.get("vars") or (isinstance(args, dict) and set(args) - {"file", "_raw_params"}):
            self.todo(
                f"{module} with vars or options: the included tasks would read the global "
                "variables. Make them a function that takes these values as arguments",
                where,
                task,
            )
            return
        candidates = [scope.file.parent / file]
        if scope.role_path:
            candidates.append(scope.role_path / "tasks" / file)
        path = next((c for c in candidates if c.exists()), None)
        if path is None:
            self.todo(f"{module}: {file} not found", where, task)
            return
        self.code.add("")
        self.code.comment(f"From {self.rel(path)}")
        child = self.child_context({k: v for k, v in task.items() if k != "vars"}, ctx)
        self.convert_tasks(load_yaml(path), Scope(path, scope.role, scope.role_path), child)

    def include_role(self, task, module, args, ctx, where) -> None:
        if not isinstance(args, dict) or not args.get("name"):
            self.todo(f"{module} without a role name", where, task)
            return
        extra = set(args) - {"name", "tasks_from", "public", "allow_duplicates"}
        if extra:
            self.todo(f"{module}: {', '.join(sorted(extra))} isn't converted", where, task)
            return
        child = self.child_context({k: v for k, v in task.items() if k != "vars"}, ctx)
        entry = {"role": args["name"], **({"vars": task["vars"]} if task.get("vars") else {})}
        self.convert_role(
            entry,
            child,
            str(args.get("tasks_from", "main")),
            allow_duplicates=truthy(args.get("allow_duplicates", True)),
            public=module == "import_role" or truthy(args.get("public")),
        )

    def meta(self, task, action, where) -> None:
        harmless = ("noop", "clear_facts", "clear_host_errors", "refresh_inventory",
                    "reset_connection")  # fmt: skip
        if action in harmless or (action == "flush_handlers" and not self.notify_keys):
            self.counts["skipped"] += 1
            self.code.add("")
            self.code.comment(f"Skipped meta: {action}")
            return
        if action == "flush_handlers":
            note = (
                f"meta: flush_handlers: handlers run at the end of the {self.section} here. Move "
                "the ones that must run at this point here"
            )
        else:
            note = f"meta: {action}: stop the deploy for these hosts some other way"
        self.todo(note, where, task)

    def split_module(self, task: dict) -> tuple[str | None, Any]:
        modules = [key for key in task if key not in TASK_KEYWORDS]
        if "local_action" in task:
            return "local_action", task["local_action"]
        if len(modules) != 1:
            return None, None
        key = modules[0]
        name = re.sub(r"^ansible\.(builtin|legacy|posix)\.", "", key)
        args = task[key]
        if isinstance(args, str) and name not in ("command", "shell"):
            args = parse_kv(args) or args
        if isinstance(task.get("args"), dict):
            args = {**(args if isinstance(args, dict) else {"_raw_params": args}), **task["args"]}
        return name, args

    def blocking_keyword(self, keywords: dict) -> str | None:
        if "delegate_to" in keywords:
            return f"delegate_to: {keywords['delegate_to']}: run this against that host"
        if keywords.get("vars"):
            return (
                f"vars: {keywords['vars']}: the operation would read the global variables. "
                "Use these values directly"
            )
        if str(keywords.get("become_method", "sudo")) != "sudo":
            return (
                f"become_method: {keywords['become_method']}: pyinfra has _su_user, _doas_user "
                "and others"
            )
        if "remote_user" in keywords:
            return (
                f"remote_user: {keywords['remote_user']}: pyinfra connects to a host as one user "
                "(ssh_user in its data). Use _sudo_user to run this as another"
            )
        if "check_mode" in keywords and not falsy(keywords["check_mode"]):
            return "check_mode: this task only reports changes. pyinfra has --dry for a deploy"
        for key in ("connection", "module_defaults"):
            if key in keywords:
                return f"{key}: {keywords[key]} isn't converted"
        return None

    def loop_items(self, task: dict, loop_value: Any, local: tuple[str, ...]) -> str:
        if "with_items" in task and isinstance(loop_value, list):
            parts = []
            for item in loop_value:
                is_list = self.is_list_var(item)
                if is_list is None:
                    return self.todo_expr(f"with_items: {loop_value}: flatten the lists in it")
                if isinstance(item, list):
                    parts += [self.value(v, local) for v in item]
                else:
                    parts.append(("*" if is_list else "") + self.value(item, local))
            return "[" + ", ".join(parts) + "]"
        expr = self.value(loop_value, local)
        if expr.startswith('"') or expr.startswith("f"):
            return self.todo_expr(f"loop over {loop_value}")
        return expr

    def register_name(self, name: str) -> str:
        if name in self.registered:
            return self.registered[name].var
        taken = {registered.var for registered in self.registered.values()}
        var = name
        while shadows_deploy_name(var) or var in taken or re.fullmatch(r"op_\d+", var):
            var += "_result"
        return var

    def convert_module_task(self, task, module, args, scope, ctx, where, triggers=None) -> None:
        keywords = self.keywords(task, ctx)
        blocked = self.blocking_keyword(keywords)
        if blocked:
            self.todo_task(blocked, where, task)
            return
        loop_value = task.get("loop", task.get("with_items", task.get("with_list")))
        if any(key in task for key in UNSUPPORTED_LOOPS):
            self.todo_task(
                "This loop type isn't converted: use a Python loop with host.loop", where, task
            )
            return
        loop_var = (task.get("loop_control") or {}).get("loop_var", "item")
        local = ctx.loop_vars + ((loop_var,) if loop_value is not None else ())
        loop_expr = None if loop_value is None else self.loop_items(task, loop_value, ctx.loop_vars)

        # Packages in a loop: pass the list instead
        if (
            loop_expr is not None
            and module in PACKAGE_MODULES
            and isinstance(args, dict)
            and str(args.get("name", "")).replace(" ", "") == "{{" + loop_var + "}}"
        ):
            args = {**args, "name": Raw(loop_expr)}
            loop_expr = None
            local = ctx.loop_vars

        try:
            call, module_kwargs = self.module(
                module, args if args is not None else {}, scope, local
            )
        except Unsupported as e:
            self.todo_task(f"{module}: {e}", where, task)
            return
        follow_up = self.follow_up
        changes = always_changes(call, module_kwargs)
        run_once = truthy(keywords.get("run_once"))

        global_args, notes, todos = self.global_args(task, keywords, ctx, local)
        if self.guarded and task.get("notify"):
            todos.append(
                "creates/removes with notify: Ansible only notifies when the command runs, but "
                "server.shell always reports a change, so the handlers would run on every deploy"
            )
        elif reloads_systemd(call, module_kwargs) and task.get("notify"):
            todos.append(
                "daemon_reload with notify: Ansible doesn't count the reload as a change, but "
                "pyinfra does, so the handlers would run on every deploy. Reload in an operation "
                "of its own"
            )
        if run_once and task.get("notify"):
            todos.append(
                "run_once with notify: pyinfra only runs this on the first host, and reading its "
                "result on the others raises, so the handlers would fail there. Drop run_once, or "
                "notify them from an operation that runs on every host"
            )
        outer: list[str] = []
        inner: list[str] = []
        runtime = [f"any_changed({triggers})"] if triggers else []
        for cond in ctx.when + listify(task.get("when")):
            try:
                results = self.condition(cond, local)
            except Unsupported as e:
                results = [("if", self.todo_expr(f"when: {cond}" + (f": {e}" if str(e) else "")))]
            for kind, expr in results:
                if kind == "_if":
                    runtime.append(expr)
                elif expr != self.play_condition and expr not in outer + inner:
                    in_loop = loop_expr is not None and uses_name(expr, loop_variable(loop_var))
                    (inner if in_loop else outer).append(expr)
        always_changing = sorted(
            f"{registered.var} is {registered.always_changes}"
            for registered in self.registered.values()
            if registered.always_changes
            and {f"{registered.var}.did_change", f"{registered.var}.did_not_change"} & set(runtime)
        )
        if always_changing:
            self.todo(
                f"{'; '.join(always_changing)}, which always reports a change, so this would run "
                "on every deploy. Base the condition on something that can tell (a fact, a file, "
                "an operation that detects changes)",
                where,
            )
        if runtime:
            global_args["_if"] = runtime[0] if len(runtime) == 1 else f"[{', '.join(runtime)}]"

        self.code.add("")
        opened = 0
        if outer:
            self.code.add(f"if {' and '.join(outer)}:")
            self.code.level += 1
            opened += 1
        if loop_expr is not None:
            self.code.add(f"for {loop_variable(loop_var)} in host.loop({loop_expr}):")
            self.code.level += 1
            opened += 1
        if inner:
            self.code.add(f"if {' and '.join(inner)}:")
            self.code.level += 1
            opened += 1

        for note in notes:
            self.code.comment(note)
        for note in todos:
            self.todo(note, where)
        if call == "server.shell":
            self.code.comment("server.shell runs on every deploy: use an operation if one fits")
            self.counts["shell"] += 1
        else:
            self.counts["converted"] += 1

        register = task.get("register")
        notify = listify(task.get("notify"))
        target = None
        if register:
            if loop_expr is not None:
                self.code.comment(f"register: {register} holds the last loop iteration only")
            target = self.register_name(register)
            conditions = [self.play_condition] if self.play_condition != "True" else []
            self.registered[register] = Registered(
                var=target,
                always_changes=changes,
                conditions=conditions + outer + inner,
                in_loop=loop_expr is not None,
                changed_when="changed_when" in task,
                run_once=run_once,
            )
        elif notify or follow_up:
            self.op_index += 1
            target = f"op_{self.op_index}"

        self.operations.add(call.split(".")[0])
        kwargs = {"name": self.label(task["name"], local)} if task.get("name") else {}
        kwargs.update(module_kwargs)
        kwargs.update(global_args)
        prefix = f"{target} = " if target else ""
        self.code.add(f"{prefix}{call}(")
        for key, value in kwargs.items():
            self.code.add(f"    {key}={value},")
        self.code.add(")")
        for handler in notify:
            key = self.notify_key(str(handler))
            self.code.add(f"notify[{py(key)}].append({target})")
        if follow_up:
            self.operations.add(follow_up.split(".")[0])
            self.code.add(f"{follow_up}(")
            self.code.add('    name="Update the apt cache",')
            for key in ("_sudo", "_sudo_user"):
                if key in global_args:
                    self.code.add(f"    {key}={global_args[key]},")
            self.code.add(f"    _if={target}.did_change,")
            self.code.add(")")

        self.code.level -= opened

    def global_args(self, task: dict, keywords: dict, ctx: Context, local):
        kwargs: dict[str, str] = {}
        notes: list[str] = []
        todos: list[str] = []
        become = task.get("become", ctx.become)
        become_user = task.get("become_user", ctx.become_user)
        flags = {"become": become, **{k: keywords.get(k) for k in ("ignore_errors", "run_once")}}
        for key, value in flags.items():
            if contains_jinja(value):
                todos.append(f"{key}: {value}: decide it in Python")
        if become is not None and truthy(become) and not self.uses_sudo:
            kwargs["_sudo"] = "True"
        elif become is not None and falsy(become) and self.uses_sudo:
            kwargs["_sudo"] = "False"
        if become_user:
            kwargs["_sudo_user"] = self.value(become_user, local)
        if keywords.get("environment"):
            kwargs["_env"] = self.value(keywords["environment"], local)
        if truthy(keywords.get("ignore_errors")):
            kwargs["_ignore_errors"] = "True"
        if truthy(keywords.get("run_once")):
            kwargs["_run_once"] = "True"
        if "retries" in task or "until" in task:
            kwargs["_retries"] = self.value(task.get("retries", 3), local)
            kwargs["_retry_delay"] = self.value(task.get("delay", 5), local)
        if "until" in task:
            todos.append(
                f"until: {task['until']}: pass _retry_until, a callable that gets the output "
                "and returns True to keep retrying"
            )
        if "failed_when" in task:
            if falsy(task["failed_when"]):
                kwargs["_ignore_errors"] = "True"
            else:
                todos.append(
                    f"failed_when: {task['failed_when']}: use _ignore_errors=True, then check "
                    "the result"
                )
        if "changed_when" in task and task.get("notify"):
            todos.append(
                f"changed_when: {task['changed_when']}: pyinfra works out changes itself, so the "
                "handlers would run whenever the operation changes something. Notify them only "
                "when they should run"
            )
        elif "changed_when" in task:
            notes.append(f"changed_when: {task['changed_when']} dropped (pyinfra decides changes)")
        if task.get("no_log"):
            notes.append("no_log: keep secrets out of operation names")
        return kwargs, notes, todos

    def notify_key(self, handler: str) -> str:
        if handler not in self.notify_keys:
            key = (
                handler
                if handler not in self.all_notify_keys
                else f"{handler} (play {self.play_index}, {self.section})"
            )
            self.notify_keys[handler] = key
            self.all_notify_keys.append(key)
        return self.notify_keys[handler]

    def flush_handlers(self, ctx: Context) -> None:
        """Run the handlers notified since the last flush, like Ansible after each section."""
        runs: dict[int, set[str]] = {}
        for name in self.notify_keys:
            found = self.handlers_notified_by(name)
            if not found:
                self.todo(
                    f"notify: {name}: no handler has this name or listen topic",
                    f"play {self.play_index}",
                )
            for index in found:
                runs.setdefault(index, set()).add(name)
        notified = []
        for index, (handler, scope) in enumerate(self.handlers):
            names = [n for n in handler_names(handler) if n in runs.get(index, ())]
            if names:
                notified.append((index, handler, scope, [self.notify_keys[n] for n in names]))
        self.notify_keys = {}
        if not notified:
            return
        self.code.add("")
        self.code.comment(
            f"Handlers notified in {self.section}: they run if an operation that notified them "
            "changed something"
        )
        for index, handler, scope, keys in notified:
            self.notified_handlers.add(index)
            self.var_scope = self.role_scopes.get(scope.role, self.play_scope)
            self.use_task_vars(handler, scope)
            where = f"handler: {handler.get('name')}"
            if handler.get("notify"):
                self.todo(
                    "A handler that notifies other handlers: put those operations where they "
                    "have to run, with _if=any_changed(...) over what should trigger them",
                    where,
                    handler,
                )
                continue
            module, args = self.split_module(handler)
            if module is None:
                self.todo("Can't find this handler's module", where, handler)
                continue
            self.need("pyinfra.operations.util", "any_changed")
            triggers = ", ".join(f"*notify[{py(k)}]" for k in keys)
            handler_ctx = self.role_contexts.get(scope.role, ctx)
            self.convert_module_task(handler, module, args, scope, handler_ctx, where, triggers)
        self.var_scope = self.play_scope

    def handlers_notified_by(self, name: str) -> list[int]:
        """
        Like Ansible: the handler with that name in the file loaded last (the first one in that
        file), and each handler that listens to it, once per handler name.
        """
        order = self.handler_search_order()
        named = [index for index in order if self.handlers[index][0].get("name") == name]
        found, hidden, seen = named[:1], named[1:], set()
        for index in order:
            handler = self.handlers[index][0]
            if name not in listify(handler.get("listen")):
                continue
            if handler.get("name") and handler.get("name") in seen:
                hidden.append(index)
            else:
                seen.add(handler.get("name"))
                found.append(index)
        self.hidden_handlers.update(hidden)
        return found

    def handler_search_order(self) -> list[int]:
        """Indexes of self.handlers: the file loaded last first, each file from the top."""
        files: list[list[int]] = []
        for index, (_, scope) in enumerate(self.handlers):
            if not files or self.handlers[files[-1][0]][1] != scope:
                files.append([])
            files[-1].append(index)
        return [index for indexes in reversed(files) for index in indexes]

    def skip_unnotified_handlers(self) -> None:
        for index, (handler, _) in enumerate(self.handlers):
            if index in self.notified_handlers:
                continue
            self.counts["skipped"] += 1
            self.code.add("")
            if index in self.hidden_handlers:
                reason = "is hidden by another handler with its name, as in Ansible"
            else:
                reason = "isn't notified by any task"
            self.code.comment(f"Handler {handler.get('name')!r} {reason}")

    # Modules. Each sets self.module_kwargs and returns the operation name.

    def module(self, name: str, args: Any, scope: Scope, local) -> tuple[str, dict]:
        handler = getattr(self, f"m_{name.replace('.', '_')}", None)
        if handler is None:
            raise Unsupported("no pyinfra operation for this module yet")
        if not isinstance(args, dict) and name not in ("command", "shell"):
            raise Unsupported(f"unexpected arguments: {args!r}")
        if isinstance(args, dict):
            dynamic = sorted(k for k, v in args.items() if k in FLAGS and contains_jinja(v))
            if dynamic:
                raise Unsupported(f"{', '.join(dynamic)} set with Jinja: decide it in Python")
        self.module_kwargs: dict[str, str] = {}
        self.follow_up: str | None = None
        self.guarded = False
        self._args = args
        self._local = local
        self._scope = scope
        call = handler(args)
        return call, self.module_kwargs

    def arg(self, key: str, source: str | None = None, *, integer: bool = False) -> None:
        source = source or key
        if source in self._args:
            value = self._args[source]
            if integer and isinstance(value, str) and value.isdigit():
                value = int(value)
            self.module_kwargs[key] = self.value(value, self._local)

    def only(self, *allowed: str) -> None:
        extra = set(self._args) - set(allowed)
        if extra:
            raise Unsupported(f"options not converted: {', '.join(sorted(extra))}")

    def m_apt(self, a: dict) -> str:
        self.only("name", "pkg", "package", "state", "update_cache", "cache_valid_time",
                  "install_recommends", "purge", "upgrade", "autoremove", "force_apt_get",
                  "lock_timeout")  # fmt: skip
        name = a.get("name", a.get("pkg", a.get("package")))
        state = str(a.get("state", "present"))
        upgrade = None if a.get("upgrade") is None or falsy(a["upgrade"]) else str(a["upgrade"])
        # Ansible refreshes a cache older than cache_valid_time, even without update_cache
        update = truthy(a.get("update_cache")) or a.get("cache_valid_time") not in (None, 0, "0")
        autoremove = truthy(a.get("autoremove"))
        if name == "*" and state == "latest" and "upgrade" not in a:
            if autoremove:
                self.module_kwargs["auto_remove"] = "True"
            if not update:
                return "apt.upgrade"
            if autoremove:
                raise Unsupported("update_cache with autoremove: add apt.update() before it")
            self.apt_updates += 1
            self.module_kwargs.update(update="True", cache_time="3600", upgrade="True")
            self.arg("cache_time", "cache_valid_time", integer=True)
            return "apt.packages"
        if name is None:
            if upgrade:
                if autoremove:
                    self.module_kwargs["auto_remove"] = "True"
                if update:
                    raise Unsupported("update_cache with upgrade: add apt.update() before it")
                return "apt.dist_upgrade" if upgrade in ("dist", "full") else "apt.upgrade"
            if update:
                self.apt_updates += 1
                self.arg("cache_time", "cache_valid_time", integer=True)
                return "apt.update"
            raise Unsupported("apt task without packages")
        if str(name).endswith(".deb") or "deb" in a:
            raise Unsupported("installing a .deb file")
        if "upgrade" in a:
            raise Unsupported(
                "name with upgrade: Ansible rejects these together (they're mutually exclusive)"
            )
        self.module_kwargs["packages"] = self.package_names(name)
        self.package_state(state)
        if update:
            self.apt_updates += 1
            self.module_kwargs["update"] = "True"
            # Without a cache time pyinfra refreshes the lists, and reports a change, every run
            self.module_kwargs["cache_time"] = "3600"
            self.arg("cache_time", "cache_valid_time", integer=True)
        if "install_recommends" in a and falsy(a["install_recommends"]):
            self.module_kwargs["no_recommends"] = "True"
        if truthy(a.get("purge")):
            self.module_kwargs["purge"] = "True"
        if autoremove:
            removing = state in ("absent", "removed")
            key = "extra_uninstall_args" if removing else "extra_install_args"
            self.module_kwargs[key] = py("--auto-remove")
        return "apt.packages"

    def package_state(self, state: str) -> None:
        if state in ("absent", "removed"):
            self.module_kwargs["present"] = "False"
        elif state == "latest":
            self.module_kwargs["latest"] = "True"
        elif state not in ("present", "installed"):
            raise Unsupported(f"state={state}")

    def package_names(self, names: Any) -> str:
        literal = [n for n in scalars(names) if not isinstance(n, Raw) and not contains_jinja(n)]
        if any(re.search(r"[*?]", str(n)) for n in literal):
            raise Unsupported(
                f"{names}: pyinfra passes globs to the package manager, which installs every "
                "package that matches. For name=* with state=latest, upgrade instead"
            )
        if type(names) is str and "," in names and not contains_jinja(names):
            names = split_packages(names)
        return self.value(names, self._local)

    def m_package(self, a: dict) -> str:
        self.only("name", "state", "use")
        state = str(a.get("state", "present"))
        if state == "latest":
            raise Unsupported("state=latest: use the distribution's package operation")
        self.module_kwargs["packages"] = self.package_names(a.get("name"))
        self.package_state(state)
        return "server.packages"

    def m_dnf(self, a: dict, module: str = "dnf") -> str:
        self.only("name", "pkg", "state", "update_cache", "disable_gpg_check", "lock_timeout")
        name = a.get("name", a.get("pkg"))
        if name is None:
            raise Unsupported(f"{module} without packages")
        self.module_kwargs["packages"] = self.package_names(name)
        self.package_state(str(a.get("state", "present")))
        if truthy(a.get("update_cache")) and module == "dnf":
            # update=True would run `dnf update -y`, upgrading every package
            self.module_kwargs["extra_install_args"] = py("--refresh")
        elif truthy(a.get("update_cache")) and YUM_NOTE not in self.notes:
            self.notes.append(YUM_NOTE)
        if truthy(a.get("disable_gpg_check")):
            raise Unsupported("disable_gpg_check")
        return f"{module}.packages"

    def m_yum(self, a: dict) -> str:
        return self.m_dnf(a, "yum")

    def m_apk(self, a: dict) -> str:
        self.only("name", "state", "update_cache", "upgrade")
        if a.get("name") is None:
            raise Unsupported("apk without packages")
        self.module_kwargs["packages"] = self.package_names(a["name"])
        self.package_state(str(a.get("state", "present")))
        if truthy(a.get("update_cache")):
            self.module_kwargs["update"] = "True"
        if truthy(a.get("upgrade")):
            self.module_kwargs["upgrade"] = "True"
        return "apk.packages"

    def m_pip(self, a: dict) -> str:
        self.only("name", "state", "requirements", "virtualenv", "executable", "extra_args",
                  "chdir", "virtualenv_command")  # fmt: skip
        if "virtualenv_command" in a:
            raise Unsupported("virtualenv_command")
        if "name" in a:
            self.module_kwargs["packages"] = self.package_names(a["name"])
        self.package_state(str(a.get("state", "present")))
        self.arg("requirements")
        self.arg("virtualenv")
        self.arg("pip", "executable")
        self.arg("extra_install_args", "extra_args")
        if "chdir" in a:
            self.module_kwargs["_chdir"] = self.value(a["chdir"], self._local)
        return "pip.packages"

    def owner_args(self, a: dict) -> None:
        self.arg("user", "owner")
        self.arg("group")
        if a.get("mode") is not None:
            self.module_kwargs["mode"] = self.mode(a["mode"])

    def mode(self, mode: Any) -> str:
        """
        Ansible takes an int as the mode's value (YAML reads 0644 as 420), and pyinfra reads its
        digits as octal. A value that's one {{ reference }} keeps the variable's type.
        """
        if mode == "preserve":
            raise Unsupported("mode: preserve: Ansible only takes it for copy and template")
        if isinstance(mode, int):
            return py(oct(mode)[2:])
        if not isinstance(mode, str):
            mode = str(mode)
        expr = self.value(mode, self._local)
        reference = None if isinstance(mode, Unsafe) else single_reference(mode)
        if reference is None or expr.startswith("TODO("):
            return expr
        types = self.variable_types(reference)
        if types == {str}:
            return expr
        octal = f'f"{{{expr}:o}}"'
        return octal if types == {int} else f"{octal} if isinstance({expr}, int) else {expr}"

    def variable_types(self, expression: str) -> set[type] | None:
        """The types of a variable's values, None if the expression isn't a variable."""
        name = expression.strip()
        if not re.fullmatch(r"[A-Za-z_]\w*", name) or name in self._local:
            return None
        return {value_type(layer[name]) for layer in self.layers() if name in layer}

    def m_copy(self, a: dict) -> str:
        self.only("src", "dest", "content", "owner", "group", "mode", "remote_src", "force",
                  "backup", "directory_mode")  # fmt: skip
        if truthy(a.get("remote_src")):
            raise Unsupported("remote_src: copying a file already on the host")
        if "force" in a and falsy(a["force"]):
            raise Unsupported("force: no (only create when missing)")
        dest = a.get("dest")
        if dest is None:
            raise Unsupported("copy without dest")
        preserve = a.get("mode") == "preserve"
        if preserve:
            a = {key: value for key, value in a.items() if key != "mode"}
        if "content" in a:
            self.need("io", "StringIO")
            self.module_kwargs["src"] = f"StringIO({self.value(a['content'], self._local)})"
            self.module_kwargs["dest"] = self.value(dest, self._local)
            self.owner_args(a)
            if preserve:
                # The mode of the temporary file Ansible writes the content to
                self.module_kwargs["mode"] = py("600")
            return "files.put"
        src = a.get("src")
        if not isinstance(src, str) or "{{" in src:
            raise Unsupported("src is missing or dynamic")
        local = self.copy_asset(src.rstrip("/"), "files", self._scope)
        self.module_kwargs["src"] = py(local)
        if not (self.output_dir / local).is_dir():
            if "directory_mode" in a and str(dest).endswith("/"):
                raise Unsupported(
                    f"directory_mode: Ansible creates a missing {dest} with directory_mode, "
                    "files.put with the default mode: add a files.directory operation before it"
                )
            if str(dest).endswith("/"):
                dest = str(dest) + Path(src).name
            self.module_kwargs["dest"] = self.value(dest, self._local)
            self.owner_args(a)
            if preserve:
                self.module_kwargs["mode"] = "True"
            return "files.put"
        # Like Ansible: "dir" copies the directory into dest, "dir/" copies its contents
        if not src.endswith("/"):
            dest = str(dest).rstrip("/") + "/" + Path(src.rstrip("/")).name
        self.module_kwargs["dest"] = self.value(str(dest).rstrip("/") or "/", self._local)
        self.owner_args(a)
        # Ansible creates files with mode or 0644, and directories with directory_mode or 0755
        # (under umask 022). Without mode, files.sync keeps the files' local modes, like
        # preserve, and gives directories mode
        if not preserve:
            self.module_kwargs.setdefault("mode", py("644"))
        directory_mode = a.get("directory_mode")
        self.module_kwargs["dir_mode"] = self.mode(
            "755" if directory_mode is None else directory_mode
        )
        return "files.sync"

    def m_template(self, a: dict) -> str:
        self.only("src", "dest", "owner", "group", "mode", "backup", "force", "validate")
        if "validate" in a:
            raise Unsupported(f"validate: {a['validate']} (check the file before it's used)")
        if "force" in a and falsy(a["force"]):
            raise Unsupported("force: no (only create when missing)")
        if a.get("mode") == "preserve":
            raise Unsupported(
                "mode: preserve gives the file the template's own mode, which files.template "
                "can't copy: pass that mode"
            )
        src = a.get("src")
        if not isinstance(src, str) or "{{" in src:
            raise Unsupported("src is missing or dynamic")
        files = self.template_files(src, self._scope)
        self.module_kwargs["src"] = py(self.copy_asset(src, "templates", self._scope))
        for name, _ in files[1:]:
            relative = self.copy_asset(name, "templates", self._scope)
            copied = self.output_dir / relative
            # Ansible renders an included template without its final newline, pyinfra with it
            copied.write_text(re.sub(r"(\r\n|\n|\r)\Z", "", copied.read_text()))
            note = (
                f"Template {src} includes {name}, copied to {relative} without its final "
                "newline, as Ansible renders it: pyinfra looks templates up from the directory it "
                'runs in, so add a "loader" that finds it to the jinja_env_kwargs'
            )
            if note not in self.notes:
                self.notes.append(note)
        self.module_kwargs["dest"] = self.value(a.get("dest"), self._local)
        self.owner_args(a)
        self.module_kwargs.update(self.template_kwargs(files, self._local))
        return "files.template"

    def m_file(self, a: dict) -> str:
        self.only("path", "dest", "name", "state", "owner", "group", "mode", "src", "recurse",
                  "force", "follow")  # fmt: skip
        path = a.get("path", a.get("dest", a.get("name")))
        if path is None:
            raise Unsupported("file without path")
        state = a.get("state")
        if state is None:
            if not (truthy(a.get("recurse")) or str(path).endswith("/")):
                raise Unsupported(
                    "no state: Ansible keeps whatever is at the path. Use files.file or "
                    "files.directory"
                )
            state = "directory"
        state = str(state)
        self.module_kwargs["path"] = self.value(path, self._local)
        if state == "directory":
            self.owner_args(a)
            if truthy(a.get("recurse")):
                self.module_kwargs["recursive"] = "True"
            return "files.directory"
        if state in ("link", "hard"):
            if a.get("mode") is not None:
                raise Unsupported("mode on a link applies to its target: set it there")
            self.module_kwargs["target"] = self.value(a.get("src"), self._local)
            if state == "hard":
                self.module_kwargs["symbolic"] = "False"
            if truthy(a.get("force")):
                self.module_kwargs["force"] = "True"
            self.owner_args(a)
            return "files.link"
        if state == "absent":
            # Removes whatever is there, like Ansible: a file, a link or a directory tree
            self.module_kwargs.update(present="False", force="True", force_backup="False")
            return "files.file"
        if state == "touch":
            self.module_kwargs["touch"] = "True"
        elif state != "file":
            raise Unsupported(f"state={state}")
        self.owner_args(a)
        return "files.file"

    def m_lineinfile(self, a: dict) -> str:
        self.only("path", "dest", "name", "line", "regexp", "state", "create", "backup",
                  "insertafter", "insertbefore", "owner", "group", "mode")  # fmt: skip
        if a.get("insertbefore") or a.get("insertafter") not in (None, "EOF"):
            raise Unsupported("insertafter/insertbefore: pyinfra appends missing lines")
        if any(a.get(k) is not None for k in ("owner", "group", "mode")):
            raise Unsupported("owner/group/mode: add a files.file operation")
        self.module_kwargs["path"] = self.value(
            a.get("path", a.get("dest", a.get("name"))), self._local
        )
        present = str(a.get("state", "present")) != "absent"
        regexp = a.get("regexp")
        line = None if a.get("line") is None else str(a["line"])
        if present and line is not None and "\\" in line:
            raise Unsupported(
                "a line with a backslash: pyinfra's sed replacement would read it as an escape"
            )
        if regexp is not None:
            if PYTHON_ONLY_REGEX.search(str(regexp)):
                raise Unsupported(
                    f"regexp {regexp} needs Python regex syntax: rewrite it for grep -E"
                )
            self.module_kwargs["line"] = self.value(regexp, self._local)
            if line is not None:
                self.module_kwargs["replace"] = self.value(line, self._local)
            if present and LINEINFILE_NOTE not in self.notes:
                self.notes.append(LINEINFILE_NOTE)
        elif line is not None and not contains_jinja(line):
            # Ansible matches the exact line
            self.module_kwargs["line"] = py("^" + ERE_SPECIAL.sub(r"\\\1", line) + "$")
            self.module_kwargs["replace"] = py(line)
        elif line is not None:
            raise Unsupported(
                "a templated line without regexp: files.line would also match longer lines "
                "containing it. Add an anchored regexp"
            )
        else:
            raise Unsupported("lineinfile without line or regexp")
        if not present:
            self.module_kwargs["present"] = "False"
            self.module_kwargs.pop("replace", None)
        self.module_kwargs["extended_regex"] = "True"
        if truthy(a.get("backup")):
            self.module_kwargs["backup"] = "True"
        return "files.line"

    def m_blockinfile(self, a: dict) -> str:
        self.only("path", "dest", "name", "block", "content", "state", "marker", "marker_begin",
                  "marker_end", "create", "backup")  # fmt: skip
        self.module_kwargs["path"] = self.value(
            a.get("path", a.get("dest", a.get("name"))), self._local
        )
        block = a.get("block", a.get("content"))
        # Ansible removes the block when there's nothing to put in it
        if str(a.get("state", "present")) == "absent" or block in (None, ""):
            self.module_kwargs["present"] = "False"
        else:
            # Ansible writes the block's lines, files.block would add an empty one for a final \n
            if isinstance(block, str) and block.endswith("\n"):
                block = type(block)(block[:-1])
            self.module_kwargs["content"] = self.value(block, self._local)
        # Keep Ansible's markers so the existing block is found and replaced
        for key, source, default in (
            ("marker", "marker", "# {mark} ANSIBLE MANAGED BLOCK"),
            ("begin", "marker_begin", "BEGIN"),
            ("end", "marker_end", "END"),
        ):
            self.module_kwargs[key] = self.value(a.get(source, default), self._local)
        if truthy(a.get("backup")):
            self.module_kwargs["backup"] = "True"
        return "files.block"

    def service_args(self, a: dict) -> None:
        state = a.get("state")
        if state is None:
            self.module_kwargs["running"] = "None"
        elif state == "started":
            self.module_kwargs["running"] = "True"
        elif state == "stopped":
            self.module_kwargs["running"] = "False"
        elif state == "restarted":
            self.module_kwargs["restarted"] = "True"
        elif state == "reloaded":
            self.module_kwargs["reloaded"] = "True"
        else:
            raise Unsupported(f"state={state}")
        if "enabled" in a:
            self.module_kwargs["enabled"] = "True" if truthy(a["enabled"]) else "False"

    def m_service(self, a: dict) -> str:
        self.only("name", "state", "enabled", "use")
        self.module_kwargs["service"] = self.value(a.get("name"), self._local)
        self.service_args(a)
        return "server.service"

    def m_systemd(self, a: dict) -> str:
        self.only("name", "state", "enabled", "daemon_reload", "daemon_reexec", "scope", "masked")
        if "masked" in a or "daemon_reexec" in a:
            raise Unsupported("masked/daemon_reexec")
        if a.get("scope") == "user":
            self.module_kwargs["user_mode"] = "True"
        if a.get("name") is None:
            if truthy(a.get("daemon_reload")):
                return "systemd.daemon_reload"
            raise Unsupported("systemd without name")
        self.module_kwargs["service"] = self.value(a["name"], self._local)
        self.service_args(a)
        if truthy(a.get("daemon_reload")):
            self.module_kwargs["daemon_reload"] = "True"
        return "systemd.service"

    m_systemd_service = m_systemd

    def m_user(self, a: dict) -> str:
        self.only("name", "uid", "group", "groups", "append", "shell", "home", "system",
                  "create_home", "createhome", "state", "comment", "password",
                  "move_home")  # fmt: skip
        if "move_home" in a:
            raise Unsupported("move_home")
        self.module_kwargs["user"] = self.value(a.get("name"), self._local)
        if str(a.get("state", "present")) == "absent":
            self.module_kwargs["present"] = "False"
            return "server.user"
        self.arg("uid", integer=True)
        for key in ("group", "shell", "home", "comment", "password"):
            self.arg(key)
        groups = a.get("groups")
        if isinstance(groups, str) and not contains_jinja(groups):
            groups = [g.strip() for g in groups.split(",") if g.strip()]
        if isinstance(groups, str):
            self.module_kwargs["groups"] = self.comma_list("groups", groups)
        elif groups is not None:
            self.module_kwargs["groups"] = self.value(groups, self._local)
        if truthy(a.get("append")):
            self.module_kwargs["append"] = "True"
        if truthy(a.get("system")):
            self.module_kwargs["system"] = "True"
        create = a.get("create_home", a.get("createhome", True))
        self.module_kwargs["create_home"] = "True" if truthy(create) else "False"
        if not truthy(create):
            self.module_kwargs["ensure_home"] = "False"
        return "server.user"

    def comma_list(self, key: str, text: str) -> str:
        """A templated list option, which Ansible splits on commas when it's a string."""
        expr = self.template(text, self._local)
        if expr is None:
            raise Unsupported(f"{key}: {text}: compute the list in Python")
        split = f'[part.strip() for part in {expr}.split(",") if part.strip()]'
        is_list = self.is_list_var(text)
        if is_list is None:
            return f"{split} if isinstance({expr}, str) else {expr}"
        return expr if is_list else split

    def m_group(self, a: dict) -> str:
        self.only("name", "gid", "system", "state")
        self.module_kwargs["group"] = self.value(a.get("name"), self._local)
        if str(a.get("state", "present")) == "absent":
            self.module_kwargs["present"] = "False"
        self.arg("gid", integer=True)
        if truthy(a.get("system")):
            self.module_kwargs["system"] = "True"
        return "server.group"

    def m_git(self, a: dict) -> str:
        self.only("repo", "dest", "version", "update", "depth", "accept_hostkey", "recursive")
        self.module_kwargs["src"] = self.value(a.get("repo"), self._local)
        self.module_kwargs["dest"] = self.value(a.get("dest"), self._local)
        version = a.get("version", "HEAD")
        version = version if isinstance(version, str) else str(version)
        if re.fullmatch(r"[0-9a-f]{40}|(?=.*[a-f])[0-9a-f]{7,39}", version):
            raise Unsupported(
                f"version {version} looks like a commit, and git.repo only checks out branches "
                "and tags. Clone it, then check the commit out with server.shell"
            )
        if version != "HEAD":
            self.module_kwargs["branch"] = self.value(version, self._local)
        if "update" in a and falsy(a["update"]):
            self.module_kwargs["pull"] = "False"
        self.arg("depth", integer=True)
        if truthy(a.get("accept_hostkey")):
            self.module_kwargs["ssh_keyscan"] = "True"
        if truthy(a.get("recursive")):
            self.module_kwargs["update_submodules"] = "True"
            self.module_kwargs["recursive_submodules"] = "True"
        elif "recursive" not in a and GIT_NOTE not in self.notes:
            self.notes.append(GIT_NOTE)
        return "git.repo"

    def m_get_url(self, a: dict) -> str:
        self.only("url", "dest", "owner", "group", "mode", "checksum", "force", "headers")
        self.module_kwargs["src"] = self.value(a.get("url"), self._local)
        self.module_kwargs["dest"] = self.value(a.get("dest"), self._local)
        self.owner_args(a)
        checksum = a.get("checksum")
        if checksum:
            algorithm, _, digest = str(checksum).partition(":")
            if algorithm not in ("sha256", "sha1", "md5", "sha384") or not digest:
                raise Unsupported(f"checksum {checksum}")
            self.module_kwargs[f"{algorithm}sum"] = self.value(digest, self._local)
        if truthy(a.get("force")):
            self.module_kwargs["force"] = "True"
        self.arg("headers")
        return "files.download"

    def m_cron(self, a: dict) -> str:
        self.only("name", "job", "minute", "hour", "day", "month", "weekday", "user", "state",
                  "special_time")  # fmt: skip
        if "job" not in a:
            raise Unsupported("cron without job")
        self.module_kwargs["command"] = self.value(a["job"], self._local)
        if "name" in a and CRON_NOTE not in self.notes:
            self.notes.append(CRON_NOTE)
        for key, source in (("minute", "minute"), ("hour", "hour"), ("day_of_month", "day"),
                            ("month", "month"), ("day_of_week", "weekday"), ("user", "user"),
                            ("special_time", "special_time")):  # fmt: skip
            self.arg(key, source)
        if "special_time" in a:
            self.module_kwargs["special_time"] = py("@" + str(a["special_time"]).lstrip("@"))
        if str(a.get("state", "present")) == "absent":
            self.module_kwargs["present"] = "False"
        return "server.crontab"

    def m_sysctl(self, a: dict) -> str:
        self.only("name", "value", "state", "sysctl_file", "reload", "sysctl_set")
        if str(a.get("state", "present")) == "absent":
            raise Unsupported("state=absent")
        self.module_kwargs["key"] = self.value(a.get("name"), self._local)
        self.module_kwargs["value"] = self.value(a.get("value"), self._local)
        self.module_kwargs["persist"] = "True"
        self.arg("persist_file", "sysctl_file")
        return "server.sysctl"

    def m_hostname(self, a: dict) -> str:
        self.only("name", "use")
        self.module_kwargs["hostname"] = self.value(a.get("name"), self._local)
        return "server.hostname"

    def m_reboot(self, a: dict) -> str:
        self.only("reboot_timeout", "msg", "pre_reboot_delay", "post_reboot_delay")
        self.arg("reboot_timeout", integer=True)
        return "server.reboot"

    def m_apt_repository(self, a: dict) -> str:
        self.only("repo", "state", "filename", "update_cache")
        repo = a.get("repo")
        if contains_jinja(repo) and not str(repo).startswith("deb"):
            raise Unsupported("a templated repo: use apt.ppa for a PPA, apt.repo otherwise")
        ppa = str(repo).startswith("ppa:")
        if ppa and "filename" in a:
            raise Unsupported("filename with a PPA")
        absent = str(a.get("state", "present")) == "absent"
        if absent and not ppa and "filename" not in a:
            raise Unsupported(
                "state=absent without filename: Ansible wrote the repo to a file in "
                "sources.list.d, but apt.repo only removes it from /etc/apt/sources.list or "
                "the file filename names"
            )
        self.module_kwargs["src"] = self.value(repo, self._local)
        if absent:
            self.module_kwargs["present"] = "False"
        if ppa:
            return "apt.ppa"  # apt-add-repository updates the package lists itself
        self.arg("filename")
        if not falsy(a.get("update_cache", True)):
            self.follow_up = "apt.update"
        return "apt.repo"

    def m_apt_key(self, a: dict) -> str:
        self.only("url", "keyserver", "id", "state", "keyring")
        if str(a.get("state", "present")) == "absent":
            raise Unsupported("state=absent")
        self.arg("src", "url")
        self.arg("keyserver")
        self.arg("keyid", "id")
        self.arg("dest", "keyring")
        return "apt.key"

    def m_command(self, a: Any, shell: bool = False) -> str:
        argv = None
        if isinstance(a, str):
            command, options = split_free_form(a)
        else:
            command = a.get("cmd", a.get("_raw_params"))
            if command is None and "argv" in a:
                if not isinstance(a["argv"], list):
                    raise Unsupported(f"argv: {a['argv']}: list the arguments")
                argv = [x if isinstance(x, str) else str(x) for x in a["argv"]]
                command = shlex.join(argv)
            options = {k: v for k, v in a.items() if k not in ("cmd", "_raw_params", "argv")}
            if "cmd" not in a and isinstance(a.get("_raw_params"), str):
                command, inline = split_free_form(a["_raw_params"])
                options = {**inline, **options}
        if command is None:
            raise Unsupported("no command")
        # warn only switched off a lint warning, and is gone from Ansible
        extra = set(options) - {"chdir", "creates", "removes", "executable", "warn"}
        if extra:
            raise Unsupported(f"options not converted: {', '.join(sorted(extra))}")
        command = str(command).strip()
        if not shell and argv is None and re.search(r"[*?[|;&<>]", command):
            self.notes.append(COMMAND_NOTE.format(command))
        tests = []
        for key, negate in (("creates", "! "), ("removes", "")):
            if key in options:
                path = str(options[key])
                if contains_jinja(path) or re.search(r"[*?[$]|^~(?!/)", path):
                    raise Unsupported(
                        f"{key} with Jinja, a glob or a variable: guard the command by hand"
                    )
                quoted = (
                    "~/" + shlex.quote(path[2:]) if path.startswith("~/") else shlex.quote(path)
                )
                tests.append(f"test {negate}-e {quoted}")
        before, after = (f"if {' && '.join(tests)}; then\n", "\nfi") if tests else ("", "")
        self.guarded = bool(tests)
        if contains_jinja(argv):
            templated = [arg for arg in argv if contains_jinja(arg)]
            unconverted = [arg for arg in templated if self.template(arg, self._local) is None]
            if unconverted:
                raise Unsupported(f"argv: {', '.join(unconverted)}: compute the values in Python")
            # Quote the values once they're known, as Ansible passes each one as it is
            self.need("shlex", "join")
            values = [self.value(arg, self._local) for arg in argv]
            joined = ", ".join(v if v.startswith(('"', 'f"')) else f"str({v})" for v in values)
            expr = f"shlex.join([{joined}])"
            if tests:
                expr = f"{py(before)} + {expr} + {py(after)}"
        else:
            expr = self.value(before + command + after, self._local)
        if "chdir" in options:
            self.module_kwargs["_chdir"] = self.value(options["chdir"], self._local)
        if "executable" in options:
            self.module_kwargs["_shell_executable"] = self.value(options["executable"], self._local)
        self.module_kwargs["commands"] = f"[{expr}]"
        return "server.shell"

    def m_shell(self, a: Any) -> str:
        return self.m_command(a, shell=True)

    # Output

    def render_deploy(self) -> str:
        lines = [
            '"""',
            f"Converted from {self.playbook.name} by convert_ansible.py.",
            "",
            "Variables are in group_data/. Templates and files are under templates/ and files/.",
        ]
        if self.todos:
            lines += [
                "",
                f"{len(self.todos)} item(s) need attention: search for TODO(. Each",
                "TODO(...) call raises, so the deploy won't run until they're dealt with.",
            ]
        lines += ['"""', ""]
        standard = ["import shlex"] if "shlex" in self.imports else []
        standard += ["from io import StringIO"] if "io" in self.imports else []
        if standard:
            lines += [*standard, ""]
        pyinfra_names = (["config"] if self.uses_sudo else []) + ["host"]
        lines.append(f"from pyinfra import {', '.join(pyinfra_names)}")
        for module in sorted(m for m in self.imports if m.startswith("pyinfra.facts")):
            lines.append(f"from {module} import {', '.join(sorted(self.imports[module]))}")
        if self.operations:
            lines.append(f"from pyinfra.operations import {', '.join(sorted(self.operations))}")
        if "pyinfra.operations.util" in self.imports:
            lines.append("from pyinfra.operations.util import any_changed")
        lines.append("")
        if any("TODO(" in line for line in self.code.lines):
            lines += ["", *TODO_FUNCTION, ""]
        if self.uses_sudo:
            lines += ["", "# become: true", "config.SUDO = True"]
        if self.all_notify_keys:
            lines += [
                "",
                "# Operations that notify each handler (see the handlers after each section)",
                "notify = {" + ", ".join(f"{py(k)}: []" for k in self.all_notify_keys) + "}",
            ]
        return "\n".join(lines + self.code.lines).rstrip() + "\n"

    def group_data(self) -> dict[str, dict]:
        """What each group_data/ file holds: one value for all, and each group's variables."""
        everywhere = [self.role_defaults, self.inventory_vars.get("all", {})]
        everywhere += [directory.get("all", {}) for directory in self.group_vars] + [self.vars]
        files = {"all": {key: value for layer in everywhere for key, value in layer.items()}}
        for group in sorted((self.known_groups() | set(self.group_todos)) - {"all"}):
            layers = [self.inventory_vars.get(group, {})]
            layers += [directory.get(group, {}) for directory in self.group_vars]
            files[group] = {key: value for layer in layers for key, value in layer.items()}
        return files

    def precedence_conflicts(self, files: dict[str, dict]) -> dict[str, dict[str, str]]:
        """
        For each host a play runs on, the variables its tasks read (and the connection settings)
        that pyinfra would take from another place than Ansible: {where: {variable: TODO note}},
        where pyinfra reads it.
        """
        found: dict[tuple[str, str], Mismatch] = {}
        for scope in self.var_scopes:
            for host, groups, data in self.host_profiles(scope.play.hosts):
                ansible = self.ansible_layers(scope, groups, data)
                pyinfra = [("group_data/all.py", files["all"])]
                pyinfra += [(f"group_data/{group}.py", files.get(group, {})) for group in groups]
                pyinfra.append((f"inventory.py: {host}", data))
                for key in resolved_names(scope.used, ansible) | CONNECTION_KEYS:
                    expected = last_value(ansible, key)
                    read = [(where, layer[key]) for where, layer in pyinfra if key in layer]
                    where, actual = read[-1] if read else ("", UNDEFINED)
                    if not same(expected, actual):
                        mismatch = found.setdefault((where, key), Mismatch(actual))
                        mismatch.expected.setdefault((repr(expected), scope.label), set()).add(host)
        conflicts: dict[str, dict[str, str]] = {}
        for (where, key), mismatch in found.items():
            conflicts.setdefault(where, {})[key] = mismatch.note(key)
        return conflicts

    def render_group_data(self, group: str, data: dict, conflicts: dict | None = None) -> str:
        body = []
        notes = data_notes(data, conflicts or {})
        needs_todo = bool(self.group_todos.get(group) or notes)
        for key, value in data.items():
            if not re.fullmatch(r"[A-Za-z_]\w*", str(key)):
                body.append(f"# Not a valid Python name, skipped: {key}")
            elif key in notes:
                self.count_todo(f"group_data/{group}.py: {key}", notes[key])
                if any(isinstance(v, Vault) for v in scalars(value)):
                    value = "<encrypted>"
                assign = "" if keyword.iskeyword(key) else f"{key} = "
                body.append(f"# TODO(convert): original value: {value!r}")
                body.append(f"{assign}TODO({py(notes[key])})")
            else:
                body.append(f"{key} = {py(value)}")
        statements = self.group_todos.get(group, [])
        for note in statements:
            self.count_todo(f"group_data/{group}.py", note)
        lines = ['"""Converted from Ansible variables."""', ""]
        if needs_todo:
            lines += ["", *TODO_FUNCTION, "", ""]
            lines += [f"TODO({py(note)})" for note in statements]
        return "\n".join(lines + body).rstrip() + "\n"

    def render_inventory(self, inventory: tuple[dict, dict, dict], notes: dict) -> str:
        groups, _, children = inventory
        renamed = {g: group_identifier(g) for g in [*groups, *children] if group_identifier(g) != g}
        if renamed:
            self.notes.append(
                "Groups renamed to Python names: "
                + ", ".join(f"{old} -> {new}" for old, new in renamed.items())
            )
        body: list[str] = []
        emitted: list[str] = []

        def emit(group: str, parents: tuple[str, ...] = ()) -> None:
            if group in emitted or group in parents:
                return
            for child in children.get(group, []):
                emit(child, (*parents, group))
            hosts = [
                (host, data)
                for host, data in groups.get(group, [])
                if group_identifier(group) in self.host_groups[host]
            ]
            members = [group_identifier(c) for c in children.get(group, []) if c in emitted]
            if not hosts and not members:
                return
            name = group_identifier(group)
            if hosts:
                body.append(f"{name} = [")
                for host, _ in hosts:
                    body.append(f"    {self.inventory_host(host, notes[host])},")
                body.append(" + ".join(["]", *members]))
            else:
                body.append(f"{name} = " + " + ".join(members))
            body.append("")
            emitted.append(group)

        for group in [*groups, *children]:
            emit(group)
        lines = ['"""Converted from an Ansible INI inventory."""', ""]
        if any(notes.values()):
            lines += ["", *TODO_FUNCTION, "", ""]
        order = sorted(emitted, key=lambda group: self.group_order[group_identifier(group)])
        if order != emitted:
            lines += [
                "# pyinfra applies group data in the order groups are first defined, the last one",
                "# winning. This is Ansible's order: parents first, then by ansible_group_priority",
                "# and name",
                " = ".join([*(group_identifier(g) for g in order), "[]"]),
                "",
            ]
        return "\n".join(lines + body).rstrip() + "\n"

    def inventory_host(self, name: str, notes: dict[str, str]) -> str:
        data = {
            key: Raw(f"TODO({py(notes[key])})") if key in notes else value
            for key, value in self.host_data[name].items()
        }
        name = "@local" if name in self.local_hosts else name
        return f"({py(name)}, {py(data)})" if data else py(name)

    def write(self, inventory: tuple[dict, dict, dict] | None = None) -> None:
        files = self.group_data()
        conflicts = self.precedence_conflicts(files)
        texts = {
            Path("group_data", f"{group}.py"): self.render_group_data(
                group, data, conflicts.get(f"group_data/{group}.py", {})
            )
            for group, data in files.items()
        }
        host_notes = {
            name: data_notes(data, conflicts.get(f"inventory.py: {name}", {}))
            for name, data in self.host_data.items()
        }
        for name, notes in host_notes.items():
            for note in notes.values():
                self.count_todo(f"inventory.py: {name}", note)
        if inventory is not None:
            texts[Path("inventory.py")] = self.render_inventory(inventory, host_notes)
        # Last, so its docstring counts every TODO
        texts[Path("deploy.py")] = self.render_deploy()
        for path, text in texts.items():
            (self.output_dir / path).parent.mkdir(parents=True, exist_ok=True)
            (self.output_dir / path).write_text(text)

    def report(self) -> dict:
        return {
            "playbook": str(self.playbook),
            "output_dir": str(self.output_dir),
            "counts": self.counts,
            "todos": self.todos,
            "notes": self.notes,
            "copied": sorted(self.copied.values()),
        }


def same(a: Any, b: Any) -> bool:
    """Equal and of the same type, as Ansible renders True and 1, or 1.0 and 1, differently."""
    if value_type(a) is not value_type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(a[key], b[key]) for key in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(map(same, a, b))
    return a == b


def value_type(value: Any) -> type:
    return str if isinstance(value, str) else type(value)


def template_names(files: list[tuple[str, Path]]) -> set[str]:
    names: set[str] = set()
    for _, path in files:
        with suppress(jinja2.TemplateSyntaxError, UnicodeDecodeError):
            names |= jinja2.meta.find_undeclared_variables(JINJA.parse(path.read_text()))
    return names


def jinja_names(value: Any) -> set[str]:
    names: set[str] = set()
    for text in scalars(value):
        if contains_jinja(text):
            with suppress(jinja2.TemplateSyntaxError):
                names |= jinja2.meta.find_undeclared_variables(JINJA.parse(text))
    return names


def last_value(layers: list[dict], key: str) -> Any:
    return next((layer[key] for layer in reversed(layers) if key in layer), UNDEFINED)


def resolved_names(names: set[str], layers: list[dict]) -> set[str]:
    """
    The names, and those that the values Ansible uses for them name in turn: whoever
    computes a value with Jinja reads those variables too.
    """
    found: set[str] = set()
    pending = list(names)
    while pending:
        name = pending.pop()
        if name not in found:
            found.add(name)
            pending += jinja_names(last_value(layers, name))
    return found


def value_notes(key: str, value: Any) -> list[str]:
    """Why a variable can't be written to group or host data as it is."""
    notes = []
    if any(isinstance(v, Vault) for v in scalars(value)):
        notes.append(f"{key} is encrypted with ansible-vault: read it from a secret store")
    elif contains_jinja(value):
        notes.append(f"{key} uses Jinja: compute it in Python")
    if keyword.iskeyword(key):
        notes.append(f"{key} is a Python keyword, so host.data.{key} isn't valid: rename it")
    elif key in HOST_DATA_ATTRIBUTES:
        notes.append(f"host.data.{key} is pyinfra's own, not this variable: rename it")
    return notes


def data_notes(data: dict, conflicts: dict[str, str]) -> dict[str, str]:
    """The TODO note for each variable of group or host data that can't be written as it is."""
    notes = {}
    for key, value in data.items():
        reasons = [conflicts[key]] if key in conflicts else []
        reasons += value_notes(str(key), value)
        if reasons:
            notes[key] = ". ".join(reasons)
    return notes


def host_patterns(hosts: Any) -> list[str]:
    """Split like Ansible's split_host_pattern: each list item on commas, or else on colons."""
    if isinstance(hosts, list):
        return [pattern for item in hosts for pattern in host_patterns(item)]
    text = str(hosts)
    patterns = text.split(",") if "," in text else re.findall(r"(?:[^\s:\[\]]|\[[^\]]*\])+", text)
    return [p.strip() for p in patterns if p.strip()]


def split_patterns(hosts: Any) -> tuple[list[str], list[str], list[str]] | None:
    """
    A play's host patterns as (any of, all of, none of), like Ansible applies them, or None
    for patterns with wildcards or regexes.
    """
    patterns = host_patterns(hosts)
    included = [p for p in patterns if not p.startswith(("!", "&"))]
    required = [p[1:] for p in patterns if p.startswith("&")]
    excluded = [p[1:] for p in patterns if p.startswith("!")]
    names = [*included, *required, *excluded]
    if any(re.search(r"[!&*?\[\]{}~]", p) for p in names if p not in EVERY_HOST):
        return None
    return included or ["all"], required, excluded


def matches(patterns: tuple[list[str], list[str], list[str]], name: str, groups: list[str]) -> bool:
    included, required, excluded = patterns

    def match(pattern: str) -> bool:
        return pattern in EVERY_HOST or pattern == name or group_identifier(pattern) in groups

    return any(map(match, included)) and all(map(match, required)) and not any(map(match, excluded))


def always_changes(call: str, kwargs: dict) -> str | None:
    """Why pyinfra counts every run of this operation as a change, if it does."""
    if call == "server.shell":
        return "a server.shell operation"
    if reloads_systemd(call, kwargs):
        return "a systemd daemon-reload"
    return None


def reloads_systemd(call: str, kwargs: dict) -> bool:
    """
    Whether pyinfra runs daemon-reload, which it counts as a change and Ansible doesn't.
    A restart or reload counts as a change in both.
    """
    if call == "systemd.daemon_reload":
        return True
    restarts = "restarted" in kwargs or "reloaded" in kwargs
    return kwargs.get("daemon_reload") == "True" and not restarts


def is_data_attribute(name: str) -> bool:
    """Whether host.data.<name> reads the variable of that name."""
    return not keyword.iskeyword(name) and name not in HOST_DATA_ATTRIBUTES


def shadows_deploy_name(name: str) -> bool:
    return name in RESERVED_NAMES or keyword.iskeyword(name) or hasattr(builtins, name)


def loop_variable(name: str) -> str:
    return f"{name}_item" if shadows_deploy_name(name) else name


def py_single(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def listify(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def handler_names(handler: dict) -> list:
    return [handler.get("name"), *listify(handler.get("listen"))]


def is_statement(line: str) -> bool:
    return bool(line.strip()) and not line.lstrip().startswith("#")


def scalars(value: Any):
    if isinstance(value, list):
        for item in value:
            yield from scalars(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from scalars(item)
    else:
        yield value


def single_reference(text: str) -> str | None:
    """The expression in a value that's one {{ expression }}, which Ansible keeps the type of."""
    parts = re.split(r"({{.*?}})", text, flags=re.S)
    return parts[1][2:-2] if len(parts) == 3 and parts[0] == parts[2] == "" else None


def contains_jinja(value: Any) -> bool:
    return any(
        isinstance(v, str) and not isinstance(v, Unsafe) and ("{{" in v or "{%" in v)
        for v in scalars(value)
    )


def is_name(node: nodes.Node, name: str) -> bool:
    return isinstance(node, nodes.Name) and node.name == name


def constants(operands) -> list:
    values = []
    for operand in operands:
        items = operand.items if isinstance(operand, (nodes.List, nodes.Tuple)) else [operand]
        if not all(isinstance(item, nodes.Const) for item in items):
            raise Unsupported()
        values += [item.value for item in items]
    return values


def uses_name(source: str, name: str) -> bool:
    tree = ast.parse(source, mode="eval")
    return any(isinstance(node, ast.Name) and node.id == name for node in ast.walk(tree))


def group_identifier(name: str) -> str:
    identifier = re.sub(r"\W", "_", name)
    if identifier[:1].isdigit() or keyword.iskeyword(identifier):
        identifier = f"group_{identifier}"
    return identifier


def parse_kv(text: str) -> dict | None:
    """`name=nginx dest="{{ dir }}/x"` style arguments. Values stay strings, as in Ansible."""
    jinja = re.findall(r"{{.*?}}|{%.*?%}", text, flags=re.S)
    masked = re.sub(r"{{.*?}}|{%.*?%}", "\0", text, flags=re.S)
    tokens = split_args(masked)
    if tokens is None:
        return None
    restore = iter(jinja)
    result = {}
    for token in tokens:
        token = re.sub("\0", lambda _: next(restore), token)
        key, sep, value = decode_escapes(token).partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z_]\w*", key):
            return None
        if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        result[key] = value
    return result


def split_args(text: str) -> list[str] | None:
    """Split on whitespace outside quotes, keeping quotes and backslashes like Ansible."""
    tokens, current, quote = [], "", None
    for index, char in enumerate(text):
        escaped = index > 0 and text[index - 1] == "\\"
        if quote is None and char.isspace():
            if current:
                tokens.append(current)
            current = ""
            continue
        current += char
        if char in "'\"" and not escaped:
            quote = None if quote == char else quote or char
    if quote is not None:
        return None
    return tokens + [current] if current else tokens


ANSIBLE_ESCAPES = re.compile(
    r"\\U[0-9a-fA-F]{8}|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\N\{[^}]+\}|\\[\\'\"abfnrtv]"
)


def split_packages(text: str) -> list[str]:
    """Split on commas like Ansible's pip module: not inside [extras], not before a version."""
    parts, depth, current = [], 0, ""
    for char in text:
        depth += {"[": 1, "]": -1}.get(char, 0)
        if char == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += char
    names: list[str] = []
    for part in (part.strip() for part in [*parts, current]):
        if names and re.match(r"[<>=!~]", part):
            names[-1] += "," + part
        elif part:
            names.append(part)
    return names


def decode_escapes(text: str) -> str:
    return ANSIBLE_ESCAPES.sub(lambda m: codecs.decode(m[0], "unicode-escape"), text)


FREE_FORM_OPTION = (
    r"(?:^|\s+)(chdir|creates|removes|executable|warn|stdin|stdin_add_newline|strip_empty_ends)"
    r"=(\S+)(?=\s|$)"
)


def split_free_form(text: str) -> tuple[str, dict]:
    """`chdir=/y cmd arg creates=/x` -> ("cmd arg", {"chdir": "/y", "creates": "/x"})."""
    options = {}
    while match := re.search(FREE_FORM_OPTION, text):
        options[match[1]] = match[2]
        text = text[: match.start()] + text[match.end() :]
    return text.strip(), options


# Inventory


def ini_value(text: str) -> Any:
    """
    A Python literal if the text is one, like Ansible's INI parser, which does this for :vars
    sections too (its docs say those values stay strings).
    """
    try:
        return ast.literal_eval(text)
    except (ValueError, SyntaxError):
        return text


def ancestors(group: str, children: dict) -> set[str]:
    found: set[str] = set()
    pending = [group]
    while pending:
        member = pending.pop()
        for parent, kids in children.items():
            if member in kids and parent not in found:
                found.add(parent)
                pending.append(parent)
    return found


def merge_order(groups: list[str], children: dict, group_vars: dict) -> list[str]:
    """Ansible's order for merging group variables, the last one winning."""

    def depth(group: str, path: tuple[str, ...] = ()) -> int:
        if group == "all":
            return 0
        parents = [p for p, kids in children.items() if group in kids and p not in path]
        return 1 + max((depth(p, (*path, group)) for p in parents), default=0)

    def priority(group: str) -> int:
        value = group_vars.get(group, {}).get("ansible_group_priority", 1)
        try:
            return int(value)
        except (TypeError, ValueError):
            raise SystemExit(
                f"inventory: ansible_group_priority={value!r} in [{group}:vars] isn't a number"
            ) from None

    return sorted(groups, key=lambda group: (depth(group), priority(group), group))


def expand_hosts(pattern: str) -> list[str]:
    match = re.search(r"\[(?:(\d+):(\d+)|([a-z]):([a-z]))\]", pattern, flags=re.IGNORECASE)
    if not match:
        return [pattern]
    if match[1]:
        width = len(match[1]) if match[1].startswith("0") else 0
        values = [str(i).zfill(width) for i in range(int(match[1]), int(match[2]) + 1)]
    else:
        values = [chr(i) for i in range(ord(match[3]), ord(match[4]) + 1)]
    head, tail = pattern[: match.start()], pattern[match.end() :]
    return [head + value + rest for value in values for rest in expand_hosts(tail)]


def parse_ini_inventory(text: str) -> tuple[dict, dict, dict]:
    groups: dict[str, list[tuple[str, dict]]] = {"ungrouped": []}
    hosts: dict[str, dict] = {}
    group_vars: dict[str, dict] = {}
    children: dict[str, list[str]] = {}
    section, kind = "ungrouped", "hosts"
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        header = re.fullmatch(r"\[([^\]:]+)(?::(\w+))?\]\s*(?:#.*)?", line)
        if header:
            section, kind = header.group(1), header.group(2) or "hosts"
            # Every group is a child of all, and the hosts listed under it are ungrouped
            if section == "all" and kind == "hosts":
                section = "ungrouped"
            if kind == "hosts":
                groups.setdefault(section, [])
            elif kind == "children" and section != "all":
                children.setdefault(section, [])
            continue
        if kind == "vars":
            key, _, value = line.partition("=")
            group_vars.setdefault(section, {})[key.strip()] = ini_value(value.strip())
        elif kind == "children":
            if section != "all":
                children[section].append(line.split("#", 1)[0].strip())
        else:
            parts = shlex.split(line, comments=True)
            data = {}
            for token in parts[1:]:
                key, _, value = token.partition("=")
                data[key] = ini_value(value)
            for name in expand_hosts(parts[0]):
                # Like Ansible, merge a host's lines, the later one winning for each variable
                hosts.setdefault(name, {}).update(data)
                groups[section].append((name, hosts[name]))
    return groups, group_vars, children


def split_connection_vars(data: dict, where: str) -> tuple[dict, dict, list[str]]:
    """(other variables, Ansible's connection variables as pyinfra's, notes)."""
    variables, connection, notes = {}, {}, []
    for key, value in data.items():
        if key in INVENTORY_VARS:
            new_key = INVENTORY_VARS[key]
            if new_key == "_sudo" and not contains_jinja(value):
                value = truthy(value)
            connection[new_key] = value
        elif key in SECRET_VARS:
            notes.append(
                f"{where}: {key} dropped. Keep secrets out of the pyinfra files (see pyinfra's "
                "secret storage docs)"
            )
        elif key in ("ansible_python_interpreter", "ansible_group_priority") or (
            key == "ansible_connection" and value in ("ssh", "smart", "paramiko")
        ):
            continue
        elif str(key).startswith("ansible_"):
            notes.append(f"{where}: {key}={value!r} dropped: pyinfra has no direct equivalent")
        else:
            variables[key] = value
    return variables, connection, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    parser.add_argument("playbook", type=Path)
    parser.add_argument("--inventory", type=Path, help="Ansible INI inventory to convert")
    parser.add_argument("--output-dir", type=Path, default=Path("pyinfra"))
    parser.add_argument("--report", type=Path, help="Write the conversion report as JSON")
    args = parser.parse_args(argv)

    converter = Converter(args.playbook, args.output_dir)
    inventory = None
    if args.inventory:
        converter.inventory_dir = args.inventory.resolve().parent
        text = args.inventory.read_text()
        if text.lstrip().startswith(("all:", "---")) or args.inventory.suffix in (".yml", ".yaml"):
            converter.notes.append(
                "YAML inventories aren't converted yet: write inventory.py by hand"
            )
        else:
            inventory = parse_ini_inventory(text)
            converter.add_inventory(inventory)
    converter.convert()
    converter.write(inventory)

    report = converter.report()
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    counts = report["counts"]
    print(
        f"Wrote {args.output_dir}: {counts['converted']} converted, {counts['shell']} shell, "
        f"{counts['skipped']} skipped, {counts['todo']} TODO",
        file=sys.stderr,
    )
    for todo in report["todos"]:
        print(f"  TODO {todo['where']}: {todo['note']}", file=sys.stderr)
    for note in report["notes"]:
        print(f"  note: {note}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
