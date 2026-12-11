#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# ///
"""
Convert a Dockerfile into a pyinfra deploy that sets the same software up on a
server or VM, instead of building an image.

Only the mechanical part is done here. Instructions with a clean pyinfra
equivalent become operations (packages, users, directories, file uploads,
downloads, a systemd unit for CMD/ENTRYPOINT). Other RUN commands become
`server.shell`. Anything that can't be converted safely becomes a call to
`TODO(...)`, which raises, so the deploy can't run until a person or an agent
has dealt with it.

    convert_dockerfile.py Dockerfile --context . --name myapp --output deploy.py

A summary goes to stderr, and to --report as JSON.
"""

from __future__ import annotations

import argparse
import fnmatch
import itertools
import json
import os
import posixpath
import re
import shlex
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import NamedTuple

# Commands that only shrink a Docker image. On a server they're noise.
CLEANUP_PATHS = (
    "/var/lib/apt/lists",
    "/var/cache/apt",
    "/var/cache/apk",
    "/var/cache/dnf",
    "/var/cache/yum",
    "/root/.cache",
    "/tmp",
)
ARCHIVE_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst")
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# `ln -s target dir` creates dir/<target name> when dir exists, and these always do
SYSTEM_DIRECTORIES = {
    "/bin",
    "/etc",
    "/home",
    "/opt",
    "/root",
    "/sbin",
    "/srv",
    "/tmp",
    "/usr/bin",
    "/usr/lib",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/lib",
    "/usr/local/sbin",
    "/usr/sbin",
    "/usr/share",
}
SYSTEM_DIRECTORY_MODES = {"/tmp": "1777", "/root": "700"}
# files.directory's argument to set the owner and mode only on a directory it creates, as Docker
# does: WORKDIR and `mkdir -m` leave an existing one as it is
CREATE_ONLY = "_no_check_owner_mode"
OWNER_COMMAND = re.compile(r"\b(?:adduser|chgrp|chmod|chown|useradd)\b|(?:^|[;&|(]\s*)install\s")
# Users in the distributions' own images, so on the server before the deploy runs
DISTRIBUTION_USERS = {
    "debian": set(
        "root daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc gnats "
        "_apt nobody ubuntu".split()
    ),
    "redhat": set(
        "root bin daemon adm lp sync shutdown halt mail operator games ftp nobody".split()
    ),
}
STATEFUL_COMMANDS = {
    ".",
    "alias",
    "declare",
    "export",
    "popd",
    "pushd",
    "readonly",
    "set",
    "shopt",
    "source",
    "ulimit",
    "umask",
    "unset",
}
HEREDOC = re.compile(r"(\d*)<<(-?)([A-Za-z_][^<>|;&()\s]*)")
VARIABLE = re.compile(r"\$(?:(\w+)|\{(\w+)(?::([-+])([^}$]*))?\})")
UNEXPANDED_VARIABLE = re.compile(r"\$(?:\{[^}]*\}?|[#?@!$*-])")
# ARGs Docker sets from the build platform when a stage declares them
PLATFORM_ARG = re.compile(r"\$\{?((?:TARGET|BUILD)(?:PLATFORM|OS|ARCH|VARIANT))\b")
# Base images that are only a distribution, by the image's last path segment
DISTRIBUTION_IMAGE = re.compile(
    r"almalinux|alpine|amazonlinux|centos|debian|fedora|oraclelinux|rockylinux|ubuntu"
    r"|ubi\d*(?:-\w+)?"
)
# The RHEL family, whose login.defs sets CREATE_HOME, so useradd makes a home without -m
RED_HAT_IMAGE = re.compile(
    r"almalinux|amazonlinux|centos|fedora|oraclelinux|rockylinux|ubi\d*(?:-\w+)?"
)
# Official Docker Hub images built on Debian or Ubuntu, unless their tag names another
# distribution. Others count as Debian-based only when their tag names a Debian release.
DEBIAN_BASED_IMAGES = {
    "buildpack-deps",
    "debian",
    "eclipse-temurin",
    "gcc",
    "golang",
    "gradle",
    "httpd",
    "maven",
    "nginx",
    "node",
    "perl",
    "php",
    "postgres",
    "python",
    "redis",
    "ruby",
    "rust",
    "tomcat",
    "ubuntu",
    "wordpress",
}
OTHER_DISTRIBUTION_TAG = re.compile(
    r"alpine|amazon|\bal2|centos|corretto|fedora|graal|nanoserver|oracle|ubi|windows"
)
RED_HAT_FAMILY_REPOSITORY = re.compile(
    r"(?:registry\.access\.redhat\.com|registry\.redhat\.io|redhat)/ubi\d*.*"
    r"|(?:quay\.io/)?rockylinux/rockylinux|quay\.io/(?:centos/centos|fedora/fedora)"
    r"|quay\.io/almalinuxorg/almalinux|public\.ecr\.aws/amazonlinux/amazonlinux"
    r"|container-registry\.oracle\.com/os/oraclelinux"
)
DEBIAN_RELEASE_TAG = re.compile(r"slim|buster|bullseye|bookworm|trixie|focal|jammy|noble")
SHELL_PROGRAM = re.compile(r"\s*(?:\S*/)?(?:ba|da|a|z)?sh(?:\s+-\w+)*\s*")
HEREDOC_MARKER = re.compile(r"\d*<<-?\s*(['\"]?)[A-Za-z_][^<>|;&()\s'\"]*\1")
ASSIGNMENT = re.compile(r"^\w+=")
RAW_WORD = re.compile(r"""(?:[^\s'"\\]|\\.|'[^']*'|"(?:[^"\\]|\\.)*")+""")
YES_OR_QUIET = re.compile(r"-[qy]+")
STALE_APT_LISTS = re.compile(
    r"/etc/apt|/var/lib/apt/lists|apt(?:-get)? distclean|apt-key|add-apt-repository|sources\.list"
    r"|dpkg -i|(?:curl|wget)\b.*\b(?:ba|da)?sh\b"
)
IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
SOURCE = re.compile(
    r"(?:^|[;&|(`{!]|\b(?:then|do|else|if|while|until)\b)\s*(?:\.|source)\s+\S", re.MULTILINE
)
# Docker or the shell sets these for RUN, and the server sets its own
PROVIDED_VARIABLES = {
    "EUID",
    "HOME",
    "HOSTNAME",
    "IFS",
    "LINENO",
    "OLDPWD",
    "OPTARG",
    "OPTIND",
    "PPID",
    "PWD",
    "RANDOM",
    "REPLY",
    "SECONDS",
    "UID",
}
# A path under a WORKDIR held in a deploy variable, eg "\0BASE_WORKDIR\0/app" (see workdir_variable)
WORKDIR_VARIABLE = re.compile(r"\0(\w+)\0")
USER_OPTIONS_WITH_VALUES = {
    "adduser": set(
        "-G -g -h -k -s -u --comment --conf --firstgid --firstuid --gecos --gid --home --ingroup "
        "--lastgid --lastuid --shell --uid".split()
    ),
    "useradd": set(
        "-b -c -d -e -f -G -g -K -k -P -p -R -s -u -Z --base-dir --comment --expiredate --gid "
        "--groups --home-dir --inactive --key --password --prefix --root --selinux-user --shell "
        "--skel --uid".split()
    ),
}
# useradd options and the server.user arguments they become (None: nothing to pass)
USERADD_ARGUMENTS = {
    "-c": "comment",
    "--comment": "comment",
    "-d": "home",
    "--home-dir": "home",
    "-G": "groups",
    "--groups": "groups",
    "-g": "group",
    "--gid": "group",
    "-m": "create_home",
    "--create-home": "create_home",
    "-r": "system",
    "--system": "system",
    "-s": "shell",
    "--shell": "shell",
    "-u": "uid",
    "--uid": "uid",
    "-l": None,
    "--no-log-init": None,
    "-M": None,
    "--no-create-home": None,
    "-N": None,
    "--no-user-group": None,
    "-U": None,
    "--user-group": None,
}
PRIMARY_GROUP_OPTIONS = {"adduser": ("-G", "--ingroup", "--gid"), "useradd": ("-g", "--gid")}
SHELL_OPERATORS = {"&&", "||", "|", ";"}
GIT_URL = re.compile(r"(?:https?://|git@)[^#]*(?:\.git(?:#|$)|#)")


class Raw(str):
    """Python source to emit as-is, not as a string literal."""


class ShellPattern(str):
    """A word the shell would expand: a glob, braces or `~`."""


class TodoValue(Raw):
    """A TODO(...) call as an operation's argument: counted for each operation that keeps it."""

    def __new__(cls, line: int, note: str):
        value = super().__new__(cls, f"TODO({json.dumps(note, ensure_ascii=False)})")
        value.line, value.note = line, note
        return value


class Unresolved(str):
    """An ARG or ENV value that uses a variable this Dockerfile doesn't give a value."""


def py(value) -> str:
    """Render a value as a Python literal."""
    if isinstance(value, Raw):
        return str(value)
    if value is None or isinstance(value, int):
        return repr(value)
    if isinstance(value, str) and (variable := WORKDIR_VARIABLE.fullmatch(value)):
        return variable.group(1)
    if isinstance(value, str) and WORKDIR_VARIABLE.search(value):
        return "f" + json.dumps(fstring_body(value), ensure_ascii=False)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(py(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{py(k)}: {py(v)}" for k, v in value.items()) + "}"
    raise TypeError(f"Can't render {value!r}")


def workdir_variable(name: str) -> str:
    """
    A WORKDIR the deploy holds in a variable, as it's unknown here. Paths under it keep this
    prefix, and render as f-strings that use the variable.
    """
    return f"\0{name}\0"


def fstring_body(text: str) -> str:
    escaped = text.replace("{", "{{").replace("}", "}}")
    return WORKDIR_VARIABLE.sub(lambda variable: "{" + variable.group(1) + "}", escaped)


def readable(text: str) -> str:
    """Text for a comment or note, with WORKDIR variables by name."""
    return WORKDIR_VARIABLE.sub(lambda variable: variable.group(1), text)


def dollars(names: list[str]) -> str:
    return ", ".join(f"${name}" for name in names)


def exec_form(text: str) -> list[str] | None:
    text = text.strip()
    if text.startswith("["):
        try:
            value = json.loads(text)
        except ValueError:
            return None
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return value
    return None


def split_flags(text: str) -> tuple[list[str], str]:
    """Split leading `--flag=value` words (eg RUN --mount, COPY --chown) off the arguments."""
    match = re.match(r"^((?:--\S+\s+)+)", text)
    if not match:
        return [], text
    return match.group(1).split(), text[match.end() :]


@dataclass
class Heredoc:
    name: str
    chomp: bool  # <<- strips leading tabs
    expand: bool  # COPY fills in ARG and ENV values unless the delimiter is quoted
    lines: list[str]

    @property
    def content(self) -> str:
        lines = [line.lstrip("\t") for line in self.lines] if self.chomp else self.lines
        return "".join(f"{line}\n" for line in lines)


@dataclass
class Instruction:
    line: int
    keyword: str
    args: str
    heredocs: list[Heredoc] = field(default_factory=list)


class Process(NamedTuple):
    line: int
    argv: list[str]
    shell_form: bool


@dataclass
class Stage:
    image: str
    name: str | None
    line: int
    instructions: list[Instruction] = field(default_factory=list)


class DockerfileError(ValueError):
    pass


def heredoc_markers(args: str) -> list[tuple[str, bool, bool]]:
    """
    The heredocs (name, chomp, expand) an instruction opens, found word by word like BuildKit
    does. Quoting any part of the delimiter turns expansion off.
    """
    markers = []
    for raw in RAW_WORD.findall(args):
        try:
            (word,) = shlex.split(raw)
        except ValueError:
            continue
        marker = HEREDOC.match(word)
        if marker and re.match(r"\d*<<", raw):
            markers.append((marker.group(3), marker.group(2) == "-", not re.search("['\"]", raw)))
    return markers


def parse_dockerfile(text: str) -> tuple[list[Stage], list[Instruction]]:
    """Returns the stages, and the ARGs declared before the first FROM."""
    lines = text.removeprefix("﻿").splitlines()
    escape = "\\"
    # Parser directives must come first, before any comment or instruction
    for line in lines:
        match = re.match(r"#\s*(\w+)\s*=\s*(\S+)", line.strip())
        if not match:
            break
        if match.group(1).lower() == "escape":
            escape = match.group(2)

    instructions: list[Instruction] = []
    buffer: list[str] = []
    start = 0
    index = 0
    # An empty line past the end closes a continuation left open on the last line
    while index < len(lines) or buffer:
        line = lines[index] if index < len(lines) else ""
        index += 1
        stripped = line.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            start = index
        elif (stripped.startswith("#") or not stripped) and index <= len(lines):
            continue  # comments and blank lines inside a continuation are dropped

        if line.rstrip().endswith(escape):
            buffer.append(line.rstrip()[: -len(escape)])
            continue
        buffer.append(line)
        text_ = "".join(buffer).strip()
        buffer = []

        keyword, args = [*text_.split(None, 1), ""][:2]
        instruction = Instruction(line=start, keyword=keyword.upper(), args=args.strip())

        if instruction.keyword in ("RUN", "COPY", "ADD"):
            for name, chomp, expand in heredoc_markers(args):
                body = []
                while (
                    index < len(lines)
                    and (lines[index].lstrip("\t") if chomp else lines[index]) != name
                ):
                    body.append(lines[index])
                    index += 1
                index += 1
                instruction.heredocs.append(Heredoc(name, chomp, expand, body))
        instructions.append(instruction)

    stages: list[Stage] = []
    global_args: list[Instruction] = []
    for instruction in instructions:
        if instruction.keyword == "FROM":
            parts = instruction.args.split()
            parts = [p for p in parts if not p.startswith("--platform")]
            if not parts:
                raise DockerfileError(f"Line {instruction.line}: FROM has no image")
            name = parts[2] if len(parts) >= 3 and parts[1].upper() == "AS" else None
            stages.append(Stage(image=parts[0], name=name, line=instruction.line))
        elif not stages:
            if instruction.keyword == "ARG":
                global_args.append(instruction)
        else:
            stages[-1].instructions.append(instruction)
    return stages, global_args


def whole_heredoc(command: str, heredocs: list[Heredoc]) -> Heredoc | None:
    """The heredoc that is a RUN's whole command, as in `RUN <<EOF`."""
    if len(heredocs) != 1:
        return None
    quoted_name = r"([\"']?)" + re.escape(heredocs[0].name) + r"\1"
    return heredocs[0] if re.fullmatch(r"\d*<<-?\s*" + quoted_name, command.strip()) else None


def heredoc_script(command: str, heredocs: list[Heredoc]) -> str | None:
    """
    The script Docker gives the shell for a RUN with heredocs: the heredoc's content when it's
    the whole command, else the command with its heredocs. None for a `#!` script, which Docker
    runs with its own interpreter.
    """
    whole = whole_heredoc(command, heredocs)
    if whole:
        return None if whole.content.startswith("#!") else whole.content.rstrip("\n")
    return "\n".join([command, *(line for h in heredocs for line in [*h.lines, h.name])])


def shell_parts(command: str, heredocs: list[Heredoc]) -> tuple[str, str]:
    """
    What the shell expands variables in for a RUN: the script it runs (a heredoc that is the
    whole script, or the command with the heredocs a shell such as `bash` reads as one), and
    the heredocs it feeds other commands, except those whose delimiter is quoted.
    """
    whole = whole_heredoc(command, heredocs)
    if whole:
        return whole.content, ""
    if heredocs and SHELL_PROGRAM.fullmatch(HEREDOC_MARKER.sub("", command)):
        return "\n".join([command, *(line for h in heredocs for line in h.lines)]), ""
    return command, "\n".join(line for h in heredocs if h.expand for line in h.lines)


def assigned_variables(script: str) -> set[str]:
    """
    Variables a shell script may set itself: `X=`, `for X in` and `read X`. Every name after
    `read` counts, prompts and options too, which only leaves more out.
    """
    names = set(re.findall(r"([A-Za-z_]\w*)=", script))
    names.update(re.findall(r"\bfor\s+([A-Za-z_]\w*)", script))
    for args in re.findall(r"\bread\b([^;&|\n]*)", script):
        names.update(IDENTIFIER.findall(args))
    return names


def parse_options(words: list[str], takes_value: set[str]) -> tuple[dict[str, str], list[str]]:
    """
    A command's options and its other arguments, read as getopt does (`-ms /bin/bash`,
    `-gstaff`, `--shell=/bin/sh`), up to the end of the command.
    """
    args = iter(words)
    options: dict[str, str] = {}
    names = []
    for arg in args:
        if arg in SHELL_OPERATORS:
            break
        word = arg.rstrip(";")
        if not word.startswith("-"):
            names.append(word)
        elif word.startswith("--"):
            option, has_value, value = word.partition("=")
            if not has_value and option in takes_value:
                value = next(args, "").rstrip(";")
            options[option] = value
        else:
            for end, letter in enumerate(word[1:], 2):
                option = f"-{letter}"
                options[option] = ""
                if option in takes_value:
                    options[option] = word[end:] or next(args, "").rstrip(";")
                    break
        if arg.endswith(";"):
            break
    return options, names


def created_users(words: list[str]) -> dict[str, str | None]:
    """
    The users useradd and adduser commands among these shell words create, with their primary
    group: the one given, nogroup for an adduser system user (as Debian's and BusyBox's
    adduser do), or else a group with the user's name. None for `useradd -N`, which takes the
    group from /etc/default/useradd.
    """
    users: dict[str, str | None] = {}
    for i, word in enumerate(words):
        tool = posixpath.basename(word)
        if tool not in USER_OPTIONS_WITH_VALUES:
            continue
        options, names = parse_options(words[i + 1 :], USER_OPTIONS_WITH_VALUES[tool])
        if len(names) != 1:
            continue  # `adduser user group` adds an existing user to a group
        given = [options[o] for o in PRIMARY_GROUP_OPTIONS[tool] if o in options]
        system = tool == "adduser" and {"-S", "--system"} & options.keys()
        no_user_group = tool == "useradd" and {"-N", "--no-user-group"} & options.keys()
        default = "nogroup" if system and "--group" not in options else names[0]
        users[names[0]] = given[0] if given else None if no_user_group else default
    return users


def expand(variable: re.Match, known: dict[str, str], unknown: list[str]) -> str:
    name = variable.group(1) or variable.group(2)
    modifier, alternative = variable.group(3), variable.group(4) or ""
    value = known.get(name)
    if modifier == "-":
        return value or alternative
    if modifier == "+":
        return alternative if value else ""
    if value is None:
        unknown.append(name)
        return variable.group(0)
    return value


def carries_state(argv: list[str], unknown: list[str]) -> bool:
    """Whether a command changes the shell for the commands after it, eg `export` or `cd $DIR`."""
    words = list(itertools.dropwhile(ASSIGNMENT.match, argv))
    if not words:
        return bool(argv)
    if words[0] in STATEFUL_COMMANDS:
        return True
    return words[0] == "cd" and (
        bool(unknown)
        or len(words) != 2
        or isinstance(words[1], ShellPattern)
        or words[1].startswith("-")
    )


def image_cleanup(argv: list[str]) -> bool:
    paths = [arg for arg in argv[1:] if not arg.startswith("-")]
    return (
        posixpath.basename(argv[0]) == "rm"
        and bool(paths)
        and all(path.startswith(CLEANUP_PATHS) for path in paths)
    )


def created_account(op: Op) -> str | None:
    if op.call == "server.user":
        return op.kwargs["user"]
    if op.call == "server.group":
        return op.kwargs["group"]
    return None


class IgnoreRule(NamedTuple):
    pattern: str
    negated: bool
    regex: re.Pattern[str]


def dockerignore_regex(pattern: str) -> re.Pattern[str]:
    """Compile a .dockerignore pattern like Docker does: `*` and `?` stop at `/`, `**` doesn't."""
    regex = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            i += 3 if pattern.startswith("**/", i) else 2
            regex += ".*" if i >= len(pattern) else "(?:.*/)?"
            continue
        char = pattern[i]
        if char == "*":
            regex += "[^/]*"
        elif char == "?":
            regex += "[^/]"
        elif char == "\\" and i + 1 < len(pattern):
            i += 1
            regex += re.escape(pattern[i])
        elif char == "[" and "]" in pattern[i + 2 :]:
            end = pattern.index("]", i + 2)
            regex += pattern[i : end + 1]
            i = end
        else:
            regex += re.escape(char)
        i += 1
    return re.compile(regex)


def sync_globs(pattern: str) -> list[str] | None:
    """
    fnmatch globs, relative to a synced directory, for what a .dockerignore pattern relative to
    it excludes. None when fnmatch, whose `*` also matches `/`, can't say it exactly: Docker's
    `*` stays within one path segment.
    """
    anywhere = pattern.startswith("**/")
    body = pattern.removeprefix("**/")
    if re.search(r"[\[\\]|\*\*", body):
        return None
    translated = body.replace("?", "[!/]")
    if anywhere:
        if "/" in body or not re.fullmatch(r"\*?[^*]*\*?", body):
            return None
        return [translated] if body.startswith("*") else [translated, f"*/{translated}"]
    if "*" in body[:-1]:
        return None
    return [translated]


def relative_pattern(pattern: str, base: str) -> str | None:
    """
    Make a .dockerignore pattern (relative to the build context) relative to the directory
    `base`, or None if it doesn't apply to anything inside base.
    """
    if pattern == ".":
        return None
    if base == "." or pattern.startswith("**/"):
        return pattern
    parts = pattern.split("/")
    base_parts = base.split("/")
    for i, base_part in enumerate(base_parts):
        if parts[i] == "**":
            return "/".join(parts[i:])
        if i == len(parts) - 1 or not fnmatch.fnmatchcase(base_part, parts[i]):
            return None
    return "/".join(parts[len(base_parts) :])


def split_top_level(command: str) -> tuple[list[str], bool]:
    """
    Split a shell command on top-level `&&`. Also report whether it uses any
    other shell syntax (pipes, `;`, `||`, redirects, subshells, substitution),
    in which case it has to stay a single shell command.
    """
    segments: list[str] = []
    current: list[str] = []
    quote: str | None = None
    complex_ = False
    i = 0
    while i < len(command):
        char = command[i]
        if quote == "'":
            current.append(char)
            if char == "'":
                quote = None
            i += 1
            continue
        if char == "\\":
            current.append(command[i : i + 2])
            i += 2
            continue
        if quote == '"':
            current.append(char)
            if char == '"':
                quote = None
            elif char == "`" or command.startswith("$(", i):
                complex_ = True
            i += 1
            continue
        if char in "'\"":
            quote = char
            current.append(char)
            i += 1
            continue
        if command.startswith("&&", i):
            segments.append("".join(current).strip())
            current = []
            i += 2
            continue
        word_start = i == 0 or command[i - 1].isspace()
        comment_or_test = word_start and (char == "#" or command.startswith("[[", i))
        if char in ";|&<>()`\n" or command.startswith("$(", i) or comment_or_test:
            complex_ = True
        current.append(char)
        i += 1
    segments.append("".join(current).strip())
    return [s for s in segments if s], complex_


@dataclass(eq=False)
class Op:
    """One generated operation (or comment block)."""

    call: str | None  # eg "apt.packages"
    kwargs: dict = field(default_factory=dict)
    comments: list[str] = field(default_factory=list)
    raw: list[str] | None = None
    kind: str = "converted"  # converted | shell | todo | note
    variable: str | None = None


class Converter:
    def __init__(
        self,
        stages: list[Stage],
        global_args: list[Instruction],
        context: Path | None,
        output_dir: Path,
        name: str,
    ):
        self.stages = stages
        self.context = context
        self.output_dir = output_dir
        self.name = name
        self.ops: list[Op] = []
        self.todos: list[dict] = []
        self.notes: list[str] = []
        self.counts = {"converted": 0, "shell": 0, "skipped": 0, "todo": 0}
        self.modules: set[str] = set()
        self.directories: dict[str, Op] = {}
        self.relative_uploads = False
        self.anchored_excludes = False
        self.synced: dict[str, str] = {}
        self.sync_sources: dict[Op, str] = {}
        self.chowned: dict[Op, tuple] = {}
        self.base_workdir_todo: str | None = None
        self.workdir_variables: set[str] = set()
        self.stage_copies: list[str] = []
        self.reads_primary_groups = False
        self.users: dict[str, str | None] = {}

        self.user: str | None = None
        self.group: str | None = None
        self.env: dict[str, str] = {}
        # What RUN and variables see, as in BuildKit: ARG and ENV values, the later one winning
        self.build_env: dict[str, str] = {}
        self.args: dict[str, str | None] = {}
        self.global_args: dict[str, str | None] = {}
        self.shell = ["/bin/sh", "-c"]
        self.cmd: Process | None = None
        self.cmd_set = False
        self.entrypoint: Process | None = None
        self.expose: list[str] = []
        self.stopsignal: str | None = None
        self.dockerignore = self._read_dockerignore()

        for instruction in global_args:
            self.do_arg(instruction)
        for stage in stages:
            stage.image = self.word(stage.image)[0]
        self.global_args, self.args, self.build_env = self.args, {}, {}
        self.chain = self.stage_chain()
        self.base_image = self.chain[0].image
        image_name = self.base_image.split("@")[0].rsplit("/", 1)[-1].split(":")[0]
        self.plain_base = bool(DISTRIBUTION_IMAGE.fullmatch(image_name))
        known = self.plain_base or image_name == "scratch"
        self.workdir = "/" if known else workdir_variable("BASE_WORKDIR")

    # Helpers

    def _read_dockerignore(self) -> list[IgnoreRule]:
        if not self.context:
            return []
        path = self.context / ".dockerignore"
        if not path.exists():
            return []
        rules = []
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            pattern = posixpath.normpath(line.removeprefix("!").strip()).lstrip("/")
            if pattern:
                rules.append(IgnoreRule(pattern, negated, dockerignore_regex(pattern)))
        return rules

    def ignored(self, path: str) -> bool:
        """Whether .dockerignore leaves a build-context path (or a directory it's in) out."""
        parts = PurePosixPath(posixpath.normpath(path).lstrip("/")).parts
        paths = ["/".join(parts[: i + 1]) for i in range(len(parts))]
        excluded = False
        for rule in self.dockerignore:
            if any(rule.regex.fullmatch(p) for p in paths):
                excluded = not rule.negated
        return excluded

    def stage_chain(self) -> list[Stage]:
        """The final stage, preceded by the earlier stages it's built FROM."""
        names = {stage.name.lower(): i for i, stage in enumerate(self.stages) if stage.name}
        chain = [len(self.stages) - 1]
        while (parent := names.get(self.stages[chain[0]].image.lower(), -1)) in range(chain[0]):
            chain.insert(0, parent)
        return [self.stages[i] for i in chain]

    def add(self, op: Op, line: int | None = None) -> Op:
        if op.call:
            self.modules.add(op.call.split(".")[0])
        self.counts[op.kind] += 1
        if line is not None:
            op.comments.insert(0, f"Dockerfile line {line}")
        if op.call == "files.directory":
            path = op.kwargs["path"]
            self.directories[path] = op
            runtime = re.match(r"(?:/var)?/run/(.+)", path)
            if runtime:
                note = (
                    f"{path} is emptied on reboot: if the service needs it, add "
                    f"RuntimeDirectory={runtime.group(1)} to its unit instead"
                )
                op.comments.append(note)
                self.notes.append(f"{note} (line {line})")
        self.ops.append(op)
        return op

    def finish(self) -> None:
        """
        Count what the final operations need, as later steps (eg a merged chown) change
        arguments: the TODOs and WORKDIR variables they use, and primary_group().
        """
        for op in self.ops:
            for value in op.kwargs.values():
                if isinstance(value, TodoValue):
                    self.count_todo(value.line, value.note)
                elif isinstance(value, Raw) and value.startswith("primary_group("):
                    self.reads_primary_groups = True
                elif isinstance(value, str):
                    self.workdir_variables.update(WORKDIR_VARIABLE.findall(value))
        if "BASE_WORKDIR" in self.workdir_variables:
            self.base_workdir_todo = self.count_todo(
                self.chain[0].line,
                f"WORKDIR of {self.base_image}, which commands and relative paths use: docker "
                f"inspect -f '{{{{.Config.WorkingDir}}}}' {self.base_image} ('/' when empty)",
            )

    def count_todo(self, line: int, note: str) -> str:
        """Count a TODO for the summary, and return its TODO(...) call."""
        self.workdir_variables.update(WORKDIR_VARIABLE.findall(note))
        note = readable(note)
        self.todos.append({"line": line, "note": note})
        self.counts["todo"] += 1
        return f"TODO({py(note)})"

    def todo(
        self, line: int, note: str, original: str | None = None, variable: str | None = None
    ) -> None:
        """A TODO(...) call, assigned to variable if given."""
        call = self.count_todo(line, note)
        comments = [f"TODO(convert): Dockerfile line {line}"]
        if original:
            comments.append(f"Original: {original}")
        raw = [f"{variable} = {call}" if variable else call]
        self.ops.append(Op(call=None, raw=raw, comments=comments, kind="todo"))

    def skip(self, line: int, what: str, why: str) -> None:
        self.counts["skipped"] += 1
        self.ops.append(
            Op(
                call=None,
                raw=[],
                comments=[f"Dockerfile line {line}: skipped {what} ({why})"],
                kind="note",
            )
        )

    def run_env(self) -> dict[str, str]:
        return dict(self.build_env)

    def variables(self) -> dict[str, str]:
        """The values to fill in: an Unresolved one is unknown too."""
        known = {"PATH": DEFAULT_PATH, **self.run_env()}
        return {k: v for k, v in known.items() if not isinstance(v, Unresolved)}

    def unset_variables(self, script: str, data: str) -> list[str]:
        """
        Variables a RUN script, or the heredoc data it writes, reads that Docker may give a
        value the deploy won't: ARGs without a default (from --build-arg) and, on a base image
        that isn't a plain distribution, any other this Dockerfile doesn't set. Not ones the
        script sets itself, or reads after sourcing a file (eg `. /etc/os-release`), which may
        set them.
        """
        source = SOURCE.search(script)
        text = script[: source.start()] if source else f"{script}\n{data}"
        given = assigned_variables(text) | PROVIDED_VARIABLES | set(self.run_env())
        return [
            name
            for name in dict.fromkeys(self.words(text)[1])
            if IDENTIFIER.fullmatch(name)
            and name not in given
            and not PLATFORM_ARG.fullmatch(f"${name}")
            and (name in self.args or not self.plain_base)
        ]

    def default_group(self, line: int, user: str) -> str:
        """
        The group Docker gives what it creates for a user named without one: the uid as a gid
        for a numeric user, else the user's primary group. That's a call that reads it from the
        server when the deploy starts for a user from the base image, and a TODO for one
        `useradd -N` creates, or one an earlier package or command may create, after that.
        """
        if user.isdigit() or user == "root":
            return self.named(line, user, "group")
        if user not in self.users:
            may_be_created = any(
                (op.kind == "shell" and "_su_user" not in op.kwargs)
                or ((op.call or "").endswith(".packages") and op.kwargs.get("present", True))
                for op in self.ops
            )
            if may_be_created and user not in DISTRIBUTION_USERS.get(self.distribution(), ()):
                return TodoValue(
                    line,
                    f"Group of {user}, which a package or command before this may create: the "
                    "deploy can't read it from the server, as it does that when it starts. "
                    "Write it in",
                )
            return Raw(f"primary_group({py(user)})")
        group = self.users[user]
        if group is None:
            return TodoValue(
                line, f"Group of {user}: useradd -N gives it the GROUP in /etc/default/useradd"
            )
        return self.named(line, group, "group")

    def named(self, line: int, owner: str, kind: str) -> str:
        """
        An owner for a pyinfra operation, which compares owners by name, so an id would change
        on every run: root for 0, else a TODO for a number.
        """
        if owner in ("0", "root"):
            return "root"
        if owner.isdigit():
            return TodoValue(line, f"Name of the {kind} with id {owner}, as pyinfra needs names")
        return owner

    def distribution(self) -> str | None:
        """
        The base image's distribution: "redhat" for Fedora and the RHEL family, or "debian".
        Only official images, and the RHEL family's own repositories, are trusted by name. None
        when it isn't known.
        """
        repository, tag = self.base_image.split("@")[0], ""
        if ":" in repository.rsplit("/", 1)[-1]:
            repository, _, tag = repository.rpartition(":")
        official = re.sub(r"^(?:(?:index\.)?docker\.io/)?(?:library/)?", "", repository)
        if "/" in official and not RED_HAT_FAMILY_REPOSITORY.fullmatch(repository):
            return None
        name = official.rsplit("/", 1)[-1]
        if RED_HAT_IMAGE.fullmatch(name):
            return "redhat"
        if OTHER_DISTRIBUTION_TAG.search(tag):
            return None
        if name in DEBIAN_BASED_IMAGES or DEBIAN_RELEASE_TAG.search(tag):
            return "debian"
        return None

    def known_directory(self, path: str) -> bool:
        if path in SYSTEM_DIRECTORIES or path in self.directories or path in self.synced:
            return True
        return any(self.synced_directory(path, dest, src) for dest, src in self.synced.items())

    def synced_directory(self, path: str, dest: str, src: str) -> Path | None:
        """The local directory that a files.sync of src to dest uploads as path, if any."""
        inside = posixpath.relpath(path, dest)
        source = posixpath.normpath(posixpath.join(src, inside))
        if (
            self.context
            and not inside.startswith("..")
            and not self.ignored(source)
            and (self.context / source).is_dir()
        ):
            return self.context / source
        return None

    def existing_directory(self, path: str) -> tuple[str | None, ...] | None:
        """
        The owner, group and mode a directory has in Docker after the steps so far, if it
        exists: / or a system directory, or one they create. Each is None when it isn't known.
        """
        state = None
        if path == "/" or path in SYSTEM_DIRECTORIES:
            state = ("root", "root", SYSTEM_DIRECTORY_MODES.get(path, "755"))
        for op in self.ops:
            user, group, mode = (op.kwargs.get(key) for key in ("user", "group", "mode"))
            target = op.kwargs.get("dest") or op.kwargs.get("path")
            if op.kind == "shell":
                if self.shell_may_change(op, path):
                    state = (None, None, None)
            elif op.call == "server.user" and op.kwargs.get("create_home"):
                home = op.kwargs.get("home") or f"/home/{user}"
                if home == path and state is None:
                    state = (user, op.kwargs.get("group") or self.users.get(user) or user, None)
            elif op.call == "files.directory" and target == path:
                if state is None:
                    state = (user or "root", group or "root", mode or "755")
                elif not op.kwargs.get(CREATE_ONLY):
                    state = (user or state[0], group or state[1], mode or state[2])
            elif op.call == "files.sync" and (
                local := self.synced_directory(path, target, self.sync_sources[op])
            ):
                if path != target and op in self.chowned:
                    user, group = self.chowned[op]
                owner = state or ("root", "root")
                state = (user or owner[0], group or owner[1], mode or local_mode(local))
            elif state is None and isinstance(target, str) and target.startswith(path + "/"):
                # Docker gives the directories a COPY or WORKDIR creates its owner
                copied = op.call in ("files.put", "files.download", "files.sync")
                if not copied and not op.kwargs.get(CREATE_ONLY):
                    user = group = None
                state = (user or "root", group or "root", "755")
        return state

    def shell_may_change(self, op: Op, path: str) -> bool:
        """
        Whether a shell step may create path or change its owner or mode: a chown, chmod or
        useradd on it, or recursively on a directory it's in, or useradd making it a home.
        """
        env = op.kwargs.get("_env") or {}
        for command in op.kwargs["commands"]:
            if not OWNER_COMMAND.search(command):
                continue
            command = VARIABLE.sub(lambda variable: expand(variable, env, []), command)
            recursive = re.search(r"\s(?:-\w*R|--recursive)", command)
            for word in re.split(r"[\s;&|()\"']+", command):
                if not word or word.startswith("-"):
                    continue
                if "$" in word:
                    return True
                resolved = self.resolve(word, op.kwargs["_chdir"])
                if resolved == path or (recursive and path.startswith(resolved + "/")):
                    return True
            users = created_users(command.split())
            if posixpath.dirname(path) == "/home" and posixpath.basename(path) in users:
                return True
        return False

    def sync_changes(self, dest: str, owner: dict, local: Path | None) -> tuple[str, str]:
        """
        The owner and mode files.sync would give dest, which it gives those of its files, if
        dest already exists and they differ: Docker leaves an existing destination as it is.
        Owners that the deploy reads or that are TODOs can't be compared here.
        """
        existing = self.existing_directory(dest)
        if existing is None:
            return "", ""
        user, group, mode = existing
        new_user, new_group = owner.get("user"), owner.get("group")
        new_owner = ""
        if user and new_user and not isinstance(new_user, Raw):
            groups_known = not isinstance(group, Raw) and not isinstance(new_group, Raw)
            if new_user != user or (groups_known and new_group != group):
                new_owner = f"{new_user}:{new_group}" if groups_known else new_user
        new_mode = owner.get("mode") or (local_mode(local) if local else None)
        if not (mode and new_mode and octal(new_mode) != octal(mode)):
            new_mode = ""
        return new_owner, new_mode

    def chown_uploaded(self, src: str, dest: str, chown: str, upload: Op) -> Op | None:
        """
        Docker leaves dest, which an earlier step made, as it is, and gives what COPY copies
        the --chown owner. files.sync can't, as it gives dest its owner too, so it uploads
        without one and this chowns what it uploaded when that changes. Not for / or a system
        directory, whose owner and mode may differ by distribution.
        """
        if self.context is None or dest == "/" or dest in SYSTEM_DIRECTORIES:
            return None
        user, _, group = chown.partition(":")
        owner = f"{user}:{group}" if group else user
        entries = sorted(
            entry.name
            for entry in (self.context / src).iterdir()
            if not self.ignored(posixpath.normpath(posixpath.join(src, entry.name)))
        )
        if not entries:
            return None
        name = "upload_" + re.sub(r"\W+", "_", dest.replace("\0", "")).strip("_").lower()
        taken = {op.variable for op in self.ops}
        upload.variable = next(
            variable
            for variable in itertools.chain([name], (f"{name}_{n}" for n in itertools.count(2)))
            if variable not in taken
        )
        return Op(
            "server.shell",
            {
                "name": f"Give what was uploaded to {dest} to {owner}",
                # `user:` is the user's login group, which Docker gives them too
                "commands": [shlex.join(["chown", "-hR", f"{user}:{group}", *entries])],
                "_chdir": dest,
                "_if": Raw(f"{upload.variable}.did_change"),
            },
            [f"COPY --chown gives the files it copies to {owner}, but leaves {dest} as it is"],
        )

    def substitute(self, text: str) -> tuple[str, list[str]]:
        """
        Fill the ARG and ENV values we know into text, and drop backslashes before the
        characters they escape, as Docker does for a COPY heredoc. Returns the variables, and
        forms such as `${X-default}`, left as they are.
        """
        known = self.variables()
        unknown: list[str] = []

        def fill(form: re.Match) -> str:
            if form.group(0).startswith("\\"):
                return form.group(0)[1:]
            variable = VARIABLE.fullmatch(form.group(0))
            if variable:
                return expand(variable, known, unknown)
            unknown.append(form.group(0)[1:])
            return form.group(0)

        forms = rf"\\.|{VARIABLE.pattern}|{UNEXPANDED_VARIABLE.pattern}"
        return re.sub(forms, fill, text, flags=re.DOTALL), unknown

    def words(self, text: str, split: bool = True) -> tuple[list[str], list[str]]:
        """
        Split text into words the way sh (and Docker) does, expanding the ARG and ENV values we
        know. Unknown variables, and forms such as `${X-default}` or `${#X}` that aren't expanded
        here, are left as they are and returned without their `$`. Words the shell would
        expand further are ShellPatterns.
        """
        known = self.variables()
        words: list[str] = []
        unknown: list[str] = []
        current: list[str] = []
        started = False
        pattern = False
        quote: str | None = None

        def end_word() -> None:
            nonlocal current, started, pattern
            if started:
                word = "".join(current)
                words.append(ShellPattern(word) if pattern else word)
            current, started, pattern = [], False, False

        i = 0
        while i < len(text):
            char = text[i]
            dollar = char == "$" and quote != "'"
            variable = VARIABLE.match(text, i) if dollar else None
            unexpanded = UNEXPANDED_VARIABLE.match(text, i) if dollar and not variable else None
            if unexpanded:
                unknown.append(unexpanded.group(0)[1:])
                current.append(unexpanded.group(0))
                started = True
                i = unexpanded.end()
                continue
            if quote == "'" and char != "'":
                current.append(char)
            elif char == "\\" and quote != "'" and i + 1 < len(text):
                if quote == '"' and text[i + 1] not in '"\\$`':
                    current.append(char)
                current.append(text[i + 1])
                started = True
                i += 1
            elif char in "'\"" and quote in (None, char):
                quote = None if quote else char
                started = True
            elif variable:
                value = expand(variable, known, unknown)
                if quote or not split:
                    current.append(value)
                    started = True
                else:
                    for piece in re.split(r"(\s+)", value):
                        if piece.isspace():
                            end_word()
                        elif piece:
                            current.append(piece)
                            started = True
                            pattern = pattern or any(c in piece for c in "*?[")
                i = variable.end()
                continue
            elif char.isspace() and not quote and split:
                end_word()
            else:
                if not quote and (char in "*?[{" or (char == "~" and not started)):
                    pattern = True
                current.append(char)
                started = True
            i += 1
        end_word()
        return words, unknown

    def word(self, text: str) -> tuple[str, list[str]]:
        words, unknown = self.words(text, split=False)
        return "".join(words), unknown

    def resolve(self, path: str, cwd: str) -> str:
        """The absolute path, or one under cwd's WORKDIR variable."""
        variable = WORKDIR_VARIABLE.match(cwd)
        if posixpath.isabs(path) or not variable:
            return posixpath.normpath(posixpath.join(cwd, path))
        inside = posixpath.normpath(posixpath.join("." + cwd[variable.end() :], path))
        return variable.group(0) if inside == "." else f"{variable.group(0)}/{inside}"

    def run_kwargs(self, cwd: str) -> dict:
        """
        Global arguments for commands that RUN would have run. Over SSH they'd start in the login
        directory, so even `/` is a _chdir.
        """
        kwargs: dict = {"_chdir": cwd}
        env = self.run_env()
        if env:
            kwargs["_env"] = env
        if self.user and self.user not in ("root", "0"):
            kwargs["_su_user"] = self.user
            kwargs["_su_shell"] = "/bin/sh"
        if self.shell[0] not in ("/bin/sh", "sh"):
            kwargs["_shell_executable"] = posixpath.basename(self.shell[0])
        return kwargs

    def local_src(self, src: str) -> str:
        """Path to a build-context file, relative to the deploy file."""
        if self.context is None:
            return src
        path = (self.context / src).resolve()
        relative = os.path.relpath(path, self.output_dir)
        if relative.startswith(("../../", "..\\..\\")):
            return str(path)
        # pyinfra resolves relative paths from the directory it runs in, not the deploy file's
        self.relative_uploads = True
        return relative

    def local_globs(self, local: str, globs: list[str]) -> Raw:
        """
        files.sync's exclude for globs relative to `local`. It matches them against each file's
        path under the directory pyinfra runs in, so the deploy builds that prefix when it runs.
        """
        self.anchored_excludes = True
        return Raw(f"local_globs({py(local)}, {py(globs)})")

    def apt_lists_may_be_stale(self) -> bool:
        for op in self.ops:
            if op.kind == "shell" and any(STALE_APT_LISTS.search(c) for c in op.kwargs["commands"]):
                return True
            target = op.kwargs.get("dest") or op.kwargs.get("path")
            if isinstance(target, str) and (
                target.startswith("/etc/apt") or "/etc/apt".startswith(target.rstrip("/") + "/")
            ):
                return True
        return False

    def merge_blocked(self, op: Op, recursive: bool, owners: set[str]) -> bool:
        """
        Whether a chown/chmod can't move back onto `op`: a later operation writes to its path (or
        inside it, if recursive), may recreate it (any shell step), or creates one of its owners.
        """
        path = op.kwargs["path"]
        for other in self.ops[self.ops.index(op) + 1 :]:
            target = other.kwargs.get("dest") or other.kwargs.get("path")
            if other.kind == "shell" or target == path or created_account(other) in owners:
                return True
            if recursive and isinstance(target, str) and target.startswith(path + "/"):
                return True
            if other.call == "files.sync" and path.startswith(target.rstrip("/") + "/"):
                return True
        return False

    def sync_excludes(self, src: str) -> tuple[list[str], list[str]]:
        """
        fnmatch globs, relative to src, for what .dockerignore excludes inside it, and the
        patterns they can't express exactly.
        """
        base = posixpath.normpath(src)
        patterns = [relative_pattern(rule.pattern, base) for rule in self.dockerignore]
        translations = {p: sync_globs(p) for p in patterns if p is not None}
        exact = [g for globs in translations.values() if globs for g in globs]
        return exact, [p for p, globs in translations.items() if globs is None]

    # Instructions

    def convert(self) -> None:
        others = [stage.name or stage.image for stage in self.stages if stage not in self.chain]
        if others:
            self.notes.append(
                "Multi-stage build: only the final stage, and the stages it's built FROM, are "
                f"converted. The others ({', '.join(others)}) build artifacts that the final stage "
                "copies with COPY --from; build those artifacts another way (locally, in CI, or "
                "on the host) and upload them.",
            )
        if not self.plain_base:
            self.todo(
                self.chain[0].line,
                f"Base image {self.base_image} isn't a plain distribution: it provides things the "
                "server won't have (a language runtime, users, environment variables, a WORKDIR, "
                "an entrypoint, a service such as nginx). Install the ones the app needs",
            )
        # Each stage is built FROM the one before it, and keeps its ARGs as in BuildKit
        for stage in self.chain:
            self.cmd_set = False
            for instruction in stage.instructions:
                handler = getattr(self, f"do_{instruction.keyword.lower()}", None)
                if handler is None:
                    self.todo(
                        instruction.line, f"Unknown Dockerfile instruction {instruction.keyword}"
                    )
                    continue
                handler(instruction)
        self.service()
        self.finish()

    def value(self, raw: str, unknown: list[str]) -> str:
        """An ARG or ENV value, one word as in Docker. Unresolved if it uses unknown variables."""
        value, missing = self.word(raw)
        unknown += missing
        return Unresolved(value) if missing else value

    def unknown_value_todo(self, ins: Instruction, unknown: list[str]) -> None:
        if unknown:
            self.todo(
                ins.line,
                f"{ins.keyword} uses {dollars(unknown)}, which this Dockerfile doesn't give a "
                "value (the base image may): give it one",
                f"{ins.keyword} {ins.args}",
            )

    def do_arg(self, ins: Instruction) -> None:
        """Each default sees the ARGs before it in the same instruction, as in BuildKit."""
        unknown: list[str] = []
        for raw in RAW_WORD.findall(ins.args):
            name, has_default, default = raw.partition("=")
            platform = PLATFORM_ARG.fullmatch(f"${name}")
            # `ARG TARGETARCH=${TARGETARCH}` is the platform ARG itself
            itself = platform and default.strip("\"'") in (f"${name}", f"${{{name}}}")
            if has_default and not itself:
                self.args[name] = self.value(default, unknown)
            else:
                self.args[name] = self.global_args.get(name)
            if self.args[name] is not None:
                self.build_env[name] = self.args[name]
            elif not platform:
                self.notes.append(
                    f"ARG {name} has no default: set it where it's used (line {ins.line})."
                )
        self.unknown_value_todo(ins, unknown)

    def do_env(self, ins: Instruction) -> None:
        """Every value is filled in from the values before this instruction, as in Docker."""
        parts = ins.args.split(None, 1)
        if len(parts) == 2 and "=" not in parts[0]:
            pairs = [(parts[0], parts[1])]  # legacy `ENV KEY value`
        else:
            pairs = [raw.split("=", 1) for raw in RAW_WORD.findall(ins.args) if "=" in raw]
        unknown: list[str] = []
        values = {name: self.value(raw, unknown) for name, raw in pairs}
        self.unknown_value_todo(ins, unknown)
        self.env.update(values)
        self.build_env.update(values)

    def do_label(self, ins: Instruction) -> None:
        self.skip(ins.line, "LABEL", "image metadata")

    def do_maintainer(self, ins: Instruction) -> None:
        self.skip(ins.line, "MAINTAINER", "image metadata")

    def do_expose(self, ins: Instruction) -> None:
        self.expose.extend(ins.args.split())
        self.skip(ins.line, f"EXPOSE {ins.args}", "open the port in your firewall if you need to")

    def do_stopsignal(self, ins: Instruction) -> None:
        signal, unknown = self.word(ins.args.strip())
        if unknown:
            self.todo(ins.line, f"STOPSIGNAL uses unknown variables: {dollars(unknown)}", ins.args)
            return
        self.stopsignal = signal

    def do_healthcheck(self, ins: Instruction) -> None:
        self.notes.append(
            f"HEALTHCHECK (line {ins.line}) isn't converted: use your monitoring, or a systemd "
            "watchdog or timer, if you need it.",
        )
        self.skip(ins.line, "HEALTHCHECK", "see the report")

    def do_shell(self, ins: Instruction) -> None:
        form = exec_form(ins.args)
        if not form or len(form) < 2 or form[-1] != "-c" or not set_options(form[1:-1]):
            self.todo(
                ins.line,
                "SHELL: only a POSIX shell run with -c, optionally with `set` options such as "
                "-o pipefail, can be converted",
                f"SHELL {ins.args}",
            )
            return
        self.shell = form

    def do_onbuild(self, ins: Instruction) -> None:
        self.skip(ins.line, f"ONBUILD {ins.args}", "only applies to images built from this one")

    def do_user(self, ins: Instruction) -> None:
        value, unknown = self.word(ins.args.strip())
        if unknown:
            self.todo(ins.line, f"USER uses unknown variables: {dollars(unknown)}", ins.args)
        user, _, group = value.partition(":")
        self.user = user
        self.group = group or None

    def do_workdir(self, ins: Instruction) -> None:
        path, unknown = self.word(ins.args.strip())
        if unknown:
            variable = f"WORKDIR_{ins.line}"
            self.todo(
                ins.line,
                f"WORKDIR uses unknown variables: {dollars(unknown)}. "
                f"Set {variable} to the directory",
                ins.args,
                variable,
            )
            workdir = workdir_variable(variable)
        else:
            workdir = self.resolve(path, self.workdir)
        self.workdir = workdir
        op = Op("files.directory", {"name": f"Create {workdir}", "path": workdir})
        targets = [other.kwargs.get("dest") or other.kwargs.get("path") for other in self.ops]
        targets += self.stage_copies
        exists = workdir in ("/", *SYSTEM_DIRECTORIES) or any(
            isinstance(target, str) and (target == workdir or target.startswith(workdir + "/"))
            for target in targets
        )
        if not exists and self.user and self.user not in ("root", "0"):
            op.kwargs["user"] = self.named(ins.line, self.user, "user")
            op.kwargs["group"] = (
                self.named(ins.line, self.group, "group")
                if self.group
                else self.default_group(ins.line, self.user)
            )
            op.kwargs[CREATE_ONLY] = True
        self.add(op, ins.line)

    def do_volume(self, ins: Instruction) -> None:
        paths = exec_form(ins.args) or ins.args.split()
        for path in paths:
            path, unknown = self.word(path)
            if unknown:
                self.todo(ins.line, f"VOLUME uses unknown variables: {dollars(unknown)}", ins.args)
                continue
            absolute = self.resolve(path, self.workdir)
            op = Op("files.directory", {"name": f"Create {absolute}", "path": absolute})
            op.comments.append("VOLUME: persistent data lives here (back it up, or mount a disk)")
            self.add(op, ins.line)

    def process(self, ins: Instruction) -> Process:
        form = exec_form(ins.args)
        if form is None:
            return Process(ins.line, [*self.shell, ins.args], shell_form=True)
        return Process(ins.line, form, shell_form=False)

    def do_cmd(self, ins: Instruction) -> None:
        self.cmd = self.process(ins)
        self.cmd_set = True

    def do_entrypoint(self, ins: Instruction) -> None:
        self.entrypoint = self.process(ins)
        if not self.cmd_set:
            self.cmd = None  # Docker drops the CMD a stage inherits when it sets ENTRYPOINT

    def do_copy(self, ins: Instruction) -> None:
        self._copy(ins, is_add=False)

    def do_add(self, ins: Instruction) -> None:
        self._copy(ins, is_add=True)

    def _copy(self, ins: Instruction, is_add: bool) -> None:
        flag_words, rest = split_flags(ins.args)
        form = exec_form(rest)
        if form is None:
            tokens, unknown = self.words(rest)
        else:
            expanded = [self.word(item) for item in form]
            tokens = [value for value, _ in expanded]
            unknown = [name for _, missing in expanded for name in missing]
        flags = {}
        for flag in flag_words:
            key, _, value = flag[2:].partition("=")
            flags[key], missing = self.word(value)
            unknown += missing
        if unknown:
            self.todo(
                ins.line,
                f"{ins.keyword} uses unknown variables: {dollars(unknown)}",
                f"{ins.keyword} {ins.args}",
            )
            return
        if len(tokens) < 2:
            self.todo(ins.line, f"Can't parse {ins.keyword}", ins.args)
            return

        sources = tokens[:-1]
        dest_raw = tokens[-1]
        dest = self.resolve(dest_raw, self.workdir)
        dest_is_dir = dest_raw.endswith("/") or len(sources) > 1 or dest_raw in (".", "./")

        owner: dict = {}
        if "chown" in flags:
            user, _, group = flags["chown"].partition(":")
            owner["user"] = self.named(ins.line, user, "user")
            owner["group"] = (
                self.named(ins.line, group, "group")
                if group
                else self.default_group(ins.line, user)
            )
        if "chmod" in flags:
            owner["mode"] = flags["chmod"]

        if "from" in flags:
            self.stage_copies.append(dest)
            self.todo(
                ins.line,
                f"{ins.keyword} --from={flags['from']}: copies {', '.join(sources)} out of another "
                f"build stage or image to {dest}. Build or fetch that artifact separately and "
                "upload it.",
                f"{ins.keyword} {ins.args}",
            )
            return
        checksum = flags.get("checksum", "")
        verifiable = is_add and checksum.startswith("sha256:") and all(map(plain_url, sources))
        unsupported = set(flags) - {"chown", "chmod", "link", *(["checksum"] if verifiable else [])}
        if unsupported:
            self.todo(
                ins.line,
                f"Unsupported {ins.keyword} flags: {', '.join(sorted(unsupported))}",
                ins.args,
            )
            return

        heredocs = {heredoc.name: heredoc for heredoc in ins.heredocs}
        for src in sources:
            marker = HEREDOC.match(src)
            heredoc = heredocs.get(marker.group(3)) if marker else None
            if heredoc:
                target = posixpath.join(dest, heredoc.name) if dest_is_dir else dest
                content, missing = (
                    self.substitute(heredoc.content) if heredoc.expand else (heredoc.content, [])
                )
                if missing:
                    self.todo(
                        ins.line,
                        f"The heredoc for {target} uses {dollars(missing)}, which this Dockerfile "
                        "doesn't set: Docker fills in the base image's values, or empty strings",
                        f"{ins.keyword} {ins.args}",
                    )
                self.add(
                    Op(
                        "files.put",
                        {
                            "name": f"Write {target}",
                            "src": Raw(f"StringIO({py(content)})"),
                            "dest": target,
                            **owner,
                        },
                    ),
                    ins.line,
                )
                continue
            if is_add and GIT_URL.match(src):
                self.todo(
                    ins.line,
                    f"ADD {src} clones a git repository into {dest}: use git.repo",
                    f"ADD {ins.args}",
                )
                continue
            if is_add and plain_url(src):
                target = posixpath.join(dest, posixpath.basename(src)) if dest_is_dir else dest
                sha256sum = checksum.removeprefix("sha256:")
                self.add(download(src, target, owner, sha256sum), ins.line)
                continue
            if posixpath.normpath(src.lstrip("/") or ".").startswith(".."):
                self.todo(
                    ins.line, f"{src} is outside the build context", f"{ins.keyword} {ins.args}"
                )
                continue
            src = src.lstrip("/") or "."  # Docker reads a source with a leading / from the context
            if is_add and src.endswith(ARCHIVE_SUFFIXES):
                self.todo(
                    ins.line,
                    f"ADD {src} unpacks the archive into {dest}. Upload it with files.put and "
                    "extract it with server.shell tar -xf when the upload changes "
                    "(_if=upload.did_change), or unpack it locally and use files.sync.",
                    f"ADD {ins.args}",
                )
                continue
            self._copy_source(ins, src, dest, dest_is_dir, owner, flags.get("chown"))

    def _copy_source(
        self,
        ins: Instruction,
        src: str,
        dest: str,
        dest_is_dir: bool,
        owner: dict,
        chown: str | None = None,
    ) -> None:
        if self.context is not None and any(c in src for c in "*?["):
            matches = [
                rel
                for match in sorted(self.context.glob(src))
                if not self.ignored(rel := os.path.relpath(match, self.context))
            ]
            if not matches:
                self.skip(ins.line, f"COPY {src}", "matches nothing, which BuildKit allows")
                return
            for rel in matches:
                self._copy_source(ins, rel, dest, dest_is_dir or len(matches) > 1, owner, chown)
            return
        if self.ignored(src):
            self.todo(
                ins.line,
                f"{src} is excluded by .dockerignore, so Docker can't copy it",
                f"{ins.keyword} {ins.args}",
            )
            return

        local = self.context / src if self.context else None
        is_dir = src in (".", "./") or (local is not None and local.is_dir())

        if is_dir:
            local_dir = self.local_src(src)
            op = Op(
                "files.sync",
                {"name": f"Upload {src} to {dest}", "src": local_dir, "dest": dest, **owner},
            )
            globs, inexact = self.sync_excludes(src)
            if any(rule.negated for rule in self.dockerignore):
                self.todo(
                    ins.line,
                    ".dockerignore re-includes files with `!` patterns, which files.sync's "
                    "exclude can't express: work out what to exclude by hand",
                    f"{ins.keyword} {ins.args}",
                )
            elif globs:
                op.kwargs["exclude"] = self.local_globs(local_dir, globs)
                op.kwargs["exclude_dir"] = globs
                op.comments.append(
                    "From .dockerignore: exclude matches files, exclude_dir directories in src"
                )
            if inexact:
                self.todo(
                    ins.line,
                    f".dockerignore patterns {', '.join(inexact)} can't be expressed exactly with "
                    "files.sync's exclude, whose `*` also matches `/`: exclude what they match by "
                    "hand",
                    f"{ins.keyword} {ins.args}",
                )
            new_owner, new_mode = self.sync_changes(dest, owner, local)
            chown_op = None
            if new_owner and chown and not isinstance(owner["user"], Raw):
                chown_op = self.chown_uploaded(src, dest, chown, op)
            if chown_op:
                op.kwargs.pop("user")
                op.kwargs.pop("group")
                self.chowned[op] = (owner["user"], owner["group"])
                new_owner = ""
            changes = [f"give it to {new_owner}"] if new_owner else []
            changes += [f"make it mode {new_mode}"] if new_mode else []
            if changes:
                self.todo(
                    ins.line,
                    f"{dest} already exists, and Docker leaves it as it is, but files.sync would "
                    f"{' and '.join(changes)}. Accept that, or upload the files with files.put, "
                    "which leaves existing directories as they are",
                    f"{ins.keyword} {ins.args}",
                )
            self.add(op, ins.line)
            self.synced[dest] = src
            self.sync_sources[op] = src
            if chown_op:
                self.add(chown_op, ins.line)
                self.modules.add("server")
            return

        target = posixpath.join(dest, posixpath.basename(src)) if dest_is_dir else dest
        op = Op(
            "files.put",
            {
                "name": f"Upload {src}",
                "src": self.local_src(src),
                "dest": target,
                **owner,
                "mode": owner.get("mode", True),
            },
        )
        if local is not None and not local.exists():
            self.todo(ins.line, f"{src} isn't in the build context ({self.context})", ins.args)
            return
        if local is None:
            op.comments.append("Build context not given: if this is a directory, use files.sync")
        self.add(op, ins.line)

    # RUN

    def do_run(self, ins: Instruction) -> None:
        flags, command = split_flags(ins.args)
        mounted = [
            flag
            for flag in flags
            if not flag.startswith(("--network=", "--security="))
            and "type=cache" not in flag.removeprefix("--mount=").split(",")
        ]
        if mounted:
            self.todo(
                ins.line,
                f"RUN {' '.join(mounted)}: the command uses files, secrets or keys that Docker "
                "mounts for the build. Make them available on the server and adapt the command",
                f"RUN {ins.args}",
            )
            return
        if flags:
            self.notes.append(f"RUN flags on line {ins.line} are dropped: {' '.join(flags)}")
        if self.user and self.user.isdigit() and self.user != "0":
            self.todo(
                ins.line,
                f"RUN as USER {self.user}: su needs a user name, not a uid",
                f"RUN {ins.args}",
            )
            return
        if self.user and self.group and self.users.get(self.user) not in (None, self.group):
            self.todo(
                ins.line,
                f"RUN as USER {self.user}:{self.group}: su runs it with {self.user}'s primary "
                f"group, not {self.group}, so what it creates gets that group. Adapt the command",
                f"RUN {ins.args}",
            )
        script, data = shell_parts(command, ins.heredocs)
        for line in script.splitlines():
            self.users.update(created_users(self.words(line)[0]))
        platform = sorted(set(PLATFORM_ARG.findall(f"{script}\n{data}")) - set(self.run_env()))
        if platform:
            self.todo(
                ins.line,
                f"RUN uses {dollars(platform)}, which Docker sets from the build platform "
                "(eg amd64, arm64): derive it from host.get_fact(Arch) and set it in that "
                "operation's _env",
                f"RUN {ins.args}",
            )
        unset = self.unset_variables(script, data)
        if unset:
            self.todo(
                ins.line,
                f"RUN uses {dollars(unset)}, which this Dockerfile doesn't give a value "
                "(--build-arg or the base image may): set it in that operation's _env",
                f"RUN {ins.args}",
            )

        if ins.heredocs:
            script = heredoc_script(command, ins.heredocs)
            if script is None:
                self.todo(
                    ins.line,
                    "RUN runs a heredoc with a #! line: upload the script with files.put "
                    "(mode 755) and run it",
                    f"RUN {ins.args}",
                )
            else:
                self.add_shell(ins, [script], "heredoc")
            return

        form = exec_form(command)
        if form is not None:
            self.add_shell(ins, [shlex.join(form)], None)
            return
        if self.user and self.user not in ("root", "0"):
            self.add_shell(ins, [command], f"runs as USER {self.user}")
            return

        segments, complex_ = split_top_level(command)
        if complex_:
            self.add_shell(ins, [command], "uses shell syntax, kept as one command")
            return
        parsed = [(segment, *self.words(segment)) for segment in segments]
        if any(carries_state(argv, unknown) for _, argv, unknown in parsed):
            self.add_shell(ins, [command], "later commands need the shell state it sets")
            return

        cwd = self.workdir
        pending_update = None  # package manager whose index was refreshed
        shell_batch: list[str] = []

        def update_now() -> None:
            nonlocal pending_update
            if pending_update:
                self.add(Op(f"{pending_update}.update", {"name": "Update package lists"}), ins.line)
                pending_update = None

        def flush() -> None:
            nonlocal shell_batch
            if shell_batch:
                update_now()
                self.add_shell(ins, shell_batch, None, cwd)
                shell_batch = []

        for segment, argv, unknown in parsed:
            if not argv:
                continue
            assignments = list(itertools.takewhile(ASSIGNMENT.match, argv))
            if image_cleanup(argv[len(assignments) :]):
                flush()
                self.skip(ins.line, f"`{segment}`", "image size cleanup")
                continue
            if (
                unknown
                or re.search(r"(?:^|\s)~", segment)
                or not all(a.startswith("DEBIAN_FRONTEND=") for a in assignments)
            ):
                shell_batch.append(segment)
                continue

            result = self.run_segment(argv[len(assignments) :], cwd, bool(shell_batch), ins.line)
            if result is None:
                shell_batch.append(segment)
                continue
            kind, payload = result
            if kind == "op":
                kind, payload = "ops", [payload]
            if kind == "cd":
                flush()
                cwd = self.resolve(payload, cwd)
            elif kind == "update":
                flush()
                update_now()
                pending_update = payload
            elif kind == "skip":
                flush()
                self.skip(ins.line, f"`{segment}`", payload)
            else:
                flush()
                for op in payload:
                    if pending_update and op.call == f"{pending_update}.packages":
                        op.kwargs["update"] = True
                        if pending_update == "apt" and not self.apt_lists_may_be_stale():
                            op.kwargs["cache_time"] = 3600
                        pending_update = None
                    update_now()
                    self.add(op, ins.line)
        flush()
        update_now()

    def add_shell(
        self, ins: Instruction, commands: list[str], why: str | None, cwd: str | None = None
    ) -> None:
        label = (commands[0].splitlines() or [""])[0]
        options = self.shell[1:-1]
        if options:
            commands = [f"set {shlex.join(options)} && {command}" for command in commands]
        op = Op(
            "server.shell",
            {
                "name": f"Run {label[:60]}{'…' if len(label) > 60 else ''}",
                "commands": commands,
            },
            kind="shell",
        )
        op.kwargs.update(self.run_kwargs(cwd or self.workdir))
        op.comments.append(
            "server.shell runs on every deploy: replace it with an operation, or guard it",
        )
        if why:
            op.comments.append(f"Kept as shell: {why}")
        self.add(op, ins.line)

    def run_segment(self, argv: list[str], cwd: str, shell_pending: bool, line: int):
        """Turn one simple command into ("op", Op), ("cd", path), ("update", manager),
        ("skip", reason), or None to keep it as shell."""
        cmd, rest = argv[0], argv[1:]
        base = posixpath.basename(cmd)

        if base == "cd" and len(rest) == 1:
            return "cd", rest[0]
        if base in ("apt-get", "apt"):
            return self.run_apt(rest)
        if base == "apk":
            return self.run_apk(rest)
        if base in ("dnf", "yum", "microdnf"):
            return self.run_dnf(base, rest)
        if base in ("pip", "pip3") or (base.startswith("python") and rest[:2] == ["-m", "pip"]):
            pip = cmd if base.startswith("pip") else f"{cmd} -m pip"
            return self.run_pip(pip, rest[2:] if not base.startswith("pip") else rest, cwd)
        if base == "mkdir":
            return self.run_mkdir(rest, cwd)
        if base == "ln":
            return self.run_ln(rest, cwd)
        if base == "useradd":
            return self.run_useradd(rest)
        if base == "groupadd":
            return self.run_groupadd(rest)
        if base in ("curl", "wget"):
            return self.run_download(base, rest, cwd)
        if base in ("chown", "chmod") and not shell_pending:
            return self.run_owner(base, rest, cwd, line)
        return None

    def run_owner(self, cmd: str, rest: list[str], cwd: str, line: int):
        """
        chown/chmod on directories created earlier: set it on that operation instead, unless
        something since then gets in the way (see merge_blocked), or that operation only sets
        some of the owner and mode when it creates the directory, which chown/chmod would then
        leave out on an existing one.
        """
        recursive = False
        args = []
        for arg in rest:
            if arg in ("-R", "--recursive"):
                recursive = True
            elif arg.startswith("-"):
                return None
            else:
                args.append(arg)
        if len(args) < 2 or any(isinstance(p, ShellPattern) for p in args[1:]):
            return None
        value, paths = args[0], [self.resolve(p, cwd) for p in args[1:]]
        owners = set(value.partition(":")[::2]) - {""} if cmd == "chown" else set()
        if any(owner.isdigit() for owner in owners):
            return None  # files.directory compares owners by name, so an id changes every run
        changes = {"mode": value}
        if cmd == "chown":
            user, colon, group = value.partition(":")
            if colon and user and not group:
                group = self.default_group(line, user)  # `user:` is the user's login group
            changes = {key: name for key, name in (("user", user), ("group", group)) if name}
        ops = [self.directories.get(path) for path in paths]
        if not all(ops) or any(self.merge_blocked(op, recursive, owners) for op in ops):
            return None
        for op in ops:
            only_when_created = {"user", "group", "mode"} & op.kwargs.keys() - changes.keys()
            if op.kwargs.get(CREATE_ONLY) and only_when_created:
                return None
        for op in ops:
            op.kwargs.pop(CREATE_ONLY, None)
            op.kwargs.update(changes)
            if recursive:
                op.kwargs["recursive"] = True
            op.comments.append(f"Includes `{cmd} {' '.join(rest)}`")
        return "skip", f"merged into files.directory for {', '.join(paths)}"

    def run_apt(self, rest: list[str]):
        if not rest:
            return None
        action, args = rest[0], rest[1:]
        known_flags = {
            "--yes",
            "--assume-yes",
            "--quiet",
            "--no-install-suggests",
            "--no-install-recommends",
        }
        if action == "update":
            return "update", "apt"
        if action in ("clean", "autoclean", "autoremove"):
            return "skip", "image size cleanup"
        flags = [a for a in args if a.startswith("-")]
        packages = [a for a in args if not a.startswith("-")]
        if any(not YES_OR_QUIET.fullmatch(f) and f not in known_flags for f in flags):
            return None
        if action == "install" and packages and not any(p.endswith(".deb") for p in packages):
            kwargs = {"name": f"Install {', '.join(packages)}", "packages": packages}
            if "--no-install-recommends" in flags:
                kwargs["no_recommends"] = True
            return "op", Op("apt.packages", kwargs)
        if action in ("remove", "purge") and packages:
            kwargs = {
                "name": f"Remove {', '.join(packages)}",
                "packages": packages,
                "present": False,
            }
            if action == "purge":
                kwargs["purge"] = True
            return "op", Op("apt.packages", kwargs)
        if action == "upgrade" and not packages:
            return "op", Op("apt.upgrade", {"name": "Upgrade packages"})
        if action in ("dist-upgrade", "full-upgrade") and not packages:
            return "op", Op("apt.dist_upgrade", {"name": "Upgrade packages"})
        return None

    def run_apk(self, rest: list[str]):
        if not rest:
            return None
        action, args = rest[0], rest[1:]
        if action == "update":
            return "update", "apk"
        flags = [a for a in args if a.startswith("-")]
        packages = [a for a in args if not a.startswith("-")]
        if set(flags) - {"--no-cache", "--update", "-U", "--quiet", "-q"} or not packages:
            return None  # eg --virtual build deps
        if action == "add":
            kwargs = {"name": f"Install {', '.join(packages)}", "packages": packages}
            if flags:
                kwargs["update"] = True
            return "op", Op("apk.packages", kwargs)
        if action == "del":
            return "op", Op(
                "apk.packages",
                {"name": f"Remove {', '.join(packages)}", "packages": packages, "present": False},
            )
        return None

    def run_dnf(self, manager: str, rest: list[str]):
        module = "yum" if manager == "yum" else "dnf"
        if not rest:
            return None
        action, args = rest[0], rest[1:]
        if action == "clean" or action == "makecache":
            return "skip", "image size cleanup" if action == "clean" else "package index refresh"
        flags = [a for a in args if a.startswith("-")]
        packages = [a for a in args if not a.startswith("-")]
        known_flags = {
            "--assumeyes",
            "--quiet",
            "--nodocs",
            "--setopt=install_weak_deps=False",
            "--setopt=install_weak_deps=0",
        }
        if any(not YES_OR_QUIET.fullmatch(f) and f not in known_flags for f in flags):
            return None
        if action == "install" and packages:
            return "op", Op(
                f"{module}.packages",
                {"name": f"Install {', '.join(packages)}", "packages": packages},
            )
        if action in ("remove", "erase") and packages:
            return "op", Op(
                f"{module}.packages",
                {"name": f"Remove {', '.join(packages)}", "packages": packages, "present": False},
            )
        return None

    def run_pip(self, pip: str, rest: list[str], cwd: str):
        if not rest or rest[0] != "install":
            return None
        args = rest[1:]
        kwargs: dict = {}
        packages: list[str] = []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in ("--no-cache-dir", "-q", "--quiet", "--disable-pip-version-check"):
                pass
            elif arg in ("-U", "--upgrade"):
                kwargs["latest"] = True
            elif arg in ("-r", "--requirement") and i + 1 < len(args):
                if isinstance(args[i + 1], ShellPattern):
                    return None
                kwargs["requirements"] = self.resolve(args[i + 1], cwd)
                i += 1
            elif arg.startswith("-"):
                return None  # eg -e, --user, --break-system-packages, --index-url
            elif (
                "/" in arg
                or arg.startswith(".")
                or arg.endswith((".whl", ".zip", *ARCHIVE_SUFFIXES))
            ):
                return None  # a local path or URL, which pip freeze won't list
            elif "[" in arg:
                return None  # pip.packages installs the package without its extras
            else:
                packages.append(arg)
            i += 1
        if packages:
            kwargs["packages"] = packages
        if not kwargs.get("packages") and not kwargs.get("requirements"):
            return None
        label = ", ".join(packages) or kwargs["requirements"]
        op_kwargs = {"name": f"pip install {label}", **kwargs}
        program, _, extra = pip.partition(" ")
        if "/" in program:
            program = self.resolve(program, cwd)  # eg ./venv/bin/pip
        pip = f"{program} {extra}".strip()
        if pip != "pip":
            op_kwargs["pip"] = pip
        if "requirements" in kwargs:
            op_kwargs["_chdir"] = cwd  # pip reads paths in it, such as `-e .`, from there
        env = self.run_env()
        if env:
            op_kwargs["_env"] = env  # eg PATH with a virtualenv first, or PIP_INDEX_URL
        return "op", Op("pip.packages", op_kwargs)

    def run_mkdir(self, rest: list[str], cwd: str):
        mode = None
        paths = []
        i = 0
        while i < len(rest):
            arg = rest[i]
            if arg in ("-p", "--parents"):
                pass
            elif arg in ("-m", "--mode") and i + 1 < len(rest):
                mode = rest[i + 1]
                i += 1
            elif arg.startswith("-") or isinstance(arg, ShellPattern):
                return None
            else:
                paths.append(self.resolve(arg, cwd))
            i += 1
        if not paths:
            return None
        ops = []
        for path in paths:
            kwargs = {"name": f"Create {path}", "path": path}
            if mode:
                kwargs.update({"mode": mode, CREATE_ONLY: True})
            ops.append(Op("files.directory", kwargs))
        return "ops", ops

    def run_ln(self, rest: list[str], cwd: str):
        letters = "".join(a[1:] for a in rest if a.startswith("-"))
        paths = [a for a in rest if not a.startswith("-")]
        if len(paths) != 2 or "s" not in letters or not set(letters) <= set("sfn"):
            return None
        if any(isinstance(p, ShellPattern) for p in paths):
            return None
        target, link = paths
        path = self.resolve(link, cwd)
        if link.endswith("/") or link in (".", "..") or self.known_directory(path):
            path = posixpath.join(path, posixpath.basename(target.rstrip("/")))
        elif "f" in letters:
            return None  # ln -f replaces a file but links inside a directory: only sh knows which
        kwargs = {"name": f"Link {path}", "path": path, "target": target}
        if "f" in letters:
            kwargs["force"] = True
        return "op", Op("files.link", kwargs)

    def run_useradd(self, rest: list[str]):
        options, names = parse_options(rest, USER_OPTIONS_WITH_VALUES["useradd"])
        if len(names) != 1 or options.keys() - USERADD_ARGUMENTS.keys():
            return None
        (name,) = names
        group = options.get("-g", options.get("--gid"))
        groups = options.get("-G", options.get("--groups", "")).split(",")
        if group is None and options.keys() & {"-N", "--no-user-group"}:
            return None  # the group then comes from /etc/default/useradd
        if any(g.isdigit() for g in [group or "", *groups]):
            return None  # server.user compares groups by name, so an id changes every run
        default_home = False
        if not options.keys() & {"-m", "--create-home", "-M", "--no-create-home", "-r", "--system"}:
            distribution = self.distribution()
            if distribution is None:
                return None  # only the distribution's login.defs says whether it makes a home
            default_home = distribution == "redhat"
        kwargs: dict = {}
        for option, value in options.items():
            key = USERADD_ARGUMENTS[option]
            if key in ("create_home", "system"):
                kwargs[key] = True
            elif key == "uid":
                kwargs[key] = int(value) if value.isdigit() else value
            elif key == "groups":
                kwargs[key] = value.split(",")
            elif key:
                kwargs[key] = value
        if default_home:
            kwargs["create_home"] = True
        # ensure_home would create a home useradd doesn't, and chown one that already exists
        kwargs["ensure_home"] = False
        return "op", Op("server.user", {"name": f"Create user {name}", "user": name, **kwargs})

    def run_groupadd(self, rest: list[str]):
        kwargs: dict = {}
        name = None
        i = 0
        while i < len(rest):
            arg = rest[i]
            if arg in ("-g", "--gid") and i + 1 < len(rest):
                kwargs["gid"] = int(rest[i + 1]) if rest[i + 1].isdigit() else rest[i + 1]
                i += 2
                continue
            if arg in ("-r", "--system"):
                kwargs["system"] = True
            elif arg in ("-f", "--force"):
                pass
            elif arg.startswith("-"):
                return None
            else:
                name = arg
            i += 1
        if not name:
            return None
        return "op", Op("server.group", {"name": f"Create group {name}", "group": name, **kwargs})

    def run_download(self, tool: str, rest: list[str], cwd: str):
        url = None
        dest = None
        remote_name = False
        quiet = {
            "-f",
            "-s",
            "-S",
            "-L",
            "-q",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--quiet",
            "-nv",
            "--no-verbose",
            "--progress=dot:giga",
        }
        i = 0
        while i < len(rest):
            arg = rest[i]
            if re.match(r"https?://", arg):
                if url:
                    return None
                url = arg
            elif tool == "curl" and arg in ("-o", "--output") and i + 1 < len(rest):
                dest = rest[i + 1]
                i += 1
            elif tool == "wget" and arg in ("-O", "--output-document") and i + 1 < len(rest):
                dest = rest[i + 1]
                i += 1
            elif tool == "wget" and arg.startswith("--output-document="):
                dest = arg.split("=", 1)[1]
            elif tool == "curl" and arg in ("-O", "--remote-name"):
                remote_name = True
            elif arg.startswith("-") and not arg.startswith("--") and set(arg[1:]) <= set("fsSLqO"):
                if "O" in arg:
                    if tool == "curl":
                        remote_name = True
                    elif i + 1 < len(rest):
                        dest = rest[i + 1]
                        i += 1
            elif arg in quiet:
                pass
            else:
                return None
            i += 1
        if not url or dest == "-" or isinstance(dest, ShellPattern):
            return None
        if dest is None:
            if tool == "wget" or remote_name:
                dest = posixpath.basename(url.split("?")[0])
            else:
                return None  # curl to stdout
        return "op", download(url, self.resolve(dest, cwd))

    # CMD / ENTRYPOINT

    def exec_start(self) -> Process | None:
        if self.entrypoint:
            argv = list(self.entrypoint.argv)
            if self.cmd and not self.entrypoint.shell_form:
                argv += self.cmd.argv  # a shell-form CMD is passed as `/bin/sh -c "..."`
            return self.entrypoint._replace(argv=argv)
        return self.cmd

    def service(self) -> None:
        process = self.exec_start()
        if not process:
            self.todo(
                self.chain[-1].line,
                "No CMD or ENTRYPOINT: Docker runs the base image's command. Add a service for "
                "it, or delete this if nothing needs to run",
            )
            return
        if not process.argv:
            self.todo(
                process.line,
                "CMD and ENTRYPOINT give no command: Docker runs the base image's ENTRYPOINT, if "
                "it has one. Add a service for it, or delete this if nothing needs to run",
            )
            return
        argv = list(process.argv)
        if "/" in argv[0] and not argv[0].startswith("/"):
            argv[0] = self.resolve(argv[0], self.workdir)
        elif "/" not in argv[0] and "PATH" in self.env:
            # systemd looks programs up in its own fixed search path, not Environment=PATH
            argv.insert(0, "/usr/bin/env")

        lines = [
            "[Unit]",
            f"Description={self.name}",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
        ]
        if self.user and self.user not in ("root", "0"):
            lines.append(f"User={self.user}")
            if self.group:
                lines.append(f"Group={self.group}")
        if self.workdir != "/":
            lines.append(f"WorkingDirectory={self.workdir}")
        for key, value in self.env.items():
            lines.append(f"Environment={systemd_quote(f'{key}={value}', expands_variables=False)}")
        lines.append("ExecStart=" + " ".join(systemd_quote(a) for a in argv))
        lines.append("Restart=on-failure")
        if self.stopsignal:
            lines.append(f"KillSignal={self.stopsignal}")
        lines += ["", "[Install]", "WantedBy=multi-user.target", ""]
        unit_text = "\n".join(lines)
        self.workdir_variables.update(WORKDIR_VARIABLE.findall(unit_text))

        if any(re.search(r"entrypoint|\.sh(?:\s|$)", part) for part in argv):
            self.todo(
                process.line,
                "The entrypoint looks like a script. Docker entrypoint scripts often do first-run "
                "setup and then exec the command: turn the setup into operations and point "
                "ExecStart at the real command",
            )
        self.ops.append(
            Op(
                call=None,
                comments=["CMD/ENTRYPOINT: run the container's main process as a systemd service"],
                raw=[
                    f"UNIT = {multiline(unit_text)}",
                    "",
                    "unit = files.put(",
                    f"    name={py(f'Install {self.name}.service')},",
                    "    src=StringIO(UNIT),",
                    f"    dest={py(f'/etc/systemd/system/{self.name}.service')},",
                    '    mode="644",',
                    ")",
                    "",
                    "systemd.daemon_reload(_if=unit.did_change)",
                    "systemd.service(",
                    f"    name={py(f'Start {self.name}')},",
                    f"    service={py(self.name)},",
                    "    running=True,",
                    "    enabled=True,",
                    ")",
                    "# To restart after code or config changes too, pass those operations to",
                    "# pyinfra.operations.util.any_changed(...) here",
                    "systemd.service(",
                    f"    name={py(f'Restart {self.name} when its unit changes')},",
                    f"    service={py(self.name)},",
                    "    restarted=True,",
                    "    _if=unit.did_change,",
                    ")",
                ],
            ),
        )
        self.modules.update({"files", "systemd"})
        self.counts["converted"] += 1

    # Output

    def render(self, source: str) -> str:
        uses_stringio = any(
            "StringIO(" in line for op in self.ops for line in (op.raw or [])
        ) or any(
            isinstance(v, Raw) and "StringIO(" in v for op in self.ops for v in op.kwargs.values()
        )
        header = [
            '"""',
            f"Converted from {source} by convert_dockerfile.py.",
            "",
            f"Base image: {self.base_image}. Run it against a server with the same distribution.",
            "Commands run as root in Docker: connect as root, or pass --sudo.",
        ]
        if self.relative_uploads:
            header.append(
                "Run pyinfra from this file's directory: uploads use paths relative to it."
            )
        if self.todos:
            header += [
                "",
                f"{len(self.todos)} item(s) need attention: search for TODO(. Each",
                "TODO(...) call raises, so the deploy won't run until they're dealt with.",
            ]
        header += ['"""', ""]
        standard_imports = [
            *(["import glob"] if self.anchored_excludes else []),
            *(["from io import StringIO"] if uses_stringio else []),
            *(["from pathlib import Path"] if self.anchored_excludes else []),
        ]
        if standard_imports:
            header += [*standard_imports, ""]
        if self.reads_primary_groups:
            header += ["from pyinfra import host", "from pyinfra.facts.server import Users"]
        modules = sorted(self.modules - {"pyinfra"})
        if modules:
            header.append(f"from pyinfra.operations import {', '.join(modules)}")
        if self.todos:
            header += [
                "",
                "",
                "def TODO(note: str) -> None:  # TODO(convert): remove once nothing calls it",
                '    raise NotImplementedError(f"Unresolved conversion: {note}")',
            ]
        if self.anchored_excludes:
            header += [
                "",
                "",
                "def local_globs(src: str, globs: list[str]) -> list[str]:",
                '    """files.sync matches exclude against paths under pyinfra\'s directory."""',
                "    root = glob.escape(str(Path.cwd() / src))",
                '    return [f"{root}/{pattern}" for pattern in globs]',
            ]
        if self.reads_primary_groups:
            header += [
                "",
                "",
                "def primary_group(user: str) -> str:",
                '    """Docker gives what it creates for a user named without a group that user\'s',
                '    primary group. This reads it from the server when the deploy starts."""',
                "    users = host.get_fact(Users)",
                "    if user not in users:",
                "        raise NotImplementedError(",
                '            f"User {user} isn\'t on the server yet: write in its group"',
                "        )",
                '    return users[user]["group"]',
            ]
        if self.base_workdir_todo:
            header += ["", "", f"BASE_WORKDIR = {self.base_workdir_todo}"]
        header.append("")

        # RUN commands usually share one environment: name it once
        envs = [op.kwargs["_env"] for op in self.ops if "_env" in op.kwargs]
        if envs and all(env == envs[0] for env in envs):
            header += ["", "# ARG and ENV values Docker makes available to RUN commands"]
            header.append(f"RUN_ENV = {py(envs[0])}")
            header.append("")
            for op in self.ops:
                if "_env" in op.kwargs:
                    op.kwargs["_env"] = Raw("RUN_ENV")

        body: list[str] = []
        for op in self.ops:
            body.append("")
            for comment in op.comments:
                body.append(f"# {readable(comment)}")
            if op.raw is not None:
                body.extend(op.raw)
                continue
            body.append(f"{op.variable} = {op.call}(" if op.variable else f"{op.call}(")
            for key, value in op.kwargs.items():
                body.append(f"    {key}={py(value)},")
            body.append(")")
        return "\n".join(header + body).rstrip() + "\n"

    def report(self, source: str) -> dict:
        process = self.exec_start()
        return {
            "source": source,
            "base_image": self.base_image,
            "stages": len(self.stages),
            "counts": self.counts,
            "todos": self.todos,
            "notes": self.notes,
            "expose": self.expose,
            "service": self.name if process and process.argv else None,
        }


def plain_url(src: str) -> bool:
    return bool(re.match(r"https?://", src)) and not GIT_URL.match(src)


def download(url: str, dest: str, owner: dict | None = None, sha256sum: str = "") -> Op:
    op = Op(
        "files.download", {"name": f"Download {url}", "src": url, "dest": dest, **(owner or {})}
    )
    if sha256sum:
        op.kwargs["sha256sum"] = sha256sum
        return op
    op.kwargs["force"] = True
    op.comments.append(
        "files.download keeps an existing file, even when src changes, unless forced. To only "
        "download when the file differs, pass sha256sum= instead of force"
    )
    return op


def local_mode(path: Path) -> str:
    """The mode files.sync gives a directory from the local one: its last three octal digits."""
    return oct(stat.S_IMODE(path.stat().st_mode))[-3:]


def octal(mode: str) -> int | None:
    try:
        return int(mode, 8)
    except ValueError:
        return None


def set_options(options: list[str]) -> bool:
    """Whether shell options (eg `-eo pipefail`) are ones `set` takes too."""
    takes_name = False
    for option in options:
        if takes_name:
            takes_name = False
        elif re.fullmatch(r"[-+][abefhkmnptuvxBCEHPT]*o?", option) and len(option) > 1:
            takes_name = option.endswith("o")
        else:
            return False
    return not takes_name


def systemd_quote(value: str, expands_variables: bool = True) -> str:
    escaped = value.replace("%", "%%")
    if expands_variables:
        escaped = escaped.replace("$", "$$")
    if re.fullmatch(r"[A-Za-z0-9_./:=+@,-]+", escaped):
        return escaped
    return '"' + escaped.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def multiline(text: str) -> str:
    """A triple-quoted literal when that's safe, else a normal one."""
    if "\\" in text or '"""' in text or text.endswith('"'):
        return py(text)
    if WORKDIR_VARIABLE.search(text):
        return 'f"""\\\n' + fstring_body(text) + '"""'
    return '"""\\\n' + text + '"""'


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    parser.add_argument("dockerfile", type=Path)
    parser.add_argument(
        "--context", type=Path, help="Build context directory (default: the Dockerfile's)"
    )
    parser.add_argument(
        "--name", help="Service name for CMD/ENTRYPOINT (default: the context directory's name)"
    )
    parser.add_argument("--output", type=Path, default=Path("deploy.py"))
    parser.add_argument("--report", type=Path, help="Write the conversion report as JSON")
    args = parser.parse_args(argv)

    text = args.dockerfile.read_text()
    try:
        stages, global_args = parse_dockerfile(text)
    except DockerfileError as error:
        print(error, file=sys.stderr)
        return 1
    if not stages:
        print("No FROM instruction found", file=sys.stderr)
        return 1

    context = (args.context or args.dockerfile.parent).resolve()
    name = args.name or re.sub(r"[^a-z0-9-]+", "-", context.name.lower()).strip("-") or "app"
    output = args.output.resolve()
    converter = Converter(stages, global_args, context, output.parent, name)
    converter.convert()

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(converter.render(args.dockerfile.name))
    report = converter.report(str(args.dockerfile))
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n")

    counts = report["counts"]
    print(
        f"Wrote {args.output}: {counts['converted']} converted, {counts['shell']} shell, "
        f"{counts['skipped']} skipped, {counts['todo']} TODO",
        file=sys.stderr,
    )
    for todo in report["todos"]:
        where = f"line {todo['line']}: " if todo["line"] else ""
        print(f"  TODO {where}{todo['note']}", file=sys.stderr)
    for note in report["notes"]:
        print(f"  note: {note}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
