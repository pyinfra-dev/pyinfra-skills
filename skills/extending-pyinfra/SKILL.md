---
name: extending-pyinfra
description: Write your own pyinfra operations, facts, packaged deploys and connectors, and test them. Use when no built-in operation or fact does what a deploy needs, the same guarded server.shell keeps coming back, a group of operations should be reused across deploys or published as a package, or pyinfra has to reach targets or read inventory it doesn't support.
license: MIT
compatibility: Needs pyinfra 3.x. Testing in a container uses the pyinfra skill's check_deploy.py (pyinfra 3.10+ and Docker); fixture tests need pyinfra-testing. Connectors must be installed as a Python package.
---

# Extending pyinfra

pyinfra's own operations and facts are plain Python, and yours work the same way: an operation
reads facts and yields shell commands, a fact runs a command and parses what it prints. Read the
[pyinfra skill](../pyinfra/SKILL.md) first. Its rules apply to the deploys that use what you
write, and its `check_deploy.py` is how you test it.

## Pick the smallest thing that works

| Need | Write |
| --- | --- |
| The same few operations in more than one deploy | a `@deploy` function |
| A read of host state that no fact gives, once | `host.get_fact(Command, command="...")` from `pyinfra.facts.server` |
| The same state check in several places | a fact |
| A change no operation makes, done only when needed | an operation, built on a fact |
| Commands run through something pyinfra can't reach | a connector ([references/connectors.md](references/connectors.md)) |

Search the docs index (`https://docs.pyinfra.com/en/latest/llms.txt`) before writing anything:
the operation may exist under a name you didn't expect. Hosts listed by an API don't need a
connector either: `inventory.py` is Python, so it can call the API.

Put the code in a package in the project, eg `infra/facts.py` and `infra/operations.py`, and run
pyinfra from the project root: it adds the current directory to `sys.path`. The CLI takes them
by import path, like the built-ins:

```sh
pyinfra inventory.py fact infra.facts.IpsetSets --sudo
pyinfra inventory.py infra.operations.ipset set_name=blocklist --sudo --dry
```

To share them between projects, make a Python package. By convention it's named `pyinfra-NAME`
(eg `pyinfra-docker`).

## Facts

```python
from pyinfra.api import FactBase


class IpsetSets(FactBase[list[str]]):
    """
    Returns the names of the ipsets on the host.
    """

    default = list

    def requires_command(self) -> str:
        return "ipset"

    def command(self) -> str:
        return "ipset list -n"

    def process(self, output: list[str]) -> list[str]:
        return [line for line in output if line]
```

- **`process` gets stdout as a list of lines**, without newlines. Return data, not text: a
  dict, list, bool or string.
- **A non-zero exit fails the host** with "could not load fact". If "nothing there" is a valid
  answer, the command must exit 0 for it, eg `! test -e PATH || cat PATH`. Don't use a blanket
  `|| true`: it hides real errors too.
- **No output means `default()`**, so `default` (`list`, `dict` or `None`) says what "nothing"
  is. If missing and empty need different answers, print something for one of them.
- **`requires_command` names a binary that might not be installed yet.** If it's missing while
  the deploy is being planned, the fact returns `default()` without running the command. At
  execution that's a warning (an error from pyinfra v4): install it before the operation
  that reads the fact.
- **`check_preconditions(self, state, host, ...)`** returns a reason string to skip the fact
  for anything else it needs (a kernel module, a running service), and `None` to go ahead.
  While planning, a skipped fact returns `default()`; at execution it fails the host.
- **Facts with arguments:** `command` takes them, and `requires_command` must accept the same
  ones. Called as `host.get_fact(Fact, path="/etc/x")`; global arguments like `_sudo=True` and
  `_sudo_user="postgres"` go in the same call. Quote arguments in the command: return
  `StringCommand("cat", QuoteString(path))` rather than an f-string.
- **Unparseable output:** raise `FactProcessError` (from `pyinfra.api`). The host fails with
  that message. Any other exception stops the whole run.
- **Facts aren't cached.** Every `get_fact` runs the command again.
- **A different view of an existing fact** is a `ShortFactBase` with `fact = OtherFact` and a
  `process_data(self, data)` method. It still runs the other fact's command.

## Operations

```python
from pyinfra import host
from pyinfra.api import QuoteString, StringCommand, operation

from infra.facts import IpsetSets


@operation()
def ipset(set_name: str, set_type: str = "hash:ip", present: bool = True):
    """
    Add or remove an ipset.

    + set_name: name of the set
    + set_type: type of the set, eg ``hash:ip`` or ``hash:net``
    + present: whether the set should exist
    """

    exists = set_name in host.get_fact(IpsetSets)

    if present and not exists:
        yield StringCommand("ipset", "create", QuoteString(set_name), QuoteString(set_type))
    elif exists and not present:
        yield StringCommand("ipset", "destroy", QuoteString(set_name))
    else:
        host.noop(f"ipset {set_name} is {'present' if present else 'absent'}")
```

1. **Check, then yield only what's needed.** When the host is already right, call `host.noop()`
   with a reason and yield nothing. An operation that yields every time shows up as not
   idempotent in `check_deploy.py`.
2. **The body runs at execution, and usually while planning too.** At execution it runs with
   facts read at that point, after the operations before it, and yields the commands that run.
   Before that, unless pyinfra was given `-y`, it runs up to the first yield to see whether the
   operation will change anything: that's what `--dry` and the confirmation prompt show. Facts
   then show the host as it was before the deploy, even if an earlier operation will install
   or change something. That's why `default` matters. In the example, if ipset isn't installed
   yet the fact returns `[]` while planning, so the plan shows the set being created. Choose
   defaults that make the operation do the work.
3. **Quote every argument value** in a command: `StringCommand` with `QuoteString` for paths,
   names and numbers too, and `MaskString` for secrets so they stay out of logs. An f-string
   with an argument in it is a shell injection.
4. **Reuse operations with `yield from files.file._inner(path=...)`.** Calling `files.file(...)`
   inside an operation raises an error. `_inner` takes only the operation's own arguments, not
   global ones like `_sudo`.
5. **Arguments can't be called `name` or start with `_`**: those are pyinfra's. Optional
   arguments default to `None` (not `""`) and are checked with `is not None`, so `0` and `""`
   still count.
6. **Raise `OperationError`** (from `pyinfra.api`) for bad arguments, or a host state the
   operation can't fix. Raise it before the first yield: then it stops the deploy while
   planning, before anything has run. With `-y` there's no planning pass, so it stops the
   deploy at that operation, after the ones before it.
7. **Python that has to run in order with the commands** (wait for a port, call an API) goes
   in `yield FunctionCommand(func, args, kwargs)`. It runs on the machine running pyinfra,
   after the commands yielded before it, and never while planning. If `func` takes `state` and
   `host` arguments they're passed first.
8. **`@operation(is_idempotent=False)`** is for operations that always do something, like
   `server.shell`. Prefer a check.
9. **Write the docstring as `+ argument: description` bullets**, like the built-ins. pyinfra's
   docs tools read that format.

## Packaged deploys

A group of operations becomes reusable with `@deploy`:

```python
from pyinfra import host
from pyinfra.api import deploy
from pyinfra.operations import apt, files, systemd


@deploy("Install Redis", data_defaults={"redis_maxmemory": "256mb"})
def redis():
    apt.packages(name="Install Redis", packages=["redis-server"])

    config = files.line(
        name="Set Redis maxmemory",
        path="/etc/redis/redis.conf",
        line="^maxmemory ",
        replace=f"maxmemory {host.data.redis_maxmemory}",
    )

    systemd.service(
        name="Restart Redis",
        service="redis-server",
        restarted=True,
        _if=config.did_change,
    )
```

Call it from a deploy as `redis()`, or `redis(_sudo=True)`: global arguments given to a deploy
apply to every operation in it. Host and group data override `data_defaults`.

## Testing

Paths to scripts (`scripts/`, `../pyinfra/scripts/`) are relative to this skill's directory.
Run them by their full path from the user's project, so the other paths in a command resolve
there.

- **In a container:** use a deploy that calls what you wrote, then run
  `python3 ../pyinfra/scripts/check_deploy.py IMAGE deploy.py` from the pyinfra skill. It
  plans the deploy as `--dry` does, which runs operation bodies against the host as it was
  before the deploy, then applies it twice. It reports operations that fail, or that change
  something again on the second run. Include a call that changes nothing (eg `present=False`
  for something that isn't there) to check the no-op path.
- **Unit tests:** [pyinfra-testing](https://github.com/pyinfra-dev/pyinfra-testing) builds
  tests from YAML files: a fact's command output and what it should return, an operation's
  arguments, the fact values it sees and the commands it should yield. See
  [references/testing.md](references/testing.md). Add a test for each branch, including the
  one that yields nothing and the ones that raise.
- **Ad hoc:** `pyinfra INVENTORY fact infra.facts.IpsetSets --sudo` against a test host shows
  what the parser makes of real output. Copy that output into a fact test.

## Contributing to pyinfra itself

Operations and facts for pyinfra itself go in `src/pyinfra/operations/` and `src/pyinfra/facts/`
in the pyinfra repo. Follow that repo's `AGENTS.md`: it uses its own fixture tests in `tests/`,
and each module must be registered in `pyinfra-metadata.toml`. pyinfra doesn't merge new
connectors. Publish them as packages instead.
