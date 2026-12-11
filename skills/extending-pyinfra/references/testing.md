# Testing facts and operations with pyinfra-testing

[pyinfra-testing](https://github.com/pyinfra-dev/pyinfra-testing) turns YAML (or JSON) files into
`unittest` tests: one test per file. pyinfra tests its own facts and operations the same way.

```sh
uv add --dev pyinfra-testing
```

## Layout

One directory per fact or operation, named by its import path below a base package. Every
`.yaml`, `.yml` and `.json` file in it is a test, so keep nothing else there.

```
infra/
  facts.py                    # IpsetSets
  operations.py               # ipset
tests/
  test_facts.py
  test_operations.py
  facts/
    facts.IpsetSets/
      two_sets.yaml
      empty.yaml
  operations/
    operations.ipset/
      create.yaml
      already_present.yaml
      remove.yaml
```

```python
# tests/test_facts.py
from pathlib import Path

from pyinfra_testing.facts import make_fact_tests

BASE_IMPORT_PATH = "infra"
TESTS_BASE = Path(__file__).parent / "facts"

for fact_path in sorted(d.name for d in TESTS_BASE.iterdir() if d.is_dir()):
    locals()[fact_path] = make_fact_tests(BASE_IMPORT_PATH, fact_path, TESTS_BASE / fact_path)
```

```python
# tests/test_operations.py
from pathlib import Path

from pyinfra_testing.operations import make_operation_tests

BASE_IMPORT_PATH = "infra"
TESTS_BASE = Path(__file__).parent / "operations"

for op_path in sorted(d.name for d in TESTS_BASE.iterdir() if d.is_dir()):
    locals()[op_path] = make_operation_tests(BASE_IMPORT_PATH, op_path, TESTS_BASE / op_path)
```

Run them with `uv run pytest`, or one with `uv run pytest -k IpsetSets`.

## Fact tests

```yaml
# tests/facts/facts.IpsetSets/two_sets.yaml
command: ipset list -n
requires_command: ipset
output: |
  blocklist
  allowlist
fact:
  - blocklist
  - allowlist
```

| Key | |
| --- | --- |
| `output` | What the command prints: a string (split into lines) or a list of lines. Required. |
| `fact` | What `process` should return. Required. |
| `command` | The exact command the fact builds. Optional, but there's a warning without it. |
| `requires_command` | What `requires_command` returns, if the fact has it. |
| `arg` | The fact's arguments: a list (positional) or a mapping (keyword). |

- The result goes through JSON before it's compared, so dict keys become strings (`"100":`,
  not `100:`), dataclasses become every field, sets become sorted lists and enums their values.
  A type with a `to_json()` method is serialised by that.
- `process` runs with the clock frozen at 2025-01-01.
- Use output copied from a real host. Cover the usual case, empty output, and anything odd the
  parser has to skip (comments, blank lines, headers).

## Operation tests

```yaml
# tests/operations/operations.ipset/create.yaml
kwargs:
  set_name: blocklist
facts:
  facts.IpsetSets: []
commands:
  - ipset create blocklist hash:ip
```

```yaml
# tests/operations/operations.ipset/already_present.yaml
kwargs:
  set_name: blocklist
facts:
  facts.IpsetSets: [blocklist]
commands: []
noop_description: ipset blocklist is present
```

| Key | |
| --- | --- |
| `args`, `kwargs` | The operation's arguments. Enums and dataclasses are built from plain values using the operation's type hints. |
| `facts` | What `host.get_fact` returns, keyed by the fact's module (its last part only) and class: `facts.IpsetSets`. |
| `commands` | The exact commands yielded, in order. |
| `noop_description` | What the operation passed to `host.noop()`. |
| `exception` | `{name: OperationError, message: "..."}` when it should raise. |

- **A fact with arguments** takes a mapping from its arguments to the value, written
  `name=value` and sorted, joined with `, `: `files.File: {"path=/etc/x": null}`. Global
  arguments the operation passes (`_sudo`, ...) are left out of the key. A fact the operation
  asks for that isn't in `facts` fails the test.
- **Uploads and downloads** are compared as `[upload, DATA, DEST]` and `[download, SRC, DEST]`.
- Every operation needs at least a test where it changes something, one where the host is
  already right (`commands: []` and a `noop_description`), and one for each error it raises.
