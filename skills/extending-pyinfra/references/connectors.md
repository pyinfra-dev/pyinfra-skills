# Writing connectors

A connector does one or both of two jobs:

- **Lists hosts**, from `@NAME/ARG` in an inventory or on the command line (`@terraform`).
- **Runs commands and moves files** on a host, where SSH doesn't fit (`@docker`, `@chroot`).

Check you need one first. Hosts from an API can come from `inventory.py`, which is Python. An
inventory-only connector is worth it when the hosts should come straight from the command line
(`pyinfra @cloud/prod deploy.py`) or be shared between projects.

pyinfra finds connectors through the `pyinfra.connectors` entry point, so a connector must be an
installed Python package, even one only used in one project (`uv pip install -e .`):

```toml
[project.entry-points."pyinfra.connectors"]
cloud = "pyinfra_cloud.connector:CloudConnector"
```

The name on the left is the `@cloud` in inventories. pyinfra doesn't merge new connectors into
its repo: publish them as packages.

The smallest real connectors are a good model. Read `pyinfra/connectors/chroot.py` and
`docker.py` in the installed pyinfra; `terraform.py` only lists hosts.

## Listing hosts

```python
from pyinfra.api import InventoryError
from pyinfra.connectors.base import BaseConnector


class CloudConnector(BaseConnector):
    handles_execution = False

    @staticmethod
    def make_names_data(name: str | None = None):
        if not name:
            raise InventoryError("Usage: @cloud/ENVIRONMENT")

        for server in list_servers(environment=name):
            yield (
                f"@cloud/{server.name}",
                {"ssh_hostname": server.public_ip, "cloud_region": server.region},
                ["@cloud", server.role],
            )
```

- `make_names_data` gets the part after the slash, or `None` for a plain `@cloud`. It yields
  one `(name, data, groups)` per host.
- It's a `staticmethod`, so it can't use instance state. Read its settings from the
  environment or a module-level function.
- With `handles_execution = False` the hosts use the default connector, SSH. Set `ssh_hostname`
  (and `ssh_user` etc if needed) in the data, since the name isn't an address.

## Running commands

Set `handles_execution = True` and implement:

| Method | Does |
| --- | --- |
| `make_names_data(name)` | As above. The data usually records how to reach the host. |
| `connect()` | Optional. Opens the connection or checks it works; raise `ConnectError` (from `pyinfra.api.exceptions`) on failure. |
| `run_shell_command(command, print_output, print_input, **arguments)` | Runs one command. Returns `(success, CommandOutput)`. |
| `put_file(filename_or_io, remote_filename, remote_temp_filename=None, print_output=False, print_input=False, **arguments)` | Uploads. Returns `True` or `False`. |
| `get_file(remote_filename, filename_or_io, remote_temp_filename=None, print_output=False, print_input=False, **arguments)` | Downloads. Returns `True` or `False`. |
| `disconnect()` | Optional. Cleans up; mustn't raise. |
| `check_can_rsync()`, `rsync(...)` | Optional, for `files.rsync`. |

`run_shell_command` must build the real command with pyinfra's helpers. They add `sh -c`
wrapping, sudo, su, environment variables, the working directory and retries. Without them,
operations that use `&&`, `||` or pipes break:

```python
from pyinfra.connectors.util import (
    CommandOutput,
    OutputLine,
    extract_control_arguments,
    make_unix_command_for_host,
)


def run_shell_command(self, command, print_output=False, print_input=False, **arguments):
    control = extract_control_arguments(arguments)
    full_command = make_unix_command_for_host(self.state, self.host, command, **arguments)

    exit_code, stdout, stderr = self.client.run(
        full_command.get_raw_value(),
        timeout=control.get("_timeout"),
    )

    output = CommandOutput(
        [OutputLine("stdout", line) for line in stdout.splitlines()]
        + [OutputLine("stderr", line) for line in stderr.splitlines()],
    )
    return exit_code in control.get("_success_exit_codes", [0]), output
```

`extract_control_arguments` removes `_timeout`, `_success_exit_codes`, `_get_pty` and `_stdin`
from `arguments`, since those are for the connector, not the command. If commands reach the
target through a local CLI (like `docker exec`), run them through a `LocalConnector` as
`chroot.py` does, which handles the output for you. `print_output` and `print_input` mean show the
output or the command as it runs; `chroot.py` passes them on.

## Settings from host data

Settings the user sets in host or group data go in `data_meta`, with a prefix so they don't
collide with other data:

```python
from typing import TypedDict

from pyinfra.connectors.base import BaseConnector, DataMeta


class CloudConnectorData(TypedDict, total=False):
    cloud_api_token: str
    cloud_region: str


class CloudConnector(BaseConnector):
    handles_execution = True
    data_cls = CloudConnectorData
    data_meta = {
        "cloud_api_token": DataMeta("API token"),
        "cloud_region": DataMeta("Region", default="eu-west-1"),
    }
```

The connector reads them from `self.data["cloud_region"]`.

## Testing a connector

There's no fixture harness for connectors: run pyinfra through it against a real target.

- `pyinfra @cloud/TARGET exec -- uname -a`: one command.
- `pyinfra @cloud/TARGET fact server.Os server.Users`: facts, which use pipes and `||`.
- `pyinfra @cloud/TARGET exec --sudo -- whoami`: sudo wrapping (should print `root`).
- `pyinfra @cloud/TARGET exec -- false`: should fail, so exit codes are handled.
- A deploy with `files.put`, `files.get` and `files.template` for uploads and downloads, run
  twice. The second run should change nothing.
