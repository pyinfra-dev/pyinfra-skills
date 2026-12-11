---
name: pyinfra
description: Write, review and test pyinfra deploys (Python infrastructure as code with inventories, operations, facts and group data). Use when the user works with pyinfra, wants server setup automated in Python, or another skill needs a pyinfra deploy written or checked.
license: MIT
compatibility: Needs pyinfra 3.x. scripts/check_deploy.py needs pyinfra 3.10+, Python 3.10+ and Docker.
---

# pyinfra

pyinfra turns Python into shell commands and runs them over SSH, in Docker containers or
locally. A project has an inventory (`inventory.py`), one or more deploys (`deploy.py`) made of
operations, and optional variables in `group_data/`.

## Reference

The docs have versions for agents:

- `https://docs.pyinfra.com/en/latest/llms.txt`: a small index of every guide, operation, fact
  and connector. Read this first.
- `https://docs.pyinfra.com/en/latest/llms-full.txt`: everything, a few hundred KB. Fetch it, or a
  single module's page, when you need exact arguments.

Check `pyinfra --version` and use the matching docs (swap `latest` for `3.x`).

## Rules that matter

1. **Deploy code runs before anything changes.** pyinfra runs your Python once per host to plan,
   then executes the operations. So a Python `if` on a fact sees the host as it was *before* the
   deploy:
   - Only branch on facts that won't change during the deploy: OS, architecture, hostname.
   - To act on an earlier operation's result, use `_if=op.did_change` (or `any_changed(a, b)` /
     `all_changed` from `pyinfra.operations.util`). Never `if op.changed:`.
2. **Describe the end state.** `files.file(path=p, present=False)`, not "if the file exists,
   delete it". Operations check the host and only act when it differs.
3. **Prefer an operation to `server.shell`.** Shell commands run on every deploy. If there's no
   operation, guard the command (`test -e /marker || setup-thing`) and say so. If the same
   guarded command keeps coming back, write a fact and an operation instead (the
   extending-pyinfra skill).
4. **Loops with operations use `host.loop`:** `for item in host.loop(items):`. This keeps the
   operation order consistent across hosts and avoids cycle errors.
5. **Facts aren't cached.** Store `host.get_fact(...)` in a variable if you use it twice.
6. **Privileges:** `_sudo=True` on an operation, `--sudo` on the command line, or
   `config.SUDO = True` at the top of the deploy.
7. **Secrets stay out of the repo and out of operation names.** Read them from the environment
   or a secrets manager.

```python
from pyinfra import host
from pyinfra.facts.server import LinuxName
from pyinfra.operations import apt, files, systemd

if host.get_fact(LinuxName) in ("Debian", "Ubuntu"):  # doesn't change during the deploy: fine
    apt.packages(name="Install nginx", packages=["nginx"], update=True, cache_time=3600)

    nginx_conf = files.template(
        name="Configure nginx",
        src="templates/nginx.conf.j2",
        dest="/etc/nginx/nginx.conf",
        worker_processes=host.data.get("worker_processes", 2),
    )

    systemd.service(
        name="Reload nginx",
        service="nginx",
        reloaded=True,
        _if=nginx_conf.did_change,  # decided at execution time
    )
```

## Testing

Paths to scripts (`scripts/`, `../pyinfra/scripts/`) are relative to this skill's directory.
Run them by their full path from the user's project, so the other paths in a command resolve
there.

- **Preview:** `pyinfra INVENTORY deploy.py --dry` shows what would change without changing
  anything. Add `--diff` to see file changes.
- **In a throwaway container:** `python3 scripts/check_deploy.py IMAGE deploy.py` plans the
  deploy as `--dry` does, then applies it twice, in a fresh container from `IMAGE` (the target
  servers' OS, eg `ubuntu:24.04`). It reports a deploy that fails while being planned, and
  operations that failed on either run or changed again on the second (not idempotent).
  Needs Docker, and pyinfra on the PATH or `--pyinfra "uvx pyinfra"`. The first check on an
  image adds systemd and sudo to a copy of it, which takes a minute.
  - Pass `--group NAME` for each inventory group the container should be in, when the deploy
    checks `host.groups` or has `group_data/` files. A check where no operation ran fails.
  - Services start for real under systemd: one that won't stay up shows as changed again.
    `--keep` leaves the container for `journalctl`; `docker rm -f NAME` it afterwards.
  - `server.shell`, `server.script` and `python.call` change something on every run, so
    they're warnings, not failures, when their `name=` is a string or f-string with words in
    it. A name in a variable isn't recognised.
  - Containers have no SELinux, and Docker mounts over `/etc/hosts` and `/etc/resolv.conf`:
    writing those fails in the container, not on a server.
- **Unit tests:** the `@fake` connector records commands without a real host (see
  `https://docs.pyinfra.com/en/latest/api/testing.html`).

## Real servers

Don't apply a deploy to servers unless the user has asked for that. Run it with `--dry` first,
show the result, and wait for a yes.
