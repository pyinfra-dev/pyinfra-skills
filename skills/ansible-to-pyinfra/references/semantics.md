# How Ansible concepts map to pyinfra

| Ansible | pyinfra | Notes |
| --- | --- | --- |
| Playbook | Deploy file (`deploy.py`) | Plain Python, run once per host to plan, then executed. |
| Play `hosts: web` | `if "web" in host.groups:` | Or a separate deploy file run with `--limit web`. |
| Inventory (INI/YAML) | `inventory.py` | Groups are lists, per-host data is a dict: `("web1", {"ssh_user": "deploy"})`. |
| `group_vars/`, `host_vars/` | `group_data/<group>.py`, host data in `inventory.py` | Read with `host.data.name` or `host.data.get("name", default)`. |
| Role | A function decorated with `@deploy`, or a module of operations | Roles' `defaults/` become `group_data/all.py` or function arguments. |
| Task | Operation call | `name=` is just a label. |
| Module arguments | Operation arguments | Check names in the docs: `owner` becomes `user`, `name` often becomes `packages` or `path`. |
| `state: present/absent` | `present=True/False` | `state: latest` becomes `latest=True`. |
| `become: true` | `_sudo=True`, `--sudo`, `config.SUDO = True` | `become_user` becomes `_sudo_user`. |
| `when:` on facts | Python `if` with `host.get_fact(...)` | Only for facts the deploy doesn't change. |
| `when:` on a registered result | `_if=op.did_change` | Evaluated at execution time. A task Ansible skips still registers an unchanged result, but an operation under a Python `if` doesn't exist on hosts that skip it: put the dependent operation under the same `if`. |
| `register:` | The return value of the operation | `op.did_change`, `op.did_succeed`, `op.did_error`, `op.stdout` (after it runs). In a loop, Ansible's result covers every item: collect the operations and use `any_changed(*ops)`. |
| `notify:` + handlers | `_if=any_changed(op1, op2)` on the handler's operation | Put it where the handler should run, usually at the end. |
| `loop:` | `for item in host.loop(items):` | Package operations take a list directly. `with_items` also flattens the lists in it, `loop` doesn't. |
| `ignore_errors` | `_ignore_errors=True` | |
| `changed_when` | No equivalent | pyinfra works out changes itself. For `server.shell`, the operation always counts as changed. |
| `failed_when` | `_ignore_errors=True`, then check `op.did_error` | |
| `until` | `_retries`, `_retry_delay`, `_retry_until=callable` | The callable gets the output and returns True to keep retrying, the opposite of `until`. When the retries run out the operation still succeeds, where Ansible fails the task. Ansible defaults to 3 retries, 5 seconds apart. |
| `run_once` | `_run_once=True` | On the other hosts, the operation's result can't be read: `op.did_change` raises there. |
| `serial` | No direct equivalent | `--serial` still runs each operation on every host before the next one, and `--parallel N` only limits concurrency. For Ansible's rolling batches, run the deploy once per batch with `--limit`. |
| `delegate_to` | No direct equivalent | Ansible runs the task on that host once per play host, with the play host's variables. An operation under `if host.name == "x":` runs once, only if `x` is in the deploy. `python.call` runs a function locally, for `delegate_to: localhost`. |
| `environment` | `_env={...}` | |
| `--check` | `--dry` | `--diff` shows file changes. |
| `--tags` | No direct equivalent | Split into deploy files, or guard with `host.data` flags. Tasks tagged `never` only run when asked for. |
| `command` | `server.shell` | Runs through a shell, so `*`, `\|`, `>` and `;` are interpreted. Ansible's `command` passes them to the program as they are. |
| Facts (`ansible_*`) | `host.get_fact(FactClass)` | Gathered on demand, not up front. Names can differ: `ansible_distribution` says "Rocky" where `LinuxName` says "Rocky Linux", and `ansible_hostname` is the short name where `Hostname` is `uname -n`. |
| Templates (Jinja2) | `files.template`, also Jinja2 | Variables are passed as keyword arguments, so they can't share a name with `files.template`'s own arguments (`user`, `mode`…). `host`, `state` and `inventory` are always available. Ansible renders with `trim_blocks`, pyinfra only with `jinja_env_kwargs={"trim_blocks": True}`. |
| `ansible-vault` | No built-in vault | Keep secrets outside the repo: environment variables, a secrets manager, or encrypted files you decrypt in Python. |
| `ansible.cfg` | `config` in the deploy or CLI options | Eg `config.SUDO`, `--parallel`. |

## Execution order

Ansible runs each task on all hosts before the next task, and so does pyinfra: each operation
finishes on every host before the next one starts. Handlers in Ansible run after each section
of a play that notified them (`pre_tasks`, roles and `tasks`, `post_tasks`), or at
`meta: flush_handlers`. In pyinfra, an operation with `_if=any_changed(...)` runs where it
appears in the file, so the converter places handlers after each section.

## Variable precedence

Ansible's order, lowest first: role defaults, the inventory's `[all:vars]`, the inventory's
`[group:vars]`, `group_vars/all`, `group_vars/<group>`, the inventory's host vars,
`host_vars/`, then play and role vars. So any group's `group_vars/` file beats every group's
`[group:vars]`, whichever group is the child. Within `group_vars/all`, within
`group_vars/<group>`, and within `host_vars/`, the files next to the playbook beat those next to
the inventory; a group's file still beats `group_vars/all` wherever each is. A host listed in
several sections gets the variables of all its lines, a later line winning where two set the
same one.

Within one of those levels, Ansible lets a child group's variables beat its parents'. Between
groups at the same depth, the higher `ansible_group_priority` wins, then the name that sorts
last. pyinfra applies group data in the order the groups are first defined in `inventory.py`,
the last one winning, so the converter defines them in Ansible's order. Keep that order when
you edit the inventory.

Ansible also scopes variables: play vars belong to their play, a role's tasks see its own
defaults, vars and parameters over other roles', and `include_role` keeps a role's variables to
itself.

In pyinfra, host data in the inventory beats `group_data/<group>.py`, which beats
`group_data/all.py`. Each group has one file, and `all.py` has one value for every play and
role. For each host a play runs on, the converter works out the value Ansible would use for
each variable the play's tasks and templates read, and for the variables those values name in
turn, and for each connection setting. It compares each with the value pyinfra would read,
type included, since Ansible renders `True` and `1` differently. Where they differ, the variable
is a TODO in the file pyinfra reads it from, naming the value Ansible uses: eg a
`group_vars/prod.yml` value that Ansible prefers over a child group's `[web:vars]`, or a play's
vars that another play's hosts don't have. Tasks that become a TODO count as reads, and dropped
`debug` tasks don't. Connection variables (`ansible_user`…) set in a play or role are a TODO
too: pyinfra reads them from host data, so they'd apply to every host.

## Idempotency

Ansible modules and pyinfra operations both check state before acting. These differences
matter in conversions:

- **`server.shell` always counts as a change.** Ansible's `command` with `changed_when: false`
  doesn't. Conditions built on a shell task's result behave differently.
- **`apt` with `update_cache` and no cache time** refreshes the package lists, and reports a
  change, on every run. The converter adds `cache_time=3600` when installing packages. A task
  that only refreshes the cache becomes `apt.update`, which changes every run unless it has
  `cache_valid_time`. With `cache_time`, a later update in the same deploy is skipped while the
  lists are under an hour old, so the converter notes deploys that update more than once.
- **`command`/`shell` with `creates` or `removes` and `notify`:** Ansible only notifies when
  the command runs. `server.shell` always reports a change, so that's a TODO.
- **`systemd` with `daemon_reload`:** pyinfra's daemon-reload always counts as a change,
  Ansible's doesn't. With `notify`, or a later `when: x.changed`, that's a TODO, unless the task
  also restarts or reloads the service, which both count as a change.
- **`lineinfile` with `regexp`:** `files.line` replaces every line that matches, Ansible only
  the last one.
- **`git` submodules:** Ansible clones them unless `recursive: false`. `git.repo` with
  `update_submodules=True` runs `git submodule update` on every deploy, so the converter only
  sets it for `recursive: true`, and notes it otherwise.
- **`dnf`/`yum` with `update_cache`:** `update=True` would run `dnf update -y` and upgrade every
  package. For dnf the converter passes `extra_install_args="--refresh"` instead, so metadata is
  refreshed when something gets installed. yum 3 (EL7) has no `--refresh`, so for yum it's left
  out: yum refreshes expired metadata itself.
- **`cron` jobs** are matched by command, not by `name`: pyinfra only recognises its own
  `# pyinfra-name=` comments, so with a name it would add a second copy of each job Ansible
  made. Changing a job's command adds a new entry, so remove the old one.
