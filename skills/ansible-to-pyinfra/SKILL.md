---
name: ansible-to-pyinfra
description: Convert Ansible playbooks, roles and inventories to pyinfra. A script does the mechanical translation, then you resolve what it couldn't and test the result in a container. Use when the user wants to move from Ansible to pyinfra, or asks what a playbook would look like in pyinfra.
license: MIT
compatibility: Needs Python 3.10+ with PyYAML and Jinja2 (uv run installs them). Testing needs the pyinfra skill, Docker and pyinfra 3.10+.
---

# Ansible to pyinfra

Most of a playbook translates one-to-one. The script does that part, and marks everything else
with `TODO(...)` calls that raise, so a half-converted deploy can't run by accident. Your job is
the rest: the parts that need judgement, and checking the result.

Read the [pyinfra skill](../pyinfra/SKILL.md) before you start: its rules apply to every
operation you write or change, and its Testing section explains what `check_deploy.py` reports.

Paths to scripts (`scripts/`, `../pyinfra/scripts/`) are relative to this skill's directory.
Run them by their full path from the user's project, so the other paths in a command resolve
there.

## Steps

1. **Convert mechanically.**

   ```sh
   uv run scripts/convert_ansible.py site.yml --inventory hosts.ini \
       --output-dir pyinfra/
   ```

   Without uv: `pip install pyyaml jinja2`, then run it with `python3`. It writes
   `deploy.py`, `group_data/*.py` and `inventory.py` (INI inventories only), and copies
   templates and files. The summary lists every TODO and note.

2. **Resolve every TODO.** Search the output for `TODO(`. Keep the original task's
   behaviour. Where pyinfra can't do the same thing, say what's different. See
   [Resolving TODOs](#resolving-todos), and [references/semantics.md](references/semantics.md)
   for how Ansible concepts map.

3. **Review the templates.** The script passes each variable a template uses as a keyword
   argument to `files.template`. Ansible-only filters (`to_nice_yaml`, `ipaddr`, `b64encode`…)
   are listed in the notes, and `ansible_*` facts other than the four the script converts
   (see Conditions in references/conversions.md) become TODOs: compute those values in Python
   and pass them in. A template variable named like one of `files.template`'s own arguments
   (`user`, `group`, `mode`, `src`, `dest`, `name`), `host`, `state`, `inventory` or a Python
   keyword is a TODO: rename it in the template. Templates with `{% %}` blocks get
   `jinja_env_kwargs={"trim_blocks": True}`, because Ansible renders them that way.

4. **Test it** in a container with the target servers' OS, using the pyinfra skill's
   `check_deploy.py`. Pass `--group` for each group the plays target, and for the parent
   groups whose data those hosts read (eg `prod` for `[prod:children] web`):

   ```sh
   python3 ../pyinfra/scripts/check_deploy.py ubuntu:24.04 pyinfra/deploy.py \
       --group prod --group web
   ```

   Plays for `localhost` only match pyinfra's `@local`, so they don't run in the container.
   Fix operations that fail. For operations that change again on the second run, make them
   idempotent or explain why they can't be. If Ansible is installed, you can also apply the
   original playbook to a second container and compare the two with pyinfra facts. Give
   `ansible-playbook` an inventory that puts the container in the plays' groups (`[web]` then
   `CONTAINER ansible_connection=community.docker.docker`); it needs the community.docker
   collection.

5. **Report:** what converted mechanically, what you changed by hand and why, anything that
   behaves differently, and the check result. Don't run the deploy against real servers unless
   the user asks; offer `--dry` first.

## What the script converts

[references/conversions.md](references/conversions.md) lists how the script translates
modules, structure, handlers, conditions, variables, loops and keywords. Read it when
reviewing the output.

## What the script doesn't flag

These convert without a TODO but don't behave as in Ansible, so look for them by hand:

- INI inventory hosts written with a port (`app1:2222`) or a stepped range (`web[1:5:2]`) are
  kept as literal host names: write them into `inventory.py` with `ssh_port`, or one per host.
- A template that `{% extends %}` another, `{% include %}`s one on its last line, or is also
  included by another template can render without the final newline Ansible gives it, which
  matters for files like those in `/etc/cron.d`.
- `inventory_hostname` becomes `host.name`, which is `@local` for the implicit localhost and
  hosts with `ansible_connection=local`, so conditions and templates see `@local` instead.
- `any_errors_fatal`, a task's `timeout` and `throttle`, sysctl's `reload: no`, systemd's
  `scope: global` and the failure of `file: state=file` on a missing path are dropped, and
  `with_items` over a variable holding nested lists doesn't flatten them.

## Resolving TODOs

- **Module with no mapping:** look for a pyinfra operation in `llms.txt` (eg `ufw` has no
  operation; `iptables.rule` exists). Otherwise use `server.shell`, guarded so it's safe to
  repeat, and say so. A custom module from `library/`, or a module used in many tasks, is
  better as a pyinfra operation (the extending-pyinfra skill).
- **`when` with Jinja or other facts:** if it depends on something the deploy can't change (OS,
  hardware, inventory data), use a Python `if` with `host.get_fact(...)`. If it depends on an
  earlier task, use `_if=`.
- **`_if` on a shell result:** `server.shell` always reports a change, so `_if=x.did_change` is
  always true. Base the condition on a fact, a file, or an operation that detects changes.
- **`register` used for its output** (`x.stdout`, `x.rc`): read the state with a fact instead,
  or use `_if=lambda: "text" in x.stdout` (evaluated at execution time).
- **`changed_when` with `notify`:** the handler would run whenever the notifying operation
  changes something, on every deploy for `server.shell`. Notify from an operation that detects
  changes, or put the check in the handler's command.
- **`set_fact`:** a Python variable, computed from facts or inventory data.
- **`run_once` with `notify` or `register`:** pyinfra runs the operation on the first host only,
  and reading its result on the other hosts raises. Drop `run_once` if the operation is safe to
  run on every host, or base what depends on it on something else.
- **`connection` on a play:** pyinfra connects the way the inventory says (`@local`,
  `@docker/NAME`…). For `connection: local`, Ansible runs the tasks on its own machine, once per
  host: use `python.call`, or operations on `@local`.
- **`delegate_to`:** Ansible runs the task on that host once for each host in the play, with
  the play host's variables. pyinfra has no equivalent. `python.call` runs a function on the
  machine running pyinfra, for `delegate_to: localhost`. For another host, an operation under
  `if host.name == "that-host":` runs once, and only if that host is in the deploy; say what
  changed. `_run_once=True` covers "do this once".
- **`tags: never`:** Ansible only runs the task when one of its tags is asked for. Drop it if
  it's a one-off (say so), or guard it with a flag: `if host.data.get("reset_db"):`, run with
  `--data reset_db=1`.
- **`vars` on a task or include, a variable that differs between plays or roles:**
  `group_data/` is global, so make the tasks a function decorated with `@deploy` that takes the
  values as arguments.
- **A variable that Ansible's precedence resolves differently:** keep the value Ansible would
  use for those hosts, in the file where pyinfra will pick it up.
- **`until`:** pass `_retries=N` and `_retry_until` (the script sets `_retries`; pyinfra
  ignores `_retry_until` without it). It gets the output and returns True to keep retrying, the
  opposite of Ansible's `until`. When the retries run out, pyinfra counts the operation as a
  success, where Ansible fails. If the deploy must stop there, make the command fail until it's
  ready and use `_retries` alone.
- **`lineinfile` with a templated `line` and no `regexp`:** pass a `line=` regex anchored with
  `^...$`, and the text as `replace=`, so a longer line containing it doesn't count as a match.
- **`rescue`/`always`:** pyinfra has no try/except around operations. Use
  `_ignore_errors=True` with `_if=op.did_error`, or restructure.
- **Jinja in variables:** compute the value in Python in `group_data/`.
- **Handlers that notify handlers, `meta: flush_handlers`:** place the operation where it has to
  run, with `_if=any_changed(...)` over the operations that should trigger it.
- **`meta: end_host`/`end_play`:** wrap the rest of the play in a Python `if` instead.
