# What convert_ansible.py converts

- **Modules:** apt (`name: "*"` with `state: latest` as `apt.upgrade`, or `apt.packages` with
  `update` and `upgrade` when it refreshes the cache; other globs in package names are a TODO;
  `cache_valid_time` refreshes the cache without `update_cache`, as in Ansible; `name` with
  `upgrade`, which Ansible rejects, is a TODO; `autoremove` becomes `--auto-remove`), package,
  dnf, yum, apk, pip, copy (a directory becomes `files.sync` with `mode` or `"644"` for its
  files and `directory_mode` or `"755"` for its directories, Ansible's defaults under umask 022;
  `files.sync` also sets them on files and directories that exist, and creates missing parents
  of `dest` with the default mode; `directory_mode` on a file copied into a directory is a
  TODO; `mode: preserve` keeps the local mode with `mode=True`, the files' modes in a directory,
  and gives `content` the 0600 of the temporary file Ansible writes it to), template (an
  `{% include %}`d template is copied without its final newline, which Ansible drops when text
  follows the include, and needs a loader, see the notes; `mode: preserve` is a TODO), file,
  lineinfile (as an extended regex; a `line` with a backslash, or a `regexp` with Python-only
  escapes like `\d` or `\t`, is a TODO; `files.line` replaces every line the regexp matches,
  where Ansible replaces only the last, see the notes), blockinfile (keeping Ansible's markers,
  so existing blocks are found; an empty `block` removes the block, as in Ansible), service,
  systemd, user (a `groups` string is split on commas, as in Ansible, also when it's
  templated), group, git (submodules only with `recursive: true`, see the notes; `version: HEAD`
  is the default branch, and a commit hash is a TODO), get_url, cron (matched by command, so the
  jobs Ansible made are updated, not duplicated), sysctl, hostname, reboot, apt_repository
  (`apt.ppa` for PPAs; other repos get an `apt.update` when they change, and need a `filename`
  to be removed), apt_key, command and shell (with `creates`/`removes` as an `if test -e` guard
  around the whole command; `argv` values are quoted with `shlex.join` when the deploy runs, and
  an `argv` that isn't a list is a TODO).
  `files.line` and `files.block` create a missing file, like `create: true`. Ansible takes a
  `mode` that's an int (YAML reads `0644` as 420) as the number, so it becomes its octal digits,
  also when it comes from a variable or a loop item. `mode: ~` is left out, as Ansible ignores
  it, and `mode: preserve` on other modules, which Ansible rejects, is a TODO.
- **Structure:** plays become `if` blocks on `host.groups`, plus roles (defaults, vars, tasks,
  handlers, meta dependencies, and `when`/`become` on the role entry), `include_tasks`/
  `import_tasks`, `include_role` (with `tasks_from`) and blocks. Like Ansible, a role in
  `roles:` or a dependency runs once per play unless its parameters, `vars`, `when` or `tags`
  differ (or it allows duplicates), and `include_role` keeps the role's variables to itself.
  Play host patterns are split as Ansible splits them (list items, then commas or colons), and
  `:&` (and) and `:!` (not) become the same conditions; patterns with wildcards or regexes are a
  TODO. Plays for `localhost`, or for hosts with `ansible_connection=local`, match `@local`. A
  play's `connection` is a TODO, unless it's `ssh` or it's `local` for those hosts. A play's
  `remote_user` is a TODO in `group_data/` for the hosts whose inventory sets no `ansible_user`
  (Ansible lets that win), and on a block or task it's a TODO. An include or `include_role` in a
  loop, and `notify` on a block, are a TODO.
- **Handlers:** each notifying operation is added to `notify["handler"]`. As in Ansible, the
  handler runs after the section that notified it (`pre_tasks`, roles and `tasks`,
  `post_tasks`) with `_if=any_changed(*notify["handler"])`, and with the keywords of its
  role's entry (`become`, `when`…), also when `pre_tasks` notify it. Where handlers share a
  name, only the one Ansible picks runs: the first in the file loaded last (a play's handlers
  load after its roles', an included role's when it's included).
- **Conditions:** `register` with `when: x.changed` (or `is changed`, `succeeded`, `failed`)
  becomes `_if=x.did_change`. If the registering task had its own `when`, the dependent
  operation gets the same `if`. Expressions of variables, literals, `and`/`or`/`not`,
  comparisons, `in`, `is defined`, the `bool`, `int`, `length` and `default` filters,
  `inventory_hostname in groups['x']`, `'x' in group_names`, and the facts
  `ansible_distribution_major_version`, `ansible_hostname`, `ansible_architecture` and
  `ansible_kernel` become Python `if`s.
  `ansible_distribution` is only compared with names pyinfra's `LinuxName` reports the same way
  (Alpine, CentOS, Debian, Fedora, Gentoo, RedHat, Ubuntu).
- **Variables:** play vars, `vars_files`, role defaults/vars/parameters, `group_vars/` (next to
  the playbook, and next to the inventory, which the playbook's override) and INI inventory vars
  become `group_data/`. The inventory's host vars and `host_vars/` become host data in
  `inventory.py` (without an INI inventory, `host_vars/` is a TODO). As in Ansible, a group's or
  host's variables come from the first of `NAME`, `NAME.yml`, `NAME.yaml` and `NAME.json` that
  exists, a directory meaning the files in it with those extensions or none, and a role's
  `vars/` and `defaults/` from the first of `main.yml`, `main.yaml`, `main.json` and `main/`.
  Hosts listed under `[all]` are ungrouped, and `[all:children]` is left out, as every group is
  in `all` anyway.
  `{{ var }}` and `{{ item.key }}` become `host.data.var` and `item["key"]`. Where a play's
  tasks would read a different value on one of its hosts than in Ansible, or a value where
  Ansible has none, the variable becomes a `TODO(...)` in the `group_data/` file or
  `inventory.py` host that pyinfra reads it from (see Variable precedence in semantics.md). So
  do values with Jinja or `ansible-vault` encryption. In `group_vars/` and the inventory,
  connection variables (`ansible_user`, `ansible_port`, `ansible_become`…) become pyinfra's
  (`ssh_user`, `ssh_port`, `_sudo`). Set in a play or role, they only apply to its hosts, so
  they're a TODO. Passwords (`ansible_password`, `ansible_sudo_pass`…) are dropped with a note,
  and so are connection variables pyinfra has no equivalent for (`ansible_become_method`…).
  Group names that aren't Python names, like `web-servers`, become `web_servers`. Variables
  named like Python keywords (`class`) are a TODO, and so are variables named like pyinfra's
  connection settings or global arguments (`ssh_port`, `_env`), which pyinfra would apply, and
  like `host.data`'s own attributes (`host`, `get`, `dict`, `datas`, `override_datas`), which
  hide them. `inventory.py` defines groups in the order Ansible merges them: parents before
  children, then by `ansible_group_priority` and name, so where two groups set a variable, the
  later one wins in both.
- **Loops:** `loop`/`with_items` become `for item in host.loop(...)`, with `with_items`
  flattening the lists written in it. Package modules looping over `{{ item }}` get the list
  passed straight in. A `loop_var` named like something `deploy.py` uses (`host`, `str`) gets an
  `_item` suffix.
- **Other keywords:** `become` becomes `config.SUDO` or `_sudo`. `environment`, `ignore_errors`
  and `run_once` become global arguments, also when set on a block or play, and so do a task's
  `retries`/`delay` and `failed_when: false`. `become`, `ignore_errors` or `run_once` set with
  Jinja is a TODO. `run_once` with `notify`, or whose registered result a later `when` uses,
  is a TODO: pyinfra only runs it on the first host. `changed_when` is dropped with a note, and
  is a TODO with `notify`, or when a later `when: x.changed` uses its result. So is systemd's
  `daemon_reload`, which pyinfra always counts as a change, unless the task also restarts or
  reloads the service. Tasks, blocks and roles tagged `never` are a TODO; other tags are
  dropped, with one note.
