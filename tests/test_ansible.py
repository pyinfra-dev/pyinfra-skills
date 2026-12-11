import ast
import json
import shlex
import textwrap
from pathlib import Path
from types import SimpleNamespace

import convert_ansible
import pytest
from conftest import FIXTURES
from convert_ansible import (
    Converter,
    Unsupported,
    expand_hosts,
    parse_kv,
    split_free_form,
)
from pyinfra.api import State
from pyinfra.context import ctx_state
from pyinfra.operations.util.files import ensure_mode_int
from pyinfra_cli.inventory import make_inventory

ANSIBLE = FIXTURES / "ansible"
PLAY = """\
- hosts: all
  vars:
    app_dir: /opt/app
    base_pkgs: [a, b]
    extra_pkgs: [c]
    svc_enabled: true
    users: [{name: a, enabled: true}]
    user_groups: "sudo, adm"
  tasks:
"""


def convert(tmp_path, playbook: str | Path, *extra: str) -> tuple[str, dict]:
    output = tmp_path / "out"
    report = tmp_path / "report.json"
    args = [str(ANSIBLE / playbook), "--output-dir", str(output), "--report", str(report), *extra]
    assert convert_ansible.main(args) == 0
    return (output / "deploy.py").read_text(), json.loads(report.read_text())


def write_project(tmp_path, files: dict[str, str]) -> Path:
    project = tmp_path / "project"
    for name, text in files.items():
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    return project


def convert_tasks(tmp_path, tasks: str) -> tuple[str, dict]:
    site = PLAY + textwrap.indent(textwrap.dedent(tasks), "    ")
    project = write_project(tmp_path, {"site.yml": site, "templates/a.j2": "{{ app_dir }}\n"})
    (project / "templates" / "user.j2").write_text("{{ user }}\n")
    (project / "templates" / "loop.j2").write_text(
        "{% for p in base_pkgs %}\n{{ p }}\n{% endfor %}\n"
    )
    return convert(tmp_path, project / "site.yml")


def todo_notes(report: dict) -> str:
    return "\n".join(todo["note"] for todo in report["todos"])


def test_site(tmp_path, check_calls):
    source, report = convert(tmp_path, "site.yml", "--inventory", str(ANSIBLE / "hosts.ini"))
    compile(source, "deploy.py", "exec")
    assert check_calls(source) == []

    notes = [todo["note"] for todo in report["todos"]]
    assert len(notes) == 2
    assert any("community.general.ufw" in note for note in notes)
    assert any("init is a server.shell operation" in note for note in notes)
    assert not any("apt cache more than once" in note for note in report["notes"])

    # Play scoping and become
    assert 'if "web" in host.groups or host.name == "web":' in source
    assert "config.SUDO = True" in source

    # Roles, includes and loops over variables
    assert "# Role: common" in source
    assert "# From roles/common/tasks/users.yml" in source
    assert "for item in host.loop(host.data.ops_users):" in source
    assert "user=item['name']," in source

    # Variables
    assert "packages=host.data.packages," in source
    assert 'target=f"/usr/share/zoneinfo/{host.data.timezone}",' in source

    # Package loops fold into a list
    assert 'packages=["jq", "htop"],' in source

    # Templates get the variables they use
    assert "app_port=host.data.app_port," in source
    assert "inventory_hostname=host.name," in source
    assert "jinja_env_kwargs" not in source

    # Handlers
    assert 'notify = {"reload nginx": []}' in source
    assert 'notify["reload nginx"].append(op_1)' in source
    assert '_if=any_changed(*notify["reload nginx"]),' in source

    # register + when changed, creates as a guard, facts
    assert '"if test ! -e /opt/app/.initialised; then\\n/opt/app/bin/init\\nfi"' in source
    assert "_if=init.did_change," in source
    assert 'if host.get_fact(LinuxName) == "Ubuntu":' in source

    # lineinfile with regexp
    assert 'line="^#?PermitRootLogin",\n        replace="PermitRootLogin no",' in source

    output = tmp_path / "out"
    group_data = (output / "group_data" / "all.py").read_text()
    assert 'timezone = "UTC"' in group_data
    assert 'ops_users = [{"name": "alice"}, {"name": "bob"}]' in group_data
    assert "worker_processes = 4" in (output / "group_data" / "web.py").read_text()
    assert "postgres_version = 16" in (output / "group_data" / "db.py").read_text()
    assert (output / "templates" / "playbook" / "site.conf.j2").exists()
    assert (output / "files" / "common" / "motd").exists()

    inventory = (output / "inventory.py").read_text()
    compile(inventory, "inventory.py", "exec")
    assert '("web01.example.com", {"ssh_user": "deploy"}),' in inventory
    assert '("web03.example.com", {"ssh_hostname": "10.0.0.3", "ssh_port": 2222}),' in inventory
    assert "prod = web + db" in inventory


def test_e2e_playbook_is_fully_mechanical(tmp_path, check_calls):
    source, report = convert(tmp_path, "e2e.yml")
    assert report["todos"] == []
    assert check_calls(source) == []
    assert 'mode="0755",' in source
    assert "TODO" not in source


@pytest.mark.parametrize(
    "tasks, expected",
    [
        pytest.param(
            "- apt: name={{ item }} state=present\n  loop: [a, b]",
            'packages=["a", "b"],',
            id="free-form-jinja",
        ),
        pytest.param(
            '- apt: name="{{ item }}" state=present\n  loop: [a, b]',
            'packages=["a", "b"],',
            id="free-form-quoted-jinja",
        ),
        pytest.param(
            '- template: src=a.j2 dest="{{ app_dir }}/a.conf"',
            'dest=f"{host.data.app_dir}/a.conf",',
            id="free-form-jinja-in-value",
        ),
        pytest.param(
            "- cron: name=backup minute=*/5 job=/usr/local/bin/backup",
            'minute="*/5",',
            id="free-form-yaml-alias",
        ),
        pytest.param(
            "- cron: {name: backup, job: /usr/local/bin/backup, hour: 2}",
            'server.crontab(\n    command="/usr/local/bin/backup",\n    hour=2,\n)',
            id="cron-matched-by-command",
        ),
        pytest.param(
            "- lineinfile: path=/x regexp=^port=\\d+ line=port=1",
            "TODO: needs Python regex syntax",
            id="free-form-keeps-backslashes",
        ),
        pytest.param("- apt: name=git,curl", 'packages=["git", "curl"],', id="comma-packages"),
        pytest.param(
            "- pip: {name: 'flask>=1.0, <2.0,requests[security,socks]'}",
            'packages=["flask>=1.0,<2.0", "requests[security,socks]"],',
            id="comma-packages-keep-versions",
        ),
        pytest.param(
            "- dnf: {name: nginx, update_cache: yes}",
            'dnf.packages(\n    packages="nginx",\n    extra_install_args="--refresh",\n)',
            id="dnf-update-cache-refreshes",
        ),
        pytest.param(
            "- yum: name=nginx update_cache=yes",
            'yum.packages(\n    packages="nginx",\n)',
            id="yum-update-cache-left-to-yum",
        ),
        pytest.param(
            "- lineinfile: \"path=/etc/app.yml regexp='^enabled' line='enabled: true'\"",
            'replace="enabled: true",',
            id="free-form-stays-a-string",
        ),
        pytest.param(
            "- file: path=/srv mode=0600 state=directory",
            'mode="0600",',
            id="free-form-mode",
        ),
        pytest.param(
            """\
            - shell: |
                cd /usr/src/foo
                ./configure && make install
              args:
                creates: /usr/local/bin/foo
            """,
            '"if test ! -e /usr/local/bin/foo; then\\ncd /usr/src/foo\\n'
            './configure && make install\\nfi"',
            id="creates-multiline",
        ),
        pytest.param(
            "- shell: make && make install\n  args:\n    removes: /tmp/x",
            '"if test -e /tmp/x; then\\nmake && make install\\nfi"',
            id="removes-compound",
        ),
        pytest.param(
            "- shell: make install creates=/x\n  args:\n    chdir: /src",
            '_chdir="/src",\n    commands=["if test ! -e /x; then\\nmake install\\nfi"],',
            id="inline-creates-with-args",
        ),
        pytest.param(
            "- user:\n    name: '{{ item.name }}'\n  loop: '{{ users }}'\n  when: item.enabled",
            "for item in host.loop(host.data.users):\n    if item['enabled']:\n",
            id="when-on-loop-variable",
        ),
        pytest.param(
            """\
            - apt: {name: nginx}
              when: ansible_distribution == "Ubuntu"
              register: pkg
            - service: {name: nginx, state: restarted}
              when: pkg.changed
            """,
            'if host.get_fact(LinuxName) == "Ubuntu":\n    server.service(',
            id="result-registered-under-when",
        ),
        pytest.param(
            """\
            - apt: {name: nginx}
              when: ansible_distribution == "Ubuntu"
              register: pkg
            - service: {name: nginx, state: restarted}
              when: not pkg.changed
            """,
            "TODO: pkg is registered under a condition",
            id="result-not-changed-under-when",
        ),
        pytest.param(
            """\
            - file: {path: "/{{ item }}", state: directory}
              loop: [a, b]
              register: dirs
            - service: {name: nginx, state: restarted}
              when: dirs is changed
            """,
            "TODO: dirs is registered in a loop",
            id="result-registered-in-loop",
        ),
        pytest.param(
            "- copy: {content: x, dest: /x}\n  register: cp\n- file: {path: /y, state: touch}\n"
            "  when: cp is defined",
            "TODO: cp is registered",
            id="result-is-defined",
        ),
        pytest.param(
            "- stat: {path: /x}\n  register: st\n- file: {path: /y, state: touch}\n"
            "  when: st is defined",
            "TODO: st is registered",
            id="result-of-todo-task",
        ),
        pytest.param(
            "- apt: {name: git}\n  register: apt\n- apt: {name: curl}\n  when: apt.changed",
            "apt_result = apt.packages(",
            id="register-shadows-module",
        ),
        pytest.param(
            "- name: Install {{ item }}\n  apt: {name: '{{ item }}'}\n  loop: [a, b]",
            'name="Install {{ item }}",',
            id="label-keeps-jinja",
        ),
        pytest.param(
            '- apt: {name: x}\n  when: ansible_distribution == "Rocky"',
            "TODO: LinuxName fact",
            id="distribution-named-differently",
        ),
        pytest.param(
            "- apt: {name: '{{ pkg }}'}\n  vars: {pkg: nginx}",
            "TODO: vars: {'pkg': 'nginx'}",
            id="task-vars",
        ),
        pytest.param(
            "- block:\n    - command: make dist\n  delegate_to: localhost\n  run_once: true",
            "TODO: delegate_to: localhost",
            id="block-delegate-to",
        ),
        pytest.param(
            "- block:\n    - command: make\n  run_once: true\n  environment: {A: b}",
            '_env={"A": "b"},\n    _run_once=True,',
            id="block-keywords",
        ),
        pytest.param(
            "- template: {src: user.j2, dest: /etc/a}",
            "TODO: the template uses user, which files.template reserves",
            id="template-variable-collides",
        ),
        pytest.param(
            "- lineinfile: {path: /x, regexp: '^#?Port', line: Port 22}",
            'line="^#?Port",\n    replace="Port 22",\n    extended_regex=True,',
            id="regexp-is-extended",
        ),
        pytest.param(
            "- lineinfile: {path: /x, line: 'listen {{ app_dir }}'}",
            "TODO: a templated line without regexp",
            id="templated-line-unanchored",
        ),
        pytest.param(
            "- lineinfile: {path: /x, regexp: '^port=\\d+', line: port=1}",
            "TODO: needs Python regex syntax",
            id="python-regex",
        ),
        pytest.param(
            "- command: /x\n  register: r\n  until: r.rc == 0",
            "TODO: until: r.rc == 0",
            id="until",
        ),
        pytest.param(
            "- command: /x\n  register: r\n  failed_when: r.rc > 1",
            "TODO: failed_when: r.rc > 1",
            id="failed-when",
        ),
        pytest.param("- command: /x\n  check_mode: yes", "TODO: check_mode", id="check-mode"),
        pytest.param(
            "- command: /x\n  become: true\n  become_method: su",
            "TODO: become_method: su",
            id="become-method",
        ),
        pytest.param(
            '- copy: {content: "{{ app_dir\\n }}", dest: /x}',
            "src=StringIO(host.data.app_dir),",
            id="multiline-jinja",
        ),
        pytest.param(
            "- service: {name: nginx, enabled: '{{ svc_enabled }}'}",
            "TODO: enabled set with Jinja",
            id="service-enabled-jinja",
        ),
        pytest.param(
            "- file: {path: /var/www, owner: www-data, recurse: yes}",
            'files.directory(\n    path="/var/www",\n    user="www-data",\n    recursive=True,',
            id="file-recurse-without-state",
        ),
        pytest.param("- file: {path: /etc/x, mode: '0600'}", "TODO: no state", id="file-no-state"),
        pytest.param(
            "- file: {path: /tmp/build, state: absent}",
            "present=False,\n    force=True,\n    force_backup=False,",
            id="file-absent-directory",
        ),
        pytest.param(
            "- file: {src: /a, path: /b, state: link, mode: '0755'}",
            "TODO: mode on a link",
            id="link-mode",
        ),
        pytest.param(
            "- apt_repository: {repo: 'ppa:deadsnakes/ppa'}",
            'apt.ppa(\n    src="ppa:deadsnakes/ppa",\n)',
            id="ppa",
        ),
        pytest.param(
            "- apt_repository: {repo: deb http://x stable main}",
            'op_1 = apt.repo(\n    src="deb http://x stable main",\n)\napt.update(\n'
            '    name="Update the apt cache",\n    _if=op_1.did_change,\n)',
            id="repo-updates-cache",
        ),
        pytest.param(
            "- template: {src: a.j2, dest: /etc/a, force: no}",
            "TODO: force: no",
            id="template-force-no",
        ),
        pytest.param(
            "- apt: {name: '{{ item }}'}\n  with_items: ['{{ base_pkgs }}', '{{ extra_pkgs }}']",
            "packages=[*host.data.base_pkgs, *host.data.extra_pkgs],",
            id="with-items-flattens",
        ),
        pytest.param(
            "- file: {path: '/{{ item }}', state: directory}\n  with_items: ['{{ nope }}']",
            "TODO: flatten the lists",
            id="with-items-unknown-type",
        ),
        pytest.param(
            "- copy: {content: x, dest: /x}\n  notify: missing",
            "TODO: notify: missing: no handler",
            id="undefined-handler",
        ),
        pytest.param(
            "- copy: {content: x, dest: /x}\n  notify: h\n- meta: flush_handlers",
            "TODO: meta: flush_handlers",
            id="flush-handlers",
        ),
        pytest.param("- meta: end_host", "TODO: meta: end_host", id="end-host"),
        pytest.param("- apt: {name: '*', state: latest}", "apt.upgrade(\n)", id="apt-upgrade-all"),
        pytest.param("- dnf: {name: '*', state: latest}", "TODO: glob", id="package-glob"),
        pytest.param(
            "- apt: {name: '*', state: latest, update_cache: yes}",
            "apt.packages(\n    update=True,\n    cache_time=3600,\n    upgrade=True,\n)",
            id="apt-upgrade-all-update-cache",
        ),
        pytest.param(
            "- apt: {name: '*', state: latest, autoremove: yes}",
            "apt.upgrade(\n    auto_remove=True,\n)",
            id="apt-upgrade-all-autoremove",
        ),
        pytest.param(
            "- template: {src: loop.j2, dest: /etc/a}",
            'jinja_env_kwargs={"trim_blocks": True},',
            id="template-trim-blocks",
        ),
        pytest.param(
            r"""- lineinfile: {path: /etc/bashrc, regexp: '^PS1=', line: 'PS1="\u@\h"'}""",
            "TODO: backslash",
            id="lineinfile-backslash",
        ),
        pytest.param(
            "- user: {name: app, create_home: no}",
            "create_home=False,\n    ensure_home=False,",
            id="user-no-home",
        ),
        pytest.param(
            "- apt_repository: {repo: deb http://x stable main, state: absent}",
            "TODO: filename",
            id="repo-absent-without-filename",
        ),
        pytest.param(
            "- command: /x\n  changed_when: false\n  notify: h",
            "TODO: changed_when",
            id="changed-when-notify",
        ),
        pytest.param(
            """\
            - apt: {name: nginx}
              register: pkg
              changed_when: false
            - service: {name: nginx, state: restarted}
              when: pkg.changed
            """,
            "TODO: pkg sets changed_when",
            id="changed-when-register",
        ),
        pytest.param(
            "- command: /x\n  become: '{{ svc_enabled }}'",
            "TODO: become: {{ svc_enabled }}",
            id="become-jinja",
        ),
        pytest.param(
            "- shell: git clone x ~/.rbenv\n  args:\n    creates: ~/.rbenv",
            '"if test ! -e ~/.rbenv; then\\ngit clone x ~/.rbenv\\nfi"',
            id="creates-home",
        ),
        pytest.param(
            "- command: /x\n  args:\n    creates: $HOME/x",
            "TODO: creates with Jinja, a glob or a variable",
            id="creates-variable",
        ),
        pytest.param(
            "- command: /opt/init creates=/opt/.done --force",
            '"if test ! -e /opt/.done; then\\n/opt/init --force\\nfi"',
            id="free-form-option-mid-command",
        ),
        pytest.param(
            "- shell: rpm -qa > /tmp/pkgs warn=no",
            'commands=["rpm -qa > /tmp/pkgs"],',
            id="free-form-warn-dropped",
        ),
        pytest.param(
            "- git: {repo: 'https://x/y.git', dest: /y, recursive: yes}",
            "update_submodules=True,\n    recursive_submodules=True,",
            id="git-recursive",
        ),
        pytest.param("- command: /x\n  tags: [never, reset]", "TODO: tags: never", id="never-tag"),
        pytest.param(
            "- block:\n    - command: /x\n  tags: never", "TODO: tags: never", id="never-tag-block"
        ),
        pytest.param("- user: {name: app}", "create_home=True,", id="user-creates-home"),
        pytest.param(
            "- block:\n    - command: /x\n  notify: h",
            "TODO: notify on a block",
            id="block-notify",
        ),
        pytest.param(
            "- include_role: {name: x}\n  loop: [a, b]",
            "TODO: include_role in a loop",
            id="include-role-loop",
        ),
        pytest.param(
            "- command: /x creates=/y\n  notify: h",
            "TODO: only notifies when the command runs",
            id="guarded-command-notify",
        ),
        pytest.param(
            '- blockinfile: {path: /x, block: "a\\n"}', 'content="a",', id="blockinfile-newline"
        ),
        pytest.param(
            """\
            - command: /x
              register: r
              ignore_errors: true
            - file: {path: /y, state: touch}
              when: r is failed
            """,
            "_if=r.did_error,",
            id="shell-result-failed",
        ),
        pytest.param(
            """\
            - blockinfile:
                path: /etc/hosts
                marker: "# {mark} HOST {{ item.name }}"
                block: "{{ item.ip }} {{ item.name }}"
              loop: [{name: a, ip: 10.0.0.1}]
            """,
            "marker=f\"# {{mark}} HOST {item['name']}\",",
            id="blockinfile-marker-templated",
        ),
        pytest.param(
            '- blockinfile: {path: /x, block: ""}',
            'files.block(\n    path="/x",\n    present=False,',
            id="blockinfile-empty-removes",
        ),
        pytest.param(
            "- blockinfile: {path: /x, block: a, backup: yes}",
            "backup=True,",
            id="blockinfile-backup",
        ),
        pytest.param(
            "- lineinfile: {path: /x, regexp: '^a', line: a=1, backup: yes}",
            "extended_regex=True,\n    backup=True,",
            id="lineinfile-backup",
        ),
        pytest.param(
            "- lineinfile: {path: /x, regexp: '^\\tfoo', line: foo}",
            "TODO: needs Python regex syntax",
            id="lineinfile-tab-escape",
        ),
        pytest.param(
            """\
            - file: {path: "/home/{{ host.name }}", state: directory}
              loop: "{{ users }}"
              loop_control: {loop_var: host}
              when: host.enabled
            """,
            "for host_item in host.loop(host.data.users):\n    if host_item['enabled']:\n"
            "        files.directory(\n            path=f\"/home/{host_item['name']}\",",
            id="loop-var-shadows-host",
        ),
        pytest.param(
            "- user: {name: app, groups: '{{ user_groups }}'}",
            'groups=[part.strip() for part in host.data.user_groups.split(",") if part.strip()]',
            id="user-groups-string-variable",
        ),
        pytest.param(
            "- user: {name: app, groups: '{{ base_pkgs }}'}",
            "groups=host.data.base_pkgs,",
            id="user-groups-list-variable",
        ),
        pytest.param(
            "- user: {name: app, groups: '{{ nope }}'}",
            "TODO: groups: {{ nope }}: compute the list in Python",
            id="user-groups-unknown-variable",
        ),
        pytest.param(
            "- user: {name: app, groups: '{{ base_pkgs | join(\",\") }}'}",
            'TODO: groups: {{ base_pkgs | join(",") }}: compute the list in Python',
            id="user-groups-filter",
        ),
        pytest.param(
            "- user: {name: app, groups: '{{ user_groups }},extra'}",
            'groups=[part.strip() for part in f"{host.data.user_groups},extra".split(",")',
            id="user-groups-template",
        ),
        pytest.param(
            "- git: {repo: 'https://x/y.git', dest: /y, version: HEAD, recursive: no}",
            'git.repo(\n    src="https://x/y.git",\n    dest="/y",\n)',
            id="git-version-head",
        ),
        pytest.param(
            "- git: {repo: 'https://x/y.git', dest: /y, version: 3f2a9c1}",
            "TODO: looks like a commit",
            id="git-version-commit",
        ),
        pytest.param(
            "- git: {repo: 'https://x/y.git', dest: /y, version: 20240101, recursive: no}",
            'branch="20240101",',
            id="git-version-numeric-tag",
        ),
        pytest.param(
            "- apt: {name: nginx, cache_valid_time: 600}",
            'packages="nginx",\n    update=True,\n    cache_time=600,',
            id="apt-cache-valid-time-updates",
        ),
        pytest.param(
            "- apt: {cache_valid_time: 600}",
            "apt.update(\n    cache_time=600,\n)",
            id="apt-cache-valid-time-alone",
        ),
        pytest.param(
            "- apt: {name: nginx, upgrade: safe}",
            "TODO: name with upgrade: Ansible rejects these together",
            id="apt-upgrade-with-packages",
        ),
        pytest.param(
            "- apt: {name: nginx, upgrade: no}",
            "TODO: name with upgrade: Ansible rejects these together",
            id="apt-upgrade-no-with-packages",
        ),
        pytest.param(
            "- apt: {name: nginx, autoremove: yes}",
            'extra_install_args="--auto-remove",',
            id="apt-autoremove-install",
        ),
        pytest.param(
            "- apt: {name: nginx, state: absent, autoremove: yes}",
            'extra_uninstall_args="--auto-remove",',
            id="apt-autoremove-remove",
        ),
        pytest.param(
            "- copy: {content: x, dest: /x}\n  run_once: true\n  notify: h",
            "TODO: run_once with notify",
            id="run-once-notify",
        ),
        pytest.param(
            "- block:\n    - copy: {content: x, dest: /x}\n      notify: h\n  run_once: true",
            "TODO: run_once with notify",
            id="run-once-block-notify",
        ),
        pytest.param(
            """\
            - copy: {content: x, dest: /x}
              run_once: true
              register: r
            - file: {path: /y, state: touch}
              when: r is changed
            """,
            "TODO: r is registered with run_once",
            id="run-once-register",
        ),
        pytest.param(
            "- systemd: {name: app, state: started, daemon_reload: yes}\n  notify: h",
            "TODO: daemon_reload with notify",
            id="daemon-reload-notify",
        ),
        pytest.param(
            """\
            - systemd: {name: app, state: restarted, daemon_reload: yes}
              register: r
            - service: {name: other, state: restarted}
              when: r.changed
            """,
            "_if=r.did_change,",
            id="daemon-reload-with-restart",
        ),
        pytest.param(
            """\
            - systemd: {daemon_reload: yes}
              register: r
            - service: {name: app, state: restarted}
              when: r.changed
            """,
            "TODO: r is a systemd daemon-reload, which always reports a change",
            id="daemon-reload-register",
        ),
        pytest.param(
            "- block:\n    - command: /x\n  remote_user: deploy",
            "TODO: remote_user: deploy",
            id="block-remote-user",
        ),
        pytest.param(
            "- command: {argv: [echo, '{{ app_dir }}', a b]}",
            'commands=[shlex.join(["echo", str(host.data.app_dir), "a b"])],',
            id="argv-quoted-at-runtime",
        ),
        pytest.param(
            "- command: {argv: [touch, '{{ app_dir }}'], creates: /x}",
            'commands=["if test ! -e /x; then\\n" + shlex.join(["touch", str(host.data.app_dir)])'
            ' + "\\nfi"],',
            id="argv-quoted-at-runtime-guarded",
        ),
        pytest.param(
            "- command: {argv: [echo, a b]}",
            "commands=[\"echo 'a b'\"],",
            id="argv-literal",
        ),
        pytest.param(
            "- command: {argv: [echo, '{{ app_dir | upper }}']}",
            "TODO: argv: {{ app_dir | upper }}: compute the values in Python",
            id="argv-filter",
        ),
        pytest.param(
            "- command: {argv: '{{ base_pkgs }}'}",
            "TODO: argv: {{ base_pkgs }}: list the arguments",
            id="argv-templated",
        ),
    ],
)
def test_tasks(tmp_path, check_calls, tasks, expected):
    source, report = convert_tasks(tmp_path, tasks)
    compile(source, "deploy.py", "exec")
    assert check_calls(source) == []
    if expected.startswith("TODO: "):
        assert expected.removeprefix("TODO: ") in todo_notes(report)
    else:
        assert expected in source
        assert report["todos"] == []


def test_roles_and_includes(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  vars: {install_nginx: true}
                  roles:
                    - role: nginx
                      vars: {nginx_port: 8443}
                      become: true
                      when: install_nginx
                    - nginx
                  tasks:
                    - block:
                        - include_role: {name: nginx, tasks_from: extra}
                      become: true
                      become_user: app
                    - include_tasks: user.yml
                      vars: {username: alice}
                """,
            "user.yml": "- user: {name: '{{ username }}'}\n",
            "roles/nginx/defaults/main.yml": "nginx_port: 80\n",
            "roles/nginx/tasks/main.yaml": "- file: {path: /etc/nginx, state: directory}\n",
            "roles/nginx/tasks/extra.yml": (
                "- file: {path: '/extra/{{ nginx_port }}', state: directory}\n"
            ),
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    compile(source, "deploy.py", "exec")
    assert check_calls(source) == []
    assert "if host.data.install_nginx:\n    files.directory(" in source
    assert 'path="/etc/nginx",\n        _sudo=True,' in source
    assert (
        'path=f"/extra/{host.data.nginx_port}",\n    _sudo=True,\n    _sudo_user="app",' in source
    )
    notes = todo_notes(report)
    assert "nginx_port: Ansible uses 80 for all hosts in role nginx (play 1), where" in notes
    assert "include_tasks with vars" in notes
    group_data = (tmp_path / "out" / "group_data" / "all.py").read_text()
    assert "# TODO(convert): original value: 8443" in group_data
    assert "vars =" not in group_data and "become =" not in group_data


def test_handler_keywords(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: db
                  vars: {pg_managed: true}
                  tasks:
                    - copy: {content: x, dest: /tmp/x}
                      notify: restart pg
                  handlers:
                    - name: restart pg
                      service: {name: postgresql, state: restarted}
                      become: true
                      when: pg_managed
                """
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert report["todos"] == []
    assert (
        '    if host.data.pg_managed:\n        server.service(\n            name="restart pg",\n'
        '            service="postgresql",\n            restarted=True,\n'
        "            _sudo=True,\n"
        '            _if=any_changed(*notify["restart pg"]),\n'
    ) in source


def test_handlers_flush_after_each_section(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  pre_tasks:
                    - copy: {content: x, dest: /etc/apt/sources.list.d/app.list}
                      notify: [update cache, restart app]
                  roles: [app]
                  tasks:
                    - copy: {content: x, dest: /etc/app.conf}
                      notify: restart app
                  handlers:
                    - name: update cache
                      apt: {update_cache: yes}
                """,
            "roles/app/tasks/main.yml": "- apt: {name: app}\n",
            "roles/app/handlers/main.yml": (
                "- name: restart app\n  service: {name: app, state: restarted}\n"
            ),
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    compile(source, "deploy.py", "exec")
    assert check_calls(source) == []
    assert report["todos"] == []
    role = source.index("# Role: app")
    assert source.index('_if=any_changed(*notify["update cache"])') < role
    assert source.index('_if=any_changed(*notify["restart app"])') < role
    assert source.index('_if=any_changed(*notify["restart app (play 1, tasks)"])') > role
    assert source.count("apt.update(") == 1


def test_role_keywords_reach_handlers(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  roles: [{role: nginx, become: true}]\n",
            "roles/nginx/tasks/main.yml": "- copy: {content: x, dest: /x}\n  notify: restart\n",
            "roles/nginx/handlers/main.yml": (
                "- name: restart\n  service: {name: nginx, state: restarted}\n"
            ),
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert report["todos"] == []
    assert "restarted=True,\n    _sudo=True,\n    _if=any_changed(" in source


def test_handlers_with_the_same_name(tmp_path, check_calls):
    """Ansible runs the last handler file's, and the first one within a file."""
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  roles: [a, b]
                  tasks:
                    - copy: {content: p, dest: /task}
                      notify: restart
                  handlers:
                    - name: restart
                      copy: {content: p, dest: /handler-play}
                    - name: restart
                      copy: {content: p, dest: /handler-play-again}
                    - name: listener
                      listen: restart
                      copy: {content: p, dest: /listener}
                - hosts: all
                  roles: [a, b]
                """,
            "roles/a/tasks/main.yml": "- copy: {content: a, dest: /a}\n  notify: restart\n",
            "roles/a/handlers/main.yml": "- name: restart\n  copy: {content: a, dest: /handler-a}",
            "roles/b/tasks/main.yml": "- copy: {content: b, dest: /b}\n  notify: restart\n",
            "roles/b/handlers/main.yml": "- name: restart\n  copy: {content: b, dest: /handler-b}",
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert report["todos"] == []
    first, second = source.split("# Play: play 2")
    assert 'dest="/handler-play"' in first and 'dest="/listener"' in first
    assert 'dest="/handler-b"' not in first and 'dest="/handler-a"' not in first
    assert 'dest="/handler-play-again"' not in first
    assert 'dest="/handler-b"' in second and 'dest="/handler-a"' not in second
    assert "# Handler 'restart' is hidden by another handler with its name" in first


def test_role_handler_notified_before_the_role_keeps_its_keywords(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  vars: {enable_a: false}
                  pre_tasks:
                    - copy: {content: p, dest: /pre}
                      notify: restart a
                  roles:
                    - {role: a, when: enable_a, become: true}
                """,
            "roles/a/tasks/main.yml": "- copy: {content: a, dest: /a}\n",
            "roles/a/handlers/main.yml": (
                "- name: restart a\n  service: {name: a, state: restarted}\n"
            ),
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert report["todos"] == []
    handler = (
        'if host.data.enable_a:\n    server.service(\n        name="restart a",\n'
        '        service="a",\n        restarted=True,\n        _sudo=True,\n'
        '        _if=any_changed(*notify["restart a"]),\n'
    )
    assert handler in source
    assert source.index(handler) < source.index("# Role: a")


def test_tags(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  roles: [{role: reset, tags: never}]
                  tasks:
                    - file: {path: /a, state: directory}
                      tags: [setup]
                    - file: {path: /b, state: directory}
                      tags: setup
                """,
            "roles/reset/tasks/main.yml": "- file: {path: /reset, state: absent}\n",
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert 'path="/reset"' not in source
    assert "tags: never" in todo_notes(report)
    assert sum("tags" in note for note in report["notes"]) == 1


def test_notes(tmp_path):
    _, report = convert_tasks(
        tmp_path,
        """\
        - git: {repo: 'https://x/y.git', dest: /y}
        - command: find /var/log -name *.gz -delete
        - command: {argv: [echo, '*']}
        - apt: {name: a, update_cache: yes}
        - apt: {name: b, update_cache: yes}
        - lineinfile: {path: /x, regexp: '^a=', line: a=1}
        - lineinfile: {path: /x, regexp: '^b=', line: b=1}
        """,
    )
    notes = "\n".join(report["notes"])
    assert "submodules" in notes
    assert notes.count("command module") == 1
    assert notes.count("apt cache more than once") == 1
    assert notes.count("files.line replaces every line its regexp matches") == 1


def test_inventory_group_vars(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: web\n  tasks: []\n",
            "group_vars/web.yml": "port: 2\n",
            "inventories/prod/hosts.ini": "[web]\nweb1\n",
            "inventories/prod/group_vars/web.yml": "port: 1\nworkers: 4\n",
            "inventories/prod/host_vars/web1.yml": "port: 3\n",
        },
    )
    inventory = project / "inventories" / "prod" / "hosts.ini"
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(inventory))
    web = (tmp_path / "out" / "group_data" / "web.py").read_text()
    assert "port = 2" in web and "workers = 4" in web
    assert '("web1", {"port": 3})' in (tmp_path / "out" / "inventory.py").read_text()
    assert report["todos"] == []


def test_variables_named_like_pyinfra_settings(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": (
                "- hosts: all\n  vars: {ssh_port: 2222, _sudo: true, ssh_permit_root_login: no,"
                " _private: 1}\n  tasks: []\n"
            ),
            "group_vars/web.yml": "ansible_port: 2200\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml")
    notes = todo_notes(report)
    assert "ssh_port=2222: pyinfra reads" in notes and "_sudo=True: pyinfra reads" in notes
    assert "ssh_permit_root_login" not in notes and "_private" not in notes
    assert "ssh_port = 2200" in (tmp_path / "out" / "group_data" / "web.py").read_text()


def test_pyinfra_data_keys_cover_pyinfra():
    """Newer pyinfra releases add keys, so the list can be ahead of the installed pyinfra."""
    from pyinfra.api.arguments import all_argument_meta
    from pyinfra.connectors.ssh import ConnectorData

    arguments = {key for key in all_argument_meta if key.startswith("_")}
    assert set(ConnectorData.__annotations__) | arguments <= convert_ansible.PYINFRA_DATA_KEYS


def test_python_keyword_variable(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  vars: {class: web}
                  tasks:
                    - file: {path: "/srv/{{ class }}", state: directory}
                """,
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    compile(source, "deploy.py", "exec")
    everywhere = (tmp_path / "out" / "group_data" / "all.py").read_text()
    with pytest.raises(NotImplementedError):
        exec(everywhere, {})
    assert "class is a Python keyword" in todo_notes(report)


def test_variables_named_like_host_data_attributes(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  vars: {host: 0.0.0.0, get: yes}
                  tasks:
                    - copy: {content: "bind {{ host }}", dest: /etc/redis.conf}
                    - apt: {name: x}
                      when: get | bool
                    - apt: {name: y}
                      when: get is defined
                """,
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert "host.data.host" not in source and "host.data.get" not in source
    assert "hasattr(host.data" not in source
    notes = todo_notes(report)
    assert "Jinja: bind {{ host }}" in notes and "when: get | bool" in notes
    everywhere = (tmp_path / "out" / "group_data" / "all.py").read_text()
    assert "host = TODO(\"host.data.host is pyinfra's own" in everywhere
    assert "get = TODO(\"host.data.get is pyinfra's own" in everywhere


def test_host_data_attributes_match_pyinfra():
    from pyinfra.api.host import HostData

    attributes = {name for name in dir(HostData) if not name.startswith("_")}
    assert attributes | set(HostData(None).__dict__) == convert_ansible.HOST_DATA_ATTRIBUTES


def test_play_vars_list(tmp_path):
    project = write_project(
        tmp_path,
        {"site.yml": "- hosts: all\n  vars:\n    - port: 80\n    - user: app\n  tasks: []\n"},
    )
    convert(tmp_path, project / "site.yml")
    everywhere = (tmp_path / "out" / "group_data" / "all.py").read_text()
    assert "port = 80" in everywhere and 'user = "app"' in everywhere


def test_roles_run_once(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  vars: {install: true}
                  roles: [web, worker, {role: common, motd: hi}, {role: common, when: install}]
                """,
            "roles/web/meta/main.yml": "dependencies: [common]\n",
            "roles/worker/meta/main.yml": "dependencies: [common]\n",
            "roles/common/tasks/main.yml": (
                "- copy: {content: x, dest: /etc/common}\n  notify: restart common\n"
            ),
            "roles/common/handlers/main.yml": (
                "- name: restart common\n  service: {name: common, state: restarted}\n"
            ),
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    compile(source, "deploy.py", "exec")
    assert check_calls(source) == []
    assert report["todos"] == []
    assert "# Role: common already ran in this play with these parameters" in source
    assert source.count('dest="/etc/common"') == 3
    assert source.count('service="common"') == 1


def test_variables_scoped_to_plays_and_roles(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {http_port: 80, shared: 1, x: 1}
                  roles: [a, b, e, {role: f, level: debug}, {role: g, g_port: 8443}]
                  tasks:
                    - file: {path: "/srv/{{ http_port }}/{{ shared }}/{{ x }}", state: directory}
                    - include_role: {name: h}
                - hosts: api
                  vars: {http_port: 8080, shared: 1}
                  roles: [c, d]
                  tasks:
                    - file: {path: "/srv/{{ http_port }}/{{ shared }}", state: directory}
                """,
            "roles/a/defaults/main.yml": "port: 80\n",
            "roles/a/tasks/main.yml": "- file: {path: '/a/{{ port }}', state: directory}\n",
            "roles/b/defaults/main.yml": "port: 8080\n",
            "roles/b/tasks/main.yml": "- file: {path: '/b/{{ port }}', state: directory}\n",
            "roles/c/vars/main.yml": "user: c\n",
            "roles/c/tasks/main.yml": "- file: {path: '/c/{{ user }}', state: directory}\n",
            "roles/d/vars/main.yml": "user: d\n",
            "roles/d/tasks/main.yml": "- file: {path: '/d/{{ user }}', state: directory}\n",
            "roles/e/defaults/main.yml": "level: info\n",
            "roles/e/tasks/main.yml": "- file: {path: '/e/{{ level }}', state: directory}\n",
            "roles/f/tasks/main.yml": "- file: {path: '/f/{{ level }}', state: directory}\n",
            "roles/g/defaults/main.yml": "g_port: 80\n",
            "roles/g/tasks/main.yml": "- file: {path: '/g/{{ g_port }}', state: directory}\n",
            "roles/h/vars/main.yml": "x: 2\n",
            "roles/h/tasks/main.yml": "[]\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml")
    everywhere = (tmp_path / "out" / "group_data" / "all.py").read_text()
    assert 'http_port = TODO("http_port: Ansible uses 80 for web hosts in play 1,' in everywhere
    assert 'port = TODO("port: Ansible uses 8080 for web hosts in role b (play 1),' in everywhere
    assert "user = TODO(\"user: Ansible uses 'c' for api hosts in role c (play 2)," in everywhere
    assert "level = TODO(\"level: Ansible uses 'info' for web hosts in role e" in everywhere
    assert 'x = TODO("x: Ansible uses 1 for web hosts in play 1, where pyinfra' in everywhere
    assert "shared = 1" in everywhere and "g_port = 8443" in everywhere
    assert report["counts"]["todo"] == 5


def test_variables_used_by_tasks_left_as_todos(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {http_port: 80, level: debug}
                  tasks:
                    - community.general.ufw: {rule: allow, port: "{{ http_port }}"}
                    - file: {path: "/log/{{ level }}", state: directory}
                - hosts: api
                  vars: {http_port: 8080}
                  roles: [r]
                  tasks:
                    - file: {path: "/srv/{{ http_port }}", state: directory}
                """,
            "roles/r/defaults/main.yml": "level: info\n",
            "roles/r/tasks/main.yml": "- file: {path: /r, state: directory}\n  notify: reload\n",
            "roles/r/handlers/main.yml": """\
                - name: reload
                  community.general.ufw: {rule: "{{ level }}"}
                """,
        },
    )
    convert(tmp_path, project / "site.yml")
    everywhere = (tmp_path / "out" / "group_data" / "all.py").read_text()
    assert 'http_port = TODO("http_port: Ansible uses 80 for web hosts in play 1,' in everywhere
    assert "level = TODO(\"level: Ansible uses 'info' for api hosts in role r" in everywhere


def test_variables_undefined_in_other_plays_and_roles(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {use_ssl: true}
                  roles: [{role: app, app_port: 8443}]
                  tasks:
                    - include_role: {name: secret}
                    - file: {path: "/srv/{{ app_port }}/{{ secret_dir }}", state: directory}
                - hosts: db
                  tasks:
                    - apt: {name: certbot}
                      when: use_ssl is defined
                    - apt: {name: ssl-cert}
                      when: use_ssl | default(false) | bool
                """,
            "roles/app/tasks/main.yml": "- file: {path: '/app/{{ app_port }}', state: directory}\n",
            "roles/secret/defaults/main.yml": "secret_dir: /secret\n",
            "roles/secret/tasks/main.yml": "[]\n",
        },
    )
    convert(tmp_path, project / "site.yml")
    everywhere = (tmp_path / "out" / "group_data" / "all.py").read_text()
    assert 'use_ssl = TODO("use_ssl: Ansible uses no value for db hosts in play 2,' in everywhere
    assert 'app_port = TODO("app_port: Ansible uses no value for web hosts in play 1,' in everywhere
    assert 'secret_dir = TODO("secret_dir: Ansible uses no value for web hosts in play 1,' in (
        everywhere
    )


def test_role_default_overridden_by_group_vars(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: db
                  roles: [postgres]
                - hosts: db
                  tasks:
                    - command: pg_ctlcluster {{ postgres_version }} main reload
                """,
            "group_vars/db.yml": "postgres_version: 16\n",
            "roles/postgres/defaults/main.yml": "postgres_version: 14\n",
            "roles/postgres/tasks/main.yml": "- apt: {name: 'postgresql-{{ postgres_version }}'}\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml")
    assert report["todos"] == []
    assert "postgres_version = 16" in (tmp_path / "out" / "group_data" / "db.py").read_text()


def test_role_default_overridden_for_some_hosts(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  roles: [postgres]
                - hosts: db
                  tasks:
                    - command: pg_ctlcluster {{ postgres_version }} main reload
                - hosts: web
                  tasks:
                    - command: echo {{ postgres_version }}
                """,
            "hosts.ini": "[db]\nd1\n\n[web]\nw1\n",
            "group_vars/db.yml": "postgres_version: 16\n",
            "roles/postgres/defaults/main.yml": "postgres_version: 14\n",
            "roles/postgres/tasks/main.yml": "- apt: {name: 'postgresql-{{ postgres_version }}'}\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    notes = todo_notes(report)
    assert "Ansible uses no value for w1 in play 3, where pyinfra reads 14" in notes
    assert "play 2" not in notes


def test_play_vars_only_checked_on_the_play_hosts(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {port: 80, tier: frontend}
                  tasks:
                    - copy: {content: "{{ port }} {{ tier }}", dest: /x}
                - hosts: db
                  tasks:
                    - copy: {content: "{{ port }} {{ tier }}", dest: /x}
                """,
            "hosts.ini": "[web]\nw1 port=81\nw2\n\n[db]\nd1\nd2 port=5433\n",
            "group_vars/db.yml": "port: 5432\ntier: db\n",
            "group_vars/web.yml": "tier: web\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert sorted(todo["where"] for todo in report["todos"]) == [
        "group_data/web.py: tier",
        "inventory.py: w1",
    ]
    assert "port: Ansible uses 80 for w1 in play 1, where pyinfra reads 81" in todo_notes(report)


def test_variable_defined_by_a_later_play(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  tasks:
                    - copy: {content: "{{ tier | default('none') }}", dest: /x}
                - hosts: db
                  vars: {tier: backend}
                  tasks: []
                """,
        },
    )
    _, report = convert(tmp_path, project / "site.yml")
    assert "tier: Ansible uses no value for web hosts in play 1, where pyinfra reads 'backend'" in (
        todo_notes(report)
    )


def test_play_without_inventory_hosts_isnt_checked(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {tier: web}
                  tasks:
                    - copy: {content: "{{ tier }}", dest: /x}
                - hosts: prod
                  tasks:
                    - copy: {content: "{{ tier }}", dest: /x}
                """,
            "hosts.ini": "[web]\nh1\n\n[prod]\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert report["todos"] == []


def test_group_vars_beat_group_vars_all_per_host(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  tasks:\n    - copy: {content: '{{ x }}', dest: /x}\n",
            "hosts.ini": "[web]\nh1\n\n[zed]\nh1\n\n[web:vars]\nx=inv_web\n",
            "group_vars/all.yml": "x: gv_all\n",
            "group_vars/zed.yml": "x: gv_zed\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert report["todos"] == []


def test_template_read_checked(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {port: 80}
                  tasks:
                    - template: {src: app.j2, dest: /etc/app}
                """,
            "templates/app.j2": "port={{ port }}\n",
            "hosts.ini": "[web]\nh1\n",
            "group_vars/web.yml": "port: 8080\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert "port: Ansible uses 80 for h1 in play 1, where pyinfra reads 8080" in todo_notes(report)


def test_template_variables_counted_when_the_template_is_a_todo(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {port: 80}
                  tasks:
                    - template: {src: app.j2, dest: /etc/app, validate: "check %s"}
                """,
            "templates/app.j2": "port={{ port }}\n",
            "hosts.ini": "[web]\nh1\n",
            "group_vars/web.yml": "port: 8080\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    notes = todo_notes(report)
    assert "template: validate" in notes
    assert "port: Ansible uses 80 for h1 in play 1, where pyinfra reads 8080" in notes


def test_template_includes(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {port: 80}
                  tasks:
                    - template: {src: main.j2, dest: /etc/app}
                """,
            "templates/main.j2": "{% include 'port.j2' %}\n",
            "templates/port.j2": "port={{ port }}\n",
            "hosts.ini": "[web]\nh1\n",
            "group_vars/web.yml": "port: 8080\n",
        },
    )
    source, report = convert(
        tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini")
    )
    assert "port=host.data.port," in source
    included = tmp_path / "out" / "templates" / "playbook" / "port.j2"
    assert included.read_text() == "port={{ port }}"
    assert any("includes port.j2" in note for note in report["notes"])
    assert "port: Ansible uses 80 for h1 in play 1" in todo_notes(report)


def test_values_that_name_variables_count_as_reads(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {app_host: override}
                  tasks:
                    - template: {src: app.j2, dest: /etc/app}
                """,
            "templates/app.j2": "url={{ app_url }}\n",
            "hosts.ini": "[web]\nh1\n",
            "group_vars/all.yml": "app_url: 'http://{{ app_host }}:{{ app_port }}'\napp_port: 80\n",
            "group_vars/web.yml": "app_host: web.local\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    notes = todo_notes(report)
    assert "app_url uses Jinja" in notes
    assert "app_host: Ansible uses 'override' for h1 in play 1, where pyinfra reads" in notes
    assert "app_port:" not in notes


def test_jinja_in_a_losing_value_isnt_followed(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {x: plain}
                  tasks:
                    - template: {src: x.j2, dest: /etc/x}
                - hosts: db
                  vars: {y: db}
                  tasks: []
                """,
            "templates/x.j2": "{{ x }}\n",
            "hosts.ini": "[web]\nh1\n\n[db]\nh2\n",
            "group_vars/all.yml": "x: '{{ y }}+all'\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert report["todos"] == []


def test_jinja_value_keeps_the_precedence_note(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {greet: bye}
                  tasks:
                    - file: {path: "/tmp/{{ greet }}", state: touch}
                - hosts: db
                  vars: {greet: "hi {{ n }}", n: 1}
                  tasks:
                    - file: {path: "/tmp/{{ greet }}", state: touch}
                """,
            "hosts.ini": "[web]\nh1\n\n[db]\nh2\n",
        },
    )
    convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    everywhere = (tmp_path / "out" / "group_data" / "all.py").read_text()
    assert "greet = TODO(\"greet: Ansible uses 'bye' for h1 in play 1," in everywhere
    assert "greet uses Jinja: compute it in Python" in everywhere


def test_values_compared_with_their_types(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {flag: true, ratio: 1.0}
                  tasks:
                    - copy: {content: "{{ flag }} {{ ratio }}", dest: /x}
                """,
            "hosts.ini": "[web]\nh1\n",
            "group_vars/web.yml": "flag: 1\nratio: 1\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    notes = todo_notes(report)
    assert "flag: Ansible uses True for h1" in notes and "ratio: Ansible uses 1.0 for h1" in notes


def test_debug_reads_dont_count(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {foo: play}
                  tasks:
                    - debug: {msg: "{{ foo }}"}
                """,
            "hosts.ini": "[web]\nh1\n",
            "group_vars/web.yml": "foo: group\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert report["todos"] == []


def test_host_vars_become_host_data(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  vars: {port: 80}
                  tasks:
                    - copy: {content: "{{ port }} {{ user }}", dest: /x}
                """,
            "hosts.ini": "[web]\nh1 user=inline\nh2\n",
            "host_vars/h1.yml": "port: 3\nuser: from_host_vars\nansible_user: deploy\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    inventory = (tmp_path / "out" / "inventory.py").read_text()
    assert '"user": "from_host_vars"' in inventory and '"ssh_user": "deploy"' in inventory
    assert [todo["where"] for todo in report["todos"]] == ["inventory.py: h1"]
    assert "port: Ansible uses 80 for h1 in play 1, where pyinfra reads 3" in todo_notes(report)


def test_host_vars_directory_and_json(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  tasks: []\n",
            "hosts.ini": "[web]\nh1\nh2\n",
            "host_vars/h1/main.yml": "port: 1\n",
            "host_vars/h1/more.yaml": "user: app\n",
            "host_vars/h2.json": '{"port": 2}\n',
        },
    )
    convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    inventory = (tmp_path / "out" / "inventory.py").read_text()
    assert '("h1", {"port": 1, "user": "app"}),' in inventory
    assert '("h2", {"port": 2}),' in inventory


def test_vars_files_found_like_ansible(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  tasks: []\n",
            "hosts.ini": "[web]\nh1\n[db]\nh2\n[app]\nh3\n",
            "group_vars/all.yml": "port: 80\n",
            "group_vars/web.json": '{"port": 9000}\n',
            "group_vars/db/main.json": '{"dbport": 5433}\n',
            "group_vars/db/sub/deep.yml": "deep: 1\n",
            "group_vars/db/plain": "plain: 1\n",
            "group_vars/db/notes.txt": "txt: 1\n",
            "group_vars/db/.hidden.yml": "hidden: 1\n",
            "group_vars/app/main.yml": "app: dir\n",
            "group_vars/app.yml": "app: file\nappfile: 1\n",
            "group_vars/README.md": "# Variables\n",
            "host_vars/h1/main.json": '{"h": 1}\n',
            "host_vars/h1/extra": "e: 2\n",
        },
    )
    convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    group_data = tmp_path / "out" / "group_data"
    assert "port = 9000" in (group_data / "web.py").read_text()
    db = (group_data / "db.py").read_text()
    assert "dbport = 5433\nplain = 1\ndeep = 1\n" in db
    assert "txt" not in db and "hidden" not in db
    app = (group_data / "app.py").read_text()
    assert 'app = "dir"' in app and "appfile" not in app
    assert not (group_data / "README.py").exists()
    assert '("h1", {"e": 2, "h": 1})' in (tmp_path / "out" / "inventory.py").read_text()


def test_role_vars_directories(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  roles: [r, q]\n",
            "group_vars/all.yml": "port: 80\n",
            "roles/r/vars/main/a.yml": "port: 9000\n",
            "roles/r/defaults/main/b.json": '{"extra": "d"}\n',
            "roles/r/tasks/main.yml": "- copy: {content: '{{ port }} {{ extra }}', dest: /r}\n",
            "roles/q/vars/main.yml": "qv: file\n",
            "roles/q/vars/main/a.yml": "qv: dir\nqdir: 1\n",
            "roles/q/tasks/main.yml": "- copy: {content: '{{ qv }}', dest: /q}\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml")
    assert report["todos"] == []
    everywhere = (tmp_path / "out" / "group_data" / "all.py").read_text()
    assert "port = 9000" in everywhere and 'extra = "d"' in everywhere
    assert 'qv = "file"' in everywhere and "qdir" not in everywhere


def test_host_vars_without_an_ini_inventory(tmp_path):
    project = write_project(
        tmp_path, {"site.yml": "- hosts: all\n  tasks: []\n", "host_vars/h1.yml": "port: 1\n"}
    )
    _, report = convert(tmp_path, project / "site.yml")
    assert "host_vars/ isn't converted without an INI inventory" in todo_notes(report)


def test_play_host_patterns(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: "web:&prod"
                  vars: {x: play}
                  tasks:
                    - copy: {content: "{{ x }}", dest: /x}
                - hosts: "all:!db"
                  tasks: []
                - hosts: "*:!db"
                  tasks: []
                - hosts: ["web:db"]
                  tasks: []
                - hosts: [web, "db:!h2"]
                  tasks: []
                """,
            "hosts.ini": "[web]\nh1\nh2\n\n[prod]\nh1\nh3\n\n[db]\nh2\n",
            "group_vars/web.yml": "x: group\n",
        },
    )
    source, report = convert(
        tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini")
    )
    assert (
        'if ("web" in host.groups or host.name == "web") and '
        '("prod" in host.groups or host.name == "prod"):'
    ) in source
    assert source.count('if not ("db" in host.groups or host.name == "db"):') == 2
    either = 'set(host.groups) & {"web", "db"} or host.name in ("web", "db",)'
    assert f"if {either}:" in source
    assert f'if ({either}) and not ("h2" in host.groups or host.name == "h2"):' in source
    assert "x: Ansible uses 'play' for h1 in play 1, where" in todo_notes(report)


def test_all_section_and_children(tmp_path, monkeypatch):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  tasks: []\n",
            "hosts.ini": "[all]\nh3\nh1\n\n[web]\nh1\n\n[db]\nh2\n\n[all:children]\nweb\n",
        },
    )
    convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    output = tmp_path / "out"
    assert "all =" not in (output / "inventory.py").read_text()
    monkeypatch.chdir(output)
    with ctx_state.use(State()):
        inventory = make_inventory(str(output / "inventory.py"), cwd=str(output))
    groups = {host.name: set(host.groups) - {"inventory"} for host in inventory}
    assert groups == {"h1": {"web"}, "h2": {"db"}, "h3": {"ungrouped"}}


def test_group_vars_files_beat_inventory_group_vars(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  tasks:
                    - copy: {content: "{{ u }} {{ w }} {{ x }} {{ y }} {{ z }}", dest: /x}
                """,
            "inventory/hosts.ini": """\
                [web]
                h1

                [app]
                h1

                [web:vars]
                u=inv_web
                w=inv_web
                x=inv_web
                y=inv_web

                [prod:children]
                web

                [prod:vars]
                y=inv_prod
                """,
            "inventory/group_vars/web.yml": "z: inv_gv_web\n",
            "inventory/group_vars/app.yml": "w: gv_app\n",
            "group_vars/prod.yml": "x: gv_prod\nz: pb_gv_prod\n",
            "group_vars/all.yml": "u: gv_all\n",
        },
    )
    inventory = project / "inventory" / "hosts.ini"
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(inventory))
    web = (tmp_path / "out" / "group_data" / "web.py").read_text()
    assert "u = TODO(\"u: Ansible uses 'gv_all' for h1 in play 1, where pyinfra reads" in web
    assert "w = TODO(\"w: Ansible uses 'gv_app' for h1" in web
    assert "x = TODO(\"x: Ansible uses 'gv_prod' for h1" in web
    assert "z = TODO(\"z: Ansible uses 'pb_gv_prod' for h1" in web
    assert 'y = "inv_web"' in web
    assert report["counts"]["todo"] == 4


def test_connection_vars_in_group_vars_and_play_vars(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: db
                  vars: {ansible_user: dbadmin, ansible_sudo_pass: s3cret}
                  roles: [{role: pg, ansible_become_user: postgres}]
                - hosts: web
                  tasks: []
                """,
            "roles/pg/tasks/main.yml": "[]\n",
            "group_vars/web.yml": (
                "ansible_user: deploy\nansible_port: 2222\nansible_become_pass: hunter2\n"
                "ansible_become_method: su\n"
            ),
        },
    )
    _, report = convert(tmp_path, project / "site.yml")
    group_data = tmp_path / "out" / "group_data"
    web = (group_data / "web.py").read_text()
    assert 'ssh_user = "deploy"' in web and "ssh_port = 2222" in web
    assert "hunter2" not in web and "ansible_" not in web
    everywhere = (group_data / "all.py").read_text()
    assert "ssh_user =" not in everywhere and "_sudo_user =" not in everywhere
    assert "s3cret" not in everywhere
    assert "sets ssh_user='dbadmin' for the hosts of play 1 ('db')" in everywhere
    assert "role pg sets _sudo_user='postgres' for the hosts of play 1 ('db')" in everywhere
    notes = "\n".join(report["notes"])
    assert "group_vars/web.yml: ansible_become_pass dropped" in notes
    assert "vars: ansible_sudo_pass dropped" in notes
    assert "group_vars/web.yml: ansible_become_method='su' dropped" in notes


def test_play_connection_and_remote_user(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  connection: local
                  tasks:
                    - file: {path: /tmp/report, state: directory}
                - hosts: localhost
                  connection: local
                  tasks: []
                - hosts: web
                  connection: ssh
                  tasks: []
                """,
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    notes = todo_notes(report)
    assert notes.count("connection: local") == 1
    assert "Ansible runs these tasks on the machine running it" in notes
    assert not any("isn't converted" in note for note in report["notes"])
    assert source.index('TODO("connection: local') < source.index("files.directory(")


def test_play_remote_user_only_where_the_inventory_sets_no_user(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: web
                  remote_user: admin
                  tasks: []
                - hosts: db
                  remote_user: admin
                  tasks: []
                """,
            "hosts.ini": """\
                [web]
                w1 ansible_user=deploy
                w2

                [db]
                d1

                [db:vars]
                ansible_user=postgres
                """,
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    notes = todo_notes(report)
    assert "play 1 that the inventory sets no user for (w2): set ssh_user='admin'" in notes
    assert "play 2" not in notes


def test_null_play(tmp_path):
    project = write_project(tmp_path, {"site.yml": "-\n- hosts: all\n  tasks: []\n"})
    source, report = convert(tmp_path, project / "site.yml")
    compile(source, "deploy.py", "exec")
    assert "Can't read this play" in todo_notes(report)


def test_user_groups_from_loop_item(tmp_path, check_calls):
    source, report = convert_tasks(
        tmp_path,
        """\
        - user: {name: "{{ item.name }}", groups: "{{ item.groups }}"}
          loop: [{name: a, groups: [sudo, docker]}, {name: b, groups: "adm, users"}]
        """,
    )
    assert check_calls(source) == []
    assert report["todos"] == []
    [groups] = [line for line in source.splitlines() if "groups=" in line]
    expression = groups.strip().removeprefix("groups=").removesuffix(",")
    assert eval(expression, {"item": {"groups": ["sudo", "docker"]}}) == ["sudo", "docker"]
    assert eval(expression, {"item": {"groups": "adm, users"}}) == ["adm", "users"]


def test_daemon_reload_with_restart_notifies_like_ansible(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  tasks:
                    - systemd: {name: app, state: restarted, daemon_reload: yes}
                      notify: h
                  handlers:
                    - name: h
                      file: {path: /h, state: touch}
                """,
        },
    )
    _, report = convert(tmp_path, project / "site.yml")
    assert report["todos"] == []


def test_argv_values_are_quoted_at_runtime(tmp_path):
    converter = Converter(ANSIBLE / "site.yml", tmp_path)
    converter.vars["message"] = "x"
    call, kwargs = converter.module("command", {"argv": ["echo", "{{ message }}"]}, None, ())
    host = SimpleNamespace(data=SimpleNamespace(message="it's; rm -rf /"))
    [command] = eval(kwargs["commands"], {"shlex": shlex, "host": host})
    assert shlex.split(command) == ["echo", "it's; rm -rf /"]
    assert "import shlex" in converter.render_deploy()


def test_play_without_operations(tmp_path):
    project = write_project(tmp_path, {"site.yml": "- hosts: web\n  tasks:\n    - debug: {}\n"})
    source, _ = convert(tmp_path, project / "site.yml")
    compile(source, "deploy.py", "exec")
    assert "    # Skipped debug task" in source and "\n    pass\n" in source


def test_group_data_todos_raise(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  vars:\n    base: /srv\n    app_dir: '{{ base }}/app'\n",
            "group_vars/all/vault.yml": "$ANSIBLE_VAULT;1.1;AES256\n663864\n",
            "group_vars/web.yml": "db_password: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  6638\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml")
    assert report["counts"]["todo"] == 3
    group_data = tmp_path / "out" / "group_data"
    for name in ("all.py", "web.py"):
        with pytest.raises(NotImplementedError):
            exec((group_data / name).read_text(), {})
    assert 'app_dir = TODO("app_dir uses Jinja' in (group_data / "all.py").read_text()
    assert "6638" not in (group_data / "web.py").read_text()


def test_absolute_src(tmp_path, check_calls):
    motd = tmp_path / "motd"
    motd.write_text("hello\n")
    project = write_project(
        tmp_path, {"site.yml": PLAY + f"    - copy: {{src: {motd}, dest: /x}}\n"}
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert report["todos"] == []
    assert motd.read_text() == "hello\n"
    copied = tmp_path / "out" / "files" / "playbook" / str(motd).lstrip("/")
    assert copied.read_text() == "hello\n"


def test_modes_from_variables(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  tasks:
                    - copy: {content: x, dest: /int, mode: "{{ conf_mode }}"}
                    - copy: {content: x, dest: /str, mode: "{{ str_mode }}"}
                    - copy: {content: x, dest: /decimal, mode: "{{ decimal_mode }}"}
                    - copy: {content: x, dest: /mixed, mode: "{{ mixed_mode }}"}
                    - copy: {content: x, dest: /text, mode: "0{{ digits }}"}
                    - file: {path: /item, state: directory, mode: "{{ item.mode }}"}
                      loop: [{mode: 0640}]
                """,
            "group_vars/all.yml": (
                "conf_mode: 0644\nstr_mode: '0600'\ndecimal_mode: 644\nmixed_mode: 0755\n"
                "digits: '750'\n"
            ),
            "group_vars/web.yml": "mixed_mode: '0700'\n",
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert report["todos"] == []
    assert "mode=host.data.str_mode," in source
    host = SimpleNamespace(
        data=SimpleNamespace(
            conf_mode=0o644, str_mode="0600", decimal_mode=644, mixed_mode=0o755, digits="750"
        )
    )
    modes = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            kwargs = {keyword.arg: keyword.value for keyword in node.keywords}
            if "mode" in kwargs:
                path = ast.literal_eval(kwargs.get("dest", kwargs.get("path")))
                value = eval(ast.unparse(kwargs["mode"]), {"host": host, "item": {"mode": 0o640}})
                modes[path] = ensure_mode_int(value)
    # What Ansible 2.22 sets for these values
    assert modes == {
        "/int": 644,
        "/str": 600,
        "/decimal": 1204,
        "/mixed": 755,
        "/text": 750,
        "/item": 640,
    }


def test_directory_copy_modes(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  tasks:
                    - copy: {src: conf.d, dest: /srv/app, mode: "0640"}
                    - copy: {src: conf.d/, dest: /srv/flat/, directory_mode: "0750"}
                    - copy: {src: conf.d, dest: /srv/plain/}
                    - copy: {src: conf.d/a.conf, dest: /srv/new/, directory_mode: "0700"}
                    - copy: {src: conf.d/a.conf, dest: /srv/a.conf, directory_mode: "0700"}
                """,
            "files/conf.d/a.conf": "a\n",
            "files/conf.d/sub/b.conf": "b\n",
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert (
        'files.sync(\n    src="files/playbook/conf.d",\n    dest="/srv/app/conf.d",\n'
        '    mode="0640",\n    dir_mode="755",\n)'
    ) in source
    assert 'dest="/srv/flat",\n    mode="644",\n    dir_mode="0750",\n)' in source
    assert 'dest="/srv/plain/conf.d",\n    mode="644",\n    dir_mode="755",\n)' in source
    assert (
        'files.put(\n    src="files/playbook/conf.d/a.conf",\n    dest="/srv/a.conf",\n)' in source
    )
    assert [todo["note"] for todo in report["todos"]] == [
        "copy: directory_mode: Ansible creates a missing /srv/new/ with directory_mode, files.put "
        "with the default mode: add a files.directory operation before it"
    ]


def test_mode_preserve(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  tasks:
                    - copy: {src: run.sh, dest: /run.sh, mode: preserve}
                    - copy: {content: x, dest: /content, mode: preserve}
                    - copy: {src: d, dest: /srv, mode: preserve}
                    - template: {src: t.j2, dest: /t, mode: preserve}
                    - file: {path: /f, state: touch, mode: preserve}
                """,
            "files/run.sh": "#!/bin/sh\n",
            "files/d/a": "a\n",
            "templates/t.j2": "t\n",
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert 'dest="/run.sh",\n    mode=True,\n)' in source
    assert 'dest="/content",\n    mode="600",\n)' in source
    assert 'dest="/srv/d",\n    dir_mode="755",\n)' in source
    notes = todo_notes(report)
    assert "template: mode: preserve gives the file the template's own mode" in notes
    assert "file: mode: preserve: Ansible only takes it for copy and template" in notes
    assert len(report["todos"]) == 2


def test_mode_null_is_unset(tmp_path, check_calls):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  tasks:
                    - copy: {content: x, dest: /content, mode: ~}
                    - copy: {src: d, dest: /srv, mode: null, directory_mode: ~}
                    - file: {path: /dir, state: directory, mode: ~}
                    - file: {path: /link, src: /dir, state: link, mode: ~}
                    - lineinfile: {path: /x, line: a, mode: ~}
                """,
            "files/d/a": "a\n",
        },
    )
    source, report = convert(tmp_path, project / "site.yml")
    assert check_calls(source) == []
    assert report["todos"] == []
    assert "None" not in source
    assert 'dest="/srv/d",\n    mode="644",\n    dir_mode="755",\n)' in source


def test_variable_precedence(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": """\
                - hosts: all
                  vars: {http_port: 8080, motd: hi}
                  tasks:
                    - copy: {content: "{{ http_port }} {{ motd }}", dest: /x}
                """,
            "group_vars/web.yml": "http_port: 80\nworkers: 4\n",
            "hosts.ini": "[web]\nweb1 http_port=81\n\n[web:vars]\nmotd=hello\n\n"
            "[all:vars]\nhttp_port=80\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    output = tmp_path / "out"
    everywhere = (output / "group_data" / "all.py").read_text()
    assert everywhere.count("http_port") == 1 and "http_port = 8080" in everywhere
    web = (output / "group_data" / "web.py").read_text()
    assert "workers = 4" in web and "http_port = 80" in web
    assert "motd = TODO(\"motd: Ansible uses 'hi' for web1 in play 1, where pyinfra reads" in web
    inventory = (output / "inventory.py").read_text()
    assert 'TODO("http_port: Ansible uses 8080 for web1 in play 1, where pyinfra' in inventory
    assert report["counts"]["todo"] == 2


def test_ini_inventory(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: web-servers\n  tasks: []\n",
            "hosts.ini": """\
                [all_servers:children]
                prod
                staging

                [prod:children]
                web-servers

                [web-servers]
                web1 ansible_host=10.0.0.1

                [staging]
                stg1

                [staging:children]
                web-servers

                ; a comment
                [db]
                db1 motd="Hi #1" # primary

                [all:vars]
                go_version="1.20"
                pg_version=16
                file_mode=0644
                backup_time=12:30
                docs_url=http://x/#top
                """,
        },
    )
    source, _ = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert 'if "web_servers" in host.groups or host.name == "web-servers":' in source
    output = tmp_path / "out"
    groups: dict = {}
    exec((output / "inventory.py").read_text(), groups)
    assert groups["staging"] == ["stg1", ("web1", {"ssh_hostname": "10.0.0.1"})]
    assert groups["all_servers"] == groups["web_servers"] + groups["staging"]
    assert groups["db"] == [("db1", {"motd": "Hi #1"})]
    data: dict = {}
    exec((output / "group_data" / "all.py").read_text(), data)
    assert (data["go_version"], data["file_mode"], data["backup_time"]) == ("1.20", "0644", "12:30")
    assert data["pg_version"] == 16
    assert data["docs_url"] == "http://x/#top"


def test_inventory_loads_in_pyinfra(tmp_path, monkeypatch):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: localhost\n  tasks: []\n",
            "hosts.ini": """\
                localhost ansible_connection=local

                [web]
                web1

                [prod:children]
                web

                [prod:vars]
                tier=prod

                [web:vars]
                tier=web
                """,
        },
    )
    source, _ = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert 'if "localhost" in host.groups or host.name == "@local":' in source
    output = tmp_path / "out"
    monkeypatch.chdir(output)
    with ctx_state.use(State()):
        inventory = make_inventory("inventory.py", cwd=str(output))
    hosts = {host.name: host for host in inventory}
    assert set(hosts) == {"@local", "web1"}
    assert hosts["web1"].data.tier == "web"


def test_inventory_merges_sibling_groups_like_ansible(tmp_path, monkeypatch):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  tasks: []\n",
            "hosts.ini": """\
                [web]
                h1

                [app]
                h1

                [db]
                h2

                [cache]
                h2

                [web:vars]
                tier=web

                [app:vars]
                tier=app

                [db:vars]
                tier=db
                ansible_group_priority=10

                [cache:vars]
                tier=cache

                [prod:children]
                web
                app
                """,
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert not any("ansible_group_priority" in note for note in report["notes"])
    output = tmp_path / "out"
    monkeypatch.chdir(output)
    with ctx_state.use(State()):
        inventory = make_inventory(str(output / "inventory.py"), cwd=str(output))
    hosts = {host.name: host for host in inventory}
    assert hosts["h1"].data.tier == "web"
    assert hosts["h2"].data.tier == "db"


def test_host_in_two_sections_merges_its_lines(tmp_path, monkeypatch):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  tasks:\n    - copy: {content: '{{ x }}', dest: /x}\n",
            "hosts.ini": "[web]\nh1 x=1 y=1\n\n[app]\nh1 x=2\n",
        },
    )
    _, report = convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))
    assert report["todos"] == []
    output = tmp_path / "out"
    monkeypatch.chdir(output)
    with ctx_state.use(State()):
        inventory = make_inventory(str(output / "inventory.py"), cwd=str(output))
    [host] = inventory
    assert (host.data.x, host.data.y) == (2, 1)


def test_ansible_group_priority_must_be_a_number(tmp_path):
    project = write_project(
        tmp_path,
        {
            "site.yml": "- hosts: all\n  tasks: []\n",
            "hosts.ini": "[web]\nh1\n\n[web:vars]\nansible_group_priority=high\n",
        },
    )
    with pytest.raises(SystemExit, match="ansible_group_priority='high' in \\[web:vars\\]"):
        convert(tmp_path, project / "site.yml", "--inventory", str(project / "hosts.ini"))


def test_lineinfile_exact_line(tmp_path):
    converter = Converter(ANSIBLE / "site.yml", tmp_path)
    call, kwargs = converter.module(
        "lineinfile",
        {"path": "/etc/x.conf", "line": "max_conn = 10 (default) a+b"},
        None,
        (),
    )
    assert call == "files.line"
    assert ast.literal_eval(kwargs["line"]) == r"^max_conn = 10 \(default\) a\+b$"
    assert ast.literal_eval(kwargs["replace"]) == "max_conn = 10 (default) a+b"
    assert kwargs["extended_regex"] == "True"


BOOL = 'str(host.data.debug).lower() in ("1", "on", "true", "yes")'


@pytest.mark.parametrize(
    "condition, expected",
    [
        ("result.changed", "_if result.did_change"),
        ("result is changed", "_if result.did_change"),
        ("not result.changed", "_if result.did_not_change"),
        ("result is not changed", "_if result.did_not_change"),
        ("result is failed", "_if result.did_error"),
        ('env == "prod"', 'if host.data.env == "prod"'),
        ("env == target", "if host.data.env == host.data.target"),
        ("port == 80 or port == 8080", "if host.data.port == 80 or host.data.port == 8080"),
        ("not (port == 80 and debug)", "if not (host.data.port == 80 and host.data.debug)"),
        ("result.changed and port > 1024", "_if result.did_change; if host.data.port > 1024"),
        ("debug | bool", f"if {BOOL}"),
        ("debug | bool == false", f"if ({BOOL}) == False"),
        ("not debug", "if not host.data.debug"),
        ("port | int == 80", "if int(host.data.port) == 80"),
        ("extra is defined", 'if hasattr(host.data, "extra")'),
        ("extra is not defined", 'if not hasattr(host.data, "extra")'),
        ("extra | default(false)", 'if host.data.get("extra", False)'),
        ("inventory_hostname in groups['web']", 'if "web" in host.groups'),
        ("'web' in group_names", 'if "web" in host.groups'),
        ("'web-servers' not in group_names", 'if "web_servers" not in host.groups'),
        ('ansible_distribution == "Debian"', 'if host.get_fact(LinuxName) == "Debian"'),
        ('ansible_hostname == "web01"', "if host.get_fact(Hostname).split('.')[0] == \"web01\""),
        ('ansible_distribution in ["Rocky", "Debian"]', None),
        ('ansible_os_family == "Debian"', None),
        ("result.rc != 0", None),
        ("result is defined", None),
        ("port | string == '80'", None),
    ],
)
def test_conditions(tmp_path, condition, expected):
    converter = Converter(ANSIBLE / "site.yml", tmp_path)
    converter.registered["result"] = convert_ansible.Registered("result", False, [], False)
    converter.vars.update({"env": "dev", "debug": False, "target": "x", "port": 80})
    try:
        results = converter.condition(condition, ())
    except Unsupported:
        results = None
    assert expected == (results and "; ".join(f"{kind} {code}" for kind, code in results))


@pytest.mark.parametrize(
    "value, expected",
    [
        ("plain", '"plain"'),
        ("{{ app_port }}", "host.data.app_port"),
        ("port={{ app_port }}", 'f"port={host.data.app_port}"'),
        ("{{ item.name }}", "item['name']"),
        ("{{ app_port | int }}", None),
        ("{% if x %}y{% endif %}", None),
        ({"a": "{{ app_port }}"}, '{"a": host.data.app_port}'),
        ("{{ ansible_distribution }}", None),
    ],
)
def test_values(tmp_path, value, expected):
    converter = Converter(ANSIBLE / "site.yml", tmp_path)
    converter.vars["app_port"] = 8080
    result = converter.value(value, ("item",))
    if expected is None:
        assert result.startswith("TODO(")
    else:
        assert result == expected


def test_host_patterns_split_like_ansible():
    assert convert_ansible.host_patterns(["web:db", "app"]) == ["web", "db", "app"]
    assert convert_ansible.host_patterns("web , db") == ["web", "db"]
    assert convert_ansible.host_patterns("web:db,app") == ["web:db", "app"]
    assert convert_ansible.host_patterns("all:!db:&prod") == ["all", "!db", "&prod"]


def test_helpers():
    assert parse_kv("name=nginx state=present") == {"name": "nginx", "state": "present"}
    assert parse_kv("not key value") is None
    assert parse_kv('name={{ item }} dest="{{ dir }}/a b" mode=0644 x=yes') == {
        "name": "{{ item }}",
        "dest": "{{ dir }}/a b",
        "mode": "0644",
        "x": "yes",
    }
    assert parse_kv(r"line='\1=bar'") == {"line": r"\1=bar"}
    assert parse_kv(r"regexp=^port=\d+ line='a \"b\"'") == {
        "regexp": r"^port=\d+",
        "line": 'a "b"',
    }
    assert split_free_form("/bin/init --x creates=/a chdir=/b") == (
        "/bin/init --x",
        {"chdir": "/b", "creates": "/a"},
    )
    assert split_free_form("chdir=/b make install") == ("make install", {"chdir": "/b"})
    assert expand_hosts("web[01:03].example.com") == [
        "web01.example.com",
        "web02.example.com",
        "web03.example.com",
    ]
    assert expand_hosts("rack[1:2]-node[a:b]") == [
        "rack1-nodea",
        "rack1-nodeb",
        "rack2-nodea",
        "rack2-nodeb",
    ]
