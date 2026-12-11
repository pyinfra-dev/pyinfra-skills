"""
server-to-pyinfra on a synthetic Rocky Linux snapshot, in the format snapshot.sh writes on the
Red Hat family. test_e2e.py snapshots a real Rocky container too.
"""

import json
import re
import sqlite3
import subprocess

import check_rebuild
import generate_deploy
import pytest
from distros.redhat import read_history, requirement_names
from snapshot_lib import Analysis, Snapshot
from test_server import Builder, generate

IMAGE = 1_700_000_000
DAY = 86400


class RpmBuilder(Builder):
    def __init__(self):
        super().__init__()
        self.packages.clear()
        self.rpms: dict[str, dict] = {}
        self.transactions: list[tuple[int, str, list[str], list[str]]] = []
        self.file(
            "/usr/lib/os-release",
            'PRETTY_NAME="Rocky Linux 9.6 (Blue Onyx)"\nID="rocky"\nVERSION_ID="9.6"\n',
        )
        self.meta["info"] = (
            "snapshot_version=1\nfamily=redhat\ndate=2026-11-01T00:00:00Z\nhostname=web-1\n"
            "merged_usr=yes\nsystemd_running=no\n"
        )

    def rpm(
        self,
        name,
        reason="dependency",
        repo="baseos",
        installed=IMAGE,
        requires=(),
        recommends=(),
        provides=(),
        version="1.0",
    ):
        self.rpms[name] = dict(
            reason=reason,
            repo=repo,
            installed=installed,
            requires=requires,
            recommends=recommends,
            provides=(name, *provides),
            version=version,
        )
        return self

    def transaction(self, begin, cmdline, installed=(), removed=()):
        self.transactions.append((begin, cmdline, list(installed), list(removed)))
        return self

    def history(self, path) -> bytes:
        db = sqlite3.connect(path)
        db.executescript(
            "CREATE TABLE trans (id INTEGER PRIMARY KEY, dt_begin INTEGER, user_id INTEGER,"
            " cmdline TEXT, state INTEGER);"
            "CREATE TABLE trans_item (id INTEGER PRIMARY KEY, trans_id INTEGER, item_id INTEGER,"
            " action INTEGER, reason INTEGER, state INTEGER);"
            "CREATE TABLE rpm (item_id INTEGER, name TEXT);"
        )
        for number, (begin, cmdline, installed, removed) in enumerate(self.transactions, 1):
            db.execute("INSERT INTO trans VALUES (?, ?, 1001, ?, 1)", (number, begin, cmdline))
            for name, action in [(n, 1) for n in installed] + [(n, 8) for n in removed]:
                item = db.execute("INSERT INTO rpm VALUES (NULL, ?)", (name,)).lastrowid
                db.execute("UPDATE rpm SET item_id = rowid WHERE rowid = ?", (item,))
                db.execute(
                    "INSERT INTO trans_item VALUES (NULL, ?, ?, ?, 2, 1)", (number, item, action)
                )
        db.commit()
        db.close()
        return path.read_bytes()

    def write(self, path):
        rpms = self.rpms.items()
        self.meta["packages/rpm.tsv"] = "".join(
            f"{n}\t0\t{p['version']}\t1.el9\tx86_64\t{p['installed']}\n" for n, p in rpms
        )
        self.meta["packages/dnf.tsv"] = "".join(
            f"{n}\t{p['reason']}\t{p['repo']}\n" for n, p in rpms if p["reason"]
        )
        self.meta["packages/provides.tsv"] = "".join(
            f"{n}\t{c}\n" for n, p in rpms for c in p["provides"]
        )
        for kind in ("requires", "recommends"):
            self.meta[f"packages/{kind}.tsv"] = "".join(
                f"{n}\t{r}\n" for n, p in rpms for r in p[kind]
            )
        if self.transactions:
            database = path.with_suffix(".sqlite")
            self.meta["packages/dnf-history/history.sqlite"] = self.history(database)
        return super().write(path)


def server() -> RpmBuilder:
    """A small hand-managed Rocky Linux server."""
    b = RpmBuilder()
    for name in ("basesystem", "bash", "dnf", "vim-minimal", "less"):
        b.rpm(name, reason="user")
    b.rpm("glibc", requires=("glibc-langpack",)).rpm("python3").rpm("rocky-repos")
    b.rpm("filesystem").rpm("glibc-minimal-langpack", provides=("glibc-langpack",))
    b.rpms["dnf"]["requires"] = ("python3", "(glibc if bash)")
    b.rpms["less"]["installed"] = IMAGE + 5 * DAY
    b.transaction(IMAGE - 30, "--installroot /mnt/sysimage install @core", list(b.rpms))

    later = IMAGE + 30 * DAY
    b.rpm("nginx", reason="user", repo="appstream", installed=later, requires=("nginx-core",))
    b.rpm("nginx-core", repo="appstream", installed=later, recommends=("logrotate",))
    b.rpm("jq", reason="user", installed=later)
    b.rpm("glibc-langpack-en", reason="user", installed=later, provides=("glibc-langpack",))
    b.rpm("python3-dnf-plugin-versionlock", reason="user", installed=later)
    b.transaction(
        later,
        "install -y nginx jq glibc-langpack-en python3-dnf-plugin-versionlock",
        ["nginx", "nginx-core", "jq", "glibc-langpack-en", "python3-dnf-plugin-versionlock"],
    )
    b.rpm("epel-release", reason="user", repo="extras", installed=later + 1)
    b.rpm("htop", reason="user", repo="epel", installed=later + 2)
    b.transaction(later + 1, "install -y epel-release", ["epel-release"])
    b.transaction(later + 2, "install -y htop", ["htop"])
    b.rpm("docker-ce", reason="user", repo="docker-ce-stable", installed=later + 3)
    b.transaction(later + 3, "install -y --setopt=install_weak_deps=False docker-ce", ["docker-ce"])
    b.rpm("internal-tool", reason="user", repo="@commandline", installed=later + 4)
    b.transaction(later + 4, "install -y ./internal-tool-1.0.rpm", ["internal-tool"])
    b.transaction(later + 5, "remove -y less", removed=["less"])
    del b.rpms["less"]
    b.rpm("kernel-core", reason="user", installed=later + 6)
    b.transaction(later + 6, "upgrade -y", ["kernel-core"])
    # Installed with rpm -i, so dnf knows nothing about it
    b.rpm("legacy-agent", reason="unknown", repo="", installed=later + 7)

    b.own("rocky-repos", "/etc/yum.repos.d", "/etc/yum.repos.d/rocky.repo")
    b.file("/etc/yum.repos.d/rocky.repo", "[baseos]\nname=BaseOS\n[appstream]\n[extras]\n")
    b.own("epel-release", "/etc/yum.repos.d/epel.repo")
    b.file("/etc/yum.repos.d/epel.repo", "[epel]\nname=EPEL\n")
    b.file("/etc/yum.repos.d/docker-ce.repo", "[docker-ce-stable]\nbaseurl=https://x\n")
    b.own("dnf", "/etc/dnf/dnf.conf")
    b.file("/etc/dnf/dnf.conf", "[main]\nmax_parallel_downloads=10\n")
    b.own("python3-dnf-plugin-versionlock", "/etc/dnf/plugins/versionlock.list")
    b.file("/etc/dnf/plugins/versionlock.list", "jq-0:1.0-1.el9.*\n")
    b.own(
        "nginx-core", "/etc/nginx", "/etc/nginx/nginx.conf", "/usr/lib/systemd/system/nginx.service"
    )
    b.file("/etc/nginx/nginx.conf", "worker_processes 4;\n")
    b.verify += [
        "S.5....T.  c /etc/nginx/nginx.conf",
        "S.5....T.  c /etc/dnf/dnf.conf",
        "S.5....T.  c /etc/dnf/plugins/versionlock.list",
        "missing     /run/motd.d",
    ]
    b.file("/etc/rpm-macros.rpmnew", "left by an upgrade\n")
    b.file("/etc/pki/ca-trust/source/anchors/internal-ca.crt", "-----BEGIN CERTIFICATE-----\n")

    b.rpm("openssh-server").rpm("chrony")
    b.own("openssh-server", "/usr/lib/systemd/system/sshd.service")
    b.own("chrony", "/usr/lib/systemd/system/chronyd.service")
    b.file(
        "/usr/lib/systemd/system-preset/90-default.preset",
        "enable sshd.service\nenable chronyd.service\nenable getty@.service\n",
    )
    b.file("/usr/lib/systemd/system-preset/99-default-disable.preset", "disable *\n")
    b.meta["systemd/install.txt"] = (
        "/usr/lib/systemd/system/sshd.service:WantedBy=multi-user.target\n"
        "/usr/lib/systemd/system/chronyd.service:WantedBy=multi-user.target\n"
        "/usr/lib/systemd/system/nginx.service:WantedBy=multi-user.target\n"
    )
    for unit in ("sshd.service", "nginx.service"):
        b.link(
            f"/etc/systemd/system/multi-user.target.wants/{unit}",
            f"/usr/lib/systemd/system/{unit}",
        )

    b.file("/etc/selinux/config", "SELINUX=permissive\nSELINUXTYPE=targeted\n")
    store = "/var/lib/selinux/targeted/active"
    b.file(f"{store}/booleans.local", "# generated\nhttpd_can_network_connect=1\n")
    b.file(f"{store}/ports.local", "portcon tcp 8081 system_u:object_r:http_port_t:s0\n")
    b.file(
        f"{store}/file_contexts.local",
        "/srv/www(/.*)?    system_u:object_r:httpd_sys_content_t:s0\n",
    )
    b.file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1001:1001::/home/deploy:/bin/bash\n",
    )
    b.file("/etc/group", "root:x:0:\nwheel:x:10:deploy\ndeploy:x:1001:\n")
    b.file("/var/spool/cron/deploy", "30 2 * * * /usr/local/bin/backup\n", mode=0o600)
    b.meta["secrets.tsv"] = (
        "/etc/NetworkManager/system-connections/eth0.nmconnection\t600\troot\troot\t300\t"
        + "f" * 64
        + "\n"
    )
    return b


@pytest.fixture
def snapshot(tmp_path):
    return Snapshot(server().write(tmp_path / "server.tar.gz"))


def test_requirement_names():
    assert requirement_names("libc.so.6()(64bit)") == ["libc.so.6()(64bit)"]
    assert requirement_names("(nginx-core or angie)") == ["nginx-core", "angie"]
    assert requirement_names("(grubby if kernel)") == ["grubby"]
    assert requirement_names("(glibc-gconv-extra(x86-64) = 2.34-1.el9 if redhat-rpm-config)") == [
        "glibc-gconv-extra(x86-64)"
    ]


def test_packages_are_split(snapshot):
    analysis = Analysis(snapshot)
    distro = analysis.distro
    assert distro.family == "redhat"
    assert distro.packages["dnf"].depends == {"python3", "glibc"}
    plan = analysis.package_plan
    # glibc needs a langpack, but any one does: the English one was still a choice
    assert plan["added"] == [
        "docker-ce",
        "epel-release",
        "glibc-langpack-en",
        "htop",
        "nginx",
        "python3-dnf-plugin-versionlock",
    ]
    assert plan["held"] == ["jq"]
    assert plan["local"] == ["internal-tool", "legacy-agent"]
    assert plan["image_kept"] == ["vim-minimal"]
    assert {"kernel-core", "bash", "dnf", "glibc", "python3"} <= analysis.platform_packages
    assert analysis.third_party == {"docker-ce": "docker-ce-stable", "htop": "epel"}
    assert analysis.removed_packages == ["less"]
    assert not analysis.no_recommends
    history = analysis.human_package_commands()
    assert history[0] == {
        "date": "2023-12-14 22:13:20",
        "command": "dnf install -y nginx jq glibc-langpack-en python3-dnf-plugin-versionlock",
        "by": "deploy",
    }
    assert len(history) == 7


def test_files_units_and_selinux(snapshot):
    analysis = Analysis(snapshot)
    changes = {c.path: c for c in analysis.file_changes}
    assert changes["/etc/nginx/nginx.conf"].reason == "edited by hand: a conffile from nginx-core"
    assert changes["/etc/yum.repos.d/docker-ce.repo"].kind == "added"
    assert "/etc/yum.repos.d/rocky.repo" not in changes
    assert "/etc/rpm-macros.rpmnew" not in changes
    assert analysis.unit_changes == {
        "enabled": ["nginx.service"],
        "disabled": ["chronyd.service"],
        "masked": [],
    }
    assert "/etc/selinux/config" not in changes
    assert analysis.selinux.mode == "permissive"
    assert analysis.selinux.booleans == {"httpd_can_network_connect": True}
    assert analysis.selinux.ports == {("tcp", "8081"): "http_port_t"}
    assert analysis.selinux.file_contexts == {"/srv/www(/.*)?": "httpd_sys_content_t"}
    assert analysis.secret_files == []
    assert analysis.distro.network_config == [
        "/etc/NetworkManager/system-connections/eth0.nmconnection"
    ]
    entries, _env = analysis.cron_entries
    assert [(e.user, e.command) for e in entries] == [("deploy", "/usr/local/bin/backup")]


def test_generated_deploy(tmp_path, snapshot, check_calls):
    output = tmp_path / "out"
    assert generate_deploy.main([str(snapshot.path), "--output-dir", str(output)]) == 0
    deploy = (output / "deploy.py").read_text()
    packages = (output / "packages.py").read_text()
    report = json.loads((output / "report.json").read_text())
    for source in (deploy, packages):
        compile(source, "deploy.py", "exec")
        assert check_calls(source) == []

    # Repository files and the versionlock list go up before anything is installed
    assert packages.index("Upload /etc/dnf/plugins/versionlock.list") < packages.index(
        "dnf.packages("
    )
    assert "Upload /etc/yum.repos.d/docker-ce.repo" in packages
    # htop comes from the repository epel-release adds, so that goes on first
    added = packages.index('name="Install packages added by hand"')
    assert packages.index('packages=["epel-release"]') < added
    assert '"epel-release"' not in packages[added:] and '"htop"' in packages[added:]
    assert 'packages=["jq"]' in packages and "Hold jq" not in packages
    assert 'packages=["less"], present=False' in packages
    assert "# htop comes from epel" in packages
    assert "extra_install_args" not in packages
    assert "apt." not in packages + deploy

    assert any(
        "internal-tool 1.0-1.el9 was installed from a .rpm file" in t for t in report["todos"]
    )
    assert 'commands=["update-ca-trust"]' in deploy
    assert 'bool_name="httpd_can_network_connect"' in deploy
    assert 'replace="SELINUX=permissive"' in deploy
    assert "port_num=8081" in deploy
    assert 'commands=["restorecon -R /srv/www"]' in deploy
    assert 'name="Enable and start nginx.service"' in deploy
    assert 'name="Disable chronyd.service"' in deploy
    assert '\nsystemd.service(\n    name="Enable and start nginx.service"' in deploy
    assert "\nif selinux_enabled:\n" in deploy
    assert '    files.line(\n        name="Set SELinux to permissive"' in deploy
    assert 'selinux_enabled = bool(host.get_fact(File, path="/sys/fs/selinux/enforce"))' in deploy
    assert any("eth0.nmconnection" in n for n in report["notes"])
    assert report["package_history"][0]["command"].startswith("dnf install")


def test_compare_skips_selinux_in_containers(tmp_path, snapshot):
    rebuilt = Snapshot(server().write(tmp_path / "r.tar.gz"))
    result = check_rebuild.compare(Analysis(snapshot), rebuilt)
    assert result["missing"] == {}
    assert result["not_checked"] == [
        "units enabled or disabled (no systemd)",
        "SELinux settings (containers have no SELinux)",
    ]


def test_compare_checks_units_in_containers_running_systemd(tmp_path, snapshot):
    rebuilt = server()
    rebuilt.meta["info"] = rebuilt.meta["info"].replace("systemd_running=no", "systemd_running=yes")
    result = check_rebuild.compare(
        Analysis(snapshot), Snapshot(rebuilt.write(tmp_path / "r.tar.gz"))
    )
    assert result["missing"] == {}
    assert result["not_checked"] == ["SELinux settings (containers have no SELinux)"]


def test_without_history_image_packages_are_not_hand_installed(tmp_path):
    b = RpmBuilder()
    b.rpm("bash", reason="unknown", repo="").rpm("tar", reason="unknown", repo="")
    b.rpm("updated-later", reason="unknown", repo="", installed=IMAGE + DAY)
    b.rpms["bash"]["requires"] = ("updated-later",)
    analysis = Analysis(Snapshot(b.write(tmp_path / "s.tar.gz")))
    assert analysis.origins_unknown
    assert [n for n, p in analysis.distro.packages.items() if p.manual] == []


def test_dnf5_history():
    db = sqlite3.connect(":memory:")
    db.executescript(
        "CREATE TABLE trans_state (id INTEGER, name TEXT);"
        "INSERT INTO trans_state VALUES (2, 'Ok'), (3, 'Error');"
        "CREATE TABLE trans_item_action (id INTEGER, name TEXT);"
        "INSERT INTO trans_item_action VALUES (1, 'Install'), (5, 'Remove');"
        "CREATE TABLE pkg_name (id INTEGER, name TEXT);"
        "INSERT INTO pkg_name VALUES (1, 'jq'), (2, 'less');"
        "CREATE TABLE rpm (item_id INTEGER, name_id INTEGER);"
        "INSERT INTO rpm VALUES (10, 1), (11, 2);"
        "CREATE TABLE trans (id INTEGER, dt_begin INTEGER, user_id INTEGER, description TEXT,"
        " state_id INTEGER);"
        "INSERT INTO trans VALUES (1, 100, 0, 'dnf5 install jq', 2), (2, 200, 0, 'dnf5 x', 3),"
        " (3, 300, 1000, 'dnf5 remove less', 2);"
        "CREATE TABLE trans_item (trans_id INTEGER, item_id INTEGER, action_id INTEGER);"
        "INSERT INTO trans_item VALUES (1, 10, 1), (2, 11, 1), (3, 11, 5);"
    )
    assert [(t.id, t.commandline, t.items) for t in read_history(db)] == [
        (1, "dnf5 install jq", [("jq", "install")]),
        (3, "dnf5 remove less", [("less", "remove")]),
    ]


def test_units_a_fresh_install_leaves_disabled_arent_disabled_by_hand(tmp_path):
    # The preset enables both, but neither image has chronyd's link
    original = server()
    del original.members["/etc/systemd/system/multi-user.target.wants/sshd.service"]
    analysis = Analysis(
        Snapshot(original.write(tmp_path / "a.tar.gz")),
        Snapshot(server().write(tmp_path / "b.tar.gz")),
    )
    assert analysis.unit_changes["disabled"] == ["sshd.service"]


def test_certificates_postfix_generates_arent_copied(tmp_path):
    def with_certificate(text):
        return RpmBuilder().file("/etc/pki/tls/certs/postfix.pem", text)

    original = Snapshot(with_certificate("server's\n").write(tmp_path / "s.tar.gz"))
    baseline = Snapshot(with_certificate("baseline's\n").write(tmp_path / "b.tar.gz"))
    assert Analysis(original, baseline).file_changes == []


def test_packages_dnf_cant_install_get_a_todo(tmp_path, check_calls):
    b = server()
    later = IMAGE + 60 * DAY
    b.rpm("vendor-agent", reason="user", repo="vendor", installed=later)
    b.rpm("crb-tool", reason="user", repo="crb", installed=later)
    b.rpm("fc-tool", reason="user", repo="fc-extras", installed=later)
    # dnf5 records packages installed with rpm -i as installed by an "External User"
    b.rpm("rpm-tool", reason="External User", repo="", installed=later)
    b.file("/etc/yum.repos.d/rocky.repo", "[baseos]\n[appstream]\n[extras]\n[crb]\nenabled=0\n")
    b.file("/etc/yum.repos.d/fc.repo", "[fc-extras]\nenabled = 0\n")
    b.file("/etc/dnf/repos.override.d/99-config_manager.repo", "[fc-*]\nenabled=1\n")
    _deploy, packages, report = generate(tmp_path, check_calls, b)
    plan = Analysis(Snapshot(tmp_path / "s.tar.gz")).package_plan
    assert {"vendor-agent", "crb-tool", "rpm-tool"} <= set(plan["local"])
    assert "fc-tool" in plan["added"]
    added = packages.split('name="Install packages added by hand"')[1].split(")")[0]
    assert '"fc-tool"' in added and "-tool" not in added.replace("fc-tool", "")
    todos = "\n".join(report["todos"])
    assert "vendor-agent 1.0-1.el9 came from the vendor repository, which is no longer" in todos
    assert "crb-tool 1.0-1.el9 came from the crb repository, which is disabled" in todos
    assert "rpm-tool 1.0-1.el9 was installed from a .rpm file" in todos


def test_dnf5_overrides_apply_in_dnf5s_order(tmp_path):
    b = server()
    b.file("/etc/yum.repos.d/fc.repo", "[fc-extras]\n[fc-tools]\n[other]\n")
    b.file("/usr/share/dnf5/repos.d/vendor.repo", "[vendor]\nenabled=0\n")
    overrides = {
        "/etc/dnf/repos.override.d/10-first.repo": "[fc-*]\nenabled=0\n",
        "/etc/dnf/repos.override.d/20-all.repo": "[*]\nenabled=1\n",
        "/etc/dnf/repos.override.d/30-again.repo": "[fc-*]\nenabled=0\n[fc-tools]\nenabled=1\n",
        # /etc's file of the same name masks the distribution's
        "/usr/share/dnf5/repos.override.d/40-vendor.repo": "[other]\nenabled=0\n",
        "/etc/dnf/repos.override.d/40-vendor.repo": "[vendor]\nenabled=1\n",
    }
    for path, text in overrides.items():
        b.file(path, text)
    repositories = Snapshot(b.write(tmp_path / "s.tar.gz")).distro.repositories
    assert repositories["fc-extras"] is False
    assert repositories["fc-tools"] is True
    assert repositories["other"] is True
    assert repositories["vendor"] is True


def test_repositories_are_enabled_as_libdnf_reads_it(tmp_path):
    b = server()
    b.file("/etc/yum.repos.d/x.repo", "[a]\nenabled=on\n[b]\nenabled=off\n[c]\nenabled = True\n")
    repositories = Snapshot(b.write(tmp_path / "s.tar.gz")).distro.repositories
    assert [repositories[name] for name in "abc"] == [True, False, True]


def test_snapshot_sh_reads_dnf5s_own_repository_directories(tmp_path):
    script = check_rebuild.SNAPSHOT_SH.read_text()
    find = re.search(r"^    find /usr/share/dnf5/.*?\| include\n", script, re.M | re.S).group(0)
    for directory in ("repos.d", "repos.override.d"):
        (tmp_path / directory).mkdir()
        (tmp_path / directory / "x.repo").write_text("[x]\n")
    shell = "include() { cat; }\n" + find.replace("/usr/share/dnf5", str(tmp_path))
    result = subprocess.run(["sh", "-c", shell], capture_output=True, text=True, check=True)
    assert sorted(result.stdout.split()) == [
        f"{tmp_path}/repos.d/x.repo",
        f"{tmp_path}/repos.override.d/x.repo",
    ]
