"""
server-to-pyinfra on synthetic snapshots, written in snapshot.sh's format. The end-to-end test
in test_e2e.py snapshots a real container instead.
"""

import ast
import base64
import hashlib
import inspect
import io
import json
import os
import re
import subprocess
import tarfile
import time

import check_rebuild
import generate_deploy
import pytest
import snapshot_lib
from conftest import requires_docker
from redaction import REDACTED, comments_only, redact, secret_file, unparsed_secret
from snapshot_lib import Analysis, Entry, Snapshot

ARCHIVE = "500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages"
SHA512_CRYPT = "$6$rbE1Yb3e$" + "A" * 86
TOKEN = "ghp_" + "x" * 36
PATH = os.environ["PATH"]
OWNED = dict(mode=0o644, user="root", group="root")


class Builder:
    def __init__(self):
        self.packages: dict[str, dict] = {}
        self.meta: dict[str, str] = {}
        self.members: dict[str, dict] = {}
        self.owned: list[tuple[str, str]] = []
        self.verify: list[str] = []
        self.listing: list[str] = []
        self.file(
            "/usr/lib/os-release", 'PRETTY_NAME="Ubuntu 24.04 LTS"\nID=ubuntu\nVERSION_ID="24.04"\n'
        )
        self.link("/etc/os-release", "../usr/lib/os-release")
        self.file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        self.file("/etc/group", "root:x:0:\nsudo:x:27:\n")
        self.package("base-files", priority="required", essential=True, manual=True)

    def package(
        self,
        name,
        priority="optional",
        manual=True,
        depends="",
        recommends="",
        essential=False,
        origin=ARCHIVE,
        held=False,
        version="1.0",
    ):
        self.packages[name] = dict(
            priority=priority,
            manual=manual,
            depends=depends,
            recommends=recommends,
            essential=essential,
            origin=origin,
            held=held,
            version=version,
        )
        return self

    def file(self, path, text, mode=0o644, user="root", group="root"):
        data = text if isinstance(text, bytes) else text.encode()
        self.members[path] = dict(kind="file", data=data, mode=mode, user=user, group=group)
        return self

    def link(self, path, target):
        self.members[path] = dict(kind="link", target=target)
        return self

    def hardlink(self, path, target):
        self.members[path] = {**OWNED, **self.members[target], "kind": "hardlink", "target": target}
        return self

    def directory(self, path, mode=0o755, user="root", group="root"):
        self.members[path] = dict(kind="dir", mode=mode, user=user, group=group)
        return self

    def own(self, package, *paths):
        self.owned += [(package, p) for p in paths]
        return self

    def write(self, path):
        meta = dict(self.meta)
        meta.setdefault(
            "info",
            "snapshot_version=1\nfamily=debian\ndate=2026-11-01T00:00:00Z\nhostname=web-1\n"
            "merged_usr=yes\nsystemd_running=no\n",
        )
        rows, policy = [], []
        for name, p in self.packages.items():
            rows.append(
                "\t".join(
                    [
                        "ii ",
                        name,
                        p["version"],
                        "amd64",
                        p["priority"],
                        "yes" if p["essential"] else "no",
                        "misc",
                        "",
                        p["depends"],
                        p["recommends"],
                    ]
                )
            )
            origins = [p["origin"]] if p["origin"] else []
            policy.append(
                f"{name}:\n  Installed: {p['version']}\n  Version table:\n *** {p['version']} 500\n"
                + "".join(f"        {o}\n" for o in origins)
                + "        100 /var/lib/dpkg/status\n"
            )
        meta.setdefault("packages/dpkg.tsv", "\n".join(rows) + "\n")
        meta.setdefault(
            "packages/manual.txt", "\n".join(n for n, p in self.packages.items() if p["manual"])
        )
        meta.setdefault(
            "packages/hold.txt", "\n".join(n for n, p in self.packages.items() if p["held"])
        )
        meta.setdefault("packages/policy.txt", "".join(policy))
        meta.setdefault("packages/owned.tsv", "".join(f"{p}\t{f}\n" for p, f in self.owned))
        meta.setdefault("packages/verify.txt", "\n".join(self.verify))
        meta.setdefault("apps/listing.tsv", "\n".join(self.listing))

        with tarfile.open(path, "w:gz") as tar:
            for name, text in meta.items():
                data = text if isinstance(text, bytes) else text.encode()
                info = tarfile.TarInfo(f"snapshot/{name}")
                info.size, info.mtime = len(data), int(time.time())
                tar.addfile(info, io.BytesIO(data))
            for member_path, m in self.members.items():
                info = tarfile.TarInfo(member_path.lstrip("/"))
                if m["kind"] == "link":
                    info.type, info.linkname = tarfile.SYMTYPE, m["target"]
                    tar.addfile(info)
                    continue
                info.uname, info.gname, info.mode = m["user"], m["group"], m["mode"]
                if m["kind"] == "hardlink":
                    info.type, info.linkname = tarfile.LNKTYPE, m["target"].lstrip("/")
                    tar.addfile(info)
                    continue
                if m["kind"] == "dir":
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                    continue
                info.size = len(m["data"])
                tar.addfile(info, io.BytesIO(m["data"]))
        return path


def server() -> Builder:
    """A small hand-managed server."""
    b = Builder()
    b.package("libc6", priority="optional", manual=True)
    b.packages["base-files"]["depends"] = "libc6 (>= 2.34)"
    b.package("apt", priority="important", depends="libapt-pkg6.0")
    b.package("libapt-pkg6.0", priority="optional")
    b.package("ubuntu-server", depends="vim, openssh-server", recommends="tmux")
    b.package("vim").package("openssh-server").package("tmux")
    b.package("linux-image-6.8.0-1-generic")
    b.package("nginx", depends="nginx-common").package("nginx-common", manual=False)
    b.package("redis-server").package("jq", held=True, version="1.7.1")
    b.package("internal-tool", origin="")
    b.package(
        "docker-ce",
        origin="500 https://download.docker.com/linux/ubuntu noble/stable amd64 Packages",
    )

    b.own(
        "nginx-common",
        "/etc/nginx",
        "/etc/nginx/nginx.conf",
        "/etc/nginx/mime.types",
        "/usr/lib/systemd/system/nginx.service",
    )
    b.own(
        "redis-server",
        "/etc/redis",
        "/etc/redis/redis.conf",
        "/usr/lib/systemd/system/redis-server.service",
    )
    b.own("logrotate", "/etc/logrotate.d", "/etc/logrotate.d/apt")
    b.verify += [
        "??5?????? c /etc/nginx/nginx.conf",
        "missing   c /etc/logrotate.d/apt",
        "??5??????   /usr/lib/python3/dist-packages/patched.py",
    ]
    b.file("/etc/nginx/nginx.conf", "worker_processes 4;\n")
    b.file("/etc/nginx/mime.types", "types {}\n")
    b.file("/etc/nginx/sites-available/app", "server { listen 80; }\n")
    b.link("/etc/nginx/sites-enabled/app", "/etc/nginx/sites-available/app")
    b.file("/etc/redis/redis.conf", "maxmemory 1gb\n")
    b.file(
        "/etc/app/env",
        "DATABASE_URL=postgres://app:hunter2hunter2@db/app\nDEBUG=false\n",
        mode=0o640,
        group="app",
    )
    b.file("/etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\n")
    b.meta["packages/hashfile"] = "00000000000000000000000000000000  /etc/ssh/sshd_config\n"
    b.meta["packages/registry"] = "openssh-server  /etc/ssh/sshd_config\n"
    b.own("openssh-server", "/usr/lib/systemd/system/ssh.service")
    b.file("/etc/sysctl.d/60-app.conf", "vm.swappiness = 10\n")
    b.file("/etc/hostname", "web-1\n")
    b.file("/etc/nsswitch.conf", "passwd: files\n")
    b.directory("/etc/myapp")
    for name in ("a.conf", "b.conf", "c.conf"):
        b.file(f"/etc/myapp/{name}", f"{name}\n")

    b.file("/etc/systemd/system/app.service", "[Service]\nExecStart=/opt/app/run\n")
    for unit, target in (
        ("app.service", "multi-user"),
        ("nginx.service", "multi-user"),
        ("redis-server.service", "multi-user"),
        ("ssh.service", "multi-user"),
    ):
        b.link(f"/etc/systemd/system/{target}.target.wants/{unit}", f"/etc/systemd/system/{unit}")
    b.link("/etc/systemd/system/apt-daily.timer", "/dev/null")
    b.meta["systemd/helper-enabled.txt"] = (
        "multi-user.target.wants/nginx.service\nmulti-user.target.wants/redis-server.service\n"
        "multi-user.target.wants/ssh.service\n"
        "timers.target.wants/motd-news.timer\n"
    )
    b.link("/etc/localtime", "/usr/share/zoneinfo/Europe/London")
    b.file("/etc/locale.gen", "en_US.UTF-8 UTF-8\nen_GB.UTF-8 UTF-8\n")
    b.meta["packages/alternatives.tsv"] = (
        "editor\tmanual\t/usr/bin/vim.basic\npager\tauto\t/usr/bin/less\n"
    )

    b.file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
        "app:x:998:998::/opt/app:/usr/sbin/nologin\ndeploy:x:1001:1001::/home/deploy:/bin/bash\n",
    )
    b.file("/etc/group", "root:x:0:\nsudo:x:27:deploy\napp:x:998:\ndeploy:x:1001:\n")
    b.meta["password-status.tsv"] = "root\tlocked\ndeploy\tset\napp\tlocked\n"
    b.file(
        "/home/deploy/.ssh/authorized_keys",
        "ssh-ed25519 AAAAkey deploy@laptop\n",
        mode=0o600,
        user="deploy",
        group="deploy",
    )
    b.file("/home/deploy/.bashrc", "alias ll='ls -l'\n", user="deploy", group="deploy")
    b.file("/root/.ssh/authorized_keys", "ssh-ed25519 AAAAroot admin@laptop\n", mode=0o600)
    b.file(
        "/var/spool/cron/crontabs/deploy",
        "# DO NOT EDIT THIS FILE\nMAILTO=ops@example.com\n30 2 * * * /usr/local/bin/backup\n"
        "@reboot /opt/app/run\n",
        mode=0o600,
        user="deploy",
        group="crontab",
    )
    b.file("/usr/local/bin/backup", "#!/bin/sh\ntar -czf /tmp/x.tgz /srv\n", mode=0o755)
    b.meta["apps/binaries.tsv"] = "/usr/local/bin/tool\t1048576\t" + "ab" * 32 + "\n"
    b.meta["apps/git.tsv"] = (
        "/srv/site\tmain\t" + "c" * 40 + "\thttps://github.com/example/site.git\tdeploy\tdeploy\n"
    )
    b.meta["apps/venvs.tsv"] = (
        "/opt/app/venv\t3.12.3\tapp\tflask-3.0.0.dist-info\n/opt/app/venv\t3.12.3\tapp\tpip-24.0.dist-info\n"
    )
    b.listing += [
        "d\t755\tapp\tapp\t4096\t1700000000\t/opt/app\t",
        "f\t755\tapp\tapp\t20\t1700000000\t/opt/app/run\t",
        "d\t755\tdeploy\tdeploy\t4096\t1700000000\t/srv/site\t",
        "f\t644\tdeploy\tdeploy\t20\t1700000000\t/srv/site/index.html\t",
    ]
    b.meta["secrets.tsv"] = (
        "/etc/ssl/private/app.key\t600\troot\troot\t1700\t" + "d" * 64 + "\n"
        "/etc/ssh/ssh_host_ed25519_key\t600\troot\troot\t400\t" + "e" * 64 + "\n"
    )
    b.meta["packages/apt-history/history.log"] = (
        "Start-Date: 2021-01-01  10:00:00\nCommandline: apt-get install --no-install-recommends "
        "nginx redis-server\nInstall: nginx:amd64 (1.0), redis-server:amd64 (1.0)\n"
        "End-Date: 2021-01-01  10:00:05\n\n"
        "Start-Date: 2021-02-01  10:00:00\nCommandline: apt purge snapd\n"
        "Purge: snapd:amd64 (2.0)\nEnd-Date: 2021-02-01  10:00:05\n"
    )
    return b


@pytest.fixture
def snapshot(tmp_path):
    return Snapshot(server().write(tmp_path / "server.tar.gz"))


def test_packages_are_split(snapshot):
    analysis = Analysis(snapshot)
    plan = analysis.package_plan
    assert plan["added"] == ["docker-ce", "nginx", "redis-server"]
    assert plan["held"] == ["jq"]
    assert plan["local"] == ["internal-tool"]
    assert set(plan["image_kept"]) == {"apt", "libapt-pkg6.0", "openssh-server", "tmux", "vim"}
    assert "linux-image-6.8.0-1-generic" in analysis.platform_packages
    assert "libc6" in analysis.platform_packages
    assert analysis.third_party == {"docker-ce": "https://download.docker.com/linux/ubuntu"}
    assert analysis.removed_packages == ["snapd"]
    assert analysis.no_recommends


def test_apt_lists_missing_means_nothing_is_local(tmp_path):
    b = Builder()
    b.package("nginx", origin="").package("curl", origin="")
    b.packages["base-files"]["origin"] = ""
    analysis = Analysis(Snapshot(b.write(tmp_path / "s.tar.gz")))
    assert analysis.origins_unknown
    assert analysis.package_plan["local"] == []
    assert analysis.package_plan["added"] == ["curl", "nginx"]


def test_file_changes(snapshot):
    analysis = Analysis(snapshot)
    changes = {c.path: c for c in analysis.file_changes}
    assert changes["/etc/nginx/nginx.conf"].kind == "edited"
    assert changes["/etc/ssh/sshd_config"].reason.endswith("managed by ucf")
    assert changes["/etc/logrotate.d/apt"].removed
    assert changes["/etc/nginx/sites-available/app"].kind == "added"
    assert changes["/etc/nginx/sites-enabled/app"].entry.kind == "link"
    assert changes["/etc/app/env"].secrets == [(1, "password in a URL")]
    assert "/etc/nginx/mime.types" not in changes
    assert "/etc/hostname" not in changes
    assert "/etc/systemd/system/apt-daily.timer" not in changes
    assert "/etc/nsswitch.conf" in analysis.unchecked
    assert analysis.modified_outside_etc == ["/usr/lib/python3/dist-packages/patched.py"]
    assert analysis.services_for("/etc/nginx/sites-available/app", "nginx-common") == [
        "nginx.service"
    ]
    assert analysis.services_for("/etc/redis/redis.conf", "redis-server") == [
        "redis-server.service"
    ]


def test_baseline_removes_what_installs_create(tmp_path):
    original = server()
    original.file("/etc/generated.conf", "made by a postinst\n")
    baseline = Builder()
    baseline.package("nginx-common")
    baseline.own("nginx-common", "/etc/nginx", "/etc/nginx/nginx.conf")
    baseline.file("/etc/generated.conf", "made by a postinst\n")
    baseline.file("/etc/nsswitch.conf", "passwd: files systemd\n")
    baseline.link("/etc/nginx/sites-enabled/default", "/etc/nginx/sites-available/default")
    baseline.file("/etc/ldap/ldap.conf", "from a package the server doesn't have\n")
    baseline.own("libldap-common", "/etc/ldap", "/etc/ldap/ldap.conf")
    analysis = Analysis(
        Snapshot(original.write(tmp_path / "a.tar.gz")),
        Snapshot(baseline.write(tmp_path / "b.tar.gz")),
    )
    changes = {c.path: c for c in analysis.file_changes}
    assert "/etc/generated.conf" not in changes
    assert (
        changes["/etc/nsswitch.conf"].reason
        == "differs from a fresh install with the same packages"
    )
    assert changes["/etc/nginx/sites-enabled/default"].removed
    assert "/etc/ldap/ldap.conf" not in changes


def test_accounts_units_and_settings(snapshot):
    analysis = Analysis(snapshot)
    users = {u.account.name: u for u in analysis.user_changes}
    assert set(users) == {"root", "app", "deploy"}
    assert users["deploy"].new and users["deploy"].pin_uid and users["deploy"].password == "set"
    assert users["deploy"].groups == ["sudo"]
    assert users["app"].new and not users["app"].pin_uid
    assert not users["root"].new and users["root"].keys == ["ssh-ed25519 AAAAroot admin@laptop"]
    assert [g.name for g in analysis.group_changes] == ["app", "deploy"]
    assert analysis.unit_changes == {
        "enabled": ["app.service"],
        "disabled": ["motd-news.timer"],
        "masked": ["apt-daily.timer"],
    }
    entries, env = analysis.cron_entries
    assert [(e.user, e.schedule, e.command) for e in entries] == [
        ("deploy", ["30", "2", "*", "*", "*"], "/usr/local/bin/backup"),
        ("deploy", ["@reboot"], "/opt/app/run"),
    ]
    assert env == ["deploy: MAILTO=ops@example.com"]
    assert analysis.timezone == "Europe/London"
    assert analysis.locales == ["en_GB.UTF-8"]
    assert analysis.alternatives == {"editor": "/usr/bin/vim.basic"}
    assert [s.path for s in analysis.secret_files] == ["/etc/ssl/private/app.key"]
    assert analysis.not_converted[0]["path"] == "/opt/app"


def test_generated_deploy(tmp_path, snapshot, check_calls):
    output = tmp_path / "out"
    assert generate_deploy.main([str(snapshot.path), "--output-dir", str(output)]) == 0
    deploy = (output / "deploy.py").read_text()
    packages = (output / "packages.py").read_text()
    report = json.loads((output / "report.json").read_text())
    for source in (deploy, packages):
        compile(source, "deploy.py", "exec")
        assert check_calls(source) == []

    assert 'packages=["docker-ce", "nginx", "redis-server"]' in packages
    assert "no_recommends=True" in packages
    assert '"jq=1.7.1"' in packages
    assert 'packages=["snapd"], present=False' in packages

    # Secrets never reach files/, and each one is a TODO
    env = (output / "files/etc/app/env").read_text()
    assert "hunter2" not in env and REDACTED in env
    assert sum("/etc/app/env line 1" in t for t in report["todos"]) == 1
    assert any("/etc/ssl/private/app.key" in t for t in report["todos"])
    # Their hashes stay in report.json, which isn't committed
    assert "d" * 64 not in deploy and report["not_copied"]["/etc/ssl/private/app.key"] == "d" * 64
    assert any("internal-tool" in t for t in report["todos"])
    assert any("/usr/local/bin/tool" in t for t in report["todos"])
    assert any("deploy has a password" in t for t in report["todos"])
    assert report["counts"]["todo"] == len(report["todos"]) == deploy.count("TODO(\n")

    assert 'files.sync(\n    name="Upload /etc/myapp"' in deploy
    assert 'group="app"' in deploy
    assert "server.user_authorized_keys(" in deploy
    assert "uid=1001" in deploy
    assert 'files.link(\n    name="Set the timezone to Europe/London"' in deploy
    assert "update-alternatives --set editor /usr/bin/vim.basic" in deploy
    assert 'special_time="@reboot"' in deploy
    assert 'git.repo(\n    name="Clone /srv/site"' in deploy
    assert '"flask==3.0.0"' in deploy and '_su_shell="/bin/sh"' in deploy
    assert 'files.link(\n    name="Mask apt-daily.timer"' in deploy
    assert "manage_services" not in deploy
    assert '\nsystemd.service(\n    name="Reload nginx.service when its config changes"' in deploy
    assert "Reload nginx.service when its config changes" in deploy
    assert "Restart redis-server.service" not in deploy
    assert "Reload ssh.service when its config changes" in deploy
    assert 'commands=["sysctl --system"]' in deploy
    assert any("MAILTO" in n for n in report["notes"])
    assert any("patched.py" in n for n in report["notes"])
    assert (output / ".gitignore").read_text() == "baseline.tar.gz\n.rebuilt.tar.gz\nreport.json\n"


def test_compare_lists_what_the_rebuild_misses(tmp_path, snapshot):
    analysis = Analysis(snapshot)
    rebuilt = server()
    del rebuilt.packages["redis-server"]
    rebuilt.file("/etc/nginx/nginx.conf", "worker_processes 4;\n", mode=0o600)
    del rebuilt.members["/etc/nginx/sites-available/app"]
    rebuilt.link("/etc/localtime", "/usr/share/zoneinfo/Etc/UTC")
    rebuilt.listing = rebuilt.listing[:1]
    result = check_rebuild.compare(analysis, Snapshot(rebuilt.write(tmp_path / "r.tar.gz")))
    assert result["missing"]["packages"] == ["redis-server isn't installed"]
    assert sorted(result["missing"]["files"]) == [
        "/etc/nginx/nginx.conf: mode 600, not 644",
        "/etc/nginx/sites-available/app: missing",
    ]
    assert result["missing"]["settings"] == ["timezone is UTC, not Europe/London"]
    assert result["not_converted"] == [
        "/opt/app: 1 of 1 files aren't in the rebuild (/opt/app/run)"
    ]
    assert result["not_checked"] == ["units enabled or disabled (no systemd)"]


def test_compare_ignores_spacing_in_cron_jobs(tmp_path):
    crontab = "/var/spool/cron/crontabs/root"
    jobs = "0 3 * * *  /usr/local/bin/backup\t--full\n@reboot\t/usr/local/bin/start\n"
    b = Builder().file(crontab, jobs, mode=0o600)
    analysis = Analysis(Snapshot(b.write(tmp_path / "s.tar.gz")))
    assert analysis.cron_entries[0][1].schedule == ["@reboot"]
    rebuilt = Builder().file(
        crontab,
        "0 3 * * * /usr/local/bin/backup --full\n@reboot /usr/local/bin/start\n",
        mode=0o600,
    )
    result = check_rebuild.compare(analysis, Snapshot(rebuilt.write(tmp_path / "r.tar.gz")))
    assert "cron" not in result["missing"]
    rebuilt = Builder().file(crontab, "0 4 * * * /usr/local/bin/backup --full\n", mode=0o600)
    result = check_rebuild.compare(analysis, Snapshot(rebuilt.write(tmp_path / "r.tar.gz")))
    assert result["missing"]["cron"] == [
        "root: 0 3 * * * /usr/local/bin/backup\t--full",
        "root: @reboot /usr/local/bin/start",
    ]


def test_compare_matching_rebuild(tmp_path, snapshot):
    rebuilt = Snapshot(server().write(tmp_path / "r.tar.gz"))
    result = check_rebuild.compare(Analysis(snapshot), rebuilt)
    assert result["missing"] == {}
    assert result["not_converted"] == [] and result["extra_packages"] == []


def test_add_to_snapshot(tmp_path, snapshot):
    path = tmp_path / "copy.tar.gz"
    path.write_bytes(snapshot.path.read_bytes())
    check_rebuild.add_to_snapshot(path, "snapshot/packages/image-before.txt", b"apt\nbash\n")
    assert Snapshot(path).image_packages_before == {"apt", "bash"}


@pytest.mark.parametrize(
    "line, redacted",
    [
        ("password = hunter2!", f"password = {REDACTED}"),
        ("export DB_PASSWORD='s3cr3t-x'", f"export DB_PASSWORD='{REDACTED}'"),
        ("url: postgres://app:longpass@db/app", f"url: postgres://app:{REDACTED}@db/app"),
        ('api_key: "abcd1234"', f'api_key: "{REDACTED}"'),
        ("PasswordAuthentication no", "PasswordAuthentication no"),
        ("token = $TOKEN", "token = $TOKEN"),
        ("# password = commented", f"# password = {REDACTED}"),
        ("# requirepass OldProdRedisPw77", f"# requirepass {REDACTED}"),
        ("secret_key: none", "secret_key: none"),
        ("password = !Xk9#mQ2v", f"password = {REDACTED}"),
        ("password = Pa$$w0rd99", f"password = {REDACTED}"),
        ("password = abcd,efghij", f"password = {REDACTED}"),
        ('password = "correct horse battery"', f'password = "{REDACTED}"'),
        ("password=aaaa1111 token=bbbb2222", f"password={REDACTED} token={REDACTED}"),
        ("PGPASSWORD=hunter2hunter2", f"PGPASSWORD={REDACTED}"),
        ("define('DB_PASSWORD', 'hunter2');", f"define('DB_PASSWORD', '{REDACTED}');"),
        ("requirepass hunter2hunter2", f"requirepass {REDACTED}"),
        ("machine x login bob password hunter2", f"machine x login bob password {REDACTED}"),
        ("mysqldump -uroot -phunter2 db", f"mysqldump -uroot -p{REDACTED} db"),
        ("curl -u bob:hunter2 https://x", f"curl -u bob:{REDACTED} https://x"),
        ("Authorization: Bearer eyJhbGciOi", f"Authorization: Bearer {REDACTED}"),
        (
            "//nas/share /mnt cifs username=bob,password=hunter2,uid=1000 0 0",
            f"//nas/share /mnt cifs username=bob,password={REDACTED},uid=1000 0 0",
        ),
        ("password_file = /etc/app/pass", "password_file = /etc/app/pass"),
        ("password_encryption = scram-sha-256", "password_encryption = scram-sha-256"),
        (
            "password\trequisite\tpam_pwquality.so retry=3",
            "password\trequisite\tpam_pwquality.so retry=3",
        ),
        ("ssh -p2222 host && mkdir -p /srv", "ssh -p2222 host && mkdir -p /srv"),
        ("deploy ALL=(ALL) NOPASSWD: SETENV: /x", "deploy ALL=(ALL) NOPASSWD: SETENV: /x"),
        ("passwd: files systemd", "passwd: files systemd"),
        ('ch="${PWD:i:1}"', 'ch="${PWD:i:1}"'),
        (f"root:{SHA512_CRYPT}:19000:0:99999:7:::", f"root:$6${REDACTED}:19000:0:99999:7:::"),
        ("admin:$apr1$Qz1x$7yJ9mWmM8vYb4lWQhXKZr/", f"admin:$apr1${REDACTED}"),
        ("bob:$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", f"bob:$2y${REDACTED}"),
        ("app:$y$j9T$F5Jx5fExrKuPp53xLKQ..1$X3DX6M94c7o.9agCG9G317f", f"app:$y${REDACTED}"),
        ('echo "$1$2" "$5$HOME"', 'echo "$1$2" "$5$HOME"'),
        (
            f"git clone https://{TOKEN}@github.com/o/r",
            f"git clone https://{REDACTED}@github.com/o/r",
        ),
        (
            f'[url "https://{TOKEN}:x-oauth-basic@github.com/"]',
            f'[url "https://{REDACTED}:{REDACTED}@github.com/"]',
        ),
        ("url = ssh://git@github.com/o/r.git", "url = ssh://git@github.com/o/r.git"),
        ("https://registry.example.com:5000/v2/", "https://registry.example.com:5000/v2/"),
        (
            'key "rndc-key" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0"; };',
            'key "rndc-key" { algorithm hmac-sha256; secret "' + REDACTED + '"; };',
        ),
        ('\tsecret "c2VjcmV0c2VjcmV0";', f'\tsecret "{REDACTED}";'),
        ("secret static.key 0", "secret static.key 0"),
        (
            "ssh://deploy-production@git.example.com/app.git",
            "ssh://deploy-production@git.example.com/app.git",
        ),
        (
            "postgres://application_readonly@db.internal/app",
            "postgres://application_readonly@db.internal/app",
        ),
        ('mv "$1" "$1$BACKUP_DIRECTORY_SUFFIX"', 'mv "$1" "$1$BACKUP_DIRECTORY_SUFFIX"'),
        (
            "bob:{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$" + "B" * 43,
            f"bob:{REDACTED}",
        ),
        ("bob:{SSHA512}" + "C" * 96, f"bob:{REDACTED}"),
        ("bob:{SHA256}" + "D" * 43, f"bob:{REDACTED}"),
        ("checksum {SHA256}" + "0" * 64, "checksum {SHA256}" + "0" * 64),
        (f"GITHUB_PAT={TOKEN}", f"GITHUB_PAT={REDACTED}"),
        ("GITLAB=glpat-" + "b" * 20, f"GITLAB={REDACTED}"),
        ("SLACK=xoxb-1234567890-abcdefghij", f"SLACK={REDACTED}"),
        ("STRIPE=sk_live_" + "c" * 24, f"STRIPE={REDACTED}"),
        ("aws_id AKIAIOSFODNN7EXAMPLE", f"aws_id {REDACTED}"),
        ("AGE-SECRET-KEY-1" + "Q" * 58, REDACTED),
        ("    auth_pass s3cr3tpw", f"    auth_pass {REDACTED}"),
        ("$dbpass='hunter2hunter2';", f"$dbpass='{REDACTED}';"),
        ("dbc_dbpass='hunter2hunter2'", f"dbc_dbpass='{REDACTED}'"),
        (
            "ssl_key = </etc/dovecot/private/dovecot.key",
            "ssl_key = </etc/dovecot/private/dovecot.key",
        ),
        (
            "smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd",
            "smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd",
        ),
        (
            "PresharedKey = /UwcSPg38hW/D9Y3tcS1FOV0K1wuURMbS0sesJEP5ak=",
            f"PresharedKey = {REDACTED}",
        ),
        ("PrivateKey=yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", f"PrivateKey={REDACTED}"),
        (
            '{"auths": {"r.io": {"auth": "Ym9iOmh1bnRlcjI="}}}',
            f'{{"auths": {{"r.io": {{"auth": "{REDACTED}"}}}}}}',
        ),
        (
            "REDIS_URL=redis://:hunter2hunter2@localhost/0",
            f"REDIS_URL=redis://:{REDACTED}@localhost/0",
        ),
        ("APP_KEY=base64:2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA=", f"APP_KEY={REDACTED}"),
        ("define('NONCE_SALT', 'kjh23kj4h23kj4h');", f"define('NONCE_SALT', '{REDACTED}');"),
        ("DB_PASSWORD=$ecretDbPw2024", f"DB_PASSWORD={REDACTED}"),
        ("token = $HOME/x", "token = $HOME/x"),
        ("private_key = $dir/private/cakey.pem", "private_key = $dir/private/cakey.pem"),
        ("secret = $insta::secret", "secret = $insta::secret"),
        ("password ${DB_PASSWORD}", "password ${DB_PASSWORD}"),
        (
            "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
            "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
        ),
        (
            "WG_PUBLIC_KEY=xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
            "WG_PUBLIC_KEY=xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
        ),
        (
            "ssl_certificate_key /etc/ssl/private/x.key;",
            "ssl_certificate_key /etc/ssl/private/x.key;",
        ),
        ('"auth": "${REGISTRY_AUTH}"', '"auth": "${REGISTRY_AUTH}"'),
        ("auth required pam_unix.so", "auth required pam_unix.so"),
        ("redis://localhost:6379/0", "redis://localhost:6379/0"),
        (
            "encryption_passphrase: correct horse battery staple",
            f"encryption_passphrase: {REDACTED}",
        ),
        ("db_password: my long pass phrase", f"db_password: {REDACTED}"),
        ("password = hunter2 hunter3;", f"password = {REDACTED};"),
        ("PGPASSWORD=hunter2 pg_dump db", f"PGPASSWORD={REDACTED} pg_dump db"),
        ("passwd: files systemd # local", "passwd: files systemd # local"),
        ("password = none # disabled", "password = none # disabled"),
        ("token_ttl: 1h # one hour", "token_ttl: 1h # one hour"),
        ("chpasswd: { expire: False }", "chpasswd: { expire: False }"),
        ("password: hunter2 x # rotate yearly", f"password: {REDACTED} # rotate yearly"),
        ("password = changeme  ; default", f"password = {REDACTED}  ; default"),
        ('{"password": "abc\\"defghi"}', f'{{"password": "{REDACTED}"}}'),
        ("pg_dump --no-password --format=custom db", "pg_dump --no-password --format=custom db"),
        ("mysql --skip-password --database=app", "mysql --skip-password --database=app"),
        (
            "ansible-playbook --ask-vault-pass site.yml",
            "ansible-playbook --ask-vault-pass site.yml",
        ),
        ("ansible-playbook --ask-become-pass x.yml", "ansible-playbook --ask-become-pass x.yml"),
        ("app --password --verbose", "app --password --verbose"),
        ("app --api-token=abcd1234 run", f"app --api-token={REDACTED} run"),
        ("define('DB_PASSWORD', 'it\\'s my secret');", f"define('DB_PASSWORD', '{REDACTED}');"),
        ("password = 'abcdef\\'gh ij'", f"password = '{REDACTED}'"),
        ('fastcgi_param DB_PASSWORD "s3cretfcgi";', f'fastcgi_param DB_PASSWORD "{REDACTED}";'),
        ("fastcgi_param APP_SECRET s3cretfcgi2;", f"fastcgi_param APP_SECRET {REDACTED};"),
        ("SetEnv DB_PASSWORD s3cretapache", f"SetEnv DB_PASSWORD {REDACTED}"),
        ("  .dockerconfigjson: eyJhdXRocyI6e30=", f"  .dockerconfigjson: {REDACTED}"),
        ("    stats auth admin:hapr0xyPw", f"    stats auth admin:{REDACTED}"),
        ("user bob insecure-password hapr0xyPw", f"user bob insecure-password {REDACTED}"),
        ("PASSWORD_RESET_TIMEOUT = 259200", "PASSWORD_RESET_TIMEOUT = 259200"),
        ("token = make_token(user)", "token = make_token(user)"),
        ("DB_PASSWORD = env('DB_PW', 'fallbackpw')", f"DB_PASSWORD = {REDACTED}"),
        ("PASSWORD_STORE_X_SELECTION=primary", "PASSWORD_STORE_X_SELECTION=primary"),
        # Directives with nothing but a secret, XML, and forms with a value of their own
        ('    Password "C0llectd-My5ql"', f'    Password "{REDACTED}"'),
        ("remote_password Br1dge-Mqtt-pw", f"remote_password {REDACTED}"),
        ('  AuthLDAPBindPassword "Ap4che-Ld4p-pw"', f'  AuthLDAPBindPassword "{REDACTED}"'),
        ("  <password>N3xus-D3ploy!</password>", f"  <password>{REDACTED}</password>"),
        ("sentinel auth-pass mymaster S3ntinel-pw", f"sentinel auth-pass mymaster {REDACTED}"),
        ('password = """pgS3cret#with;hash"""', f'password = """{REDACTED}"""'),
        ("db.password=${DB_PASSWORD:Spr1ng-pw}", f"db.password={REDACTED}"),
        ("db.password=${DB_PASSWORD}", "db.password=${DB_PASSWORD}"),
        ("GPG_PW='Duply-Gpg-Pass-77'", f"GPG_PW='{REDACTED}'"),
        ("_auth = ZGVwbG95OlMzY3JldA==", f"_auth = {REDACTED}"),
        ("auth SHA256", "auth SHA256"),
        # user:password@ wherever it is, and DSNs of other shapes
        (
            'servers = ["telegraf:Tgr4f-My5ql@tcp(127.0.0.1:3306)/"]',
            f'servers = ["telegraf:{REDACTED}@tcp(127.0.0.1:3306)/"]',
        ),
        (
            "URL=postgres://app:Pa55@w0rd!x@db:5432/app",
            f"URL=postgres://app:{REDACTED}@db:5432/app",
        ),
        ("rua=mailto:dmarc@example.com", "rua=mailto:dmarc@example.com"),
        ("hide mysql_servers = localhost/mail/exim/Ex1m-pw", f"hide mysql_servers = {REDACTED}"),
        (
            "cache_peer up parent 3128 0 login=proxy:Sq1d-Up5",
            f"cache_peer up parent 3128 0 login=proxy:{REDACTED}",
        ),
        ("maps = static:apikey:SG.Ab1Cd2Ef3Gh4.Ij5Kl6Mn7", f"maps = static:apikey:{REDACTED}"),
        # Keys and hashes recognised by their shape
        ('encrypt = "pUqJrVyVRj5jsiYEkM/tFQYfWyJIv4s3XkvDwy7Cu5s="', f'encrypt = "{REDACTED}"'),
        (
            "url: 'https://hooks.slack.com/services/T0/B0/XyZ123abc'",
            f"url: 'https://hooks.slack.com/services/{REDACTED}'",
        ),
        (
            "alice@x:{PLAIN}Al1ce-Ma1l-pw:5000:5000::/var/mail::",
            f"alice@x:{REDACTED}:5000:5000::/var/mail::",
        ),
        ("bob:{CRAM-MD5}e02d374fde0dc75a17a5:5000", f"bob:{REDACTED}:5000"),
        (
            "alice:1001:" + "X" * 32 + ":8846F7EAEE8FB117AD06BDD830B7586C:[U]:",
            f"alice:1001:{REDACTED}:[U]:",
        ),
        (
            "password_pbkdf2 admin grub.pbkdf2.sha512.10000.9290F7.C7A9D3",
            f"password_pbkdf2 admin {REDACTED}",
        ),
        # Not secrets
        (
            'proxy_set_header Authorization "Bearer $upstream_token";',
            'proxy_set_header Authorization "Bearer $upstream_token";',
        ),
        (
            'mysqldump -u backup -p"$db_pass" --all-databases',
            'mysqldump -u backup -p"$db_pass" --all-databases',
        ),
        (
            "auth required pam_ga.so secret=/var/lib/ga/${USER}",
            "auth required pam_ga.so secret=/var/lib/ga/${USER}",
        ),
        (
            "password_query = SELECT password FROM users",
            "password_query = SELECT password FROM users",
        ),
        ("PASSWORD_HASH_ALGO = pbkdf2", "PASSWORD_HASH_ALGO = pbkdf2"),
        ("PASSWORD_COMPLEXITY = lower,upper,digit", "PASSWORD_COMPLEXITY = lower,upper,digit"),
        ("$config['smtp_pass'] = '%p';", "$config['smtp_pass'] = '%p';"),
        ("ssl_key = server-key.pem", "ssl_key = server-key.pem"),
        (
            "failregex = ^.*Invalid password: user=\\S+ ip=<HOST>$",
            "failregex = ^.*Invalid password: user=\\S+ ip=<HOST>$",
        ),
        ("db_pass=$(cat /etc/backup/mysql.pw)", "db_pass=$(cat /etc/backup/mysql.pw)"),
        (
            "DB_PASSWORD=correct horse battery staple",
            f"DB_PASSWORD={REDACTED} horse battery staple",
        ),
        ('<Connector keystorePass="changeit" />', f'<Connector keystorePass="{REDACTED}" />'),
        ("truststorePass=changeit", f"truststorePass={REDACTED}"),
        ("isPassive=true", "isPassive=true"),
        ("rocommunity s3cretcomm default", f"rocommunity {REDACTED} default"),
        ("rocommunity public default -V systemonly", "rocommunity public default -V systemonly"),
        ("com2sec readonly default s3cretcomm", f"com2sec readonly default {REDACTED}"),
        ("user alice on >hunter2pw ~* +@all", f"user alice on >{REDACTED} ~* +@all"),
        ("user bob on #" + "a" * 64 + " ~*", f"user bob on #{REDACTED} ~*"),
        ("user default on nopass ~* +@all", "user default on nopass ~* +@all"),
        ("user www-data;", "user www-data;"),
        (
            'proxy_set_header Authorization "Basic dXNlcjpwYXNz";',
            f'proxy_set_header Authorization "Basic {REDACTED}";',
        ),
        ("app --db-password hunter2pw serve", f"app --db-password {REDACTED} serve"),
        # Commands that take a secret in a form of their own
        ("docker login -u bot -p Dkr-7731 reg.x", f"docker login -u bot -p {REDACTED} reg.x"),
        ("influx -username a -password Inf-31x", f"influx -username a -password {REDACTED}"),
        ("keytool -storepass Ks-44xx -noprompt", f"keytool -storepass {REDACTED} -noprompt"),
        ("openssl pkcs12 -passin pass:Pk-12xx", f"openssl pkcs12 -passin pass:{REDACTED}"),
        ("tailscale up --authkey=tskey-auth-k8x", f"tailscale up --authkey={REDACTED}"),
        ("ngrok tcp 22 --authtoken 2Xk9mQ2vLp8", f"ngrok tcp 22 --authtoken {REDACTED}"),
        ("ngrok config add-authtoken 2Xk9mQ2vLp8", f"ngrok config add-authtoken {REDACTED}"),
        (
            "aws configure set aws_secret_access_key Wq8xR2mN9v/Lp4t",
            f"aws configure set aws_secret_access_key {REDACTED}",
        ),
        (
            "psql -c \"ALTER ROLE app WITH LOGIN PASSWORD 'Pg-5531';\"",
            f"psql -c \"ALTER ROLE app WITH LOGIN PASSWORD '{REDACTED}';\"",
        ),
        (
            "mysqladmin -u root password 'new-password'",
            "mysqladmin -u root password 'new-password'",
        ),
        ("curl -H 'X-Api-Key: 9c8b7a6f5e4d' x", f"curl -H 'X-Api-Key: {REDACTED}' x"),
        ('curl -H "X-Auth-Token: 5e4d3c2b1a0f" x', f'curl -H "X-Auth-Token: {REDACTED}" x'),
        (
            "httpHeaderValue1: 'Bearer eyJrIjoiT0tTcG1pUlY2'",
            f"httpHeaderValue1: 'Bearer {REDACTED}'",
        ),
        (
            "curl https://api.telegram.org/bot7012345678:AAFh3kQ9xZ2vB8nM1cL5pR7tW0yE4uI6oA3/x",
            f"curl https://api.telegram.org/bot7012345678:{REDACTED}",
        ),
        (
            "curl 'https://x/geo?address=$1&key=AIzaSyD8k2m9Q'",
            f"curl 'https://x/geo?address=$1&key={REDACTED}'",
        ),
        (
            "azcopy copy /b 'https://x/n?sv=2022&sig=Qm9vYmFyU2lnbmF0dXJlMTIzNDU2Nzg5MA%3D'",
            f"azcopy copy /b 'https://x/n?sv=2022&sig={REDACTED}%3D'",
        ),
        # Keys, and values, in more forms
        ("app.jwt.signing-key=Jw7SgnK3y-9f8e", f"app.jwt.signing-key={REDACTED}"),
        ('"integrationKey": "9a8b7c6d5e4f"', f'"integrationKey": "{REDACTED}"'),
        ('"partitionKey": "tenant_id"', '"partitionKey": "tenant_id"'),
        ("secret=58274913", f"secret={REDACTED}"),
        ("password_min_length = 12345", "password_min_length = 12345"),
        ('api_tokens = ["tok_a1b2c3", "tok_d4e5f6"]', f'api_tokens = ["{REDACTED}", "{REDACTED}"]'),
        ("password = S3cret(2024)", f"password = {REDACTED}"),
        ("pass varchar(64) NOT NULL default '',", "pass varchar(64) NOT NULL default '',"),
        (
            '<property name="password" value="SprXml-6631"/>',
            f'<property name="password" value="{REDACTED}"/>',
        ),
        (
            '<entry key="db.password">Jx-4413</entry>',
            f'<entry key="db.password">{REDACTED}</entry>',
        ),
        ('setKey("MXNeLFWHUe4363BBKrY06cAsH8NW=")', f'setKey("{REDACTED}")'),
        ("-A ufw6-before-input -i lo -j ACCEPT", "-A ufw6-before-input -i lo -j ACCEPT"),
    ],
)
def test_redact(line, redacted):
    assert redact(line + "\n")[0] == redacted + "\n"


def generate(tmp_path, check_calls, original, baseline=None):
    output = tmp_path / "out"
    args = [str(original.write(tmp_path / "s.tar.gz")), "--output-dir", str(output)]
    if baseline is not None:
        args += ["--baseline", str(baseline.write(tmp_path / "b.tar.gz"))]
    assert generate_deploy.main(args) == 0
    deploy, packages = (output / "deploy.py").read_text(), (output / "packages.py").read_text()
    for source in (deploy, packages):
        compile(source, "deploy.py", "exec")
        assert check_calls(source) == []
    return deploy, packages, json.loads((output / "report.json").read_text())


def test_locales_are_enabled_without_server_locale(tmp_path, check_calls):
    """server.locale raises while pyinfra plans the deploy on a new server, where
    /etc/locale.gen only appears once the locales package is installed."""
    b = Builder().file(
        "/etc/locale.gen",
        "# en_US.UTF-8 UTF-8\nen_GB.UTF-8  UTF-8\nca_ES.UTF-8@valencia UTF-8\n",
    )
    deploy, _, _ = generate(tmp_path, check_calls, b)
    assert "server.locale" not in deploy
    calls = {}
    for node in ast.walk(ast.parse(deploy)):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            kwargs = {k.arg: ast.literal_eval(k.value) for k in node.value.keywords}
            calls[node.targets[0].id] = (ast.unparse(node.value.func), kwargs)
    edits = {var: kw for var, (call, kw) in calls.items() if call == "files.line"}
    lines = {kw["replace"]: kw["line"] for kw in edits.values()}
    assert set(lines) == {"en_GB.UTF-8 UTF-8", "ca_ES.UTF-8@valencia UTF-8"}
    for line, pattern in lines.items():
        assert re.fullmatch(pattern, line) and not re.fullmatch(pattern, "# " + line)
        assert not re.fullmatch(pattern, line.replace(".", "x"))
    generate_locales = re.search(r"server\.shell\(.*?\)\n", deploy, re.S)[0]
    assert '"locale-gen"' in generate_locales
    assert all(var in generate_locales for var in edits)


def test_alias_records_arent_disabled_units(tmp_path):
    b = Builder()
    for unit, alias in (("ssh.service", "sshd.service"), ("rsyslog.service", "syslog.service")):
        b.link(f"/etc/systemd/system/multi-user.target.wants/{unit}", f"/lib/systemd/system/{unit}")
        b.link(f"/etc/systemd/system/{alias}", f"/lib/systemd/system/{unit}")
    b.link("/etc/systemd/system/ssh.service.requires/ssh.socket", "/lib/systemd/system/ssh.socket")
    b.meta["systemd/helper-enabled.txt"] = (
        "multi-user.target.wants/ssh.service\nsshd.service\nssh.service.requires/ssh.socket\n"
        "multi-user.target.wants/rsyslog.service\nsyslog.service\n"
        "dbus-org.freedesktop.resolve1.service\n"
    )
    assert Analysis(Snapshot(b.write(tmp_path / "s.tar.gz"))).unit_changes["disabled"] == []


KUBECONFIG = (
    "client-key-data: "
    + base64.b64encode(
        b"-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"
    ).decode()
)


@pytest.mark.parametrize(
    "data, private",
    [
        (KUBECONFIG, True),
        ("-----BEGIN PRIVATE KEY-----\nMIIE\n", True),
        ("-----BEGIN OpenVPN Static key V1-----\n0f1e2d3c\n", True),
        ("-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQINBF\n", False),
        ('{"crv":"P-256","d":"' + "k" * 43 + '","kid":"X","kty":"EC","x":"y"}', True),
        ('{\n  "kty": "EC",\n  "d": "' + "k" * 43 + '"\n}\n', True),
        ('{"crv":"P-256","kty":"EC","x":"' + "k" * 43 + '"}', False),
        ('{"panels":[{"d":"' + "a" * 30 + '"}]}', False),
    ],
)
def test_snapshot_sh_finds_private_keys_in_files(tmp_path, data, private):
    keys = re.search(r"^KEYS='.*'$", check_rebuild.SNAPSHOT_SH.read_text(), re.M).group(0)
    (tmp_path / "file").write_text(data)
    shell = f'{keys}\ngrep -qE -e "$KEYS" "$1"'
    found = subprocess.run(["sh", "-c", shell, "sh", str(tmp_path / "file")]).returncode == 0
    assert found == private
    entry = Snapshot(Builder().file("/etc/x", data).write(tmp_path / "s.tar.gz")).file("/etc/x")
    assert bool(secret_file(entry)) == private


MOSQUITTO_HASH = "$7$101$Hx8Z0S8Ym+Lb2eG1$4Nx3x0W+9uPq/7YkT2cVb8nM5lK3jH1gF0dS9aP8oI7uY6t+w=="


def test_password_hashes_never_reach_the_deploy(tmp_path, check_calls):
    """Hashes in base64 have + in them, which crypt's alphabet doesn't."""
    b = Builder().file("/etc/dovecot/users", f"bob:{SHA512_CRYPT}\n", mode=0o640, group="dovecot")
    b.file("/etc/mosquitto/passwd", f"sensor:{MOSQUITTO_HASH}\n", mode=0o640, group="mosquitto")
    b.meta["secrets.tsv"] = "".join(
        f"{path}\t640\troot\tshadow\t1000\t{'e' * 64}\n"
        for path in ("/etc/shadow", "/etc/shadow.bak", "/etc/shadowsocks.json")
    )
    analysis = Analysis(Snapshot(b.write(tmp_path / "s.tar.gz")))
    assert [e.path for e in analysis.password_backups] == ["/etc/shadow.bak"]
    assert [e.path for e in analysis.secret_files] == ["/etc/shadowsocks.json"]
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    for path in (tmp_path / "out").rglob("*"):
        text = "" if path.is_dir() else path.read_text()
        assert not any(part in text for part in ("A" * 86, "Hx8Z0S8Ym", "4Nx3x0W"))
    assert (tmp_path / "out/files/etc/mosquitto/passwd").read_text() == f"sensor:$7${REDACTED}\n"
    todos = report["todos"]
    assert not any(t.startswith("/etc/shadow ") for t in todos)
    assert any(t.startswith("/etc/shadow.bak looks like a backup of the password") for t in todos)
    assert any(t.startswith("/etc/dovecot/users line 1 ") and "password hash" in t for t in todos)
    assert (tmp_path / "out/files/etc/dovecot/users").read_text() == f"bob:$6${REDACTED}\n"


def test_public_keyrings_are_kept(tmp_path, check_calls):
    key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQINBF\n-----END PGP PUBLIC KEY BLOCK-----\n"
    b = Builder().file("/etc/apt/keyrings/vendor.keyring", key)
    _deploy, packages, _report = generate(tmp_path, check_calls, b)
    assert (tmp_path / "out/files/etc/apt/keyrings/vendor.keyring").read_text() == key
    assert 'dest="/etc/apt/keyrings/vendor.keyring"' in packages


def test_snapshot_sh_secret_names():
    script = check_rebuild.SNAPSHOT_SH.read_text()
    definitions = re.search(r"^SECRET_NAMES=.*?^}\n", script, re.M | re.S).group(0)
    secrets = [
        "/etc/shadow",
        "/etc/shadow.bak",
        "/etc/gshadow-",
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/dropbear/initramfs/dropbear_rsa_host_key",
        "/etc/ceph/ceph.client.admin.keyring",
        "/etc/secrets/db.env",
        "/etc/nginx/.htpasswd",
        "/etc/app/server.key",
        "/etc/zabbix/zabbix_agentd.psk",
        "/etc/apt/auth.conf",
        "/etc/apt/auth.conf.d/vendor.conf",
        "/etc/msmtprc",
        "/etc/ssmtp/ssmtp.conf",
        "/etc/krb5kdc/stash",
        "/etc/pki/nssdb/key4.db",
        "/etc/pki/tls/private/localhost.pem",
        "/etc/sops/age/keys.txt",
        "/etc/exim4/passwd.client",
        "/etc/app/keystore.p12",
        "/etc/ldap.secret",
        "/etc/pam_ldap.secret",
        "/etc/chef/encrypted_data_bag_secret",
        "/etc/app/site.PFX",
        "/etc/App/Server.KEY",
        "/etc/SSL/Private/web.pem",
    ]
    kept = [
        "/etc/apt/apt.conf.d/20auto-upgrades",
        "/etc/pki/tls/certs/localhost.crt",
        "/etc/keys.txt",
        "/etc/nginx/nginx.conf",
        "/etc/ssh/ssh_host_ed25519_key.pub",
        "/etc/apt/keyrings/vendor.keyring",
        "/home/bob/.bashrc",
        "/etc/app/secret.conf",
    ]
    shell = f'{definitions}for path; do if secret_name "$path"; then echo "$path"; fi; done\n'
    result = subprocess.run(
        ["sh", "-fc", shell, "sh", *secrets, *kept], capture_output=True, text=True, check=True
    )
    assert result.stdout.split() == secrets


def test_snapshot_sh_gives_tar_the_secret_names_before_no_wildcards():
    script = check_rebuild.SNAPSHOT_SH.read_text()
    tar = script[script.index("\ntar ") :]
    assert tar.index("--anchored --wildcards $(printf ' --exclude=%s' $SECRET_NAMES)") < tar.index(
        "--no-wildcards --exclude-from="
    )


def test_secrets_outside_config_files_are_redacted(tmp_path, check_calls):
    b = Builder()
    b.members["/etc/app/app.ini"] = dict(
        kind="file",
        data="; f\xfcr app\npassword = hunter2hunter2\n".encode("latin-1"),
        mode=0o640,
        user="root",
        group="root",
    )
    b.file("/etc/app/cache.db", "\0hunter2hunter2")
    b.file(
        "/var/spool/cron/crontabs/root",
        "DB_PASSWORD=hunter2hunter2\n0 3 * * * mysqldump -phunter2hunter2 db\n",
        mode=0o600,
    )
    b.file("/etc/fstab", "//nas/share /mnt/nas cifs username=bob,password=hunter2hunter2 0 0\n")
    b.meta["info"] = "snapshot_version=1\nfamily=debian\nhostname=web-1\nsystemd_running=yes\n"
    b.meta["runtime/ps.txt"] = "42 1 root 90000 /opt/worker --token=hunter2hunter2\n"
    b.meta["runtime/cgroups.tsv"] = "42\t/user.slice/user-0.slice/session-1.scope\n"
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    for path in [tmp_path / "out/report.json", *(tmp_path / "out").rglob("*.py")]:
        assert b"hunter2" not in path.read_bytes()
    assert (tmp_path / "out/files/etc/app/app.ini").read_bytes() == (
        f"; f\xfcr app\npassword = {REDACTED}\n".encode("latin-1")
    )
    assert not (tmp_path / "out/files/etc/app/cache.db").exists()
    todos = "\n".join(report["todos"])
    assert "app.ini line 2" in todos and "cache.db is a binary file" in todos
    assert "The cron job for root" in todos and "cifs" in todos
    assert any("/opt/worker" in n for n in report["notes"])


def test_family_picks_the_distro(tmp_path):
    b = Builder()
    assert Snapshot(b.write(tmp_path / "debian.tar.gz")).distro.family == "debian"
    for info, family in (("family=plan9\n", "a plan9"), ("hostname=web-1\n", "an unknown")):
        b.meta["info"] = "snapshot_version=1\n" + info
        with pytest.raises(ValueError, match=f"from {family} server"):
            Analysis(Snapshot(b.write(tmp_path / "other.tar.gz")))


def test_snapshot_rejects_other_archives(tmp_path):
    path = tmp_path / "other.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        info = tarfile.TarInfo("hello")
        tar.addfile(info, io.BytesIO(b""))
    with pytest.raises(ValueError, match="isn't a snapshot"):
        Snapshot(path)


def test_sha_of_left_out_files(snapshot):
    key = snapshot.file("/etc/ssl/private/app.key")
    assert key.data is None and key.digest == "d" * 64
    assert (
        snapshot.file("/etc/nginx/nginx.conf").digest
        == hashlib.sha256(b"worker_processes 4;\n").hexdigest()
    )


def test_sync_only_directories_whose_owners_and_modes_agree(tmp_path, check_calls):
    b = Builder()
    b.directory("/etc/myapp", mode=0o750, group="myapp").directory("/etc/split")
    for name in ("x", "y", "z"):
        b.file(f"/etc/myapp/{name}.conf", f"{name}\n", mode=0o640, group="myapp")
        b.file(f"/etc/split/{name}.conf", f"{name}\n", mode=0o640, group="myapp")
        b.file(f"/usr/local/share/ca-certificates/{name}.crt", f"{name}\n")
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    assert deploy.count("files.sync(") == 1
    assert 'dest="/etc/myapp",\n    mode="640",\n    dir_mode="750"' in deploy
    assert 'name="Upload /etc/split/x.conf"' in deploy
    assert 'name="Upload /usr/local/share/ca-certificates/x.crt"' in deploy


def test_snapshot_text_cant_inject_code(tmp_path, check_calls):
    b = Builder()
    payload = 'x""";__import__(\'os\').system(\'echo PWNED\');"""\\N'
    b.file("/usr/lib/os-release", f"PRETTY_NAME={payload}\nID=ubuntu\n")
    b.meta["info"] = f"snapshot_version=1\nfamily=debian\ndate={payload}\nhostname={payload}\n"
    b.package("nginx")
    deploy, packages, _report = generate(tmp_path, check_calls, b)
    for source in (deploy, packages):
        docstring = source.split('"""')[1]
        assert "__import__('os')" in docstring and "\\" not in docstring


def test_users_homes_are_left_alone(tmp_path, check_calls):
    b = Builder()
    b.file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nsvc:x:996:996::/:/sbin/nologin\n"
        "exporter:x:997:997::/nonexistent:/sbin/nologin\napp:x:998:998::/opt/app:/bin/sh\n"
        "consul:x:999:999::/var/lib/consul:/sbin/nologin\n",
    )
    b.file("/etc/group", "root:x:0:\nsvc:x:996:\nexporter:x:997:\napp:x:998:\nconsul:x:999:\n")
    b.listing.append("d\t750\tapp\tapp\t4096\t1700000000\t/opt/app\t")
    baseline = Builder()
    baseline.file("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
    deploy, _packages, report = generate(tmp_path, check_calls, b, baseline)
    users = {
        name: deploy.split(f'name="Create user {name}"')[1].split(")")[0]
        for name in ("svc", "exporter", "app", "consul")
    }
    assert "ensure_home" not in users["app"]
    assert all("ensure_home=False" in users[n] for n in ("svc", "exporter", "consul"))
    assert "ensure_home=False" in deploy.split('name="Update user root"')[1].split(")")[0]
    assert any("consul (/var/lib/consul)" in n and "svc" not in n for n in report["notes"])


def test_passwd_entries_that_arent_utf8_get_a_todo(tmp_path, check_calls):
    b = Builder()
    b.file(
        "/etc/passwd",
        b"root:x:0:0:root:/root:/bin/bash\napp:x:998:998::/opt/app:/bin/sh\n"
        b"jose:x:1001:1001:Jos\xe9 Garc\xeda:/home/jose:/bin/bash\n"
        b"m\xfcller:x:1002:1002::/home/mueller:/bin/bash\n",
    )
    b.file("/etc/group", b"root:x:0:\napp:x:998:\njose:x:1001:\nm\xfcller:x:1002:\n")
    deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert 'name="Create user app"' in deploy
    assert "comment" not in deploy.split('name="Create user jose"')[1].split(")")[0]
    todos = report["todos"]
    assert any(t.startswith("jose's comment in /etc/passwd (Jos\\xe9 Garc\\xeda)") for t in todos)
    assert "Create user m" not in deploy and "Create group m" not in deploy
    assert any(t.startswith("m\\xfcller's entry in /etc/passwd") for t in todos)
    assert any(t.startswith("m\\xfcller's entry in /etc/group") for t in todos)
    analysis = Analysis(Snapshot(b.write(tmp_path / "s.tar.gz")))
    result = check_rebuild.compare(analysis, Snapshot(Builder().write(tmp_path / "r.tar.gz")))
    assert "m\\xfcller doesn't exist" in result["missing"]["users"]


def test_system_users_files_need_are_created(tmp_path):
    b = Builder()
    passwd = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
    b.file("/etc/passwd", passwd + "consul:x:998:998::/var/lib/consul:/usr/sbin/nologin\n")
    b.file("/etc/group", "root:x:0:\nwww-data:x:33:\nconsul:x:998:\ndocker:x:999:www-data\n")
    b.file("/etc/consul.d/consul.hcl", "datacenter = 1\n", user="consul", group="consul")
    analysis = Analysis(Snapshot(b.write(tmp_path / "s.tar.gz")))
    users = {u.account.name: u for u in analysis.user_changes}
    assert users["consul"].new and not users["www-data"].new
    assert users["www-data"].groups == ["docker"]
    assert [g.name for g in analysis.group_changes] == ["consul", "docker"]
    rebuilt = Builder().file("/etc/passwd", passwd).file("/etc/group", "docker:x:999:\n")
    result = check_rebuild.compare(analysis, Snapshot(rebuilt.write(tmp_path / "r.tar.gz")))
    assert "www-data isn't in docker" in result["missing"]["users"]


def test_outdated_packages_arent_local(tmp_path):
    b = Builder().package("nginx").package("internal-tool", origin="")
    b.meta["packages/policy.txt"] = (
        "nginx:\n  Installed: 1.24.0-1\n  Version table:\n     1.24.0-3 500\n"
        f"        {ARCHIVE}\n *** 1.24.0-1 100\n        100 /var/lib/dpkg/status\n"
        "internal-tool:\n  Installed: 1.0\n  Version table:\n *** 1.0 100\n"
        "        100 /var/lib/dpkg/status\n"
    )
    snapshot = Snapshot(b.write(tmp_path / "s.tar.gz"))
    analysis = Analysis(snapshot)
    assert analysis.package_plan["added"] == ["nginx"]
    assert analysis.package_plan["local"] == ["internal-tool"]
    assert snapshot.distro.packages["nginx"].outdated
    rebuilt = Snapshot(Builder().write(tmp_path / "r.tar.gz"))
    assert (
        "internal-tool isn't installed"
        in check_rebuild.compare(analysis, rebuilt)["missing"]["packages"]
    )


def test_baseline_packages_never_raise_and_install_what_they_can(tmp_path, check_calls):
    b = server()
    b.file("/etc/apt/sources.list.d/vendor.list", "deb https://bob:hunter2hunter2@x.example/ /\n")
    b.package("vendor-release").own("vendor-release", "/etc/apt/sources.list.d/vendor-release.list")
    generator = generate_deploy.Generator(
        Analysis(Snapshot(b.write(tmp_path / "s.tar.gz"))), tmp_path / "out"
    )
    source = generator.packages_py(for_baseline=True)
    compile(source, "packages.py", "exec")
    assert check_calls(source) == []
    assert "TODO" not in source and "vendor.list" not in source
    operations = [
        node
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    ]
    assert all("_ignore_errors" in {k.arg for k in op.keywords} for op in operations)
    assert source.count("for package in") == 2
    assert "_if=install_packages_added_by_hand.did_error" in source
    packages = generator.packages_py()
    assert packages.index('["vendor-release"]') < packages.index('"Install packages added by hand"')
    assert "_if=any_changed(repository_packages)" in packages


def test_selinux_ranges_cron_duplicates_and_odd_names(tmp_path, check_calls):
    b = Builder()
    store = "/var/lib/selinux/targeted/active"
    b.file(f"{store}/ports.local", "portcon tcp 8000-8010 system_u:object_r:http_port_t:s0\n")
    b.file(f"{store}/file_contexts.local", "/files(/.*)?    <<none>>\n")
    b.file(
        "/var/spool/cron/crontabs/root",
        "0 1 * * * backup\n0 13 * * * backup\n0 2 * * * other\n",
        mode=0o600,
    )
    for name in ("/etc/foo²", "/etc/import", "/etc/files"):
        b.file(name, "x\n")
    b.members["/etc/caf\udce9.conf"] = dict(
        kind="file", data=b"x\n", mode=0o644, user="root", group="root"
    )
    deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert "if selinux_enabled:" not in deploy
    assert sum("8000-8010" in t or "/files(/.*)?" in t for t in report["todos"]) == 2
    assert 'cron_name="root-1"' in deploy and 'cron_name="root-2"' in deploy
    assert deploy.count("cron_name=") == 2
    assert "etc_foo = files.put" in deploy and "op_files = " not in deploy
    assert any("/etc/caf\\xe9.conf" in t for t in report["todos"])


def test_ca_certificates_are_updated_before_applications(tmp_path, check_calls):
    b = server()
    b.file("/usr/local/share/ca-certificates/internal.crt", "-----BEGIN CERTIFICATE-----\n")
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    assert deploy.index("update-ca-certificates") < deploy.index("git.repo(")


def test_comments_are_redacted_without_a_todo(tmp_path, check_calls):
    text = "# requirepass foobared\nport 6379\n"
    assert redact(text) == (f"# requirepass {REDACTED}\nport 6379\n", [])
    b = Builder().file("/etc/redis/redis.conf", text)
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert report["todos"] == []
    assert "foobared" not in (tmp_path / "out/files/etc/redis/redis.conf").read_text()
    analysis = Analysis(Snapshot(tmp_path / "s.tar.gz"))
    rebuilt = Builder().file("/etc/redis/redis.conf", redact(text)[0])
    result = check_rebuild.compare(analysis, Snapshot(rebuilt.write(tmp_path / "r.tar.gz")))
    assert result["missing"] == {}


def test_https_sources_get_ca_certificates_first(tmp_path, check_calls):
    b = (
        Builder()
        .package("ca-certificates")
        .package("docker-ce", origin="500 https://download.docker.com/linux/ubuntu noble/stable")
    )
    b.file(
        "/etc/apt/sources.list.d/docker.list",
        "deb https://download.docker.com/linux/ubuntu noble stable\n",
    )
    _deploy, packages, _report = generate(tmp_path, check_calls, b)
    first = packages.index('packages=["ca-certificates"]')
    assert first < packages.index("Upload /etc/apt/sources.list.d/docker.list")
    update = packages.split("apt.update(")[1].split(")")[0]
    assert "cache_time" not in update

    b.file("/etc/apt/sources.list.d/docker.list", "deb http://mirror.example/ubuntu noble main\n")
    _deploy, packages, _report = generate(tmp_path, check_calls, b)
    assert 'packages=["ca-certificates"]' not in packages


def test_private_copies_stay_private(tmp_path, check_calls):
    b = Builder().file("/etc/app/private.conf", "x = 1\n", mode=0o600)
    b.file("/etc/app/shared.conf", "x = 1\n", mode=0o640)
    generate(tmp_path, check_calls, b)
    assert (tmp_path / "out/files/etc/app/private.conf").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "out/files/etc/app/shared.conf").stat().st_mode & 0o777 != 0o600


def test_units_of_base_system_packages_a_fresh_image_lacks_are_noted(tmp_path, check_calls):
    b = Builder().package("qemu-guest-agent").package("systemd", priority="required")
    for package, unit in (
        ("qemu-guest-agent", "qemu-guest-agent"),
        ("systemd", "systemd-networkd"),
    ):
        b.own(package, f"/usr/lib/systemd/system/{unit}.service")
        b.link(
            f"/etc/systemd/system/multi-user.target.wants/{unit}.service",
            f"/usr/lib/systemd/system/{unit}.service",
        )
    baseline = Builder().package("systemd", priority="required")
    deploy, _packages, report = generate(tmp_path, check_calls, b, baseline)
    assert report["units"]["enabled"] == ["systemd-networkd.service"]
    assert "qemu-guest-agent" not in deploy
    assert any("qemu-guest-agent.service" in n for n in report["notes"])


def test_drop_ins_restart_their_service(tmp_path, check_calls):
    b = Builder().package("nginx").package("cron")
    b.own("nginx", "/usr/lib/systemd/system/nginx.service")
    b.own("cron", "/usr/lib/systemd/system/cron.service")
    b.link(
        "/etc/systemd/system/multi-user.target.wants/nginx.service",
        "/usr/lib/systemd/system/nginx.service",
    )
    b.meta["systemd/helper-enabled.txt"] = "multi-user.target.wants/nginx.service\n"
    for unit in ("nginx", "cron"):
        b.file(f"/etc/systemd/system/{unit}.service.d/override.conf", "[Service]\nNice=5\n")
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    restart = deploy.split('name="Restart nginx.service when its config changes"')[1]
    assert deploy.index("systemd.daemon_reload(") < deploy.index("Restart nginx.service")
    assert "restarted=True" in restart.split(")")[0] and "reloaded" not in restart.split(")")[0]
    assert "cron.service when" not in deploy


def test_packages_for_another_architecture_get_a_todo(tmp_path, check_calls):
    b = Builder().package("zlib1g", version="1:1.2.13")
    b.meta["info"] = (
        "snapshot_version=1\nfamily=debian\ndate=2026-11-01T00:00:00Z\nhostname=web-1\n"
        "merged_usr=yes\nsystemd_running=no\narch=amd64\n"
    )
    b.meta["packages/dpkg.tsv"] = (
        "ii \tzlib1g\t1:1.2.13\tamd64\toptional\tno\tlibs\t\t\t\n"
        "ii \tzlib1g\t1:1.2.13\ti386\toptional\tno\tlibs\t\t\t\n"
    )
    b.meta["packages/policy.txt"] = (
        f"zlib1g:\n  Installed: 1:1.2.13\n  Version table:\n *** 1:1.2.13 500\n        {ARCHIVE}\n"
        "zlib1g:i386:\n  Installed: 1:1.2.13\n  Version table:\n *** 1:1.2.13 100\n"
        "        100 /var/lib/dpkg/status\n"
    )
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert any(
        t.startswith("These packages are for another architecture") and "zlib1g:i386" in t
        for t in report["todos"]
    )
    analysis = Analysis(Snapshot(b.write(tmp_path / "s.tar.gz")))
    native = analysis.distro.packages["zlib1g"]
    assert native.arch == "amd64" and native.origins == [ARCHIVE.split(None, 1)[1]]
    assert not native.local


def test_files_other_programs_read_dont_restart_services(tmp_path, check_calls):
    b = Builder().file("/etc/systemd/system/app.service", "[Service]\nExecStart=/opt/app/run\n")
    b.link(
        "/etc/systemd/system/multi-user.target.wants/app.service",
        "/etc/systemd/system/app.service",
    )
    b.file("/etc/app/app.conf", "port = 8080\n")
    for path in ("/etc/cron.d/app-cleanup", "/etc/sysctl.d/60-app.conf", "/etc/logrotate.d/app"):
        b.file(path, "# app\n")
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    restart = deploy.split('name="Restart app.service when its config changes"')[1].split(")")[0]
    assert "app_conf" in restart
    assert not any(name in restart for name in ("cleanup", "sysctl", "logrotate"))


def test_dotfiles_of_existing_users_are_compared_with_the_baseline(tmp_path, check_calls):
    def server_with(bashrc):
        b = Builder()
        b.file(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n",
        )
        b.file("/etc/group", "root:x:0:\nubuntu:x:1000:\n")
        b.file("/home/ubuntu/.bashrc", bashrc, user="ubuntu", group="ubuntu")
        b.file("/root/.bashrc", bashrc)
        return b

    baseline = server_with("# stock\n")
    deploy, _packages, _report = generate(
        tmp_path, check_calls, server_with("umask 027\n"), baseline
    )
    assert 'dest="/home/ubuntu/.bashrc"' in deploy and 'dest="/root/.bashrc"' in deploy
    analysis = Analysis(Snapshot(tmp_path / "s.tar.gz"), Snapshot(tmp_path / "b.tar.gz"))
    result = check_rebuild.compare(analysis, Snapshot(tmp_path / "b.tar.gz"))
    assert len(result["missing"]["files"]) == 2


def test_snapshot_sh_reads_pip_packages_on_both_families(tmp_path):
    script = check_rebuild.SNAPSHOT_SH.read_text()
    loop = re.search(
        r"^for meta in /usr/local/lib.*?^done > [^\n]*pip-global\.txt\"\n", script, re.M | re.S
    )
    for directory in (
        "lib/python3.12/dist-packages/six-1.16.0.dist-info",
        "lib/python3.9/site-packages/attrs-23.1.0.dist-info",
        "lib64/python3.9/site-packages/PyYAML-6.0.1.dist-info",
    ):
        (tmp_path / directory).mkdir(parents=True)
    (tmp_path / "apps").mkdir()
    shell = loop.group(0).replace("/usr/local", str(tmp_path))
    subprocess.run(["sh", "-c", shell], env={"S": str(tmp_path)})
    assert sorted((tmp_path / "apps/pip-global.txt").read_text().split()) == [
        "PyYAML-6.0.1.dist-info",
        "attrs-23.1.0.dist-info",
        "six-1.16.0.dist-info",
    ]


def test_todos_in_packages_py_are_counted(tmp_path, check_calls):
    b = Builder().file(
        "/etc/apt/sources.list.d/vendor.list", "deb https://bob:hunter2hunter2@x.example/ /\n"
    )
    deploy, packages, report = generate(tmp_path, check_calls, b)
    assert any(t.startswith("/etc/apt/sources.list.d/vendor.list line 1") for t in report["todos"])
    assert report["counts"]["todo"] == len(report["todos"]) == (deploy + packages).count("TODO(\n")
    assert f"{len(report['todos'])} item(s) need attention" in deploy


def test_dearmored_public_keyrings_are_copied(tmp_path, check_calls):
    public = b"\x99\x01\x0d\x04\x00\x00\x00\x00public key"
    b = Builder()
    for path, data in (
        ("/usr/share/keyrings/hashicorp-archive-keyring.gpg", public),
        ("/etc/apt/keyrings/secret.gpg", b"\x95\x01\xd8\x04\x00\x00\x00\x00secret key"),
    ):
        b.members[path] = dict(kind="file", data=data, mode=0o644, user="root", group="root")
    _deploy, packages, report = generate(tmp_path, check_calls, b)
    files = tmp_path / "out/files"
    assert (files / "usr/share/keyrings/hashicorp-archive-keyring.gpg").read_bytes() == public
    assert not (files / "etc/apt/keyrings/secret.gpg").exists()
    assert [t.split()[0] for t in report["todos"]] == ["/etc/apt/keyrings/secret.gpg"]
    assert 'dest="/usr/share/keyrings/hashicorp-archive-keyring.gpg"' in packages


def test_checkouts_keep_their_group(tmp_path, check_calls):
    b = Builder()
    b.meta["apps/git.tsv"] = "".join(
        f"/srv/{name}\tmain\t{'c' * 40}\thttps://github.com/o/{name}.git\t{owner}\n"
        for name, owner in (
            ("app", "app\tnogroup"),
            ("www", "root\twww-data"),
            ("tool", "root\troot"),
        )
    )
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    clones = {
        name: deploy.split(f'name="Clone /srv/{name}"')[1].split(")")[0]
        for name in ("app", "www", "tool")
    }
    assert 'user="app"' in clones["app"] and 'group="nogroup"' in clones["app"]
    assert "user=" not in clones["www"] and 'group="www-data"' in clones["www"]
    assert "user=" not in clones["tool"] and "group=" not in clones["tool"]


ETCKEEPER = """
mkdir -p /etc/.git/objects/ab /etc/.git/objects/pack /etc/.hg/store
printf 'x\\234\\001compressed' > /etc/.git/objects/ab/cdef
head -c 2000000 /dev/zero > /etc/.git/objects/pack/pack-1.pack
echo store > /etc/.hg/store/data
echo 'maybe chmod 0640 shadow' > /etc/.etckeeper
"""


@pytest.mark.docker
@requires_docker
def test_snapshot_sh_leaves_out_etckeepers_repository(tmp_path):
    with check_rebuild.SNAPSHOT_SH.open("rb") as script:
        taken = subprocess.run(
            ["docker", "run", "--rm", "-i", "ubuntu:24.04", "sh", "-c", ETCKEEPER + "sh -s"],
            stdin=script,
            capture_output=True,
            check=True,
            timeout=300,
        )
    (tmp_path / "s.tar.gz").write_bytes(taken.stdout)
    with tarfile.open(tmp_path / "s.tar.gz") as tar:
        names = tar.getnames()
    assert "etc/.etckeeper" in names
    assert not [n for n in names if n.startswith(("etc/.git", "etc/.hg"))]
    snapshot = Snapshot(tmp_path / "s.tar.gz")
    assert not [p for p in snapshot.large_paths | snapshot.secret_paths if "/.git/" in p]
    assert "/etc/.etckeeper" not in {c.path for c in Analysis(snapshot).file_changes}


def test_sources_the_baseline_was_given_stay_in_the_deploy(tmp_path, check_calls, monkeypatch):
    source = (
        "/etc/apt/sources.list.d/nginx.list",
        "deb https://nginx.org/packages/ubuntu noble nginx\n",
    )
    image = ("/etc/apt/apt.conf.d/99image", "from the image\n")
    original = Builder().package(
        "nginx", origin="500 https://nginx.org/packages/ubuntu noble/nginx"
    )
    original.file(*source).file(*image)
    original.write(tmp_path / "s.tar.gz")

    def container_snapshot(image_name, output, **kwargs):
        Builder().package("nginx").file(*source).file(*image).write(output)
        return {"snapshot": str(output), "changed": [f"Upload {source[0]}"]}

    monkeypatch.setattr(check_rebuild, "container_snapshot", container_snapshot)
    baseline = generate_deploy.build_baseline(
        tmp_path / "s.tar.gz", tmp_path / "out", "x", "pyinfra"
    )
    analysis = Analysis(Snapshot(tmp_path / "s.tar.gz"), Snapshot(baseline))
    assert [(c.path, c.kind) for c in analysis.file_changes] == [(source[0], "added")]


def test_aliases_are_rebuilt_when_they_change(tmp_path, check_calls):
    b = Builder().file("/etc/aliases", "postmaster: root\nroot: ops@example.com\n")
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    rebuild = deploy.split('name="Rebuild the aliases database"')[1].split(")\n")[0]
    assert "newaliases" in rebuild and "_if=any_changed(etc_aliases)" in rebuild


def test_clean_results_have_no_todo(tmp_path, check_calls):
    b = Builder().package("nginx").file("/etc/app.conf", "x = 1\n")
    deploy, packages, report = generate(tmp_path, check_calls, b)
    assert report["todos"] == [] and "TODO" not in deploy + packages


def test_a_baseline_from_another_release_is_flagged(tmp_path, check_calls, capsys):
    debian = Builder().file(
        "/usr/lib/os-release", 'PRETTY_NAME="Debian GNU/Linux 12"\nID=debian\nVERSION_ID="12"\n'
    )
    generate(tmp_path, check_calls, debian, Builder())
    assert "warning: the baseline is Ubuntu 24.04 LTS" in capsys.readouterr().err
    generate(tmp_path, check_calls, Builder(), Builder())
    assert "warning" not in capsys.readouterr().err


def test_missing_cron_jobs_are_redacted(tmp_path):
    crontab = "/var/spool/cron/crontabs/root"
    b = Builder().file(crontab, "0 3 * * * PGPASSWORD='hunter2hunter2' pg_dump db\n", mode=0o600)
    analysis = Analysis(Snapshot(b.write(tmp_path / "s.tar.gz")))
    result = check_rebuild.compare(analysis, Snapshot(Builder().write(tmp_path / "r.tar.gz")))
    assert result["missing"]["cron"] == [f"root: 0 3 * * * PGPASSWORD='{REDACTED}' pg_dump db"]


def test_files_holding_only_a_secret_arent_copied(tmp_path, check_calls):
    b = Builder().file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1001:1001::/home/deploy:/bin/bash\n",
    )
    b.file("/etc/openvpn/client/auth.txt", "vpnuser\nS3cr3tVpnPassw0rd\n", mode=0o600)
    b.file("/etc/app/tls.pem", "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----\n")
    b.file("/etc/app/token", "abcdef0123456789abcdef\n", mode=0o640, group="app")
    b.file("/etc/app/api-key", "# managed by ansible\nZx81kQp2Lr\n", mode=0o600)
    b.file("/etc/app/passphrase", "correcthorsebatterystaple\n", mode=0o600)
    b.file("/etc/vault.d/secret-id", "6a174c20-f6de-a53c-74d2-6018fcceff64\n", mode=0o600)
    b.file("/etc/mongodb/keyfile", "q1V0bW9uZ29kYi1rZXlmaWxlLWV4YW1wbGUtc2VjcmV0\n" * 4, mode=0o400)
    b.file("/etc/restic/password", "tangerine elephant quantum harbor\n", mode=0o600)
    b.file("/etc/openvpn/office/auth.txt", "alice\nsunshine42\n", mode=0o600)
    # What a server whose umask is 077 has
    kept = {
        "/etc/cron.allow": "root\nldapuser07\n",
        "/etc/ssh/sshd_config.d/10-hardening.conf": "PasswordAuthentication no\n",
        "/etc/app/instance": "3\n",
        "/etc/app/mode": "Production\n",
        "/etc/app/release": "v2.4.1-rc3\n",
        "/etc/sysctl.d/99-forward.conf": "net.ipv4.ip_forward=1\n",
        "/etc/systemd/system/app.service.d/limits.conf": "[Service]\nLimitNOFILE=65536\n",
        "/etc/app/locale": "LANG=en_US.UTF-8\n",
        "/etc/modules-load.d/k8s.conf": "br_netfilter\nnf_conntrack_ipv4\n",
        "/etc/docker/daemon.json": '{"log-driver":"journald"}\n',
        "/etc/salt/minion_id": "web01.example.com\n",
        "/etc/app/hostname": "webserver01\n",
        "/etc/app/cluster": "ProdCluster\n",
        "/etc/app/language": "en_US.UTF-8\n",
        "/etc/app/region": "eu-west-1\n",
        "/etc/app/zone": "America/Argentina/Buenos_Aires\n",
        "/etc/app/api_url": "https://api.example.com/v1\n",
        "/etc/app/machine-id": "3f2a8c1e-7b4d-4e2a-9c1f-0a1b2c3d4e5f\n",
        "/etc/app/instance-id": "i-0abc123def4567890\n",
        "/etc/vsftpd.userlist": "deploy\nsftpUser1\n",
        "/etc/elasticsearch/.elasticsearch.keystore.initial_md5sum": "5f4dcc3b5aa765d61d\n",
        "/etc/gitlab-runner/.runner_system_id": "s_7c1f3a9e2b4d\n",
    }
    for path, text in kept.items():
        b.file(path, text, mode=0o600)
    deploy, _packages, report = generate(tmp_path, check_calls, b)
    files = tmp_path / "out/files"
    left_out = ["/etc/app/api-key", "/etc/app/passphrase", "/etc/app/tls.pem", "/etc/app/token"]
    left_out += ["/etc/mongodb/keyfile", "/etc/openvpn/client/auth.txt"]
    left_out += ["/etc/openvpn/office/auth.txt", "/etc/restic/password", "/etc/vault.d/secret-id"]
    assert not any((files / path.lstrip("/")).exists() for path in left_out)
    assert all((files / path.lstrip("/")).exists() for path in kept)
    todos = [t for t in report["todos"] if "wasn't copied into files/" in t]
    assert [t.split()[0] for t in todos] == left_out
    assert "holds a private key" in todos[2] and "can't be read by everyone" in todos[0]
    assert set(report["not_copied"]) == set(left_out)
    assert 'dest="/etc/openvpn/client/auth.txt"' in deploy


def test_names_with_a_newline_stay_out_of_the_deploy(tmp_path, check_calls):
    b = Builder().file("/etc/ssl/tls\ncert.pem", "-----BEGIN PRIVATE KEY-----\n")
    b.meta["odd-names.txt"] = "/etc/odd\\ndir/inner.conf\n"
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert not list((tmp_path / "out").rglob("*cert.pem"))
    todo = next(t for t in report["todos"] if "newline" in t)
    assert "/etc/ssl/tls\\ncert.pem" in todo and "/etc/odd\\ndir/inner.conf" in todo


def test_left_out_files_with_tabs_and_carriage_returns_in_their_names(tmp_path, check_calls):
    b = Builder()
    b.meta["secrets.tsv"] = "".join(
        f"{path}\t600\troot\troot\t30\t{digest * 64}\n"
        for path, digest in (("/etc/app/mid\ttab.pem", "a"), ("/etc/app/cr.pem\r", "b"))
    )
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert report["not_copied"] == {
        "/etc/app/mid\ttab.pem": "a" * 64,
        "/etc/app/cr.pem\r": "b" * 64,
    }


def test_snapshot_sh_leaves_out_and_records_names_with_a_newline(tmp_path):
    """GNU tar drops the whitespace at the end of each name in --exclude-from, so those names
    are left out by pattern too."""
    script = check_rebuild.SNAPSHOT_SH.read_text()
    tar = script[script.index("\ntar ") :]
    for pattern in ('"*$NL*"', '"* "', '"*$TAB"', '"*$CR"'):
        assert tar.index(f"--exclude={pattern}") < tar.index("--no-wildcards")
    etc_files = re.search(r"^etc_files\(\) \{.*?^\}\n", script, re.M | re.S).group(0)
    record = re.search(r"^NL='\n'\n.*?odd-names\.txt\"\n", script, re.M | re.S).group(0)
    etc = tmp_path / "etc"
    (etc / "ssl").mkdir(parents=True)
    for name in ("ssl/tls\ncert.pem", "ssl/space.pem ", "ssl/tab.pem\t", "ssl/cr.pem\r"):
        (etc / name).write_text("key\n")
    (etc / "plain.conf").write_text("x\n")
    shell = (etc_files + record).replace("/etc", str(etc))
    subprocess.run(["sh", "-fc", shell], env={"S": str(tmp_path), "PATH": PATH}, check=True)
    recorded = (tmp_path / "odd-names.txt").read_text().splitlines()
    # GNU ls, which servers have, escapes spaces too
    gnu_ls = subprocess.run(["ls", "--version"], capture_output=True, env={"PATH": PATH})
    space = "space.pem\\ " if gnu_ls.returncode == 0 else "space.pem "
    assert sorted(recorded) == sorted(
        f"{etc}/ssl/{name}" for name in ("tls\\ncert.pem", space, "tab.pem\\t", "cr.pem\\r")
    )


def test_snapshot_sh_includes_only_absolute_paths(tmp_path):
    """Names ending in whitespace are recorded instead: tar would drop the whitespace."""
    script = check_rebuild.SNAPSHOT_SH.read_text()
    function = re.search(r"^include\(\) \{.*?^\}\n", script, re.M | re.S).group(0)
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/shadow").write_text("x\n")
    (tmp_path / "kept").write_text("x\n")
    (tmp_path / "tool ").write_text("x\n")
    shell = (
        f'{function}printf "%s\\n" etc/shadow "$TMP/kept" "$TMP/tool " | include\n'
        'cat "$TMP/include"'
    )
    result = subprocess.run(
        ["sh", "-c", shell],
        cwd=tmp_path,
        env={"TMP": str(tmp_path), "S": str(tmp_path), "PATH": PATH},
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.split() == [f"{str(tmp_path)[1:]}/kept"]
    # GNU ls -b escapes the space, BSD's doesn't
    recorded = (tmp_path / "odd-names.txt").read_text()
    assert recorded in (f"{tmp_path}/tool\\ \n", f"{tmp_path}/tool \n")


NEWLINE_KEY = """
mkdir -p /etc/ssl
printf -- '-----BEGIN PRIVATE KEY-----\\nMIIE\\n' > '/etc/ssl/tls
cert.pem'
"""


@pytest.mark.docker
@requires_docker
def test_snapshot_sh_leaves_out_names_with_a_newline_in_a_container(tmp_path):
    with check_rebuild.SNAPSHOT_SH.open("rb") as script:
        taken = subprocess.run(
            ["docker", "run", "--rm", "-i", "ubuntu:24.04", "sh", "-c", NEWLINE_KEY + "sh -s"],
            stdin=script,
            capture_output=True,
            check=True,
            timeout=300,
        )
    (tmp_path / "s.tar.gz").write_bytes(taken.stdout)
    with tarfile.open(tmp_path / "s.tar.gz") as tar:
        assert not [n for n in tar.getnames() if "cert.pem" in n]
    assert Snapshot(tmp_path / "s.tar.gz").unreadable_names == ["/etc/ssl/tls\\ncert.pem"]


def test_snapshot_sh_runs_at_low_priority():
    script = check_rebuild.SNAPSHOT_SH.read_text()
    lines = re.search(r"^has renice.*\n^has ionice.*\n", script, re.M).group(0)
    shell = 'has() { command -v "$1" >/dev/null 2>&1; }\n' + lines + "ps -o nice= -p $$\n"
    result = subprocess.run(["sh", "-c", shell], capture_output=True, text=True, check=True)
    assert int(result.stdout) >= 19


def test_snapshot_sh_doesnt_write_apt_caches_or_wait_forever():
    script = check_rebuild.SNAPSHOT_SH.read_text()
    assert re.findall(r"apt-(?:mark|cache) \S+", script) == [
        "apt-mark $APT_RO",
        "apt-mark $APT_RO",
        "apt-cache $APT_RO",
    ]
    assert re.findall(r"\b(?:timeout 20 )?(?:snap|docker) (?:list|info|ps|inspect)", script) == [
        "timeout 20 snap list",
        "timeout 20 docker info",
        "timeout 20 docker ps",
        "timeout 20 docker ps",
        "timeout 20 docker inspect",
    ]


def test_snapshot_sh_takes_system_users_ssh_keys_only(tmp_path):
    script = check_rebuild.SNAPSHOT_SH.read_text()
    block = re.search(r"^UID_MIN=.*?^done \| include\n", script, re.M | re.S).group(0)
    for user in ("alice", "git"):
        (tmp_path / user / ".ssh").mkdir(parents=True)
        (tmp_path / user / ".ssh/authorized_keys").write_text("ssh-ed25519 AAAA\n")
        (tmp_path / user / ".bashrc").write_text("x\n")
    passwd = tmp_path / "passwd"
    passwd.write_text(
        f"alice:x:1001:1001::{tmp_path}/alice:/bin/bash\n"
        f"git:x:998:998::{tmp_path}/git:/usr/bin/git-shell\nsvc:x:997:997::/:/sbin/nologin\n"
    )
    # snapshot.sh uses GNU stat, which macOS lacks
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/stat").write_text(
        '#!/bin/sh\nexec python3 -c "import os, sys; print(os.stat(sys.argv[1]).st_size)" "$3"\n'
    )
    (tmp_path / "bin/stat").chmod(0o755)
    shell = "HISTORY=no\ninclude() { cat; }\n" + block.replace("/etc/passwd", str(passwd))
    result = subprocess.run(
        ["sh", "-c", shell.replace("/etc/login.defs", "/nonexistent")],
        env={"PATH": f"{tmp_path}/bin:{PATH}"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert sorted(result.stdout.split()) == [
        f"{tmp_path}/alice/.bashrc",
        f"{tmp_path}/alice/.ssh/authorized_keys",
        f"{tmp_path}/git/.ssh/authorized_keys",
    ]


def test_system_users_keep_their_ssh_keys(tmp_path, check_calls):
    b = Builder().file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\ngit:x:998:998::/var/lib/git:/usr/bin/git-shell\n",
    )
    b.file("/var/lib/git/.ssh/authorized_keys", "ssh-ed25519 AAAAgit ci@example\n", mode=0o600)
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    keys = deploy.split('name="Add SSH keys for git"')[1].split(")")[0]
    assert '"ssh-ed25519 AAAAgit ci@example"' in keys


def test_ids_a_fresh_image_already_uses_get_a_todo(tmp_path, check_calls):
    b = Builder()
    b.file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n"
        "alice:x:1001:1001::/home/alice:/bin/bash\n",
    )
    b.file("/etc/group", "root:x:0:\ndeploy:x:1000:\nalice:x:1001:\n")
    baseline = Builder()
    baseline.file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n",
    )
    baseline.file("/etc/group", "root:x:0:\nubuntu:x:1000:\n")
    deploy, _packages, report = generate(tmp_path, check_calls, b, baseline)
    todos = [t for t in report["todos"] if "already has ubuntu" in t]
    assert [t.split(" has ")[0] for t in todos] == ["group deploy", "user deploy"]
    assert "uid=1000" in deploy and "uid=1001" in deploy
    # Resolved by letting the system choose: the rebuild check doesn't count that as missing
    analysis = Analysis(Snapshot(tmp_path / "s.tar.gz"), Snapshot(tmp_path / "b.tar.gz"))
    rebuilt = Builder().file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        "alice:x:1001:1001::/home/alice:/bin/bash\ndeploy:x:1002:1002::/home/deploy:/bin/bash\n",
    )
    rebuilt.file("/etc/group", "root:x:0:\nubuntu:x:1000:\nalice:x:1001:\ndeploy:x:1002:\n")
    result = check_rebuild.compare(analysis, Snapshot(rebuilt.write(tmp_path / "r.tar.gz")))
    assert "users" not in result["missing"] and "groups" not in result["missing"]
    assert result["not_checked"][:2] == [
        "the gid of group deploy: a fresh image gives 1000 to ubuntu",
        "the uid of user deploy: a fresh image gives 1000 to ubuntu",
    ]


def test_hosts_sharing_an_address_are_one_entry(tmp_path, check_calls):
    b = Builder().file(
        "/etc/hosts",
        "127.0.0.1 localhost\n10.0.0.5 db\n10.0.0.6 cache\n10.0.0.5 db.internal db\n"
        "10.0.0.9 web-1.example.com web-1\n10.0.0.9 api.internal\n",
    )
    deploy, _packages, report = generate(tmp_path, check_calls, b)
    analysis = Analysis(Snapshot(tmp_path / "s.tar.gz"))
    assert analysis.hosts_entries == [("10.0.0.5", ["db", "db.internal"]), ("10.0.0.6", ["cache"])]
    assert deploy.count("server.etc_hosts(") == 2
    assert analysis.own_address_hosts == [("10.0.0.9", ["api.internal"])]
    assert any(t.startswith("/etc/hosts gives 10.0.0.9, the server's own") for t in report["todos"])
    rebuilt = Builder().file("/etc/hosts", "10.0.0.5 db db.internal\n10.0.0.6 cache\n")
    result = check_rebuild.compare(analysis, Snapshot(rebuilt.write(tmp_path / "r.tar.gz")))
    assert "settings" not in result["missing"]


def test_units_in_lib_are_kept_without_merged_usr(tmp_path, check_calls):
    b = Builder().file("/lib/systemd/system/app.service", "[Service]\nExecStart=/opt/app/run\n")
    b.meta["info"] = "snapshot_version=1\nfamily=debian\nhostname=web-1\nmerged_usr=no\n"
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    assert 'dest="/lib/systemd/system/app.service"' in deploy
    assert "systemd.daemon_reload(" in deploy


SERVICE_RULES = [
    "*nat",
    "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
    "-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE",
    "-A POSTROUTING -s 172.17.0.2/32 -d 172.17.0.2/32 -p tcp -m tcp --dport 80 -j MASQUERADE",
    "-A DOCKER -i docker0 -j RETURN",
    "COMMIT",
    "*filter",
    "-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd",
    "-A FORWARD -j DOCKER-USER",
    "-A FORWARD -o br-0123456789ab -j DOCKER",
    "-A f2b-sshd -s 192.0.2.1/32 -j REJECT --reject-with icmp-port-unreachable",
    "-A f2b-sshd -j RETURN",
    "-A INPUT -j ts-input",
    "-A ts-input ! -i tailscale0 -s 100.115.92.0/23 -j RETURN",
    "-A ts-forward -o tailscale0 -j ACCEPT",
    "-A DOCKER-USER -j RETURN",
]


def test_unsaved_firewall_rules_ignore_what_services_add(tmp_path, check_calls):
    b = Builder()
    b.meta["runtime/iptables.rules"] = "\n".join([*SERVICE_RULES, "COMMIT", ""])
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert not any("iptables" in n for n in report["notes"])
    for hand_made in (
        "-A INPUT -p tcp -m tcp --dport 8080 -j ACCEPT",
        "-A DOCKER-USER -s 203.0.113.0/24 -j DROP",
    ):
        b.meta["runtime/iptables.rules"] = "\n".join([*SERVICE_RULES, hand_made, "COMMIT", ""])
        _deploy, _packages, report = generate(tmp_path, check_calls, b)
        assert any("iptables has rules that aren't saved" in n for n in report["notes"])


def test_podman_containers_get_a_todo(tmp_path, check_calls):
    script = check_rebuild.SNAPSHOT_SH.read_text()
    loop = re.search(r"^for list in /var/lib/containers.*?^done\n", script, re.M | re.S).group(0)
    storage = tmp_path / "storage/overlay-containers"
    storage.mkdir(parents=True)
    listed = [
        {
            "id": "a" * 64,
            "names": ["web"],
            "image": "b" * 64,
            "metadata": json.dumps({"image-name": "docker.io/library/nginx:1.27", "name": "web"}),
        }
    ]
    (storage / "containers.json").write_text(json.dumps(listed))
    (tmp_path / "runtime").mkdir()
    shell = loop.replace("/var/lib/containers/storage", str(tmp_path / "storage"))
    subprocess.run(["sh", "-c", shell], env={"S": str(tmp_path), "PATH": PATH}, check=True)
    copied = tmp_path / "runtime/podman-containers.json"
    b = Builder()
    b.meta["runtime/podman-containers.json"] = copied.read_text()
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert any(
        t.startswith("Podman containers: web (docker.io/library/nginx:1.27).")
        for t in report["todos"]
    )


def test_hard_links_are_files(tmp_path, check_calls):
    b = Builder().file("/etc/app/main.conf", "x = 1\n", mode=0o640, group="app")
    b.hardlink("/etc/app/copy.conf", "/etc/app/main.conf")
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    assert (tmp_path / "out/files/etc/app/copy.conf").read_text() == "x = 1\n"
    upload = deploy.split('name="Upload /etc/app/copy.conf"')[1].split(")")[0]
    assert 'mode="640"' in upload and 'group="app"' in upload


def test_hard_links_to_symlinks_are_symlinks(tmp_path):
    b = Builder().link("/etc/alternatives/editor", "/usr/bin/vim.basic")
    b.hardlink("/etc/alternatives/vi", "/etc/alternatives/editor")
    b.members["/etc/app/gone"] = dict(kind="hardlink", target="/etc/app/missing", **OWNED)
    snapshot = Snapshot(b.write(tmp_path / "s.tar.gz"))
    assert snapshot.file("/etc/alternatives/vi").target == "/usr/bin/vim.basic"
    assert snapshot.file("/etc/app/gone") is None


def test_rebuild_check_stops_on_a_deploy_that_fails_while_planned(monkeypatch, tmp_path):
    runs = []

    def run_deploy(pyinfra, container, deploy, data, dry=False, timeout=None):
        runs.append((dry, timeout))
        return {"output": None, "log": "OperationError: config.json is missing", "loaded": False}

    monkeypatch.setattr(check_rebuild, "start_container", lambda image, name: None)
    monkeypatch.setattr(check_rebuild, "run_deploy", run_deploy)
    monkeypatch.setattr(check_rebuild.subprocess, "run", lambda *args, **kwargs: None)
    deploy = tmp_path / "deploy.py"
    deploy.write_text("")
    result = check_rebuild.container_snapshot(
        "ubuntu:24.04", tmp_path / "rebuilt.tar.gz", deploy=deploy, timeout=60
    )
    assert runs == [(True, 60)]
    assert "planned" in result["error"]
    assert "config.json is missing" in result["stderr"]


@pytest.mark.parametrize(
    "path, text, redacted",
    [
        # KEY=value at the start of a line runs to its end, but not past a comment
        ("/etc/default/app", "DB_PASSWORD=correct horse battery\n", f"DB_PASSWORD={REDACTED}\n"),
        (
            "/srv/app/.env",
            "DB_PASSWORD=hunter22 # rotated\n",
            f"DB_PASSWORD={REDACTED} # rotated\n",
        ),
        ("/etc/default/app", "PASSWORD_AUTH=no  # disabled\nSECRET_ROTATION=off # manual\n", None),
        (
            "/etc/NetworkManager/conf.d/wifi.conf",
            "[wifi-security]\npsk=correct horse battery\n",
            f"[wifi-security]\npsk={REDACTED}\n",
        ),
        (
            "/etc/cron.d/backup",
            "PGPASSWORD=cron pw x\n0 3 * * * root PGPASSWORD=hunter22 pg_dump db\n",
            f"PGPASSWORD={REDACTED}\n0 3 * * * root PGPASSWORD={REDACTED} pg_dump db\n",
        ),
        (
            "/etc/systemd/system/app.service",
            'Environment="A=1" "DB_PASSWORD=p w" "B=2"\nEnvironment="TOKEN=abcd\\"ef gh"\n',
            f'Environment="A=1" "DB_PASSWORD={REDACTED}" "B=2"\nEnvironment="TOKEN={REDACTED}"\n',
        ),
        ("/etc/systemd/system/app.service", "LoadCredential=token:/etc/app/token\n", None),
        # In shell, a value ends at a space, ;, && or |
        (
            "/etc/profile.d/app.sh",
            "SECRET_KEY=abc123xyz; export SECRET_KEY\n",
            f"SECRET_KEY={REDACTED}; export SECRET_KEY\n",
        ),
        (
            "/root/.bashrc",
            "export VAULT_TOKEN=s.abc123 && echo hi\nalias db='PGPASSWORD=secret psql -h db'\n",
            f"export VAULT_TOKEN={REDACTED} && echo hi\n"
            f"alias db='PGPASSWORD={REDACTED} psql -h db'\n",
        ),
        (
            "/usr/local/bin/backup",
            "#!/bin/sh\nPGPASSWORD=hunter22 pg_dump db\n",
            f"#!/bin/sh\nPGPASSWORD={REDACTED} pg_dump db\n",
        ),
        # A YAML value on the lines after its key; after | or >, whatever those lines say
        (
            "/srv/app/config/secrets.yml",
            "app_secret: |\n  url: https://x\n\n  value: abcd1234\n"
            "db_password: |\n  hunter22: yes\n",
            f"app_secret: |\n  {REDACTED}\n\n  {REDACTED}\ndb_password: |\n  {REDACTED}\n",
        ),
        (
            "/srv/app/c.yml",
            "db:\n  password:\n    hunter2hunter2\n",
            f"db:\n  password:\n    {REDACTED}\n",
        ),
        ("/srv/app/c.yml", "password:\n  minLength: 8\ntoken:\n  - x\n", None),
        ("/srv/app/c.yml", "password:\n  ${DB_PASSWORD}\n", None),
        ("/srv/app/c.yml", "password: 'don''t tell anyone'\n", f"password: '{REDACTED}'\n"),
        ("/srv/app/c.yml", "password: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  6162\n", None),
        ("/srv/app/auth.py", "if password:\n    login(password)\n", None),
        # Formats of their own
        (
            "/etc/.netrc",
            "machine api.heroku.com\n  login me@x.com\n  password abc123secret\n",
            f"machine api.heroku.com\n  login me@x.com\n  password {REDACTED}\n",
        ),
        (
            "/etc/barman/.pgpass",
            "db1:5432:*:barman:hunter2pass\ndb2:5432:*:ro:p\\:ss:word\n",
            f"db1:5432:*:barman:{REDACTED}\ndb2:5432:*:ro:{REDACTED}\n",
        ),
        (
            "/etc/pgbouncer/userlist.txt",
            '"app" "plainpw123"\n"admin" "md5abcdef0123456789abcdef0123456789"\n',
            f'"app" "{REDACTED}"\n"admin" "{REDACTED}"\n',
        ),
        (
            "/etc/chrony/chrony.keys",
            "# keys\n1 SHA1 HEX:A6CFC50C9C93AB6E5A19754C\n2 ASCII:hunter22\n",
            f"# keys\n1 SHA1 {REDACTED}\n2 {REDACTED}\n",
        ),
        (
            "/etc/postfix/smtp_auth",
            "[smtp.gmail.com]:587 user@gmail.com:apppassword123\n",
            f"[smtp.gmail.com]:587 user@gmail.com:{REDACTED}\n",
        ),
        ("/etc/postfix/transport", "example.com smtp:[relay.example.com]:587\n", None),
        ("/etc/nsswitch.conf", "passwd: files cache_oslogin oslogin\nshadow: files\n", None),
        (
            "/root/.npmrc",
            '//npm.internal:4873/:_authToken="Nv7Lq2Xr9Tz4"\n',
            f'//npm.internal:4873/:_authToken="{REDACTED}"\n',
        ),
        (
            "/etc/docker/compose/wiki.yml",
            "    environment:\n      - MYSQL_ROOT_PASSWORD=wiki root pass phrase\n",
            f"    environment:\n      - MYSQL_ROOT_PASSWORD={REDACTED}\n",
        ),
        (
            "/etc/app/config.yml",
            "api_tokens:\n  - tok_7f9a2c4e\n  - tok_1b2c3d4e\nsecrets:\n  - db_password\n",
            f"api_tokens:\n  - {REDACTED}\n  - {REDACTED}\nsecrets:\n  - db_password\n",
        ),
        ("/etc/app/config.yml", "password:\n  # set in the vault\nhost: x\n", None),
        ("/etc/postfix/transport", "scan.example.com smtp-amavis:[127.0.0.1]:10024\n", None),
        (
            "/etc/pgpool2/pool_passwd",
            "app:AESq8xR2m9K1vL0pN3oQ==\n",
            f"app:{REDACTED}\n",
        ),
        ("/etc/passwd-s3fs", "DO00XK9MQ2VL:k8Zq2mX9vL4t\n", f"{REDACTED}:{REDACTED}\n"),
    ],
)
def test_redact_reads_files_by_path(path, text, redacted):
    assert redact(text, path)[0] == (redacted or text)


@pytest.mark.parametrize(
    "path, line, redacted",
    [
        (
            None,
            "/opt/agent/bin/agent --enroll 9fK2mQ7xLp4vR8tZ",
            f"/opt/agent/bin/agent --enroll {REDACTED}",
        ),
        (
            None,
            "curl -fsS https://hc.example.com/ping/9fK2mQ7xLp4vR8tZ",
            f"curl -fsS https://hc.example.com/ping/{REDACTED}",
        ),
        (
            "/etc/default/agent",
            'AGENT_OPTS="-r eu -k Wq8xR2mN9vLp4tY6"',
            f'AGENT_OPTS="-r eu -k {REDACTED}"',
        ),
        (
            "/etc/app/hooks.json",
            '{"signing": "c4e1f9a2b8d3e6f5a0b7"}',
            f'{{"signing": "{REDACTED}"}}',
        ),
        (
            "/etc/app/licence.xml",
            "<Licence>AAFh3kQ9xZ2vB8nM1cL5pR7tW0yE4uI6oA3</Licence>",
            f"<Licence>{REDACTED}</Licence>",
        ),
        ("/etc/app/aws", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", REDACTED),
    ],
)
def test_random_looking_values_are_redacted_whatever_names_them(path, line, redacted):
    text, hits = redact(line + "\n", path)
    assert text == redacted + "\n" and hits == [(1, "random-looking value")]


@pytest.mark.parametrize(
    "path, text",
    [
        ("/etc/ufw/before6.rules", "-A ufw6-before-input -i lo -j ACCEPT\n"),
        (
            "/etc/apache2/mods-available/mpm_event.load",
            "LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so\n",
        ),
        ("/etc/pam.d/sshd", "@include common-account\n"),
        ("/etc/firewalld/firewalld.conf", "RFC3964_IPv4=yes\n"),
        ("/etc/mime.types", "video/mp4v-es  mp4v\naudio/ip-mr_v2.5\n"),
        ("/etc/services", "t1-e1-over-ip   3175/tcp\n"),
        ("/etc/mysql/conf.d/x.cnf", "collation-server = utf8mb4_unicode_ci\n"),
        ("/etc/app/db.properties", "dialect = org.hibernate.dialect.MySQL57Dialect\n"),
        ("/etc/apache2/magic", "0  belong  0x000001B0  video/mpeg\n"),
        ("/etc/hostname", "047b6c20c698\n"),
        ("/etc/apt/sources.list.d/x.sources", "Signed-By: 3B4FE6ACC0B21F32\n"),
        ("/etc/app/pins", "pin-sha256 = " + "7A3F9C1E" * 8 + "\nref = " + "3f2b9c1e7a" * 4 + "\n"),
        ("/etc/fstab", "UUID=3F2B9C1E-7A4D-4E8B-9C2F-1D6E5A4B3C2D /data ext4 defaults 0 2\n"),
        ("/etc/app/compose.yml", "image: nginx@sha256:" + "ab12" * 16 + "\n"),
        (
            "/root/.ssh/authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq8xR2mN9vLp4tY6bC1dF3hJ5kM7nP9qS2uV4wX6zA8"
            " admin@laptop\n",
        ),
        (
            "/etc/ssl/certs/app.pem",
            "-----BEGIN CERTIFICATE-----\n"
            "MIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBaMQswCQYDVQQGEwJJ\n"
            "-----END CERTIFICATE-----\n",
        ),
        (
            "/etc/opendkim/keys/example.com/mail.txt",
            'mail._domainkey\tIN\tTXT\t( "v=DKIM1; h=sha256; k=rsa; "\n'
            '\t  "p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu5Rkb7x2Lq9vT3mZ"\n'
            '\t  "kM9dF2hJ5nP8qS1uV4wX7zA0IDAQAB" )  ; DKIM key mail for example.com\n',
        ),
        (
            "/etc/bind/db.example.com",
            'mail._domainkey IN TXT "v=DKIM1; k=rsa; p=MIIBIjANBgkq9vT3mZ"\n',
        ),
        (
            "/etc/bind/bind.keys",
            'trust-anchors {\n  . initial-key 257 3 8 "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzk\n'
            '    +/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kv";\n};\n',
        ),
        (
            "/usr/share/dns/root.key",
            ". IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4R\n",
        ),
        (
            "/etc/wireguard/wg0.conf",
            "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n",
        ),
    ],
)
def test_random_looking_leaves_names_ids_digests_and_public_keys(path, text):
    assert redact(text, path) == (text, [])


def test_yaml_values_on_later_lines_are_one_secret():
    text = "db:\n  password: >-\n    correct horse\n    battery\n"
    assert redact(text, "/srv/app/config.yml")[1] == [(2, "password")]


def test_files_are_redacted_once(tmp_path, monkeypatch):
    calls = []

    def counting(text, path=None):
        calls.append(path)
        return redact(text, path)

    monkeypatch.setattr(snapshot_lib, "redact", counting)
    b = Builder().file("/etc/app/app.conf", "password = hunter22\n", mode=0o600)
    generator = generate_deploy.Generator(
        Analysis(Snapshot(b.write(tmp_path / "s.tar.gz"))), tmp_path / "out"
    )
    change = next(c for c in generator.analysis.file_changes if c.path == "/etc/app/app.conf")
    for _ in range(3):
        generator.needs_todo(change)
        generator.secret_file(change.entry)
    generator.upload(generate_deploy.Code(), change.entry)
    assert calls == ["/etc/app/app.conf"]


def test_cron_jobs_with_a_secret_redaction_cant_parse_are_left_out(tmp_path, check_calls):
    crontab = (
        "0 3 * * * /opt/agent/bin/sync --reg Agent-Reg-2024 --verbose\n"
        "0 4 * * * /usr/local/bin/backup --keep 7 --tag nightly-2024\n"
    )
    b = Builder().file("/var/spool/cron/crontabs/root", crontab, mode=0o600)
    deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert "Agent-Reg-2024" not in deploy + json.dumps(report)
    assert "see var/spool/cron/crontabs/root in the snapshot" in deploy
    commands = [
        ast.literal_eval(keyword.value)
        for node in ast.walk(ast.parse(deploy))
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "crontab.crontab"
        for keyword in node.keywords
        if keyword.arg == "command"
    ]
    assert commands == ["/usr/local/bin/backup --keep 7 --tag nightly-2024"]
    analysis = Analysis(Snapshot(b.write(tmp_path / "s.tar.gz")))
    result = check_rebuild.compare(analysis, Snapshot(Builder().write(tmp_path / "r.tar.gz")))
    assert "Agent-Reg-2024" not in json.dumps(result)


@pytest.mark.parametrize(
    "line",
    [
        "ExecStartPre=/opt/x/bin/agent register --key Agent-Reg-2024",
        "ExecStart=/usr/local/bin/tunnel --relay-secret Tunnel-Relay-91 --port 22",
        'DAEMON_OPTS="--enroll Enroll-Key-55"',
    ],
)
def test_the_gate_reads_command_lines_after_any_key(line):
    assert unparsed_secret(line)


@pytest.mark.parametrize(
    "line",
    [
        "ExecStart=/sbin/start-stop-daemon --start --background --make-pidfile",
        "-A ufw6-before-input -i lo -j ACCEPT",
        "blocktype = REJECT --reject-with icmp6-port-unreachable",
        "ExecStart=/usr/bin/lpinfo --sysname-match='lp[0-9]*' --limit 3/minute",
        "ExecStart=/usr/bin/app --image registry.example.com/app:v1.2 --sha256 " + "ab12" * 16,
        "ExecStart=/usr/bin/docker run --name web-2024 -p 8080:80 -v /a:/b app",
        "failregex = ^ Unknown user or password incorrect\\.$",
        "passwd chat = *Enter\\snew\\s*\\spassword:* %n\\n",
    ],
)
def test_the_gate_lets_command_lines_without_a_secret_through(line):
    assert not unparsed_secret(line)


def test_shell_files_with_a_secret_redaction_cant_parse_are_withheld(tmp_path, check_calls):
    b = Builder()
    b.file("/etc/profile.d/agent.sh", "/opt/agent/bin/agent --reg Agent-Reg-2024\n")
    b.file(
        "/etc/profile.d/db.sh",
        'db() {\n  local password=$1 user="${2:-app}"\n  mysql -u "$user" -p"$password" "$@"\n}\n',
    )
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert not (tmp_path / "out/files/etc/profile.d/agent.sh").exists()
    assert any(t.startswith("/etc/profile.d/agent.sh may hold a secret") for t in report["todos"])
    assert (tmp_path / "out/files/etc/profile.d/db.sh").exists()


def test_objects_under_a_secret_key_are_checked(tmp_path, check_calls):
    auth = (
        '{\n  "http-basic": {\n    "repo.x": {"username": "token", "password": "c0mp-551"}\n  },\n'
        '  "gitlab-token": {\n    "gitlab.example.com": "Gitlab-Deploy-77"\n  }\n}\n'
    )
    b = Builder().file("/etc/composer/auth.json", auth, mode=0o600)
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert not (tmp_path / "out/files/etc/composer/auth.json").exists()
    assert any(
        t.startswith("/etc/composer/auth.json may hold a secret on line 6") for t in report["todos"]
    )


def test_crontab_variables_are_redacted_whole(tmp_path, check_calls):
    b = Builder().file(
        "/var/spool/cron/crontabs/root", "DB_PASSWORD=correct horse battery\n", mode=0o600
    )
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert "horse" not in json.dumps(report)
    assert any(f"root: DB_PASSWORD={REDACTED}:" in n for n in report["notes"])


def test_report_lists_copies_of_files_not_everyone_could_read(tmp_path, check_calls):
    b = Builder()
    b.file("/etc/app/app.conf", "port = 8080\n", mode=0o640)
    b.file("/etc/app/public.conf", "port = 8081\n", mode=0o644)
    b.file("/etc/app/seed", "Zx81kQp2Lr\n", mode=0o600)
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert report["not_world_readable"] == ["files/etc/app/app.conf"]


def test_hashes_of_files_too_big_to_copy_stay_in_the_report(tmp_path, check_calls):
    b = Builder()
    b.meta["large.tsv"] = f"/etc/app/geoip.dat\t2000000\t{'f' * 64}\n"
    deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert "f" * 64 not in deploy
    assert report["not_copied"] == {"/etc/app/geoip.dat": "f" * 64}


def test_rebuild_check_uses_check_deploys_timeout(monkeypatch, capsys):
    from check_deploy import DEFAULT_TIMEOUT

    parameters = inspect.signature(check_rebuild.container_snapshot).parameters
    assert parameters["timeout"].default == DEFAULT_TIMEOUT
    monkeypatch.setattr(check_rebuild, "DEFAULT_TIMEOUT", 77)
    with pytest.raises(SystemExit):
        check_rebuild.main(["--help"])
    assert "(default: 77)" in " ".join(capsys.readouterr().out.split())


def test_timezone_file_is_uploaded_or_gets_a_todo(tmp_path, check_calls):
    b = Builder().link("/etc/localtime", "/usr/share/zoneinfo/Europe/London")
    b.file("/etc/timezone", "Europe/London\n", mode=0o600)
    deploy, _packages, _report = generate(tmp_path, check_calls, b)
    assert (tmp_path / "out/files/etc/timezone").read_text() == "Europe/London\n"
    b.file("/etc/timezone", "Zx81kQp2Lr\n", mode=0o600)
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert any(t.startswith("/etc/timezone can't be read by everyone") for t in report["todos"])


def test_files_with_a_secret_redaction_cant_parse_are_withheld(tmp_path, check_calls):
    b = Builder()
    withheld = {
        "/etc/fetchmailrc": 'poll imap.x\n  user "bob" pass "F3tch-pw" is bob here\n',
        "/etc/app/seed.cfg": "chpasswd:\n  list: |\n    root:Cloud-Root-pw\n",
        "/etc/odd/odd.conf": "set password to Qq-77-zz\n",
    }
    copied = {
        "/etc/ssh/sshd_config.d/50.conf": "PasswordAuthentication no\n"
        "PermitRootLogin prohibit-password\nAuthenticationMethods publickey,password\n",
        "/etc/pam.d/app-password": "password [success=1 default=ignore] pam_unix.so use_authtok "
        "try_first_pass yescrypt\npassword requisite pam_pwquality.so retry=3\n",
        "/etc/postgresql/16/main/pg_hba.conf": "host legacy legacy 127.0.0.1/32 password\n",
        "/etc/postgresql/16/main/conf.d/x.conf": "password_encryption = scram-sha-256\n",
        "/etc/nginx/conf.d/app.conf": "location / {\n    proxy_pass http://127.0.0.1:8000;\n}\n",
        "/etc/sudoers.d/x": 'Defaults badpass_message="Wrong password"\nDefaults passwd_tries=3\n',
        "/etc/samba/smb.conf": "[global]\n   passwd chat = *Enter\\snew\\s*\\spassword:* %n\\n\n",
        "/etc/redis/users.acl": "user default on nopass ~* +@all\n",
        "/etc/fstab.d/nas": "//nas/b /mnt/b cifs credentials=/root/.smbcred,iocharset=utf8 0 0\n",
    }
    for path, text in {**withheld, **copied}.items():
        b.file(path, text, mode=0o640)
    _deploy, _packages, report = generate(tmp_path, check_calls, b)
    todos = {t.split()[0]: t for t in report["todos"] if "couldn't parse" in t}
    assert sorted(todos) == sorted(withheld)
    assert "see etc/fetchmailrc in the snapshot" in todos["/etc/fetchmailrc"]
    assert not any((tmp_path / "out/files" / path.lstrip("/")).exists() for path in withheld)
    assert all((tmp_path / "out/files" / path.lstrip("/")).exists() for path in copied)


def test_key_options_that_may_hold_a_secret_get_a_todo(tmp_path, check_calls):
    b = Builder().file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nbackup:x:34:34::/var/backups:/usr/sbin/nologin\n",
    )
    b.file(
        "/var/backups/.ssh/authorized_keys",
        'environment="RESTIC_PASSWORD=Ak-Env-S3cret" ssh-ed25519 AAAAenv backup@a\n'
        'command="/usr/local/bin/backup --token Ak-Cmd-T0ken" ssh-ed25519 AAAAcmd backup@b\n'
        'from="10.0.0.0/8" ssh-ed25519 AAAAplain backup@c\n',
        mode=0o600,
    )
    deploy, _packages, report = generate(tmp_path, check_calls, b)
    assert "Ak-Env-S3cret" not in deploy and "Ak-Cmd-T0ken" not in deploy
    assert 'from=\\"10.0.0.0/8\\" ssh-ed25519 AAAAplain' in deploy
    assert any(t.startswith("backup's authorized_keys has 2 key(s)") for t in report["todos"])


def test_comments_are_only_what_a_file_kind_comments_with():
    def entry(path, text):
        return Entry(
            path=path, kind="file", mode=0o644, user="root", group="root", data=text.encode()
        )

    npmrc = entry("/root/.npmrc", '//registry.example.com:4873/:_authToken="Nv7Lq2Xr9Tz4"\n')
    assert npmrc.secrets == [(1, "_authtoken")] and not comments_only(npmrc)
    assert check_rebuild.deployed(npmrc) is npmrc
    apt = entry("/etc/apt/apt.conf.d/50x", '// Acquire::http::Proxy::password "hunter22x";\n')
    assert not apt.secrets and comments_only(apt)


@pytest.mark.parametrize(
    "line",
    [
        "password" * 8192,
        "a" * 65536,
        "-" * 65536,
        "a." * 32768,
        "a:b@" * 16384,
        "--pass" * 10922,
        '{"data": "' + "Ab1" * 21845 + '"}',
        "a" + " " * 65536,
        "x-key" * 13107,
        "a:" * 32768,
        " " * 65536 + "x",
        "-" + " " * 65536 + "x",
    ],
    ids=[
        "secret words",
        "word",
        "dashes",
        "dots",
        "userinfo",
        "flags",
        "json",
        "spaces",
        "headers",
        "colons",
        "indent",
        "list item",
    ],
)
def test_redaction_is_fast_on_long_lines(line):
    started = time.perf_counter()
    data = (line + "\n").encode()
    secret_file(
        Entry(path="/etc/app/x.conf", kind="file", mode=0o600, user="root", group="root", data=data)
    )
    redact(line)
    unparsed_secret(line)
    assert time.perf_counter() - started < 1
