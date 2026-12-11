"""
Convert fixtures, then apply them twice in real containers with check_deploy.py, and reverse a
hand-changed container with server-to-pyinfra. Skipped without Docker. Needs network access for
package installs.
"""

import json
import secrets
import shutil
import subprocess
import sys

import check_deploy
import convert_ansible
import convert_dockerfile
import generate_deploy
import pytest
from conftest import FIXTURES, ROOT, requires_docker

pytestmark = [pytest.mark.docker, requires_docker]

CHECK = ROOT / "skills" / "pyinfra" / "scripts" / "check_deploy.py"
SERVER_SCRIPTS = ROOT / "skills" / "server-to-pyinfra" / "scripts"


def pyinfra_command() -> str:
    return shutil.which("pyinfra") or f"{sys.executable} -m pyinfra"


def check(image: str, deploy, *options: str) -> dict:
    command = [sys.executable, str(CHECK), image, str(deploy), "--json"]
    result = subprocess.run(
        [*command, "--pyinfra", pyinfra_command(), *options],
        capture_output=True,
        text=True,
        timeout=900,
    )
    assert result.stdout, result.stderr
    return json.loads(result.stdout)


def test_ansible_conversion_applies_and_is_idempotent(tmp_path):
    output = tmp_path / "out"
    assert (
        convert_ansible.main([str(FIXTURES / "ansible" / "e2e.yml"), "--output-dir", str(output)])
        == 0
    )
    # The play targets the web group and uses sudo
    result = check("ubuntu:24.04", output / "deploy.py", "--group", "web")
    assert result["ok"], result
    assert result["first_run"]["failed"] == []
    assert result["first_run"]["operations"] >= 10
    # The handler's server.shell only runs when something it watches changed
    assert result["second_run"]["shell"] == []


def test_dockerfile_conversion_applies(tmp_path):
    context = tmp_path / "webapp"
    shutil.copytree(FIXTURES / "dockerfile" / "webapp", context)
    deploy = context / "deploy.py"
    assert convert_dockerfile.main([str(context / "Dockerfile"), "--output", str(deploy)]) == 0
    result = check("ubuntu:24.04", deploy)
    assert result["first_run"]["failed"] == []
    # Known and reported: pip install -r runs every time, as do the two shell steps
    assert result["second_run"]["not_idempotent"] == ["pip install /opt/webapp/requirements.txt"]
    assert len(result["second_run"]["shell"]) == 2


def snapshot_hand_changed_server(path, image: str, script: str) -> None:
    container = f"pyinfra-hand-changed-{secrets.token_hex(4)}"
    check_deploy.start_container(image, container)
    try:
        with (FIXTURES / "server" / script).open("rb") as mangle:
            subprocess.run(
                ["docker", "exec", "-i", container, "sh", "-s"],
                stdin=mangle,
                check=True,
                capture_output=True,
                timeout=900,
            )
        with (SERVER_SCRIPTS / "snapshot.sh").open("rb") as snapshot_sh, path.open("wb") as out:
            subprocess.run(
                ["docker", "exec", "-i", container, "sh", "-s"],
                stdin=snapshot_sh,
                stdout=out,
                check=True,
                timeout=300,
            )
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)


FILE_STATE = r"""
find / -xdev \( -path /proc -o -path /sys -o -path /tmp -o -path /dev -o -path /run \) -prune \
    -o -type f -printf '%T@ %s %p\n' 2>/dev/null | sort -k3
"""


@pytest.mark.parametrize("image", ["rockylinux/rockylinux:9", "fedora:41"])
def test_snapshot_sh_changes_nothing_on_red_hat_servers(image):
    container = f"pyinfra-read-only-{secrets.token_hex(4)}"
    check_deploy.start_container(image, container)

    def run(script, stdin=None):
        return subprocess.run(
            ["docker", "exec", "-i", container, "sh", "-c", script],
            input=stdin,
            capture_output=True,
            check=True,
            timeout=600,
        ).stdout

    try:
        run("dnf -q -y install which")
        before = run(FILE_STATE)
        run("sleep 1; sh -s > /dev/null", (SERVER_SCRIPTS / "snapshot.sh").read_bytes())
        after = run(FILE_STATE)
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    differences = set(before.splitlines()) ^ set(after.splitlines())
    changed = {line.split(b" ", 2)[2] for line in differences}
    assert {path for path in changed if not path.endswith(b"/rpmdb.sqlite-shm")} == set()


def test_server_to_pyinfra_rebuilds_a_hand_changed_server(tmp_path):
    snapshot = tmp_path / "server.tar.gz"
    snapshot_hand_changed_server(snapshot, "ubuntu:24.04", "mangle-ubuntu.sh")

    output = tmp_path / "pyinfra"
    args = [str(snapshot), "--image", "ubuntu:24.04", "--output-dir", str(output)]
    assert generate_deploy.main([*args, "--pyinfra", pyinfra_command()]) == 0
    report = json.loads((output / "report.json").read_text())

    # Exactly what mangle-ubuntu.sh did, and nothing a fresh install with the same packages does
    assert report["todos"] == []
    assert report["packages"]["added"] == ["curl", "nginx", "python3-venv", "sudo"]
    assert report["packages"]["from_image_missing_in_baseline"] == [
        "ca-certificates",
        "cron",
        "locales",
    ]
    assert report["packages"]["held"] == ["jq"]
    assert {(f["path"], f["change"]) for f in report["files"]} == {
        ("/etc/cron.d/app-cleanup", "added"),
        ("/etc/nginx/conf.d/hardening.conf", "added"),
        ("/etc/nginx/nginx.conf", "edited"),
        ("/etc/nginx/sites-available/app", "added"),
        ("/etc/nginx/sites-enabled/app", "added"),
        ("/etc/nginx/sites-enabled/default", "removed"),
        ("/etc/sudoers.d/deploy", "added"),
        ("/etc/sysctl.d/60-app.conf", "added"),
        ("/etc/systemd/system/app.service", "added"),
    }
    assert report["users"] == ["app", "deploy"]
    assert report["units"] == {
        "enabled": ["app.service"],
        "disabled": ["motd-news.timer"],
        "masked": ["apt-daily-upgrade.timer"],
    }
    assert [g["path"] for g in report["not_converted"]] == ["/opt/app"]

    result = subprocess.run(
        [
            sys.executable,
            str(SERVER_SCRIPTS / "check_rebuild.py"),
            "ubuntu:24.04",
            str(output / "deploy.py"),
            "--original",
            str(snapshot),
            "--json",
            "--pyinfra",
            pyinfra_command(),
        ],
        capture_output=True,
        text=True,
        timeout=1200,
    )
    result = json.loads(result.stdout)
    assert result["ok"], result
    assert result["run"]["not_idempotent"] == []
    assert result["compare"]["missing"] == {}
    # app.py was copied by hand, outside any package or git checkout: reported, not converted
    assert result["compare"]["not_converted"] == [
        "/opt/app: 1 of 1 files aren't in the rebuild (/opt/app/app.py)"
    ]


def test_server_to_pyinfra_rebuilds_a_hand_changed_rocky_server(tmp_path):
    image = "rockylinux/rockylinux:9"
    snapshot = tmp_path / "server.tar.gz"
    snapshot_hand_changed_server(snapshot, image, "mangle-rocky.sh")

    output = tmp_path / "pyinfra"
    args = [str(snapshot), "--image", image, "--output-dir", str(output)]
    assert generate_deploy.main([*args, "--pyinfra", pyinfra_command()]) == 0
    report = json.loads((output / "report.json").read_text())

    # Exactly what mangle-rocky.sh did, and nothing a fresh install with the same packages does
    assert report["todos"] == []
    assert report["packages"]["added"] == [
        "cronie",
        "glibc-langpack-en",
        "nginx",
        "policycoreutils-python-utils",
        "python3-dnf-plugin-versionlock",
        "sudo",
    ]
    assert report["packages"]["held"] == ["jq"]
    assert report["packages"]["removed"] == ["less"]
    assert {(f["path"], f["change"]) for f in report["files"]} == {
        ("/etc/cron.d/app-cleanup", "added"),
        ("/etc/dnf/dnf.conf", "edited"),
        ("/etc/dnf/plugins/versionlock.list", "edited"),
        ("/etc/locale.conf", "edited"),
        ("/etc/nginx/conf.d/app.conf", "added"),
        ("/etc/nginx/conf.d/hardening.conf", "added"),
        ("/etc/nginx/nginx.conf", "edited"),
        ("/etc/sudoers.d/deploy", "added"),
        ("/etc/sysctl.d/60-app.conf", "added"),
        ("/etc/systemd/system/app.service", "added"),
        ("/etc/yum.repos.d/example.repo", "added"),
    }
    assert report["users"] == ["app", "deploy"]
    assert report["units"] == {
        "enabled": ["app.service"],
        "disabled": ["logrotate.timer"],
        "masked": ["dnf-makecache.timer"],
    }
    deploy = (output / "deploy.py").read_text()
    assert 'name="Set SELinux to permissive"' in deploy
    assert 'bool_name="httpd_can_network_connect"' in deploy
    assert 'target="/srv/uploads(/.*)?"' in deploy

    result = subprocess.run(
        [
            sys.executable,
            str(SERVER_SCRIPTS / "check_rebuild.py"),
            image,
            str(output / "deploy.py"),
            "--original",
            str(snapshot),
            "--json",
            "--pyinfra",
            pyinfra_command(),
        ],
        capture_output=True,
        text=True,
        timeout=1200,
    )
    result = json.loads(result.stdout)
    assert result["ok"], result
    assert result["run"]["not_idempotent"] == []
    assert result["compare"]["missing"] == {}
    assert result["compare"]["not_checked"] == ["SELinux settings (containers have no SELinux)"]
