import ast
import glob
import json
import os
import secrets
import shlex
import subprocess
from fnmatch import fnmatch
from pathlib import Path

import convert_dockerfile
import pytest
from conftest import FIXTURES, requires_docker
from convert_dockerfile import (
    DEFAULT_PATH,
    created_users,
    parse_dockerfile,
    split_top_level,
    systemd_quote,
)


def convert(
    tmp_path, dockerfile: Path, *extra: str, output_dir: Path | None = None
) -> tuple[str, dict]:
    output = (output_dir or tmp_path / "out") / "deploy.py"
    report = tmp_path / "report.json"
    args = [str(dockerfile), "--output", str(output), "--report", str(report), *extra]
    assert convert_dockerfile.main(args) == 0
    return output.read_text(), json.loads(report.read_text())


@pytest.fixture
def convert_text(tmp_path, check_calls):
    def convert_text(
        dockerfile: str,
        files: dict[str, str] | None = None,
        output_in_context: bool = False,
        modes: dict[str, int] | None = None,
    ) -> tuple[str, dict]:
        """modes: directory modes in the context, which files.sync copies. Others are 755."""
        context = tmp_path / "context"
        for name, content in {"Dockerfile": dockerfile, **(files or {})}.items():
            (context / name).parent.mkdir(parents=True, exist_ok=True)
            (context / name).write_text(content)
        for directory in [context, *context.rglob("*")]:
            if directory.is_dir():
                directory.chmod(0o755)
        for name, mode in (modes or {}).items():
            (context / name).chmod(mode)
        output_dir = context if output_in_context else None
        source, report = convert(
            tmp_path, context / "Dockerfile", "--name", "app", output_dir=output_dir
        )
        compile(source, "deploy.py", "exec")
        assert check_calls(source) == []
        return source, report

    return convert_text


def operation_names(source: str) -> list[str]:
    return [
        ast.unparse(statement.value.func)
        for statement in ast.parse(source).body
        if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
    ]


def test_webapp(tmp_path, check_calls):
    source, report = convert(tmp_path, FIXTURES / "dockerfile" / "webapp" / "Dockerfile")
    compile(source, "deploy.py", "exec")
    assert check_calls(source) == []
    assert report["todos"] == []
    assert report["counts"] == {"converted": 11, "shell": 2, "skipped": 5, "todo": 0}
    assert "TODO" not in source

    # Packages with update folded in and a cache time, cleanup dropped
    assert 'packages=["python3", "python3-venv", "ca-certificates", "curl"]' in source
    assert "no_recommends=True" in source
    assert "cache_time=3600" in source
    assert "skipped `rm -rf /var/lib/apt/lists/*`" in source

    # Users and directories, with chown merged into the directory
    assert 'server.user(\n    name="Create user webapp"' in source
    assert 'home="/opt/webapp"' in source
    assert "Includes `chown webapp:webapp /var/lib/webapp`" in source

    # COPY: files keep their local mode, a directory, ownership. The .dockerignore patterns
    # only match at the root of the context, as in Docker, so nothing is excluded from app/
    assert 'files.sync(\n    name="Upload app/ to /opt/webapp/app"' in source
    assert "exclude" not in source
    assert 'dest="/etc/webapp/config.ini",\n    user="webapp",\n    group="webapp"' in source
    assert "mode=True" in source

    # pip in the venv, with the relative path resolved against WORKDIR
    assert 'pip="/opt/webapp/venv/bin/pip"' in source

    # CMD becomes a systemd unit running as USER, in WORKDIR, with ENV
    assert "User=webapp" in source
    assert "WorkingDirectory=/opt/webapp" in source
    assert "Environment=PORT=8080" in source
    assert "ExecStart=/opt/webapp/venv/bin/python -m app.main" in source
    assert "manage_services" not in source and "from pyinfra import host" not in source
    assert '\nsystemd.service(\n    name="Start webapp"' in source


def test_multistage(tmp_path, check_calls):
    source, report = convert(tmp_path, FIXTURES / "dockerfile" / "multistage" / "Dockerfile")
    compile(source, "deploy.py", "exec")
    assert check_calls(source) == []
    notes = [todo["note"] for todo in report["todos"]]
    assert any("COPY --from=build" in note for note in notes)
    assert 'TODO("COPY --from=build' in source
    assert 'TODO("The entrypoint looks like a script' in source
    assert "\ndef TODO(note: str)" in source
    # Remote ADD is a download, not an extraction
    assert 'src="https://example.com/static.tar.gz"' in source
    assert "Multi-stage build" in report["notes"][0]


@pytest.mark.parametrize(
    "dockerfile, files, expected, todo",
    [
        pytest.param(
            "RUN cat <<EOF > /etc/app.conf\nlisten 8080\nEOF\nRUN apt-get install -y nginx\n",
            {},
            ['commands=["cat <<EOF > /etc/app.conf\\nlisten 8080\\nEOF"]', '["nginx"]'],
            None,
            id="1.2-heredoc-command",
        ),
        pytest.param(
            "RUN <<EOF\n#!/usr/bin/env python3\nprint(1)\nEOF\n",
            {},
            [],
            "heredoc with a #! line",
            id="1.2-heredoc-shebang",
        ),
        pytest.param(
            'RUN sha256sum -c <<< "abc  f" && echo $((1<<2))\nRUN apt-get install -y nginx\n',
            {},
            ['commands=["sha256sum -c <<< \\"abc  f\\" && echo $((1<<2))"]', '["nginx"]'],
            None,
            id="1.2-not-heredocs",
        ),
        pytest.param(
            "ARG FOO=bar\nCOPY <<EOF /etc/a.conf\nhello ${FOO}\nEOF\n"
            'COPY <<"EOF" /etc/b.conf\nhello ${FOO}\nEOF\n',
            {},
            ['StringIO("hello bar\\n")', 'StringIO("hello ${FOO}\\n")'],
            None,
            id="1.2-copy-heredoc-expansion",
        ),
        pytest.param(
            "RUN ln -sf /opt/node/bin/node /usr/local/bin/ && ln -s /opt/x /usr/local\n",
            {},
            ['path="/usr/local/bin/node"', 'path="/usr/local/x"'],
            None,
            id="1.3-ln-into-directory",
        ),
        pytest.param(
            "ENV PATH=/opt/venv/bin:$PATH PRICE='$5'\nRUN pip install flask\nCMD [\"gunicorn\"]\n",
            {},
            [
                '"PATH": "/opt/venv/bin:/usr/local/sbin:/usr/local/bin:',
                "_env=RUN_ENV",
                'Environment="PRICE=$5"',
                "ExecStart=/usr/bin/env gunicorn",
            ],
            None,
            id="4.1-4.3-path",
        ),
        pytest.param(
            'ENV JAVA_OPTS="$JAVA_OPTS -Xmx1g"\n', {}, [], "ENV uses $JAVA_OPTS", id="4.1-unknown"
        ),
        pytest.param(
            "FROM debian:12 AS base\nRUN apt-get install -y libpq5\nWORKDIR /srv\nUSER app\n"
            'FROM base AS prod\nCMD ["python3", "app.py"]\n',
            {},
            ['["libpq5"]', "User=app", "WorkingDirectory=/srv", "Base image: debian:12"],
            None,
            id="4.2-from-stage",
        ),
        pytest.param(
            "WORKDIR /app\nRUN pip install . && pip install ./dist/app.whl\n"
            "USER app\nRUN mkdir -p /home/app/data\n",
            {},
            [
                'commands=["pip install .", "pip install ./dist/app.whl"]',
                'commands=["mkdir -p /home/app/data"]',
                '_su_user="app"',
            ],
            None,
            id="4.3-run-context",
        ),
        pytest.param(
            "RUN export FOO=bar && make\nRUN . /venv/bin/activate && pip install flask\n"
            "RUN FOO=bar && echo $FOO\nRUN cd $SRC && make\nRUN mkdir -p ~/.config\n",
            {},
            [
                'commands=["export FOO=bar && make"]',
                'commands=[". /venv/bin/activate && pip install flask"]',
                'commands=["FOO=bar && echo $FOO"]',
                'commands=["cd $SRC && make"]',
                'commands=["mkdir -p ~/.config"]',
            ],
            None,
            id="4.4-shell-state",
        ),
        pytest.param(
            "WORKDIR /app\nCOPY . .\nRUN chown -R app:app /app\n",
            {"app.py": ""},
            ['commands=["chown -R app:app /app"]'],
            None,
            id="4.5-chown-after-copy",
        ),
        pytest.param(
            "WORKDIR /app\nRUN useradd -r app && chown app:app /app\nRUN mkdir /srv/x\n"
            "RUN rm -rf /srv/x && git clone https://example.com/x /srv/x\nRUN chown app /srv/x\n",
            {},
            ['commands=["chown app:app /app"]', 'commands=["chown app /srv/x"]'],
            None,
            id="4.5-chown-before-owner-or-recreated",
        ),
        pytest.param(
            "COPY . /srv/\n",
            {".dockerignore": "*\n!app\n"},
            [],
            "`!` patterns",
            id="4.6-allow-list",
        ),
        pytest.param(
            "COPY . /srv/\n",
            {".dockerignore": "*.md\n", "docs/guide.md": ""},
            ["files.sync("],
            ".dockerignore patterns *.md can't be expressed exactly",
            id="4.6-root-wildcard",
        ),
        pytest.param(
            "ARG VERSION=1.2.3\nFROM debian:12\nARG VERSION\n"
            "RUN curl -fsSL -o /usr/local/bin/tool https://example.com/v${VERSION}/tool\n",
            {},
            ['src="https://example.com/v1.2.3/tool"'],
            None,
            id="4.7-global-arg",
        ),
        pytest.param(
            "COPY target/*.jar /app.jar\n",
            {"target/app-1.0.jar": ""},
            ['dest="/app.jar"'],
            None,
            id="4.8-glob-to-file",
        ),
        pytest.param(
            "ARG APP_USER=svc\nCOPY --chown=${APP_USER}:${APP_USER} a.sh /srv/\n"
            "COPY --chmod=755 <<EOF /usr/local/bin/start\n#!/bin/sh\nEOF\n",
            {"a.sh": ""},
            [
                'user="svc",\n    group="svc",\n    mode=True',
                'StringIO("#!/bin/sh\\n")',
                'mode="755"',
                "Run pyinfra from this file's directory",
            ],
            None,
            id="4.9-4.11-copy-flags",
        ),
        pytest.param(
            "RUN --mount=type=cache,target=/root/.cache pip install flask\n"
            "RUN --mount=type=bind,source=r.txt,target=/tmp/r.txt pip install -r /tmp/r.txt\n",
            {},
            ['packages=["flask"]'],
            "RUN --mount=type=bind",
            id="4.12-mounts",
        ),
        pytest.param(
            'SHELL ["/bin/bash", "-o", "pipefail", "-c"]\nRUN curl -s https://x | sh\n',
            {},
            ['commands=["set -o pipefail && curl -s https://x | sh"]', '_shell_executable="bash"'],
            None,
            id="4.14-shell-options",
        ),
        pytest.param("USER 1001\nRUN touch /tmp/x\n", {}, [], "not a uid", id="4.15-numeric-user"),
        pytest.param(
            'ARG PKGS="curl git"\nRUN apt-get install -y $PKGS\n',
            {},
            ['packages=["curl", "git"]'],
            None,
            id="4.16-word-splitting",
        ),
        pytest.param(
            'ENTRYPOINT ["/usr/bin/app"]\nCMD --port 80\n',
            {},
            ['ExecStart=/usr/bin/app /bin/sh -c "--port 80"'],
            None,
            id="4.17-entrypoint-and-shell-cmd",
        ),
        pytest.param(
            "RUN curl -fsSL https://example.com/setup | bash\n"
            "RUN apt-get update && apt-get install -y nodejs\n",
            {},
            ['packages=["nodejs"],\n    update=True,\n)'],
            None,
            id="4.18-no-cache-time-after-shell",
        ),
        pytest.param(
            "RUN echo hi > /tmp/greeting\nRUN apt-get update && apt-get install -y curl\n",
            {},
            ["update=True,\n    cache_time=3600,"],
            None,
            id="4.18-cache-time-after-unrelated-shell",
        ),
        pytest.param(
            "RUN set -eux; apt-get update; rm -rf /var/lib/apt/lists/*\n"
            "RUN apt-get update && apt-get install -y curl\n",
            {},
            ['packages=["curl"],\n    update=True,\n)'],
            None,
            id="4.18-no-cache-time-after-lists-deleted",
        ),
        pytest.param(
            'SHELL ["/bin/bash", "-c"]\n'
            "RUN ln -s /opt/node-v*/bin/node /usr/local/bin/node && mkdir -p /app/{logs,data} "
            "&& mkdir -p ${DIR-/srv} && rm -rf /tmp/*\n",
            {},
            [
                'commands=["ln -s /opt/node-v*/bin/node /usr/local/bin/node", '
                '"mkdir -p /app/{logs,data}", "mkdir -p ${DIR-/srv}"]',
                "skipped `rm -rf /tmp/*`",
            ],
            None,
            id="4.19-shell-expansion",
        ),
        pytest.param(
            "WORKDIR ${DIR-/srv}\n",
            {},
            [],
            "WORKDIR uses unknown variables: ${DIR-/srv}",
            id="4.19-unexpanded-variable",
        ),
        pytest.param(
            "RUN pip install gunicorn==21.*\n"
            "RUN curl -o /usr/local/bin/tool https://example.com/download?version=1.2\n"
            "RUN wget https://example.com/tool.tar.gz?raw=true\n",
            {},
            [
                'packages=["gunicorn==21.*"]',
                'src="https://example.com/download?version=1.2",\n    dest="/usr/local/bin/tool"',
                'src="https://example.com/tool.tar.gz?raw=true",\n    dest="/tool.tar.gz"',
            ],
            None,
            id="4.19-patterns-outside-paths",
        ),
        pytest.param(
            "ARG FOO=bar\nCOPY <<EOF /etc/a.conf\n"
            "proxy_set_header Host \\$host; ${FOO} a\\\\b\nEOF\n",
            {},
            ['StringIO("proxy_set_header Host $host; bar a\\\\b\\n")'],
            None,
            id="copy-heredoc-escapes",
        ),
        pytest.param(
            "RUN apt-get install -y curl # for the healthcheck\n",
            {},
            ['commands=["apt-get install -y curl # for the healthcheck"]'],
            None,
            id="run-comment",
        ),
        pytest.param(
            "COPY /app.conf /etc/app.conf\nCOPY ../secret /etc/\n",
            {"app.conf": ""},
            ['src="../context/app.conf",\n    dest="/etc/app.conf"'],
            "../secret is outside the build context",
            id="copy-source-paths",
        ),
        pytest.param(
            "USER node\nWORKDIR /home/node/app\nWORKDIR /tmp\n",
            {},
            [
                'path="/home/node/app",\n    user="node",\n    group=primary_group("node"),\n'
                "    _no_check_owner_mode=True,\n)",
                'path="/tmp",\n)',
            ],
            None,
            id="workdir-after-user",
        ),
        pytest.param(
            "RUN mkdir -p /srv/app/data\nCOPY . /srv/app\nRUN chown -R app:app /srv/app/data\n",
            {"data/seed.db": ""},
            ['commands=["chown -R app:app /srv/app/data"]'],
            None,
            id="chown-before-sync-into-parent",
        ),
        pytest.param(
            "RUN useradd -r app && useradd -m -d /opt/b b && useradd -M c\n",
            {},
            [
                'user="app",\n    system=True,\n    ensure_home=False,\n)',
                'user="b",\n    create_home=True,\n    home="/opt/b",\n    ensure_home=False,\n)',
                'user="c",\n    ensure_home=False,\n)',
            ],
            None,
            id="useradd-home",
        ),
        pytest.param(
            "RUN useradd -ms /bin/bash app && useradd -rms /sbin/nologin -g staff svc "
            "&& useradd --shell=/bin/sh -u 1001 web && useradd -e 2030-01-01 tmp\n",
            {},
            [
                'user="app",\n    create_home=True,\n    shell="/bin/bash",\n'
                "    ensure_home=False,\n)",
                'user="svc",\n    system=True,\n    create_home=True,\n    shell="/sbin/nologin",\n'
                '    group="staff",\n    ensure_home=False,\n)',
                'user="web",\n    shell="/bin/sh",\n    uid=1001,\n    ensure_home=False,\n)',
                'commands=["useradd -e 2030-01-01 tmp"]',
            ],
            None,
            id="useradd-combined-options",
        ),
        pytest.param(
            "VOLUME $DATA_DIR\nUSER $APP_USER\nSTOPSIGNAL $SIG\n",
            {},
            [
                'TODO("VOLUME uses unknown variables: $DATA_DIR")',
                'TODO("USER uses unknown variables: $APP_USER")',
                'TODO("STOPSIGNAL uses unknown variables: $SIG")',
            ],
            "uses unknown variables",
            id="unknown-variables",
        ),
        pytest.param(
            "ARG TARGETARCH\n"
            "RUN curl -fsSLo /usr/local/bin/tool https://example.com/tool-${TARGETARCH}\n",
            {},
            [],
            "set it in that operation's _env",
            id="platform-arg",
        ),
        pytest.param(
            "ARG B=b\nENV X=${A:-${B}}\n", {}, [], "ENV uses ${A:-${B}", id="nested-default"
        ),
        pytest.param(
            "ARG SET=1\nENV A=${UNSET:-d} B=${SET:+x} C=${UNSET:+x}c D=${SET:-d}\nRUN make\n",
            {},
            ['"A": "d", "B": "x", "C": "c", "D": "1"'],
            None,
            id="default-and-alternative",
        ),
        pytest.param(
            "# escape=`\nFROM debian:12\nRUN apt-get update && `\n    apt-get install -y curl\n",
            {},
            ['packages=["curl"],\n    update=True,'],
            None,
            id="escape-directive",
        ),
        pytest.param(
            "FROM rockylinux:9\n"
            "RUN dnf install -y --setopt=install_weak_deps=False nginx && dnf clean all\n"
            "RUN yum install -y epel-release\nRUN microdnf remove -y vim\nRUN yum -y install git\n",
            {},
            [
                'dnf.packages(\n    name="Install nginx",\n    packages=["nginx"],\n)',
                "skipped `dnf clean all`",
                'yum.packages(\n    name="Install epel-release"',
                'dnf.packages(\n    name="Remove vim",\n    packages=["vim"],\n    present=False,',
                'commands=["yum -y install git"]',
            ],
            None,
            id="dnf-yum",
        ),
        pytest.param(
            'STOPSIGNAL SIGQUIT\nCMD ["/usr/bin/app"]\n',
            {},
            ["KillSignal=SIGQUIT"],
            None,
            id="stopsignal",
        ),
        pytest.param(
            'ENTRYPOINT ["/usr/bin/tini", "--", "/docker-entrypoint.sh"]\n',
            {},
            [],
            "looks like a script",
            id="entrypoint-script-after-tini",
        ),
        pytest.param(
            "CMD ./start.sh --port 80\n", {}, [], "looks like a script", id="shell-form-script"
        ),
        pytest.param(
            "RUN mkdir -p /run/php /var/run/sshd\n",
            {},
            ["RuntimeDirectory=php", "RuntimeDirectory=sshd"],
            None,
            id="runtime-directories",
        ),
        pytest.param(
            "COPY * /app/\n", {".env": "", "app.py": ""}, ['dest="/app/.env"'], None, id="dotfiles"
        ),
        pytest.param(
            "ENV SPACED   one   two\nRUN make\n",
            {},
            ['"SPACED": "one   two"'],
            None,
            id="legacy-env-whitespace",
        ),
        pytest.param(
            "COPY f.txt /app/f.txt\nUSER app\nWORKDIR /app\n",
            {"f.txt": ""},
            ['path="/app",\n)'],
            None,
            id="workdir-exists-after-user",
        ),
        pytest.param("USER app\nVOLUME /data\n", {}, ['path="/data",\n)'], None, id="volume-owner"),
        pytest.param(
            "ADD https://github.com/x/y.git#v1 /src\n",
            {},
            [],
            "clones a git repository",
            id="add-git-url",
        ),
        pytest.param(
            'ARG OPTS="-Xms1g -Xmx2g"\nARG COPY_OPTS=$OPTS\nENV JAVA_OPTS=$OPTS LANG=C.UTF-8\n'
            "ENV LEGACY\ttabbed  value\nRUN make\n",
            {},
            [
                '"COPY_OPTS": "-Xms1g -Xmx2g", "JAVA_OPTS": "-Xms1g -Xmx2g", "LANG": "C.UTF-8"',
                '"LEGACY": "tabbed  value"',
                'Environment="JAVA_OPTS=-Xms1g -Xmx2g"',
            ],
            None,
            id="env-and-arg-values-are-one-word",
        ),
        pytest.param(
            'ARG P="1 2" Q=$P\nENV A=1\nENV A=2 B=$A\nRUN make\n',
            {},
            ['RUN_ENV = {"P": "1 2", "Q": "1 2", "A": "2", "B": "1"}'],
            None,
            id="arg-in-order-env-from-before",
        ),
        pytest.param(
            "ARG BASE=$HOME/app\nWORKDIR /srv\nRUN mkdir -p $BASE/data\n",
            {},
            ['commands=["mkdir -p $BASE/data"]', 'RUN_ENV = {"BASE": "$HOME/app"}'],
            "ARG uses $HOME",
            id="arg-default-unknown-variable",
        ),
        pytest.param(
            "ENV APP_HOME=$X\nCOPY . $APP_HOME\n"
            "ARG X=ok\nENV APP_HOME=/srv/$X\nWORKDIR $APP_HOME\n",
            {},
            ['path="/srv/ok"'],
            "COPY uses unknown variables: $APP_HOME",
            id="unknown-value-until-set-again",
        ),
        pytest.param(
            "COPY static /srv/static\nCOPY . /app\n"
            "RUN ln -sf /data/uploads /srv/static && ln -sf /data /app/public "
            "&& ln -sf /opt/conf /etc/nginx/conf.d && ln -s /opt/app.conf /etc/app.conf\n",
            {"static/a.css": "", "public/index.html": ""},
            [
                'path="/srv/static/uploads",\n    target="/data/uploads",\n    force=True,',
                'path="/app/public/data",\n    target="/data",\n    force=True,',
                'commands=["ln -sf /opt/conf /etc/nginx/conf.d"]',
                'path="/etc/app.conf",\n    target="/opt/app.conf",\n)',
            ],
            None,
            id="ln-into-synced-or-unknown-directory",
        ),
        pytest.param(
            "COPY . /app\nRUN ln -s /opt/node_modules /app/node_modules "
            "&& ln -sf /data/media /app/media\n",
            {".dockerignore": "node_modules\nmedia\n", "node_modules/x.js": "", "media/a.png": ""},
            [
                'path="/app/node_modules",\n    target="/opt/node_modules",\n)',
                'commands=["ln -sf /data/media /app/media"]',
            ],
            None,
            id="ln-into-dockerignored-directory",
        ),
        pytest.param(
            "ADD --checksum=sha256:abc123 https://example.com/x.tgz /opt/\n"
            "ADD --checksum=sha256:abc123 local.tgz /opt/\n",
            {"local.tgz": ""},
            ['dest="/opt/x.tgz",\n    sha256sum="abc123",\n)'],
            "Unsupported ADD flags: checksum",
            id="add-checksum",
        ),
        pytest.param(
            "COPY --from=build /out /app\nUSER node\nWORKDIR /app\n",
            {},
            ['path="/app",\n)'],
            "COPY --from=build",
            id="workdir-from-stage-copy-exists",
        ),
        pytest.param(
            "ARG TARGETPLATFORM=${TARGETPLATFORM}\nFROM debian:12\nARG TARGETPLATFORM\n"
            "ARG TARGETARCH=$TARGETARCH\nRUN echo $TARGETPLATFORM $TARGETARCH\n",
            {},
            [],
            "RUN uses $TARGETARCH, $TARGETPLATFORM, which Docker sets from the build platform",
            id="platform-arg-defaults-to-itself",
        ),
        pytest.param(
            "COPY *.nomatch /app/\n",
            {},
            ["skipped COPY *.nomatch (matches nothing, which BuildKit allows)"],
            None,
            id="copy-wildcard-matches-nothing",
        ),
        pytest.param(
            'RUN pip install uvicorn[standard] && pip install "psycopg[binary]==3.1.18" flask\n',
            {},
            [
                'commands=["pip install uvicorn[standard]", '
                '"pip install \\"psycopg[binary]==3.1.18\\" flask"]'
            ],
            None,
            id="pip-extras",
        ),
        pytest.param(
            "ADD https://example.com/tool /usr/local/bin/tool\n"
            "RUN curl -fsSL -o /usr/local/bin/x https://example.com/x\n",
            {},
            [
                'dest="/usr/local/bin/tool",\n    force=True,\n)',
                'dest="/usr/local/bin/x",\n    force=True,\n)',
                "pass sha256sum= instead of force",
            ],
            None,
            id="download-replaces",
        ),
        pytest.param(
            "RUN [[ -f a && -f b ]] && echo ok\n",
            {},
            ['commands=["[[ -f a && -f b ]] && echo ok"]'],
            None,
            id="test-command-kept-whole",
        ),
    ],
)
def test_conversions(convert_text, dockerfile, files, expected, todo):
    if "FROM " not in dockerfile:
        dockerfile = f"FROM debian:12\n{dockerfile}"
    if "CMD " not in dockerfile and "ENTRYPOINT " not in dockerfile:
        dockerfile += 'CMD ["/usr/bin/app"]\n'
    source, report = convert_text(dockerfile, files)
    for text in expected:
        assert text in source
    notes = [item["note"] for item in report["todos"]]
    if todo:
        assert any(todo in note for note in notes), notes
        assert f"TODO({json.dumps(notes[0], ensure_ascii=False)})" in source
    else:
        assert notes == []


def test_package_index_update_runs_first(convert_text):
    source, _ = convert_text(
        "FROM debian:12\n"
        "RUN apt-get update && apt-get upgrade -y && apt-get install -qqy curl\n"
        "RUN apk update && apk add --virtual .deps gcc\n"
        "RUN apt-get update && apt-get install -yq nginx\n"
    )
    assert operation_names(source) == [
        "apt.update",
        "apt.upgrade",
        "apt.packages",
        "apk.update",
        "server.shell",
        "apt.packages",
        "TODO",
    ]
    assert 'packages=["nginx"],\n    update=True,' in source


@pytest.mark.parametrize(
    "image, plain",
    [
        ("python:3.12-slim", False),
        ("docker.io/library/nginx:1.27", False),
        ("scratch", False),
        ("debian:12-slim@sha256:" + "0" * 64, True),
        ("registry.access.redhat.com/ubi9/ubi-minimal", True),
        ("rockylinux/rockylinux:9", True),
        ("quay.io/centos/centos:stream9", True),
    ],
)
def test_base_image(convert_text, image, plain):
    _, report = convert_text(f'FROM {image}\nCMD ["/usr/bin/app"]\n')
    notes = [todo["note"] for todo in report["todos"] if todo["note"].startswith("Base image")]
    if plain:
        assert notes == []
    else:
        (note,) = notes
        assert note.startswith(f"Base image {image} isn't a plain distribution: it provides")


def test_no_process(convert_text):
    source, report = convert_text("FROM debian:12\nRUN apt-get install -y curl\n")
    assert [todo["note"] for todo in report["todos"]] == [
        "No CMD or ENTRYPOINT: Docker runs the base image's command. Add a service for it, "
        "or delete this if nothing needs to run"
    ]
    assert "systemd" not in source


def test_service_name_starting_with_digit(tmp_path):
    (tmp_path / "Dockerfile").write_text('FROM debian:12\nCMD ["/usr/bin/app"]\n')
    source, _ = convert(tmp_path, tmp_path / "Dockerfile", "--name", "2048-game")
    compile(source, "deploy.py", "exec")
    assert "\nUNIT = " in source


def synced(source: str) -> set[str]:
    """
    The files a deploy's files.sync calls upload when run from the current directory, matching
    exclusions the way pyinfra does.
    """
    tree = ast.parse(source)
    namespace = {"glob": glob, "Path": Path}
    helpers = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
    exec(compile(ast.Module(body=helpers, type_ignores=[]), "deploy.py", "exec"), namespace)
    uploaded = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and ast.unparse(node.func) == "files.sync"):
            continue
        kwargs = {k.arg: eval(ast.unparse(k.value), namespace) for k in node.keywords}
        src = Path.cwd() / kwargs["src"]
        for dirpath, dirnames, filenames in os.walk(src):
            rel = Path(dirpath).relative_to(src)
            dirnames[:] = [
                d
                for d in dirnames
                if not any(fnmatch((rel / d).as_posix(), p) for p in kwargs.get("exclude_dir", []))
            ]
            for filename in filenames:
                path = str(Path(dirpath) / filename)
                if not any(fnmatch(path, p) for p in kwargs.get("exclude", [])):
                    uploaded.add(f"{kwargs['dest']}/{(rel / filename).as_posix()}")
    return uploaded


@pytest.mark.parametrize("output_in_context", [False, True])
def test_dockerignore(convert_text, tmp_path, monkeypatch, output_in_context):
    source, report = convert_text(
        'FROM debian:12\nCOPY . /srv\nCOPY src/ /opt/src\nCMD ["/usr/bin/app"]\n',
        {
            ".dockerignore": "deploy.py\n.env\nnode_modules\n/secrets/*\n.git*\n**/*.pyc\n",
            ".env": "",
            ".gitignore": "",
            "app.py": "",
            "node_modules/x.js": "",
            "secrets/a.key": "",
            "src/.env": "",
            "src/.github/ci.yml": "",
            "src/a.js": "",
            "src/b.pyc": "",
            "src/d/e.pyc": "",
            "src/node_modules/y.js": "",
            "src/secrets/a.key": "",
        },
        output_in_context=output_in_context,
    )
    assert report["todos"] == []
    deploy_dir = tmp_path / ("context" if output_in_context else "out")
    if output_in_context:
        # A checkout under another name must exclude the same files
        assert "context" not in source
        deploy_dir = deploy_dir.rename(tmp_path / "app-v2")
    monkeypatch.chdir(deploy_dir)
    # Patterns without **/ only match at the root of the context, as in Docker
    in_src = {
        "src/.env",
        "src/.github/ci.yml",
        "src/a.js",
        "src/node_modules/y.js",
        "src/secrets/a.key",
    }
    assert synced(source) == {
        "/srv/Dockerfile",
        "/srv/.dockerignore",
        "/srv/app.py",
        *(f"/srv/{path}" for path in in_src),
        *(f"/opt/{path}" for path in in_src),
    }


def test_copy_heredoc_unknown_variables(convert_text):
    source, report = convert_text(
        "FROM debian:12\nCOPY <<EOF /usr/local/bin/start\necho $1 $HOME ${PORT-8080}\nEOF\n"
        'CMD ["/usr/bin/app"]\n'
    )
    assert 'StringIO("echo $1 $HOME ${PORT-8080}\\n")' in source
    assert [todo["note"] for todo in report["todos"]] == [
        "The heredoc for /usr/local/bin/start uses $1, $HOME, ${PORT-8080}, which this "
        "Dockerfile doesn't set: Docker fills in the base image's values, or empty strings"
    ]


@pytest.mark.parametrize(
    "dockerfile, exec_start",
    [
        ('ENTRYPOINT ["/usr/bin/app"]\n', "/usr/bin/app"),
        ('ENTRYPOINT /usr/bin/app --flag\nCMD ["ignored"]\n', '/bin/sh -c "/usr/bin/app --flag"'),
        (
            'CMD ["python3", "app.py"]\nENTRYPOINT ["/usr/bin/tini", "--"]\n',
            "/usr/bin/tini -- python3 app.py",
        ),
        (
            'CMD ["python3", "app.py"]\nFROM base\nENTRYPOINT ["/usr/bin/tini", "--"]\n',
            "/usr/bin/tini --",
        ),
        (
            'ENTRYPOINT ["/usr/bin/tini", "--"]\nFROM base\nCMD ["python3", "app.py"]\n',
            "/usr/bin/tini -- python3 app.py",
        ),
        (
            'SHELL ["/bin/bash", "-o", "pipefail", "-c"]\nCMD app --x\n',
            '/bin/bash -o pipefail -c "app --x"',
        ),
    ],
)
def test_exec_start(convert_text, dockerfile, exec_start):
    source, _ = convert_text(f"FROM debian:12 AS base\n{dockerfile}")
    assert f"\nExecStart={exec_start}\n" in source


@pytest.mark.docker
@requires_docker
@pytest.mark.parametrize(
    "dockerfile",
    [
        "FROM alpine:3.23\nENV MSG=\"50% off\" PRICE='$5'\nENV SPACED   a   b\n"
        'ENTRYPOINT ["/bin/echo", "--msg=$MSG", "a\\"b", "it\'s"]\nCMD ["100%"]\n',
        'FROM alpine:3.23 AS base\nCMD ["/bin/sleep", "1"]\nWORKDIR /srv\n'
        'FROM base\nUSER nobody:nogroup\nWORKDIR app\nENTRYPOINT ["/bin/echo"]\n',
        "FROM alpine:3.23\nARG SET=1\nENV A=${UNSET:-d} B=${SET:+x}\n"
        'SHELL ["/bin/sh", "-e", "-c"]\nCMD echo "$A" && exit 0\n',
    ],
)
def test_service_matches_docker_build(tmp_path, dockerfile):
    context = tmp_path / "context"
    context.mkdir()
    (context / "Dockerfile").write_text(dockerfile)
    tag = f"pyinfra-skills-test-{secrets.token_hex(4)}"
    build = ["docker", "build", "-q", "-t", tag, str(context)]
    subprocess.run(build, check=True, capture_output=True)
    try:
        inspect = ["docker", "image", "inspect", "--format", "{{json .Config}}", tag]
        config = json.loads(subprocess.run(inspect, check=True, capture_output=True).stdout)
    finally:
        subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)

    source, _ = convert(tmp_path, context / "Dockerfile")
    (unit_text,) = [
        node.value.value
        for node in ast.parse(source).body
        if isinstance(node, ast.Assign) and node.targets[0].id == "UNIT"
    ]
    unit: dict[str, list[str]] = {}
    for line in unit_text.splitlines():
        key, _, value = line.partition("=")
        unit.setdefault(key, []).append(value.replace("%%", "%"))

    exec_start = shlex.split(unit["ExecStart"][0].replace("$$", "$"))
    assert exec_start == [*(config.get("Entrypoint") or []), *(config.get("Cmd") or [])]
    environment = {shlex.split(value)[0] for value in unit.get("Environment", [])}
    assert environment | {f"PATH={DEFAULT_PATH}"} == {*config["Env"], f"PATH={DEFAULT_PATH}"}
    assert ":".join(unit.get("User", []) + unit.get("Group", [])) == config.get("User", "")
    assert unit.get("WorkingDirectory", ["/"]) == [config.get("WorkingDir") or "/"]


def test_skipped_cleanup_stays_in_order(convert_text):
    source, _ = convert_text("FROM debian:12\nRUN make && rm -rf /tmp/* && make install\n")
    make, skipped = source.index('commands=["make"]'), source.index("skipped `rm -rf /tmp/*`")
    assert make < skipped < source.index('commands=["make install"]')


def test_dockerignore_single_files(convert_text):
    source, report = convert_text(
        'FROM debian:12\nCOPY *.env /srv/\nCOPY secret.env /etc/\nCMD ["/usr/bin/app"]\n',
        {".dockerignore": "secret.env\n", "secret.env": "", "x.env": ""},
    )
    assert 'dest="/srv/x.env"' in source
    assert "/srv/secret.env" not in source
    assert [todo["note"] for todo in report["todos"]] == [
        "secret.env is excluded by .dockerignore, so Docker can't copy it"
    ]


def test_parse_continuations_and_heredocs():
    stages, global_args = parse_dockerfile(
        "ARG BASE=debian:12\n"
        "FROM $BASE\n"
        "RUN apt-get update \\\n"
        "    # a comment inside the continuation\n"
        "    && apt-get install -y curl\n"
        "RUN <<EOF\n"
        "echo one\n"
        "echo two\n"
        "EOF\n"
        "COPY <<-one <<two /etc/\n"
        "\tx\n"
        "\tone\n"
        "y\n"
        "two\n",
    )
    assert [arg.args for arg in global_args] == ["BASE=debian:12"]
    run, heredoc, copy = stages[0].instructions
    assert run.args == "apt-get update     && apt-get install -y curl"
    assert heredoc.heredocs[0].content == "echo one\necho two\n"
    assert [(h.name, h.content) for h in copy.heredocs] == [("one", "x\n"), ("two", "y\n")]


@pytest.mark.parametrize(
    "text, args",
    [
        ("FROM debian:12\nRUN apt-get install -y \\\n    curl \\\n", "apt-get install -y     curl"),
        ("FROM debian:12\nRUN make \\\n# a comment\n", "make"),
        ("﻿FROM debian:12\nRUN\tmake\n", "make"),
    ],
)
def test_parse_end_of_file_and_whitespace(text, args):
    stages, _ = parse_dockerfile(text)
    (run,) = stages[0].instructions
    assert (run.keyword, run.args) == ("RUN", args)


@pytest.mark.parametrize(
    "command, segments, complex_",
    [
        ("a && b", ["a", "b"], False),
        ("echo 'a && b' && c", ["echo 'a && b'", "c"], False),
        ("a | b", ["a | b"], True),
        ("a; b", ["a; b"], True),
        ("a || b", ["a || b"], True),
        ('echo "$(id)"', ['echo "$(id)"'], True),
        ("a > /x", ["a > /x"], True),
        ("a && b # c", ["a", "b # c"], True),
        ("echo a#b 'c #d' && e", ["echo a#b 'c #d'", "e"], False),
    ],
)
def test_split_top_level(command, segments, complex_):
    assert split_top_level(command) == (segments, complex_)


@pytest.mark.parametrize(
    "value, quoted",
    [
        ("/usr/bin/app", "/usr/bin/app"),
        ("hello world", '"hello world"'),
        ("100%", '"100%%"'),
        ("$HOME", '"$$HOME"'),
        ('say "hi"', '"say \\"hi\\""'),
    ],
)
def test_systemd_quote(value, quoted):
    assert systemd_quote(value) == quoted


def test_systemd_quote_environment():
    assert systemd_quote("PRICE=$5 or 5%", expands_variables=False) == '"PRICE=$5 or 5%%"'


def test_unknown_variable_stays_shell(tmp_path):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM debian:12\nRUN mkdir -p $UNKNOWN/data\n")
    output = tmp_path / "deploy.py"
    assert convert_dockerfile.main([str(dockerfile), "--output", str(output)]) == 0
    assert 'commands=["mkdir -p $UNKNOWN/data"]' in output.read_text()


def test_env_and_arg_values_add_no_notes(convert_text):
    _, report = convert_text(
        'FROM debian:12\nARG OPTS="-Xms1g -Xmx2g"\nARG COPY=$OPTS\nCMD ["/usr/bin/app"]\n'
    )
    assert report["notes"] == []


def unit_text(source: str, **variables: str) -> str:
    (unit,) = [
        node.value
        for node in ast.parse(source).body
        if isinstance(node, ast.Assign) and node.targets[0].id == "UNIT"
    ]
    return eval(compile(ast.Expression(unit), "deploy.py", "eval"), variables)


def test_base_workdir(convert_text):
    source, report = convert_text(
        "FROM php:8.2-apache\nENV TPL='{x}'\nRUN apt-get install -y libzip-dev\n"
        'RUN chown -R www-data:www-data *\nRUN bash -c "chown -R www-data ."\n'
        "RUN mkdir data && useradd -m app && mkdir -p /var/log/app\n"
        "COPY . .\nCOPY index.php ./public/\nVOLUME uploads\nRUN cd sub && make\n"
        "CMD apache2-foreground\n",
        {"index.php": ""},
    )
    (note,) = [todo["note"] for todo in report["todos"] if not todo["note"].startswith("Base")]
    assert note == (
        "WORKDIR of php:8.2-apache, which commands and relative paths use: docker inspect -f "
        "'{{.Config.WorkingDir}}' php:8.2-apache ('/' when empty)"
    )
    definition = source.index(f"\nBASE_WORKDIR = TODO({json.dumps(note)})\n")
    assert definition < source.index("BASE_WORKDIR,")
    for expected in [
        'packages=["libzip-dev"],\n)',
        'commands=["chown -R www-data:www-data *"],\n    _chdir=BASE_WORKDIR,',
        'commands=["bash -c \\"chown -R www-data .\\""],\n    _chdir=BASE_WORKDIR,',
        'path=f"{BASE_WORKDIR}/data",',
        'server.user(\n    name="Create user app"',
        'path="/var/log/app",\n)',
        "dest=BASE_WORKDIR,",
        'dest=f"{BASE_WORKDIR}/public/index.php",',
        'path=f"{BASE_WORKDIR}/uploads",',
        'commands=["make"],\n    _chdir=f"{BASE_WORKDIR}/sub",',
    ]:
        assert expected in source
    unit = unit_text(source, BASE_WORKDIR="/var/www/html")
    assert 'WorkingDirectory=/var/www/html\nEnvironment="TPL={x}"\n' in unit


@pytest.mark.parametrize(
    "dockerfile",
    [
        "FROM debian:12\nCOPY . .\nRUN make\nCMD make\n",
        "FROM node:22\nRUN apt-get install -y curl && mkdir -p /srv\nWORKDIR /app\nCOPY . .\n"
        'RUN npm ci\nCMD ["node", "index.js"]\n',
        'FROM node:22\nCOPY --from=build --chown=node /a /b\nWORKDIR /app\nCMD ["node", "x"]\n',
        'FROM node:22\nWORKDIR /app\nENV BASE_WORKDIR=/x\nRUN make\nCMD ["node", "x.js"]\n',
    ],
)
def test_no_base_workdir_when_unused(convert_text, dockerfile):
    source, _ = convert_text(dockerfile)
    assert "BASE_WORKDIR = " not in source and "{BASE_WORKDIR}" not in source
    assert "_chdir=BASE_WORKDIR" not in source and "dest=BASE_WORKDIR" not in source
    assert "primary_group" not in source and "from pyinfra import host" not in source


def test_unknown_workdir_variable(convert_text):
    source, report = convert_text(
        "FROM debian:12\nARG APP_DIR\nWORKDIR $APP_DIR\nCOPY . .\n"
        'RUN pip install -r requirements.txt\nWORKDIR sub\nCMD ["python3", "app.py"]\n',
        {"requirements.txt": ""},
    )
    assert [todo["note"] for todo in report["todos"]] == [
        "WORKDIR uses unknown variables: $APP_DIR. Set WORKDIR_3 to the directory"
    ]
    assert "\nWORKDIR_3 = TODO(" in source
    assert "dest=WORKDIR_3," in source
    assert 'requirements=f"{WORKDIR_3}/requirements.txt",' in source
    assert 'path=f"{WORKDIR_3}/sub",' in source
    assert "WorkingDirectory=/srv/sub\n" in unit_text(source, WORKDIR_3="/srv")


@pytest.mark.parametrize(
    "dockerfile, unset",
    [
        ("FROM debian:12\nARG APP_HOME\nRUN mkdir -p $APP_HOME/logs\n", "$APP_HOME"),
        ("FROM debian:12\nRUN mkdir -p $APP_HOME/logs\n", None),
        ("FROM debian:12\nARG TARGETARCH=amd64\nARG V=1\nRUN echo $TARGETARCH $V\n", None),
        (
            "FROM php:8.2-apache\nWORKDIR /var/www/html\n"
            'RUN mv "$PHP_INI_DIR/a" "$PHP_INI_DIR/b" && echo \'$QUOTED\' $HOME $1 ${X:-d}\n'
            "RUN for f in a; do echo $f; done; V=1; echo $V; read -r line; echo $line\n"
            'RUN read -p "Name? " ans; echo $ans $PWD\n',
            "$PHP_INI_DIR,",
        ),
        (
            "FROM nginx:1.27\nWORKDIR /\n"
            "RUN <<'EOT' cat > /etc/nginx/conf.d/default.conf\n"
            "server { location / { try_files $uri $uri/ /index.html; } }\nEOT\n"
            "RUN <<'EOT'\necho $NGINX_VERSION\nEOT\n",
            "$NGINX_VERSION,",
        ),
        (
            "FROM debian:12\nARG APP_HOME\n"
            "RUN find . -name '*.tmp' -delete && cp -r . /dst && mkdir -p $APP_HOME/logs\n",
            "$APP_HOME",
        ),
        (
            "FROM php:8.3-fpm\nWORKDIR /var/www\n"
            "RUN <<'EOF' bash\nset -e\ncp \"$PHP_INI_DIR/a\" b\nEOF\n",
            "$PHP_INI_DIR",
        ),
        (
            "FROM python:3.12-slim\nWORKDIR /app\n"
            "RUN cat <<EOF > /etc/profile.d/app.sh\n. /opt/venv/bin/activate\n"
            "export APP_HOME=$APP_ROOT/home\nEOF\n",
            "$APP_ROOT",
        ),
        (
            "FROM python:3.12-slim\nWORKDIR /app\n"
            'RUN { . /etc/os-release; echo "$VERSION_CODENAME"; } > /tmp/codename\n'
            "RUN if . ./env.sh; then echo $A; fi && ! . ./b.sh || echo $B\n"
            "RUN while . ./c.sh; do echo $C; done; until . ./d.sh; do echo $D; done\n",
            None,
        ),
        (
            "FROM python:3.12-slim\nWORKDIR /app\n"
            'RUN echo "$(. /etc/os-release && echo "$VERSION_CODENAME") $UNSET_AFTER"\n'
            "RUN . /venv/bin/activate && echo $VIRTUAL_ENV\n",
            None,
        ),
    ],
)
def test_run_unset_variables(convert_text, dockerfile, unset):
    _, report = convert_text(f'{dockerfile}CMD ["/usr/bin/app"]\n')
    notes = [todo["note"] for todo in report["todos"] if todo["note"].startswith("RUN uses")]
    if unset:
        (note,) = notes
        assert note.startswith(f"RUN uses {unset}"), note
    else:
        assert notes == []


@pytest.mark.parametrize(
    "dockerfile, todo",
    [
        ("USER app:staff\nRUN touch /tmp/x\n", False),
        ("RUN useradd -g staff app\nUSER app:staff\nRUN touch /tmp/x\n", False),
        ("RUN useradd app\nUSER app:staff\nRUN touch /tmp/x\n", True),
        ("RUN adduser -S -G staff app\nUSER app:staff\nRUN touch /tmp/x\n", False),
        ("RUN adduser --ingroup staff app\nUSER app:staff\nRUN touch /tmp/x\n", False),
    ],
)
def test_run_as_user_and_group(convert_text, dockerfile, todo):
    _, report = convert_text(f'FROM debian:12\n{dockerfile}CMD ["/usr/bin/app"]\n')
    notes = [todo["note"] for todo in report["todos"]]
    assert notes == (
        [
            "RUN as USER app:staff: su runs it with app's primary group, not staff, so what it "
            "creates gets that group. Adapt the command"
        ]
        if todo
        else []
    )


def test_owner_without_group_gets_primary_group(convert_text):
    source, _ = convert_text(
        "FROM debian:12\nRUN useradd -g staff app; adduser --system --no-create-home svc\n"
        "RUN adduser --disabled-password --gecos '' web && adduser web www-data\n"
        "COPY --chown=app a.txt /srv/\n"
        "COPY --chown=svc a.txt /var/\nCOPY --chown=web a.txt /run/\n"
        "COPY --chown=nobody a.txt /etc/\nCOPY --chown=root a.txt /root/\n"
        'USER app\nWORKDIR /home/app/work\nCMD ["/usr/bin/app"]\n',
        {"a.txt": ""},
    )
    assert 'dest="/srv/a.txt",\n    user="app",\n    group="staff",' in source
    assert 'dest="/var/a.txt",\n    user="svc",\n    group="nogroup",' in source
    assert 'dest="/run/a.txt",\n    user="web",\n    group="web",' in source
    assert 'dest="/etc/a.txt",\n    user="nobody",\n    group=primary_group("nobody"),' in source
    assert 'dest="/root/a.txt",\n    user="root",\n    group="root",' in source
    assert 'path="/home/app/work",\n    user="app",\n    group="staff",\n    _no_check' in source


@pytest.mark.parametrize(
    "command, users",
    [
        ("useradd -ms /bin/bash app", {"app": "app"}),
        ("useradd -rms /bin/sh -g staff svc", {"svc": "staff"}),
        ("useradd -gstaff -m bob", {"bob": "staff"}),
        ("useradd app; chown app /x", {"app": "app"}),
        ("adduser -D -S -G www-data app", {"app": "www-data"}),
        ("adduser --system --no-create-home svc", {"svc": "nogroup"}),
        ("adduser --system --group svc", {"svc": "svc"}),
        ("adduser --ingroup=staff dev", {"dev": "staff"}),
        ("adduser web www-data", {}),
    ],
)
def test_created_users(command, users):
    assert created_users(command.split()) == users


def test_primary_group_from_the_server(convert_text):
    source, _ = convert_text(
        'FROM debian:12\nCOPY --chown=nobody a.txt /etc/\nCMD ["/usr/bin/app"]\n', {"a.txt": ""}
    )
    namespace: dict = {}
    helper = next(
        node
        for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name == "primary_group"
    )
    exec(compile(ast.Module(body=[helper], type_ignores=[]), "deploy.py", "exec"), namespace)
    users = {"nobody": {"group": "nogroup"}}
    namespace.update(Users="Users", host=type("Host", (), {"get_fact": lambda fact: users}))
    assert namespace["primary_group"]("nobody") == "nogroup"
    with pytest.raises(NotImplementedError, match="node isn't on the server yet"):
        namespace["primary_group"]("node")
    assert "from pyinfra import host\nfrom pyinfra.facts.server import Users\n" in source


def test_empty_cmd(convert_text):
    source, report = convert_text("FROM debian:12\nCMD []\n")
    assert [todo["note"] for todo in report["todos"]] == [
        "CMD and ENTRYPOINT give no command: Docker runs the base image's ENTRYPOINT, if it has "
        "one. Add a service for it, or delete this if nothing needs to run"
    ]
    assert report["service"] is None and "systemd" not in source


def test_exec_form_newline(convert_text):
    source, _ = convert_text('FROM debian:12\nCMD ["sh", "-c", "echo one\\necho two"]\n')
    (unit,) = [
        node.value.value
        for node in ast.parse(source).body
        if isinstance(node, ast.Assign) and node.targets[0].id == "UNIT"
    ]
    assert 'ExecStart=sh -c "echo one\\necho two"\n' in unit


def test_from_without_image(tmp_path, capsys):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM\nRUN make\n")
    assert convert_dockerfile.main([str(dockerfile), "--output", str(tmp_path / "out.py")]) == 1
    assert capsys.readouterr().err == "Line 1: FROM has no image\n"


USERADD_HOME = 'user="app",\n    create_home=True,\n    ensure_home=False,\n)'
USERADD_NO_HOME = 'user="app",\n    ensure_home=False,\n)'
USERADD_SHELL = 'commands=["useradd app"]'


@pytest.mark.parametrize(
    "image, expected",
    [
        ("debian:12", USERADD_NO_HOME),
        ("python:3.12-slim", USERADD_NO_HOME),
        ("rockylinux:9", USERADD_HOME),
        ("registry.access.redhat.com/ubi9/ubi", USERADD_HOME),
        ("alpine:3.20", USERADD_SHELL),
        ("node:22-alpine", USERADD_SHELL),
        ("mysql:8", USERADD_SHELL),
        ("gradle:jdk21-corretto", USERADD_SHELL),
        ("openjdk:21", USERADD_SHELL),
        ("openjdk:21-slim-bookworm", USERADD_NO_HOME),
        ("public.ecr.aws/lambda/python:3.12", USERADD_SHELL),
        ("myorg/python:3.12", USERADD_SHELL),
        ("myorg/fedora:40", USERADD_SHELL),
        ("redhat/ubi9-minimal", USERADD_HOME),
        ("rockylinux/rockylinux:9", USERADD_HOME),
        ("quay.io/centos/centos:stream9", USERADD_HOME),
        ("public.ecr.aws/amazonlinux/amazonlinux:2023", USERADD_HOME),
        ("myorg/rockylinux:9", USERADD_SHELL),
        ("docker.io/library/python:3.12", USERADD_NO_HOME),
    ],
)
def test_useradd_home(convert_text, image, expected):
    source, _ = convert_text(
        f"FROM {image}\nRUN useradd app\nRUN useradd -r svc && useradd -M web\n"
        'CMD ["/usr/bin/app"]\n'
    )
    assert expected in source
    assert 'user="svc",\n    system=True,\n    ensure_home=False,\n)' in source
    assert 'user="web",\n    ensure_home=False,\n)' in source


def test_useradd_no_user_group(convert_text):
    source, report = convert_text(
        "FROM debian:12\nRUN useradd -N svc && useradd -N -g staff web\n"
        "COPY --chown=svc a.txt /srv/\nCOPY --chown=web a.txt /opt/\n"
        'CMD ["/usr/bin/app"]\n',
        {"a.txt": ""},
    )
    note = "Group of svc: useradd -N gives it the GROUP in /etc/default/useradd"
    assert [todo["note"] for todo in report["todos"]] == [note]
    assert 'commands=["useradd -N svc"]' in source
    assert 'user="web",\n    group="staff",\n    ensure_home=False,\n)' in source
    assert f'user="svc",\n    group=TODO({json.dumps(note)}),' in source
    assert 'dest="/opt/a.txt",\n    user="web",\n    group="staff",' in source


def test_numeric_ids(convert_text):
    source, report = convert_text(
        "FROM debian:12\nRUN useradd -g 1000 a && useradd -G 1000,staff b\n"
        "RUN mkdir /data && chown 1000:1000 /data\n"
        "COPY --chown=1001 a.txt /opt/\nCOPY --chown=0:0 a.txt /etc/\n"
        "COPY --from=build --chown=1002 /x /y\n"
        'USER 1003\nWORKDIR /srv/app\nCMD ["/usr/bin/app"]\n',
        {"a.txt": ""},
    )
    assert 'commands=["useradd -g 1000 a", "useradd -G 1000,staff b"]' in source
    assert 'commands=["chown 1000:1000 /data"]' in source
    assert 'dest="/opt/a.txt",\n    user=TODO("Name of the user with id 1001' in source
    assert 'pyinfra needs names"),\n    group=TODO("Name of the group with id 1001' in source
    assert 'dest="/etc/a.txt",\n    user="root",\n    group="root",' in source
    assert 'path="/srv/app",\n    user=TODO("Name of the user with id 1003' in source
    notes = [todo["note"] for todo in report["todos"]]
    assert not any("1002" in note for note in notes)
    assert len(notes) == source.count('TODO("')


def test_heredoc_creates_user(convert_text):
    source, _ = convert_text(
        "FROM debian:12\nRUN <<EOT\nuseradd -m app\nmkdir -p /srv/app\nEOT\n"
        "RUN <<'EOT' bash\nset -e\nuseradd -g staff web\nEOT\n"
        "RUN cat <<EOT > /etc/users.txt\nuseradd ghost\nEOT\n"
        "COPY --chown=app a.txt /srv/app/\nCOPY --chown=web a.txt /srv/web/\n"
        'COPY --chown=ghost a.txt /srv/ghost/\nCMD ["/usr/bin/app"]\n',
        {"a.txt": ""},
    )
    assert 'user="app",\n    group="app",' in source
    assert 'user="web",\n    group="staff",' in source
    assert 'user="ghost",\n    group=TODO("Group of ghost, which a package or command' in source


@pytest.mark.parametrize(
    "dockerfile, calls",
    [
        ("USER node\nWORKDIR /home/node/app\nUSER root\nRUN chown node:node /home/node/app\n", 0),
        ("USER 1003\nWORKDIR /srv/app\nUSER root\nRUN chown app /srv/app\n", 2),
        ("COPY --chown=1001 a.txt b.txt /opt/\n", 4),
    ],
)
def test_counts_follow_final_operations(convert_text, dockerfile, calls):
    source, report = convert_text(
        f'FROM debian:12\n{dockerfile}CMD ["/usr/bin/app"]\n', {"a.txt": "", "b.txt": ""}
    )
    assert len(report["todos"]) == source.count('TODO("') == calls
    assert "primary_group" not in source


def test_base_workdir_entrypoint_and_user(convert_text):
    source, _ = convert_text(
        "FROM node:22\nENV X='a\\b'\nUSER node\nWORKDIR app\nRUN npm ci\n"
        'ENTRYPOINT ["./start.sh"]\n',
        {"start.sh": ""},
    )
    assert (
        'path=f"{BASE_WORKDIR}/app",\n    user="node",\n    group=primary_group("node"),' in source
    )
    assert 'commands=["npm ci"],\n    _chdir=f"{BASE_WORKDIR}/app",' in source
    assert '\nUNIT = f"[Unit]' in source
    unit = unit_text(source, BASE_WORKDIR="/srv")
    assert 'WorkingDirectory=/srv/app\nEnvironment="X=a\\\\b"\n' in unit
    assert 'ExecStart="/srv/app/start.sh"\n' in unit


def test_copy_from_destination_under_base_workdir(convert_text):
    source, report = convert_text(
        'FROM python:3.12\nCOPY --from=builder /build/dist ./dist\nWORKDIR /app\nCMD ["x"]\n'
    )
    notes = [todo["note"] for todo in report["todos"]]
    assert any("out of another build stage or image to BASE_WORKDIR/dist." in n for n in notes)
    assert "\nBASE_WORKDIR = TODO(" in source


def todo_notes(report: dict) -> list[str]:
    return [todo["note"] for todo in report["todos"]]


@pytest.mark.parametrize(
    "dockerfile, modes, todo",
    [
        (
            "RUN useradd -m app\nCOPY --chown=app:app bin/ /usr/local/bin/\n",
            {},
            "/usr/local/bin already exists, and Docker leaves it as it is, but files.sync would "
            "give it to app:app.",
        ),
        ("COPY . .\n", {".": 0o700}, "/ already exists, and Docker leaves it as it is, but "),
        ("COPY bin/ /tmp/\n", {}, "files.sync would make it mode 755."),
        (
            "RUN useradd -m app\nWORKDIR /app\nCOPY --chown=app:app . .\n",
            {".": 0o700},
            "/app already exists, and Docker leaves it as it is, but files.sync would make it "
            "mode 700.",
        ),
        ("RUN mkdir -p /srv/app/data\nCOPY bin/ /srv/app/\n", {"bin": 0o750}, "mode 750"),
        ("COPY bin/ /usr/local/bin/\nCOPY . .\n", {}, None),
        (
            "RUN set -e; install -d -o app -g app /srv/app\nCOPY --chown=app:app . /srv/app\n",
            {},
            None,
        ),
        ("RUN useradd -m app\nCOPY --chown=app:app . /srv/app\n", {".": 0o700}, None),
        ("RUN useradd -m app\nUSER app\nWORKDIR /app\nCOPY --chown=app:app . .\n", {}, None),
        (
            "RUN useradd -m app\nCOPY --chown=app:app . /app\n"
            "COPY --chown=app:app bin/ /app/bin/\n",
            {},
            None,
        ),
        (
            "RUN mkdir -p /home/node/app/x && chown -R node:node /home/node/app\n"
            "WORKDIR /home/node/app\nCOPY --chown=node:node . .\n",
            {},
            None,
        ),
        (
            "ENV APP_HOME=/srv/app\nRUN mkdir -p $APP_HOME/lib && chown -R app:app $APP_HOME\n"
            "COPY --chown=app:app bin/ $APP_HOME/lib/\n",
            {},
            None,
        ),
        ("RUN useradd -m -d /srv/app app; echo ok\nCOPY --chown=app:app . /srv/app\n", {}, None),
    ],
)
def test_sync_into_existing_directory(convert_text, dockerfile, modes, todo):
    """Docker leaves an existing COPY destination as it is, files.sync gives it owner and mode."""
    source, report = convert_text(
        f'FROM debian:12\n{dockerfile}CMD ["/usr/bin/app"]\n', {"bin/tool": ""}, modes=modes
    )
    notes = [note for note in todo_notes(report) if "already exists" in note]
    if todo:
        (note,) = notes
        assert todo in note
        assert note.endswith(
            "Accept that, or upload the files with files.put, which leaves existing directories "
            "as they are"
        )
        assert source.index(f"TODO({json.dumps(note)})") < source.index("files.sync(")
    else:
        assert notes == []


@pytest.mark.parametrize(
    "dockerfile, upload, command",
    [
        (
            "WORKDIR /app\nCOPY --chown=app:app . .\n",
            "upload_app",
            "chown -hR app:app .dockerignore Dockerfile bin",
        ),
        (
            "WORKDIR /app\nRUN npm install . && npm run build\nCOPY --chown=app . .\n"
            "COPY --chown=app:app bin/ ./bin/\n",
            "upload_app",
            "chown -hR app: .dockerignore Dockerfile bin",
        ),
        (
            "RUN mkdir -p /srv/app\nCOPY --chown=app:1000 bin /srv/app\n",
            "upload_srv_app",
            "chown -hR app:1000 tool",
        ),
    ],
)
def test_copy_chown_into_existing_directory(convert_text, dockerfile, upload, command):
    """
    Checked with Docker 29: COPY --chown leaves a destination an earlier step made as it is, and
    gives what it copies the owner. files.sync would give the destination that owner too, so the
    deploy uploads without one, and then chowns what it uploaded when that changes.
    """
    source, report = convert_text(
        f'FROM debian:12\nRUN useradd -m app\n{dockerfile}CMD ["/usr/bin/app"]\n',
        {"bin/tool": "", "node_modules/x": "", ".dockerignore": "node_modules\n"},
    )
    assert todo_notes(report) == []
    sync = source[source.index(f"{upload} = files.sync(") :].split("\n)\n")[0]
    assert "user=" not in sync and "group=" not in sync
    dest = "/" + upload.removeprefix("upload_").replace("_", "/")
    assert (
        f'    commands=["{command}"],\n    _chdir="{dest}",\n    _if={upload}.did_change,\n)'
        in source
    )
    assert source.index(sync) < source.index(command)


def test_commands_run_in_workdir_slash(convert_text):
    source, _ = convert_text(
        "FROM debian:12\nCOPY requirements.txt /\nRUN make\nRUN pip install -r requirements.txt\n"
        "WORKDIR /app\nCOPY . .\nRUN pip install -r requirements.txt\n"
        "RUN useradd -m app\nUSER app\nWORKDIR /\nRUN make\n"
        'CMD ["/usr/bin/app"]\n',
        {"requirements.txt": "-e .\n"},
    )
    assert 'commands=["make"],\n    _chdir="/",\n)' in source
    assert 'requirements="/requirements.txt",\n    _chdir="/",\n)' in source
    assert 'commands=["make"],\n    _chdir="/",\n    _su_user="app",' in source
    assert 'requirements="/app/requirements.txt",\n    _chdir="/app",\n)' in source


def test_arg_scope_follows_buildkit(convert_text):
    """Checked with Docker 29: a stage keeps the ARGs of the one it's built FROM, and an ARG
    after an ENV of the same name wins for RUN and later values, but not in the image."""
    source, report = convert_text(
        "FROM debian:12 AS base\nARG APP_DIR=/opt/app\nENV MODE=prod\n"
        "FROM base AS final\nARG MODE=dev\nENV DERIVED=$MODE\nRUN mkdir -p $APP_DIR/logs\n"
        "RUN echo $APP_DIR $MODE\n"
        'CMD ["sh", "-c", "echo $MODE $DERIVED"]\n'
    )
    assert todo_notes(report) == []
    assert 'RUN_ENV = {"APP_DIR": "/opt/app", "MODE": "dev", "DERIVED": "dev"}' in source
    assert 'path="/opt/app/logs",' in source
    assert "Environment=MODE=prod\nEnvironment=DERIVED=dev\n" in source

    _, report = convert_text(
        "FROM node:22 AS base\nARG APP_DIR=/app\nFROM base\nRUN mkdir -p ${APP_DIR}/cache\n"
        "COPY . ${APP_DIR}\nENV MODE=prod\nARG MODE\nRUN echo $MODE\n"
        'CMD ["node", "x.js"]\n'
    )
    assert not any("APP_DIR" in note or "MODE" in note for note in todo_notes(report))


def test_workdir_after_user_leaves_existing_directory(convert_text):
    source, report = convert_text(
        "FROM debian:12\nRUN apt-get install -y nginx\nUSER www-data\nWORKDIR /var/www/html\n"
        'RUN mkdir -p -m 700 /var/www/html/x\nCMD ["nginx"]\n'
    )
    assert todo_notes(report) == []
    assert (
        'path="/var/www/html",\n    user="www-data",\n    group=primary_group("www-data"),\n'
        "    _no_check_owner_mode=True,\n)" in source
    )
    assert 'commands=["mkdir -p -m 700 /var/www/html/x"]' in source

    source, _ = convert_text(
        'FROM debian:12\nRUN mkdir -p -m 700 /srv/a /srv/b\nRUN chown app:app /srv/a\nCMD ["x"]\n'
    )
    assert 'path="/srv/b",\n    mode="700",\n    _no_check_owner_mode=True,\n)' in source
    assert 'commands=["chown app:app /srv/a"]' in source


@pytest.mark.parametrize(
    "command, owner",
    [
        ("chown node:node", 'user="node",\n    group="node",\n)'),
        ("chown node:", 'user="node",\n    group="node",\n)'),
        ("chown node:staff", 'user="node",\n    group="staff",\n)'),
        ("chown node", None),
        ("chmod 700", None),
    ],
)
def test_owner_merges_into_create_only_workdir(convert_text, command, owner):
    """chown and chmod change an existing directory, so they only replace a whole owner."""
    source, _ = convert_text(
        "FROM debian:12\nRUN useradd -m node\nUSER node\nWORKDIR /home/node/app\nUSER root\n"
        f'RUN {command} /home/node/app\nCMD ["x"]\n'
    )
    if owner:
        assert owner in source
        assert "_no_check_owner_mode" not in source
    else:
        assert f'commands=["{command} /home/node/app"]' in source
        assert "    _no_check_owner_mode=True,\n)" in source


def test_useradd_leaves_existing_home(convert_text):
    source, _ = convert_text(
        "FROM rockylinux/rockylinux:9\nWORKDIR /opt/app\n"
        'RUN useradd -d /opt/app -s /sbin/nologin app\nCMD ["sleep", "infinity"]\n'
    )
    assert (
        'user="app",\n    home="/opt/app",\n    shell="/sbin/nologin",\n    create_home=True,\n'
        "    ensure_home=False,\n)" in source
    )


def test_chown_user_colon_gives_login_group(convert_text):
    source, _ = convert_text(
        "FROM debian:12\nRUN useradd --system --user-group --create-home app\n"
        "RUN mkdir -p /var/lib/app /var/log/app && chown -R app: /var/lib/app /var/log/app\n"
        'CMD ["x"]\n'
    )
    for path in ("/var/lib/app", "/var/log/app"):
        assert f'path="{path}",\n    user="app",\n    group="app",\n    recursive=True,' in source


@pytest.mark.parametrize(
    "dockerfile, group",
    [
        (
            "RUN apt-get install -y postgresql-15\nCOPY --chown=postgres conf/ /etc/pg/\n",
            'TODO("Group of postgres, which a package or command before this may create',
        ),
        (
            "RUN curl -fsSL https://example.com/install.sh | sh\nUSER svc\nWORKDIR /srv/svc\n",
            'TODO("Group of svc, which a package or command before this may create',
        ),
        (
            "RUN apt-get install -y nginx\nCOPY --chown=www-data conf/ /etc/pg/\n",
            'primary_group("www-data")',
        ),
        ("COPY --chown=postgres conf/ /etc/pg/\n", 'primary_group("postgres")'),
        (
            "FROM node:22\nUSER node\nRUN npm config set prefix /tmp/x\n"
            "COPY --chown=node conf/ /etc/pg/\n",
            'primary_group("node")',
        ),
    ],
)
def test_group_of_user_created_after_the_deploy_starts(convert_text, dockerfile, group):
    """The deploy reads groups when it starts, before packages it installs add users."""
    if "FROM " not in dockerfile:
        dockerfile = f"FROM debian:12\n{dockerfile}"
    source, report = convert_text(f'{dockerfile}CMD ["x"]\n', {"conf/a.conf": ""})
    assert f"    group={group}" in source
    assert len(todo_notes(report)) == source.count('TODO("')


def test_create_only_directory_leaves_existing_one(monkeypatch):
    """The pyinfra behaviour the converter relies on for _no_check_owner_mode."""
    from pyinfra.operations import files

    existing = {"user": "root", "group": "root", "mode": 755}
    for info, commands in [(existing, []), (None, ["mkdir -p /srv/x", "chown app:app /srv/x"])]:
        fake_host = type(
            "Host", (), {"get_fact": staticmethod(lambda fact, info=info, **kwargs: info)}
        )
        monkeypatch.setattr(files, "host", fake_host)
        generated = files.directory._inner(
            path="/srv/x", user="app", group="app", _no_check_owner_mode=True
        )
        assert [str(command) for command in generated] == commands
