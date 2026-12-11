---
name: dockerfile-to-pyinfra
description: Turn a Dockerfile into a pyinfra deploy that installs the same software directly on a server or VM (packages, users, files, and a systemd service for CMD/ENTRYPOINT) instead of in a container. Use when the user wants to run something without Docker that only ships a Dockerfile, or asks to convert a Dockerfile to pyinfra.
license: MIT
compatibility: Needs Python 3.10+. Testing needs the pyinfra skill, Docker and pyinfra 3.10+.
---

# Dockerfile to pyinfra

Lots of software is only documented as a Dockerfile. This turns one into a pyinfra deploy that
sets the same thing up directly on a server. A script converts what it can and marks the rest
with `TODO(...)` calls that raise, so a half-converted deploy can't run by accident.

Read the [pyinfra skill](../pyinfra/SKILL.md) before you start: its rules apply to every
operation you write or change, and its Testing section explains what `check_deploy.py` reports.

Paths to scripts (`scripts/`, `../pyinfra/scripts/`) are relative to this skill's directory.
Run them by their full path from the user's project, so the other paths in a command resolve
there.

## Steps

1. **Convert mechanically.**

   ```sh
   python3 scripts/convert_dockerfile.py path/to/Dockerfile --context path/to/context \
       --name myapp --output deploy.py
   ```

   `--context` is the build context, so `COPY` sources can be checked and turned into
   `files.put` or `files.sync`. `--name` names the systemd service. The summary lists every
   TODO and note. Uploads use paths relative to the deploy, and pyinfra resolves them from the
   directory it runs in, so run pyinfra from the deploy's directory.

2. **Find what isn't in the Dockerfile.** Ask for, or look for, `docker-compose.yml` or the
   `docker run` command. Ports, volumes, environment variables, secrets and restart policy
   usually live there. Add what matters: environment to the systemd unit, volumes as
   directories, secrets from wherever the user keeps them (never in the deploy).

3. **Resolve every TODO.** Search the output for `TODO(`.
   - **A base image that isn't a plain distribution** (`python`, `node`, `nginx`, `scratch`):
     the image provides things the server won't have, such as a language runtime, users, an
     entrypoint or a service. Find what the app needs from it (the image's Dockerfile or
     `docker inspect`) and install it on the server's distribution: `python3` packages, a
     NodeSource repository, the distribution's `nginx`. Distribution packages keep their own
     defaults, which the check won't flag: on Debian and Ubuntu, delete nginx's
     `sites-enabled/default` (its `default_server` answers before a `conf.d/` config), point
     `fastcgi_pass` at php-fpm's socket (`/run/php/php*-fpm.sock`, not port 9000), and install
     Python requirements into a virtualenv (`python3-venv`), as pip refuses the system Python.
   - **No `CMD` or `ENTRYPOINT`:** Docker runs the base image's command (for `nginx`, `nginx -g
     'daemon off;'`). Add a service for it, often the distribution's own unit, or delete the
     TODO if nothing needs to run.
   - **`COPY --from=<stage>` (multi-stage builds):** the earlier stage builds an artifact.
     Either build it elsewhere (locally, in CI) and upload it with `files.put`, or install the
     toolchain on the server and build there with guarded `server.shell` steps. Ask which the
     user wants.
   - **`ADD` of a local archive:** upload it with `files.put` and extract it only when the
     upload changes (`_if=upload.did_change`), or unpack it locally and use `files.sync`.
   - **Entrypoint scripts** (`docker-entrypoint.sh`): read the script. They often create config
     or run migrations on each start, then `exec "$@"`. Turn the setup into operations, and point
     `ExecStart` at the real command.
   - **`RUN --mount=type=bind|secret|ssh`:** the command needs a file, secret or key that
     Docker only mounts during the build. Put it on the server (secrets from wherever the user
     keeps them) and adapt the command.
   - **Platform `ARG`s** (`TARGETARCH`, `TARGETOS` and the other `TARGET*`/`BUILD*` ones):
     Docker sets them from the build platform. Derive them from `host.get_fact(Arch)` (from
     `pyinfra.facts.server`; `x86_64` is `amd64`, `aarch64` is `arm64`) and set them in that
     operation's `_env`. `ARG TARGETARCH=${TARGETARCH}` counts as the platform `ARG` itself.
   - **`BASE_WORKDIR`:** an app base image may set its own `WORKDIR` (`php:8.2-apache` uses
     `/var/www/html`). Until the Dockerfile sets one, shell steps run there
     (`_chdir=BASE_WORKDIR`), relative paths are under it, and so is the service's
     `WorkingDirectory=`. Set it to what `docker inspect -f '{{.Config.WorkingDir}}' IMAGE`
     prints (`/` when that's empty), or to where the app should live on the server. A
     `WORKDIR` with an unknown variable gets its own variable the same way (`WORKDIR_5`).
   - **`COPY` into `/` or a system directory** (`/usr/local/bin`): Docker leaves its owner
     and mode as they are, but `files.sync` gives it the `--chown` owner and the local
     directory's mode. Upload the files with `files.put`, which leaves existing directories
     alone. (Into a directory an earlier step made, such as the `WORKDIR`, the deploy uploads
     without an owner and then chowns only what it uploaded, as Docker does.)
   - **The group of a user a package or command creates** (`COPY --chown=postgres` after
     installing PostgreSQL): the deploy can't read it from the server when it starts, as the
     user isn't there yet. Write it in (`id -gn postgres` in a container shows it).
   - **Variables with no value:** an `ARG` without a default (Docker gets it from
     `--build-arg`), or a variable the base image sets (`$PHP_INI_DIR`), in `RUN`, `ARG` or
     `ENV`. Give it a value in `RUN_ENV` or that operation's `_env`, and for an `ENV`, in the
     unit's `Environment=`.
   - **The rest** (`.dockerignore` patterns `files.sync` can't express exactly, a variable the
     script can't fill in, because it's unset or a form such as `${X-default}`, in `WORKDIR`,
     `VOLUME`, `USER`, `STOPSIGNAL` or a `COPY` argument or heredoc, a `COPY` source outside the
     build context, `ADD` of a git repository (use `git.repo`), a numeric `USER`, `RUN` as a
     `USER` with a group other than its own, a numeric owner, which pyinfra would compare with
     names, a heredoc script with `#!`, an unusual `SHELL`, an empty `CMD`): the TODO says
     what's missing.

4. **Review what Docker did for you.**
   - **Base image:** `FROM ubuntu:24.04` means the server should run Ubuntu 24.04. An app image
     such as `python:3.12-slim` is built on a distribution (Debian 12 here): the server runs
     that, with what the image added installed by the deploy. The service is a systemd unit, so
     the server needs a distribution with systemd: for `alpine` images (which use OpenRC) pick
     one, such as Debian, and map the `apk add` packages to it.
   - **`/run` directories:** `/run` is emptied on reboot, so a directory made there is gone
     after one. The summary notes them: if the service needs one, use `RuntimeDirectory=` in
     its unit instead.
   - **Isolation is gone:** files, users and ports are shared with the rest of the server. Check
     paths and ports don't clash, and that the service runs as its own user, not root.
   - **Dropped on purpose:** image cleanup (`rm -rf /var/lib/apt/lists/*`, `apt-get clean`),
     `LABEL`. `EXPOSE` is noted (the firewall is the user's call). `HEALTHCHECK` is noted (use
     monitoring).
   - **Not caught by the script, so check them yourself:**
     - Links that send logs to the container's output (`ln -sf /dev/stderr
       /var/log/nginx/error.log`) are kept, but under systemd the program can't open them and
       fails to start, so delete them.
     - The base image's `USER` isn't kept, so an image that runs as a non-root user
       (`distroless/static:nonroot`) becomes a unit without `User=`, which runs as root.
     - Variables the base image sets count as unset, so `$PATH` is the distribution's default
       and `${JAVA_HOME:-/usr/lib/jvm/default-java}` takes its default, even where
       `eclipse-temurin` sets them.
     - `# escape=` only changes the line continuation character, so backslashes in values
       still count as escapes (`ENV APP_DIR=/opt/my\app` becomes `/opt/myapp`).
   - **Downloads:** `files.download` gets `force=True`, as it otherwise keeps an existing file
     even when the URL changes. That downloads on every run: pass `sha256sum=` instead.
     `ADD --checksum=sha256:...` already does.
   - **`primary_group("user")`:** Docker gives files for a user named without a group (`COPY
     --chown=user`, a `WORKDIR` after `USER user`) that user's primary group. For a user from the
     base image, this reads it from the server when the deploy starts. If the deploy creates
     that user itself, write the group in.
   - **Existing directories:** Docker only sets the owner and mode of a directory it creates
     (a `WORKDIR` after `USER`, `mkdir -m`, a `useradd` home), and the deploy does the same
     (`_no_check_owner_mode=True`, `ensure_home=False`).
   - **`server.shell` steps:** replace them with operations where one fits, or guard them so
     they're safe to repeat. Builds (`make`, `npm ci`, `pip install -r`) usually only need to
     run when their inputs change: `_if=any_changed(upload_op)`.
   - **Restarts:** the service restarts when its unit changes. Restart it when code or config
     changes too, by passing those operations to `any_changed(...)`.

5. **Test it** with the pyinfra skill's `check_deploy.py`, in a container from the
   distribution the server will run, not the app image: for `FROM python:3.12-slim` that's
   `debian:12`. The app image already has the runtime, so a check against it would pass even
   when the deploy doesn't install it.

   ```sh
   python3 ../pyinfra/scripts/check_deploy.py debian:12 deploy.py
   ```

   `check_deploy.py` only takes images with `apt-get` or `dnf`: for an `alpine` base image,
   test against the distribution you picked instead.

   Fix failures, including a service that won't stay up. For operations that change again on
   the second run, make them idempotent or explain why not.

6. **Report:** what converted mechanically, what you changed and why, what the user still
   needs to provide (secrets, ports, a firewall rule), and the check result.

## What the script converts

[references/conversions.md](references/conversions.md) lists how the script translates
packages, files, commands, instructions, multi-stage builds and the process. Read it when
reviewing the output.

## Building an image instead

If the user wants pyinfra to build a container image rather than set up a server, that's a
different job: target `@docker/<base image>` and pyinfra commits the result as an image.
Dockerfiles stay the better tool for layer caching, multi-stage builds and BuildKit features,
so say so.
