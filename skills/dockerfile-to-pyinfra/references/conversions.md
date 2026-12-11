# What convert_dockerfile.py converts

- **Packages:** `apt-get`, `apk`, `dnf`/`yum` and `pip install` (packages or `-r`, with the
  `RUN` environment). `update` is folded into the install right after it, or runs on its own
  first when something else comes between. `apt` gets `cache_time`, so package lists aren't
  refreshed on every run, unless an earlier step may have added a repository or deleted the
  package lists. A `pip install` with extras (`uvicorn[standard]`) stays shell, as
  `pip.packages` would install the package without them.
- **Files:** `COPY`/`ADD` become `files.put` (keeping the local file's mode), `files.sync`,
  `files.download` for URLs (a git repository is a TODO), and `StringIO` for heredocs (with
  `ARG` and `ENV` values filled in and backslash escapes removed as Docker does, unless the
  delimiter is quoted; any other variable is a TODO). Sources are read from the build context,
  even with a leading `/`. `--chown` and `--chmod` are kept, and `--chown` without a group
  gets the user's primary group, as in Docker: `root` for root, the group a `useradd` or
  `adduser` in the Dockerfile gives it, or `primary_group()`, which reads it from the server
  when the deploy starts, for a user from the base image. A user that a package or command
  before it may create isn't there yet then, so its group is a TODO, unless the
  distribution's own image has that user (`www-data`, `nobody`). pyinfra compares owners by
  name, so a numeric id other than 0 is a TODO for the name, and so is the group of a user
  made with `useradd -N`.
  Docker leaves a destination directory that already exists as it is, but `files.sync` gives
  it the `--chown` owner and the local directory's mode. Into a directory an earlier step made
  (such as the `WORKDIR`), the deploy uploads without an owner, and when the upload changes, a
  `chown -hR` gives the owner to the top-level entries it uploaded, listed from the build
  context as it is now. Into `/` or a system directory, whose owner and mode can differ by
  distribution, a change of owner is a TODO, and so is a change of mode anywhere. After a shell
  step that may chown the directory (`chown -R`, `useradd -d`), its owner isn't known, and
  that `COPY` stays a plain `files.sync`.
  `.dockerignore` patterns become `exclude`/`exclude_dir`, matching only at the context's root
  as in Docker unless they start with `**/`. fnmatch's `*` also matches `/`, so a pattern with
  a `*` before its end (`*.md`, but not `**/*.md` or `.env*`) is a TODO. Single files and globs
  that `.dockerignore` excludes aren't copied, and a glob that matches nothing is skipped, as
  BuildKit allows.
- **Simple commands:** `mkdir`, `ln -s`, `useradd`, `groupadd`, `curl`/`wget` downloads, and
  `chown`/`chmod` on directories it created, unless a later step writes there, runs a shell
  command, creates the owner, or the owner is a numeric id. `chown user:` gets the user's
  login group, as GNU chown does. `mkdir -p -m` only sets the mode of a directory it creates
  (`_no_check_owner_mode=True`). A `chown` or `chmod` changes an existing directory too, so it
  only merges into such a directory, or a `WORKDIR` owned by `USER`, when it sets everything
  that one sets; otherwise it stays shell.
  `useradd` gets a home directory as the image's own would: with `-m`, and without `-m`, `-M`
  or `-r` only on official Fedora and RHEL-family images, their projects' own repositories
  (`rockylinux/rockylinux`, `quay.io/centos/centos`...) and Red Hat's UBI, whose `login.defs`
  sets `CREATE_HOME`. Like `useradd`, it leaves a home that already exists as it is
  (`ensure_home=False`). The distribution is Debian for `debian`, `ubuntu` and a short list of
  official Docker Hub images built on them (`python`, `node`, `php`...), or an official image
  whose tag names a Debian release (`slim`, `bookworm`...), unless the tag names another
  (`alpine`, `corretto`, `oracle`...). Elsewhere it isn't known (Alpine, an image from another
  registry or namespace), and that `useradd` stays shell. So does one with a numeric group, or
  `-N` without `-g`.
  `ln -s` into a directory it knows (a system one, or one created or synced earlier and not
  left out by `.dockerignore`) links inside it, as `ln` does. `ln -sf` to any other path stays
  shell: `-f` replaces a file but links inside a directory, and only the server knows which
  it is.
- **Downloads:** `files.download` gets `force=True`, as it otherwise keeps an existing file even
  when the URL changes. `ADD --checksum=sha256:...` becomes `sha256sum=` instead.
- **Instructions:** `WORKDIR` and `VOLUME` become directories. As in Docker, a `WORKDIR`
  after `USER` is owned by that user (and its primary group) only if it creates the directory
  (`_no_check_owner_mode=True`), and the rest by root. One that an earlier step made (even
  `COPY --from`) already exists, so it keeps its owner. After `USER`, `RUN`
  commands are kept whole as `server.shell` run as that user (`_su_user`), and the service
  runs as them too. `su` can't set a group, so `USER user:group` is a TODO for `RUN` when the
  Dockerfile creates that user with another primary group. `ENV` and `ARG` become `RUN_ENV`
  for commands, and `ENV` becomes `Environment=` for the service (`$PATH` means the usual
  default). As in BuildKit, an `ENV` value is filled in from the values before the
  instruction, and an `ARG` default also from the `ARG`s before it in the same one. The later
  of an `ARG` and an `ENV` of the same name wins for `RUN` and the values after it, while the
  service keeps the `ENV`, and a stage built `FROM` another keeps that stage's `ARG`s. A value
  that uses an unknown variable is a TODO, and so is a later use of it outside `RUN`. `SHELL`
  sets the shell for later commands, and options such as `-o pipefail` are `set` at the start
  of each one.
- **The working directory:** a plain distribution (or `scratch`) starts in `/`. Shell steps,
  and `pip install -r` (pip reads paths in the file, such as `-e .`, from there), run in the
  working directory with `_chdir`, even `/`, as over SSH they'd start in the login directory.
  Other base images may set their own `WORKDIR`, so until the Dockerfile sets one, the deploy
  holds it in `BASE_WORKDIR`, a TODO near the top. Shell steps get `_chdir=BASE_WORKDIR`, and
  every relative path resolves under it: `COPY` and `ADD` destinations, `VOLUME`, `WORKDIR`, a
  relative `ENTRYPOINT` program, the service's `WorkingDirectory=`, and the paths of `RUN`
  steps it converts (`mkdir`, `ln`, `curl -o`, `pip -r`, `cd`). Operations with only full paths
  don't use it, and it's left out when nothing does. A `WORKDIR` with an unknown variable works
  the same way, with its own `WORKDIR_<line>`.
- **Multi-stage builds:** the final stage is converted, with the stages it's built `FROM`.
  `COPY --from` another stage is a TODO.
- **The process:** `CMD`/`ENTRYPOINT` become a systemd unit, combined as Docker does (a stage
  that sets `ENTRYPOINT` drops the `CMD` it inherits), with `systemctl daemon-reload` when it
  changes, then start, enable and restart. An empty command (`CMD []`) is a TODO.
- **Everything else:** other `RUN` commands become `server.shell`, split on `&&` where that's
  safe. A command is kept whole when it uses pipes, `;`, `||`, redirects, substitution, `[[`,
  a comment or a heredoc, or when it sets shell state later commands need (`export`, `source`,
  `cd` to an unknown directory). A command stays shell too when a path argument has something
  the shell would expand (a glob, `{a,b}` or `~`), or it uses a variable form such as
  `${X-default}` or a variable the Dockerfile doesn't set. That variable is a TODO when Docker
  may give it a value: an `ARG` without a default, or anything on a base image that isn't a
  plain distribution. Not ones the shell sets (`$PWD`), the command sets itself, or it reads
  after sourcing a file (`. /etc/os-release`), nor ones in a heredoc with a quoted delimiter
  that's input to a command (`cat <<'EOF' > file`). A heredoc that's the whole script, or
  that a shell reads (`<<'EOF' bash`), is run, so its variables count, quoted or not.
  Version globs and URLs (`gunicorn==21.*`, `?version=1.2`) still convert.
