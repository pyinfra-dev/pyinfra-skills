---
name: server-to-pyinfra
description: Reverse-engineer a server that was set up by hand over SSH into a pyinfra deploy that rebuilds it. A read-only snapshot of the server goes through a script that uses the package manager's own records to find what was changed from a stock install; then you tidy the result and check it rebuilds the server in a container. Use when the user wants to codify, rebuild, migrate or document a hand-managed server, or asks what was changed on one. Debian, Ubuntu and the Red Hat family (RHEL, Rocky, AlmaLinux, CentOS Stream, Oracle Linux, Fedora, Amazon Linux 2023).
license: MIT
compatibility: The server needs Debian, Ubuntu or a Red Hat family distribution with dnf, and sudo without a password (or a root login). The scripts need Python 3.10+; the baseline and rebuild check need Docker and pyinfra 3.10+, and the rebuild check needs the pyinfra skill.
---

# Server to pyinfra

Nobody remembers everything they did to a server over years, but the server mostly does. The
package manager knows which packages were installed on purpose, which config files no longer
match what their package shipped, and which files no package owns. A fresh container with the
same packages shows what installing them creates on its own. What's left is what someone did.

It won't catch everything, and it doesn't pretend to: the last step rebuilds the server in a
container and lists what's still missing, so you know what's not covered rather than guess.

Read the [pyinfra skill](../pyinfra/SKILL.md) before you start: its rules apply to every
operation you write or change.

Paths to scripts (`scripts/`, `../pyinfra/scripts/`) are relative to this skill's directory.
Run them by their full path from the user's project, so the other paths in a command resolve
there.

## Steps

1. **Snapshot the server.** The user runs this, not you: don't SSH to servers yourself. Give
   them the command with the full path to `scripts/snapshot.sh`.

   ```sh
   (umask 077; ssh web-1 'sudo sh -s' < scripts/snapshot.sh > web-1.tar.gz)
   ```

   It needs sudo that doesn't ask for a password (`NOPASSWD`), or a root login without the
   `sudo`: the script comes in on standard input and the archive goes out on standard output,
   so there's no terminal to type a password on, and `ssh -t` would corrupt the archive.

   It only reads (a temporary directory aside, and on Red Hat the `rpmdb.sqlite-shm` index
   that every rpm query updates), runs no application code, and runs at low CPU and disk
   priority. Password hashes in files with "shadow" in their path (`/etc/shadow`,
   `shadow.bak`), host keys, keystores, Ceph keyrings, htpasswd files, `*.key` and `*.psk`
   files, files named `*secret` or `*secrets` (`/etc/ldap.secret`), apt's `auth.conf`, msmtp
   and ssmtp configs, exim's `passwd.client`, etckeeper's repository (`/etc/.git`), files with
   a newline in their name or whitespace at its end, binary files only their owner can read
   (corosync's `authkey`, DER keys), and any file with a private key in it (even
   base64-encoded, like a kubeconfig, or a JSON Web Key, like Docker's `key.json`, and DNSSEC
   keys) are left out. Names match in any case (`site.PFX`). A copy of
   `/etc/shadow` under another name stays in the snapshot, though its hashes are redacted in
   the deploy. If it can't record what to leave out (a full disk), it stops rather than make a
   snapshot. Configs can still hold secrets, so the snapshot stays out of git, and the `umask`
   keeps it readable only by you.
   `sh -s -- --history` adds shell history, which shows intent but often holds passwords typed
   on the command line: ask before suggesting it. It needs `tar` and `find`, which some minimal
   images lack: if it says so, ask the user before installing anything.

2. **Generate the deploy,** with a baseline from the server's OS release:

   ```sh
   python3 scripts/generate_deploy.py web-1.tar.gz --image ubuntu:24.04 --output-dir pyinfra/
   ```

   `--image` installs the server's packages in a fresh container and snapshots it, so files
   that packages and the image create aren't mistaken for hand changes. Use the image matching
   the snapshot's OS, which `tar -xzOf web-1.tar.gz usr/lib/os-release` shows; the script
   warns when they don't match. Without Docker, leave `--image` out: the result is noisier and
   edits to files created at install can't be seen. For RHEL, use Rocky or AlmaLinux of the
   same major version (`rockylinux/rockylinux:9`): Red Hat's UBI images only have a few
   packages without a subscription. It writes `packages.py`, `deploy.py`, copies of changed
   files in `files/`, and `report.json`.

3. **Read `report.json`** before changing anything. Besides what was converted, it has
   `not_converted` (directories of files nothing installs), `notes` (processes started by hand,
   units running but not enabled, unsaved firewall rules...), `listening` (ports, and the unit
   behind each), `package_history` (what people installed, and when) and, with `--history`,
   `shell_history_hints`. These tell you what the server is for.

4. **Resolve every `TODO(`.** Each one raises, so the deploy can't run until it's dealt with.
   See [Resolving TODOs](#resolving-todos).

5. **Review the output for secrets before the first commit.** Redaction is best effort: it
   replaces values that a key names as secret and values that look random (tokens, API keys,
   generated passwords), and withholds a file, or leaves out a cron job, with a TODO when a
   key or a command-line option names a secret it can't parse. It misses passwords people
   chose in formats with no key naming them (`smbclient -U user%Summer-2024`). Read the files
   in `not_world_readable` in `report.json` first: on the server only their owner or group
   could read them, which is where such passwords mostly are. Then read the files likely to
   hold credentials (`.env`, `database.yml`, `wp-config.php`), and what this lists:

   ```sh
   grep -rniE 'pass|secret|token|key|auth|cred|salt|://[^/ ]*@' pyinfra/files/ pyinfra/*.py \
       | grep -v REDACTED-BY
   ```

6. **Decide on everything in `not_converted`,** with the user: application code to deploy
   properly (`git.repo`, `files.sync` from a checkout, a package), or data to back up and
   restore. Don't copy data into the deploy.

7. **Tidy, without changing what it does.** See [Tidying](#tidying). The generated deploy is
   exact, not readable: a few hundred `files.put` calls describe a server, but not why.

8. **Check the rebuild** in a container:

   ```sh
   python3 scripts/check_rebuild.py ubuntu:24.04 pyinfra/deploy.py --original web-1.tar.gz
   ```

   It plans the deploy first, as `--dry` does, and stops if that fails. Then it applies the
   deploy twice (failures, steps that aren't idempotent), snapshots the container, and lists
   what the rebuild is missing from the original: packages, files, users
   and their groups, cron jobs, settings and applications. What only got a TODO or a note
   (mounts, containers, home directories, cron variables) isn't checked. Fix what you can and
   explain the rest. The container runs systemd, so units being enabled or disabled are
   checked. A unit that can't start in a container (redis-server's sandboxing fails with
   "Failed to set up user namespacing") is a limit of the container, not of the deploy, but
   pyinfra stops there and the rest goes unchecked: add `_ignore_errors=True` to that
   operation for the check (it's then a warning), and take it out afterwards. It has no
   SELinux, so the deploy's SELinux settings (applied only where SELinux is enabled) are
   skipped and not checked: say so. A pyinfra run that takes longer than `--timeout` seconds
   (30 minutes by default), say one waiting on a prompt, is stopped.

9. **Check against the real server,** if the user agrees: `pyinfra INVENTORY deploy.py --dry`,
   run from the output directory (paths in the deploy are relative to it), should change
   nothing on the original server apart from `server.shell` steps, and files whose comments
   had values redacted (the copy in `files/` differs there). Every other change is somewhere
   the deploy disagrees with the server. Only ever `--dry`.

10. **Report:** what the deploy covers, what it doesn't (`not_converted`, notes, the remaining
    check output), anything that behaves differently from the original, and the check results.

## Resolving TODOs

Where a TODO is about a file that isn't in `files/` (secrets, binary files, files over 1 MiB),
`not_copied` in `report.json` has its sha256, to check the copy you upload is the same. Keep
those hashes out of the deploy: a short password's is easily guessed.

- **Secrets in config files and cron jobs:** the value was replaced with
  `REDACTED-BY-SERVER-TO-PYINFRA` in `files/`, `packages.py` and `deploy.py` (and in
  `report.json`). Turn the file into a template (`files.template`) with the value from host
  data or the environment, and ask the user where their secrets live. Never put the value back
  in the repo. If it isn't a secret (a false positive), copy the line back from the snapshot:
  a TODO for a `random-looking value` can be an id, a checksum or a name made of acronyms.
  Values in comments are redacted too, without a TODO: a comment changes nothing on the server.
  Copies of files that only their owner could read are written to `files/` as 0600.
- **Files and cron jobs that may hold a secret redaction couldn't parse:** a key or an option
  names a secret, but the value isn't one it recognised, or an option's value looks generated.
  Read the line in the snapshot (the TODO says where): make the file a template with the value
  from a secret, or copy it as it is if it holds none. A cron job left out goes back in as a
  `crontab.crontab` with the secret from host data or the environment.
- **Private keys and other files left out** (`/etc/ssl/private`, `/etc/letsencrypt`...): from
  the user's secret store, or generated anew (TLS certificates: certbot on the new server).
  Files the snapshot has aren't copied into `files/` either when they hold a private key, or
  when not everyone can read them and they're nothing but a secret: an OpenVPN `auth.txt`, a
  Vault `secret-id`, a MongoDB keyFile (see [references/signals.md](references/signals.md)).
  Copies of `/etc/shadow` (`shadow.bak`) get a TODO of their own: they're leftovers, so list
  them for the user and don't recreate them.
- **Binary files** aren't copied, as they can't be checked for secrets. Most are generated
  (`postmap`, `newaliases`): generate them on the new server. Copy the rest from the server
  if they hold no secrets. Public keyrings in the package manager's key directories (from
  `gpg --dearmor`) are the exception: they're copied.
- **Passwords on accounts:** `server.user(password=...)` with a hash from a secret, or no
  password if the user only needs SSH keys and `NOPASSWD` sudo.
- **Users and groups that aren't UTF-8 in `/etc/passwd` or `/etc/group`** (usually a comment
  in Latin-1): a user whose comment isn't UTF-8 is created without it, and one whose name, home
  or shell isn't is left out. The TODO shows the bytes as `\xNN`.
- **SSH keys whose options may hold a secret** (`environment=`, a `command=` with a token):
  they're left out of `public_keys=`. Add them with the option's value from a secret.
- **A uid or gid the fresh image already uses** (Ubuntu 23.04 and later have `ubuntu` at
  1000): keep the number if files get restored with numeric owners or shared over NFS, by
  renumbering or removing the image's user first. Only do that if nothing logs in as it: on
  some clouds, `ubuntu` is the login user. Otherwise drop `uid=` or `gid=`, and the rebuild
  check lists the number as not checked.
- **Packages from `.deb` or `.rpm` files,** or on Red Hat, from a repository the server no
  longer has or has disabled: check `package_history` and shell history for where they came
  from. A vendor's repository is best (add the source and key in `packages.py`); otherwise
  `files.download` with `sha256sum`, then `apt.deb` or `dnf.rpm`.
- **Packages for another architecture** (`zlib1g:i386` on Debian and Ubuntu): add a
  `server.shell` with `dpkg --add-architecture i386` and `apt-get update` in `packages.py`,
  then install them with their `:arch` suffix.
- **Binaries no package installed** (`/usr/local/bin`): the name, size and sha256 usually
  identify a release download. Use `files.download` with `sha256sum`, or a package if there's
  one now.
- **Docker containers:** convert `snapshot/runtime/docker-inspect.json` (in the snapshot) to
  `docker.container`, or a compose file. Environment variables there are often secrets.
  Podman's containers only have a name and image in the snapshot: look for their Quadlet
  files (`/etc/containers/systemd/`) or units in the deploy, and ask the user for the rest.
- **Extra mounts in `/etc/fstab`:** they name the old machine's disks. Ask what the new
  machine will have.

## Tidying

- **Small edits to big config files:** the baseline has the package's original, so diff it:

  ```sh
  tar -xzOf pyinfra/baseline.tar.gz etc/nginx/nginx.conf | diff - pyinfra/files/etc/nginx/nginx.conf
  ```

  A few changed lines read better as `files.line` or `files.replace` than as a whole file,
  and survive package upgrades. Keep `files.put` for files that are mostly custom.
- **Leftovers:** a debug log level, a backup file (`nginx.conf.bak`), an old user. Don't drop
  them silently: list them and let the user decide.
- **Structure:** split `deploy.py` by what things are for (base system, users, nginx, the app),
  with `local.include`. Keep each restart next to the configs that trigger it: `_if` needs the
  operations in the same file.
- **Variables:** values that differ between servers (hostnames, addresses, sizes) go in
  `group_data/` or host data.
- **Restarts:** the script restarts or reloads services when their config changes, restarts
  a service when a drop-in in `/etc/systemd/system/UNIT.d/` changes, and runs `newaliases`
  when `/etc/aliases` does. Check each one makes sense, especially `ssh` (a bad config there
  locks you out) and sudoers files.
- After each round of changes, run `check_rebuild.py` again.

## What it can't see

Data inside databases, settings changed at runtime but never saved (`sysctl -w`, `ip route`,
`setsebool` without `-P`, iptables without a saved ruleset; the notes flag the last, leaving
out rules Docker, Podman and fail2ban add when they start), debconf answers, application code
that isn't in git (listed in `not_converted`), other users' containers (rootless Podman), a
private key's base64 body kept apart from its `-----BEGIN` line, and history older than the
logs. Packaged files changed outside `/etc` are listed in the notes but
not converted, and a packaged file whose mode or owner changed but not its contents isn't seen
at all. apt's history gets rotated, so on Debian and Ubuntu `package_history` may start well
after the server did; dnf keeps all of it.

How each kind of change is found, and the false positives to watch for, is in
[references/signals.md](references/signals.md).

## Old releases

Images for releases past end of life still exist (`ubuntu:18.04`, `debian:10`, `fedora:39`),
but their repositories moved (`old-releases.ubuntu.com`, `archive.debian.org`,
`archives.fedoraproject.org`), so package installs fail in the container, including the one
that adds systemd for the checks. Rebuild on the same release first, pointing the image's
sources at the archive (a small Dockerfile on top of it) if needed. Upgrading to a newer
release is a separate step after that: doing both at once means a difference could be either,
and you can't check which.

Debian, Ubuntu and the Red Hat family with dnf only for now: not CentOS 7 or Amazon Linux 2
(yum only), SUSE, Alpine or Arch. On those, say so rather than improvising.
