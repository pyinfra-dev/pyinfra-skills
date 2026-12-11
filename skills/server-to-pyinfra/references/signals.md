# How changes are found

What `generate_deploy.py` looks at, where it comes from in the snapshot, and when it's wrong.
Paths under `snapshot/` are inside the snapshot archive; everything else is a copy of the
server's file at the same path (`etc/nginx/nginx.conf`). `info` in the snapshot says which
family the server is: `debian` (Debian, Ubuntu) or `redhat` (RHEL and its rebuilds, Fedora,
Amazon Linux 2023).

| Change | Debian and Ubuntu | Red Hat family |
| --- | --- | --- |
| Packages installed on purpose | `apt-mark showmanual` (`packages/manual.txt`, `dpkg.tsv`) | dnf's install reason, user or group (`packages/dnf.tsv`); packages installed with `rpm -i` after the image |
| Where a package came from | `apt-cache policy` for the installed version, or for other versions when the lists no longer have it (`policy.txt`) | the repository dnf installed it from (`dnf.tsv`), if the server still has it enabled (`/etc/yum.repos.d/`, and dnf5's `/etc/dnf/repos.override.d/`) |
| Held packages | `apt-mark showhold` (`hold.txt`) | `dnf versionlock` (`/etc/dnf/plugins/versionlock.list`, or `versionlock.toml` on dnf5) |
| Packages removed by hand | `Remove:`/`Purge:` in apt's history (`packages/apt-history/`) | removals in dnf's history database (`packages/dnf-history/`) |
| Edited config files | `dpkg --verify` (`verify.txt`), ucf's hashes for files ucf manages (`hashfile`) | `rpm -Va` (`verify.txt`) |
| Units enabled or disabled | `*.wants/` links compared with what `deb-systemd-helper` enabled (`systemd/helper-enabled.txt`) | `*.wants/` links compared with what the preset policy enables (`usr/lib/systemd/system-preset/`, `systemd/install.txt`) |
| SELinux settings | | the mode in `/etc/selinux/config` when it isn't enforcing; local booleans, port labels and file contexts in the policy store (`var/lib/selinux/*/active/*.local`) |

The rest works the same on both:

| Change | Signal | Snapshot |
| --- | --- | --- |
| Deleted config files | the package database says a config file is `missing`; with a baseline, files a fresh install has | |
| Files added by hand | no package owns them, and the baseline doesn't have them | `snapshot/packages/owned.tsv` |
| Masked units | `/etc/systemd/system/UNIT` linked to `/dev/null` | |
| Users and groups | `/etc/passwd` and `/etc/group` compared with the baseline's. Without one: users with a UID from `UID_MIN` or a home in `/home`, `/opt`, `/srv` or `/var/www`, and system users and groups that files in the deploy belong to. Other users (and every user below UID 100) only have the groups and SSH keys they're given, and with a baseline, the dotfiles that differ from its. The snapshot has root's and people's dotfiles, and only the SSH keys of system users | |
| Cron jobs | users' crontabs; `/etc/cron.d` is handled as files | `var/spool/cron/` |
| Alternatives | `update-alternatives` entries in manual mode | `snapshot/packages/alternatives.tsv` |
| Applications | git checkouts, virtualenvs, global pip packages (`dist-packages` on Debian and Ubuntu, `site-packages` on Red Hat) and npm packages, `/usr/local` | `snapshot/apps/` |

## The base system and the OS image

A package someone chose is marked as installed on purpose, but so are many that came with the
OS, depending on how the image was built. They're split three ways:

- **Platform:** kernels, bootloaders, firmware, cloud agents, the release and repository
  packages, the core every install has (Debian's essential and required packages; on Red Hat,
  `bash`, `glibc`, `systemd`, `dnf`, `rpm` and the like), and what they depend on. Never in the
  deploy.
- **Image:** on Debian and Ubuntu, priority important or standard, anything the distro's
  metapackages (`ubuntu-server`, `task-*`) depend on or recommend, and whatever the installer
  recorded in `/var/log/installer/initial-status.gz`. On Red Hat, what the image's own dnf
  transactions installed (those within 10 minutes of the oldest package), and packages
  installed before dnf's history starts. Their dependencies too. With a baseline, the ones a
  minimal image lacks go in the deploy (no-ops on the original image, needed on a smaller one).
- **Added:** everything else.

A hand-installed package that's also a dependency of an image package counts as image. That's
harmless: the image installs it anyway.

## False positives to look for

- **Files that packages generate.** Without a baseline, everything package scripts create
  (`/etc/python3/debian_config`, `/var/www/html/index.nginx-debian.html`) looks hand-made. With
  one, files whose content depends on which other packages are installed (`/etc/pam.d/common-*`
  via pam-auth-update, `/etc/shells`) can still differ if the sets of packages differ.
- **Recommends.** If the server was set up without recommended packages (`--no-install-recommends`,
  or dnf's `install_weak_deps=False`) and the deploy isn't, or the other way round, the rebuild
  has different extra packages. The script reads the package history to decide; check
  `no_recommends` or `extra_install_args` in `packages.py` matches what the user did.
- **Secrets.** Redaction is best effort, in three layers (`scripts/redaction.py`). The first
  replaces values by what names them: a key naming a secret (`password`, `token`, `secret`,
  `api_key`, names ending `_KEY`, `-key`, `.key`, `_SALT` or `_PW`, camelCase ones ending
  `Pass`, `Key`, `Secret` or `Token`...) in any syntax (`=`, `:`, `=>`, a directive alone on a
  line as in collectd's `Password "x"`, a list, XML's `<password>` and `name="password"
  value=`), an option naming one (`--db-password`, `-storepass`, `-passin pass:`, not
  `--no-password`), `mysql -p`, `curl -u`, `sshpass -p`, `docker login -p`, and
  `Authorization` and `X-...-Key` headers. Also values that say what they are: `user:password@`
  anywhere (URLs, Go DSNs), well-known token prefixes (`ghp_`, `glpat-`, `xoxb-`, `sk_live_`,
  `AKIA`...), Slack and Discord webhooks, password hashes (`$6$...`, argon2, `{SSHA}`, NT
  hashes, `grub.pbkdf2.`...), and a few formats of their own (`.netrc`, `.pgpass`, pgbouncer's
  `userlist.txt`, chrony and ntp keys, Nagios's `resource.cfg`, Postfix lookup tables,
  snmpd's communities, redis ACLs, haproxy's `stats auth`, exim's `hide`). The second replaces
  values that look random, whatever names them: words of 10 letters and digits or more that
  change between capitals, small letters and digits at least every third character and aren't
  mostly words (API keys, tokens, generated passwords, base64), or hex of 20 to 36 characters.
  Keys, public keys and certificates, UUIDs, longer hex (checksums) and names like
  `msSFU30PosixMemberOf` or `ufw6-before-input` don't count. Both layers read files, cron
  jobs, mounts, process lists and the options on SSH keys. Values in comments (`#`, `;`, and
  `//` only in C-like files: not `.npmrc`'s `//registry/:_authToken=`) are redacted without a
  TODO. The third layer withholds files, below.
- **Files that are nothing but a secret.** A file that not everyone can read isn't copied when
  it's only base64 and only its owner can read it (a MongoDB keyFile), or when, comments
  aside, it's one or two lines and either its name says secret (`password`, `token`,
  `secret-id`, `auth.txt`, `.pw`) and they have no config syntax (`=`, `:`, `[`, `{`, `<`), or
  each is a single word and one looks generated: 20 characters or more, 12 or more of two
  kinds (letters, capitals, digits, symbols), or 8 or more of three. URLs, UUIDs, cloud ids and
  regions, locales, timezones, host names and versions don't count as generated, nor do files
  that list users, kernel modules or host names, or that name an id or a checksum.
- **Secrets it can't parse.** After redaction, a file is withheld with a TODO, and a cron job
  is left out with one, when a line's key or directive still names a secret (`password`,
  `pass`, `secret`, `token`, `credential`, `apikey`, `private`, `psk`...) and its value isn't
  clearly something else: a switch or number, a path, a `$var`, `${VAR}` or `$1`, a URL without
  a password, a plain word, or already redacted. For `key value value` directives, the
  two words after the key count, as in sentinel's `auth-pass NAME PASSWORD`; for a YAML key
  with nothing after its colon, or a JSON object or list opened after one, so do the lines
  after it. Command-line options count too, after any key (`ExecStart=`, `DAEMON_OPTS="..."`):
  one whose value looks generated, as above, and has letters and digits, unless the value is a
  path, a URL, a pattern, a placeholder, another option or a lowercase name
  (`ufw6-before-input`), or the option is for a digest, an id, a name, a version or a tag.
  Command lines in notes and `report.json` (processes, package history, shell history, mounts)
  are replaced by `(left out: it may hold a secret)` then.
- **What it misses.** A password a person chose, in a format with no key naming it:
  `smbclient -U user%Summer-2024`, SQL's `IDENTIFIED BY '...'`, `user:password | chpasswd`,
  Jetty's `realm.properties`, a ZooKeeper JAAS file, CouchDB's `[admins]`, OpenVPN's inline
  `<auth-user-pass>`. Random values of one case and digits are caught less often than mixed
  case ones (hex of 20 to 36 characters always), and letters-only ones never. Also a UUID or a
  longer hex value used as a token without a key naming it (Consul's ACL tokens, `openssl rand
  -hex 32`), secrets under innocent names (Consul's `encrypt`, rclone's `key =`), a private
  key's base64 body without its `-----BEGIN` line, and options on an SSH key that hold a secret
  without saying so. Those are left to the review: `not_world_readable` in `report.json` lists
  the copies of files that only their owner or group could read, where such passwords mostly
  are. Read them, and the files likely to hold credentials, yourself.
- **Package sources and the baseline.** The baseline is built from the server's own
  repositories and keys, so its packages come from the same places. Those files stay in the
  deploy even though the baseline then has them, unless the image already had them as they are.
- **Restarts.** Services restarted after a config change are matched by package and name. A
  config shared by several services may restart the wrong one, or none. A drop-in
  (`UNIT.service.d/`) restarts its unit when that's enabled or running. Files that cron, the
  kernel, logrotate, udev or PAM read (`cron.d/`, `sysctl.d/`, `logrotate.d/`...) never restart
  a service, whatever their name.
- **Units of the base system.** A unit enabled by hand whose package is part of the base system
  (`qemu-guest-agent`, `kexec-tools`) isn't in the deploy when the baseline lacks that package,
  as the deploy never installs the base system: the notes list it.
- **Users.** Without a baseline, users from the image (`ubuntu`, `debian`, `rocky`) look added,
  and so do system users that packages made, when files in the deploy belong to them. Harmless,
  but noisy. With a baseline, a user or group whose uid or gid the image already gives to
  another (`ubuntu` at 1000) gets a TODO, as creating it would fail.
- **Cloud provisioning.** cloud-init writes SSH keys, `sudoers.d/90-cloud-init-users` and
  network config. The first are kept (they're real access), the rest are skipped.
- **Red Hat images without dnf history.** Some images (the `amazonlinux` container) are built
  without dnf's history database. Packages dnf has no record of are taken to be the image's if
  they were installed when the image was built or dnf has updated them since; ones installed
  later with nothing depending on them count as installed by hand with `rpm -i`. The report
  says when nothing records where packages came from.
- **Unit aliases.** Without a baseline, alias links that enabling a unit creates
  (`/etc/systemd/system/dbus.service`) look like files added by hand.
