#!/bin/sh
# Snapshot a Debian, Ubuntu or Red Hat family (RHEL, Rocky, Alma, CentOS Stream, Fedora,
# Amazon Linux 2023) server for server-to-pyinfra.
#
#   (umask 077; ssh HOST 'sudo sh -s' < snapshot.sh > HOST.tar.gz)
#   (umask 077; ssh HOST 'sudo sh -s -- --history' < snapshot.sh > HOST.tar.gz)
#
# Writes a gzipped tar to stdout. It only reads: nothing on the server changes, apart from
# a temporary directory it removes when it's done, and on Red Hat the shared-memory index of
# rpm's database (rpmdb.sqlite-shm), which every rpm query updates. It runs no programs from
# the server's applications, only standard tools (dpkg and apt-cache, or rpm and dnf, find,
# tar, ps, ss, systemctl, snap, docker), at low CPU and disk priority.
#
# Contents: package state, all of /etc, user crontabs, a few dotfiles per user (only SSH
# keys for system users), unowned systemd units, apt keyrings and SELinux customisations, a
# listing of /opt /srv /usr/local /var/www and home directories, git checkouts, Python and
# npm packages, and what's running and listening.
#
# Left out: password hashes, private keys and files holding them (anything with "shadow" in
# its path, ssh and dropbear host keys, /etc/ssl/private, letsencrypt keys, keystores, Ceph
# keyrings, htpasswd files, OpenVPN keys, *.key, *.psk, *secret and *secrets files, apt's
# auth.conf, msmtp and ssmtp configs, any file with a private key in it, even
# base64-encoded, and binary files only their owner can read...), recorded by path and sha256
# only. Names match in any case. If it can't record which files to leave out (a full disk), it
# stops rather than archive them. Files over 1 MiB are recorded by path and sha256 too, and
# files with a newline in their name, or whitespace at its end, by path. Shell history
# only with --history, as it often holds passwords typed on the command line. Configs can
# still contain secrets, so treat the snapshot as sensitive.

set -u

VERSION=1
HISTORY=no
for arg in "$@"; do
    case "$arg" in
        --history) HISTORY=yes ;;
        *) echo "snapshot.sh: unknown option $arg" >&2; exit 2 ;;
    esac
done

if [ -t 1 ]; then
    echo "snapshot.sh: stdout is a terminal. Redirect it to a file: ... > host.tar.gz" >&2
    exit 2
fi

has() { command -v "$1" >/dev/null 2>&1; }

# The server's own work comes first: the scans (rpm -Va, dpkg --verify, find) read a lot
has renice && renice -n 19 -p $$ >/dev/null 2>&1
has ionice && ionice -c 2 -n 7 -p $$ >/dev/null 2>&1

# The family picks the FAMILY_packages function below that reads the package manager, and
# the class in distros/ that reads what it writes
if [ -f /etc/debian_version ] && has dpkg-query; then
    FAMILY=debian
elif has rpm && has dnf; then
    FAMILY=redhat
else
    echo "snapshot.sh: only Debian, Ubuntu and the Red Hat family with dnf are supported so far" >&2
    exit 2
fi
for tool in tar find; do
    has "$tool" || { echo "snapshot.sh: needs $tool, which isn't installed" >&2; exit 2; }
done
if [ "$(id -u)" != 0 ]; then
    echo "snapshot.sh: not running as root, so some files will be missing. Use sudo." >&2
fi

TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 1' HUP INT TERM
S="$TMP/snapshot"
mkdir -p "$S/packages" "$S/systemd" "$S/runtime" "$S/apps"
: > "$TMP/exclude"
: > "$TMP/include"

include() {
    # Add files to the archive, given as absolute paths on stdin. Part of a name with a newline
    # in it can look like a relative path: those are skipped, and tar leaves the file out.
    # tar can't be told about names that end in whitespace, so they're recorded instead.
    while IFS= read -r path; do
        case "$path" in /*) ;; *) continue ;; esac
        [ -f "$path" ] || [ -L "$path" ] || continue
        case "$path" in *[[:space:]]) ls -db "$path" >> "$S/odd-names.txt"; continue ;; esac
        printf '%s\n' "${path#/}" >> "$TMP/include"
    done
}

secret() {
    # Leave files out of the archive, recording their path, owner, mode and hash. Fails when
    # they can't be recorded, as tar would then archive them
    failed=0
    while IFS= read -r path; do
        [ -f "$path" ] || continue
        printf '%s\t%s\t%s\n' "$path" "$(stat --printf '%a\t%U\t%G\t%s' "$path")" \
            "$(sha256sum "$path" | cut -d' ' -f1)" >> "$S/secrets.tsv" || failed=1
        printf '%s\n' "${path#/}" >> "$TMP/exclude" || failed=1
    done
    return "$failed"
}

# Each family's packages function writes, besides its own records:
#   packages/owned.tsv         files packages own, in the places this snapshot looks at, as
#                              "package<TAB>path"
#   packages/alternatives.tsv  "name<TAB>auto|manual<TAB>target"
#   packages/manual.txt        packages installed on purpose, as the package manager says

alternatives() {
    for f in "$1"/*; do
        [ -f "$f" ] || continue
        name=${f##*/}
        printf '%s\t%s\t%s\n' "$name" "$(head -n1 "$f")" "$(readlink "/etc/alternatives/$name")"
    done > "$S/packages/alternatives.tsv"
}

debian_packages() {
    echo "arch=$(dpkg --print-architecture)" >> "$S/info"
    mkdir -p "$S/packages/apt-history"
    APT_RO="-o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache="

    dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${Priority}\t${Essential}\t${Section}\t${Pre-Depends}\t${Depends}\t${Recommends}\n' \
        > "$S/packages/dpkg.tsv" 2>/dev/null
    # shellcheck disable=SC2086
    apt-mark $APT_RO showmanual > "$S/packages/manual.txt" 2>/dev/null
    # shellcheck disable=SC2086
    apt-mark $APT_RO showhold > "$S/packages/hold.txt" 2>/dev/null
    # shellcheck disable=SC2086
    xargs -r apt-cache $APT_RO policy < "$S/packages/manual.txt" > "$S/packages/policy.txt" 2>/dev/null
    dpkg --verify > "$S/packages/verify.txt" 2>/dev/null
    dpkg-divert --list > "$S/packages/diversions.txt" 2>/dev/null
    cp /var/log/installer/initial-status.gz "$S/packages/" 2>/dev/null
    cp /var/log/apt/history.log* "$S/packages/apt-history/" 2>/dev/null
    cp /var/lib/ucf/hashfile /var/lib/ucf/registry "$S/packages/" 2>/dev/null

    awk '/^\/(etc|opt|srv|usr\/local|var\/www|usr\/share\/keyrings|lib\/systemd\/system|usr\/lib\/systemd\/system)\// {
        name = FILENAME; sub(/.*\//, "", name); sub(/\.list$/, "", name); sub(/:.*/, "", name)
        print name "\t" $0
    }' /var/lib/dpkg/info/*.list > "$S/packages/owned.tsv" 2>/dev/null

    alternatives /var/lib/dpkg/alternatives

    # Units package scripts enabled or masked
    for kind in enabled masked; do
        dir=/var/lib/systemd/deb-systemd-helper-$kind
        [ -d "$dir" ] || continue
        find "$dir" -type f ! -name '*.dsh-also' | sed "s|^$dir/||" > "$S/systemd/helper-$kind.txt"
    done

    find /var/spool/cron/crontabs -type f 2>/dev/null | include
    find /usr/share/keyrings -maxdepth 1 -type f 2>/dev/null | include
    find /usr/local/share/ca-certificates -type f -size -256k 2>/dev/null | include
}

redhat_packages() {
    echo "arch=$(uname -m)" >> "$S/info"
    mkdir -p "$S/packages/dnf-history"
    P="$S/packages"

    rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{INSTALLTIME}\n' > "$P/rpm.tsv" 2>/dev/null
    for tag in require provide recommend; do
        rpm -qa --qf "[%{=name}\t%{${tag}name}\n]" 2>/dev/null | awk -F'\t' '$2 != "(none)"' |
            sort -u > "$P/${tag}s.tsv"
    done
    # Dependencies on files, eg /bin/sh, resolved to the packages that have them
    cut -f2 "$P/requires.tsv" | grep '^/' | sort -u | while IFS= read -r path; do
        owner=$(rpm -qf --qf '%{NAME}\n' "$path" 2>/dev/null | head -n1)
        case "$owner" in "" | *" "*) ;; *) printf '%s\t%s\n' "$owner" "$path" ;; esac
    done >> "$P/provides.tsv"
    # dnf5 doesn't expand \t and \n in query formats, so these are the characters themselves
    format=$(printf '%%{name}\t%%{reason}\t%%{from_repo}\nx')
    # dnf writes to its logs, its cache and its history database even when only reading, so
    # it gets a copy of the database, and all three, in the temporary directory
    mkdir -p "$TMP/dnf"
    cp -p /var/lib/dnf/history.sqlite* "$TMP/dnf/" 2>/dev/null
    dnf -q -C --disablerepo='*' --setopt=logdir="$TMP/dnf" --setopt=cachedir="$TMP/dnf" \
        --setopt=persistdir="$TMP/dnf" repoquery --installed --qf "${format%x}" > "$P/dnf.tsv" 2>/dev/null
    awk -F'\t' 'tolower($2) ~ /^(user|group|external user)$/ { print $1 }' "$P/dnf.tsv" > "$P/manual.txt"
    for db in /var/lib/dnf/history.sqlite /usr/lib/sysimage/libdnf5/transaction_history.sqlite; do
        [ -f "$db" ] || continue
        cp "$db" "$P/dnf-history/history.sqlite"
        [ -f "$db-wal" ] && cp "$db-wal" "$P/dnf-history/history.sqlite-wal"
    done
    # --noscripts: %verifyscript would run package code
    rpm -Va --noscripts --nodeps > "$P/verify.txt" 2>/dev/null

    # Not %ghost files: rpm reserves their path but has no idea what's in them
    rpm -qa --qf '[%{=NAME}\t%{FILEFLAGS:fflags}\t%{FILENAMES}\n]' 2>/dev/null | awk -F'\t' \
        '$2 !~ /g/ && $3 ~ /^\/(etc|opt|srv|usr\/local|var\/www|var\/spool\/cron|lib\/systemd\/system|usr\/lib\/systemd\/system)\// {
            print $1 "\t" $3
        }' > "$P/owned.tsv"
    alternatives /var/lib/alternatives

    # Package scripts enable units by the preset policy: what [Install] says enabling means
    find /usr/lib/systemd/system-preset -maxdepth 1 -name '*.preset' 2>/dev/null | include
    # dnf5 reads repositories and overrides of them from here too
    find /usr/share/dnf5/repos.d /usr/share/dnf5/repos.override.d -maxdepth 1 -name '*.repo' \
        2>/dev/null | include
    grep -s -E '^(WantedBy|RequiredBy|Also|DefaultInstance)=' /usr/lib/systemd/system/* \
        > "$S/systemd/install.txt"

    find /var/spool/cron -maxdepth 1 -type f 2>/dev/null | include
}

# System

{
    echo "snapshot_version=$VERSION"
    echo "family=$FAMILY"
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "hostname=$(hostname 2>/dev/null || cat /etc/hostname)"
    echo "kernel=$(uname -r)"
    echo "root=$([ "$(id -u)" = 0 ] && echo yes || echo no)"
    echo "systemd_running=$([ -d /run/systemd/system ] && echo yes || echo no)"
    echo "selinux=$([ -e /sys/fs/selinux/enforce ] && echo yes || echo no)"
    echo "merged_usr=$([ -L /lib ] && echo yes || echo no)"
    echo "history=$HISTORY"
    echo "uptime_seconds=$(cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1)"
} > "$S/info"

# Packages

"${FAMILY}_packages"
if has snap; then
    timeout 20 snap list > "$S/packages/snap.txt" 2>/dev/null
fi
for kind in booleans ports file_contexts; do
    find /var/lib/selinux -path "*/active/$kind.local" 2>/dev/null | include
done

# systemd: what's loaded now, and unit files no package owns

if [ -d /run/systemd/system ] && has systemctl; then
    systemctl list-units --all --no-legend --no-pager --plain > "$S/systemd/units.txt" 2>/dev/null
fi
if [ -L /lib ]; then
    canonical() { sed 's|^/lib/|/usr/lib/|'; }
else
    canonical() { cat; }
fi
find /lib/systemd/system /usr/lib/systemd/system -maxdepth 1 -type f 2>/dev/null | canonical |
    sort -u > "$TMP/lib-units"
cut -f2 "$S/packages/owned.tsv" | canonical | sort -u > "$TMP/owned"
comm -23 "$TMP/lib-units" "$TMP/owned" | include

if [ -r /etc/shadow ]; then
    awk -F: '{ s = "set"; if ($2 == "") s = "empty"; else if ($2 ~ /^[!*]/) s = "locked"; print $1 "\t" s }' \
        /etc/shadow > "$S/password-status.tsv"
fi

# Dotfiles of root and people, and the SSH keys of system users too (git, backups)

printf '%s\n' /usr/lib/os-release | include

UID_MIN=$(awk '$1 == "UID_MIN" { print $2 }' /etc/login.defs 2>/dev/null)
SSH_KEYS=".ssh/authorized_keys .ssh/authorized_keys2"
DOTFILES="$SSH_KEYS .ssh/config .bashrc .bash_profile .bash_aliases .bash_logout .profile
.zshrc .gitconfig .vimrc .tmux.conf .screenrc .inputrc .selected_editor"
[ "$HISTORY" = yes ] && DOTFILES="$DOTFILES .bash_history .zsh_history"
awk -F: -v min="${UID_MIN:-1000}" '$6 != "/" && $6 != "/nonexistent" {
    kind = ($3 == 0 || $3 >= min) ? "dotfiles" : "keys"
    print kind, $6
}' /etc/passwd | sort -u | while read -r kind home; do
    [ -d "$home" ] || continue
    names=$SSH_KEYS
    [ "$kind" = dotfiles ] && names=$DOTFILES
    for name in $names; do
        file="$home/$name"
        [ -f "$file" ] && [ "$(stat -c %s "$file")" -le 262144 ] && printf '%s\n' "$file"
    done
done | include

# /usr/local/bin and sbin: scripts go in the archive, binaries are recorded by hash

find /usr/local/bin /usr/local/sbin -maxdepth 1 -type f 2>/dev/null | while IFS= read -r path; do
    if [ "$(head -c 2 "$path")" = "#!" ] && [ "$(stat -c %s "$path")" -le 262144 ]; then
        printf '%s\n' "$path" | include
    else
        printf '%s\t%s\t%s\n' "$path" "$(stat -c %s "$path")" "$(sha256sum "$path" | cut -d' ' -f1)" \
            >> "$S/apps/binaries.tsv"
    fi
done
find /usr/local/etc -type f -size -256k 2>/dev/null | include

# Applications and data: a listing (no contents), git checkouts, Python and npm packages

LISTED="/opt /srv /usr/local /var/www /home /root"
# shellcheck disable=SC2086
find $LISTED -xdev \( -name .git -o -name node_modules -o -name __pycache__ -o -name .cache \
    -o -name site-packages -o -name dist-packages -o -name .npm -o -name .cargo -o -name .rustup \
    -o -path '/home/*/*/*/*' -o -path '/root/*/*/*' \) -prune \
    -o -printf '%y\t%m\t%u\t%g\t%s\t%T@\t%p\t%l\n' 2>/dev/null | head -n 200000 > "$S/apps/listing.tsv"

# Checkouts belong to users, so a file in one is only read when it's a regular file whose
# real path is inside the git directory: links could lead anywhere, and FIFOs never end.
# Only a branch name and a commit hash are kept
git_file() {
    real=$(readlink -f "$gitdir/$1") && [ -n "$gitroot" ] &&
        case "$real" in "$gitroot"/*) [ -f "$real" ] && printf '%s\n' "$real" ;; *) false ;; esac
}
first_line() { real=$(git_file "$1") && head -c 256 "$real" | head -n1; }

# shellcheck disable=SC2086
find $LISTED -xdev -maxdepth 6 -name node_modules -prune -o -name .git \( -type d -o -type f \) \
    -print 2>/dev/null |
    while IFS= read -r git; do
        tree=${git%/.git}
        if [ -f "$git" ]; then
            gitdir=$(head -c 256 "$git" | sed -n '1s/^gitdir: //p')
            case "$gitdir" in /*) ;; *) gitdir="$tree/$gitdir" ;; esac
        else
            gitdir=$git
        fi
        gitroot=$(readlink -f "$gitdir")
        head=$(first_line HEAD)
        branch=""
        commit=$head
        case "$head" in
            "ref: refs/heads/"*..*) ;;
            "ref: refs/heads/"*)
                ref=${head#ref: }
                branch=${ref#refs/heads/}
                commit=$(first_line "$ref" || {
                    packed=$(git_file packed-refs) &&
                        awk -v ref="$ref" '$2 == ref { print $1; exit }' "$packed"
                })
                ;;
        esac
        case "$commit" in *[!0-9a-f]*) commit="" ;; esac
        [ "${#commit}" -ge 40 ] && [ "${#commit}" -le 64 ] || commit=""
        origin=$(config=$(git_file config) && awk '/^\[remote "origin"\]/ { in_origin = 1; next } /^\[/ { in_origin = 0 }
            in_origin && $1 == "url" { sub(/^[^=]*=[ \t]*/, ""); print; exit }' "$config" |
            sed -E 's#(://)[^/@]+@#\1#')
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$tree" "$branch" "$commit" "$origin" \
            "$(stat -c %U "$tree")" "$(stat -c %G "$tree")"
    done > "$S/apps/git.tsv"

# shellcheck disable=SC2086
find $LISTED -xdev -maxdepth 6 -name node_modules -prune -o -name pyvenv.cfg -type f -print 2>/dev/null |
    while IFS= read -r cfg; do
        venv=${cfg%/pyvenv.cfg}
        version=$(sed -n 's/^version *= *//p' "$cfg" | head -n1)
        for meta in "$venv"/lib/python*/site-packages/*.dist-info "$venv"/lib/python*/site-packages/*.egg-info; do
            [ -e "$meta" ] && printf '%s\t%s\t%s\t%s\n' "$venv" "$version" "$(stat -c %U "$venv")" "${meta##*/}"
        done
    done > "$S/apps/venvs.tsv"

# Debian's pip installs in dist-packages, Red Hat's in site-packages
for meta in /usr/local/lib/python3*/dist-packages/*.dist-info /usr/local/lib/python3*/dist-packages/*.egg-info \
    /usr/local/lib*/python3*/site-packages/*.dist-info /usr/local/lib*/python3*/site-packages/*.egg-info; do
    [ -e "$meta" ] && printf '%s\n' "${meta##*/}"
done > "$S/apps/pip-global.txt"

for pkg in /usr/local/lib/node_modules/* /usr/local/lib/node_modules/@*/*; do
    [ -f "$pkg/package.json" ] || continue
    name=${pkg#/usr/local/lib/node_modules/}
    version=$(sed -n 's/^  "version": *"\([^"]*\)".*/\1/p' "$pkg/package.json" | head -n1)
    printf '%s\t%s\n' "$name" "$version"
done > "$S/apps/npm-global.tsv"

for gem in /var/lib/gems/*/gems/* /usr/local/lib/ruby/gems/*/gems/*; do
    [ -d "$gem" ] && printf '%s\n' "${gem##*/}"
done > "$S/apps/gems.txt"

# What's running and listening

ps -eo pid=,ppid=,user=,etimes=,args= > "$S/runtime/ps.txt" 2>/dev/null
for dir in /proc/[0-9]*; do
    cgroup=$(grep -m1 -E '^(0::|[0-9]+:name=systemd:)' "$dir/cgroup" 2>/dev/null | cut -d: -f3-)
    [ -n "$cgroup" ] && printf '%s\t%s\n' "${dir#/proc/}" "$cgroup"
done > "$S/runtime/cgroups.tsv"
if has ss; then
    ss -ltnup > "$S/runtime/listening.txt" 2>/dev/null
elif has netstat; then
    netstat -ltnup > "$S/runtime/listening.txt" 2>/dev/null
fi
cp /proc/mounts "$S/runtime/mounts" 2>/dev/null
has iptables-save && iptables-save > "$S/runtime/iptables.rules" 2>/dev/null
has ip6tables-save && ip6tables-save > "$S/runtime/ip6tables.rules" 2>/dev/null
has nft && nft list ruleset > "$S/runtime/nftables.rules" 2>/dev/null
if has docker && timeout 20 docker info >/dev/null 2>&1; then
    timeout 20 docker ps -a --no-trunc --format '{{json .}}' > "$S/runtime/docker-ps.jsonl" 2>/dev/null
    ids=$(timeout 20 docker ps -aq)
    # shellcheck disable=SC2086
    [ -n "$ids" ] && timeout 20 docker inspect $ids > "$S/runtime/docker-inspect.json" 2>/dev/null
fi
# Podman has no daemon to ask, and running it can write to its state, so its own list of
# containers is copied instead
for list in /var/lib/containers/storage/*-containers/containers.json; do
    [ -f "$list" ] && cp "$list" "$S/runtime/podman-containers.json"
done

# Secrets and big files, in /etc and everything included above. These scans don't stop at
# other filesystems mounted under /etc, as tar doesn't. From here on, patterns are patterns,
# not file names to expand
set -f

# Version control directories, like etckeeper's /etc/.git, hold compressed copies of every file
# in /etc, secrets too. tar leaves them out (--exclude-vcs), so the scans skip them
etc_files() {
    find /etc \( -name .git -o -name .hg -o -name .bzr -o -name _darcs \) -prune -o -type f "$@" \
        2>/dev/null
}

# Left out by name, as paths in the archive. tar leaves them out itself, so they don't depend
# on writing the list of what to leave out. Like tar, a directory whose path matches takes
# everything in it along
SECRET_NAMES='*shadow* */opasswd */ssh_host_*_key */dropbear_*_host_key *.keytab *secret *secrets
etc/ssl/private/* etc/letsencrypt/archive/* etc/letsencrypt/keys/* etc/letsencrypt/accounts/*
etc/wireguard/* etc/NetworkManager/system-connections/* *.p12 *.pfx *.jks *.jceks *.keystore
etc/ceph/*.keyring *htpasswd* */sasl_passwd* */sasldb2 *.key *.psk etc/apt/auth.conf*
*/msmtprc */ssmtp.conf etc/krb5kdc/stash */key[34].db etc/pki/tls/private/* */sops/age/keys.txt
*/passwd.client'
# In any case: site.PFX is a keystore too
# shellcheck disable=SC2086
SECRET_NAMES=$(printf '%s\n' $SECRET_NAMES | awk '{
    out = ""
    for (i = 1; i <= length($0); i++) {
        c = substr($0, i, 1)
        if (c == "[") bracket = 1
        out = out (!bracket && toupper(c) != tolower(c) ? "[" tolower(c) toupper(c) "]" : c)
        if (c == "]") bracket = 0
    }
    print out
}')
# "PRIVATE KEY" in PEM and PGP keys, PuTTY and OpenVPN keys, DNSSEC keys, and in base64 at
# each of the three offsets, as in a kubeconfig's client-key-data, and a JSON Web Key's
# private part, as in Docker's key.json. redaction.py reads this line too.
KEYS='PRIVATE KEY( BLOCK)?-----|PuTTY-User-Key-File-|-----BEGIN OpenVPN|^Private-key-format:|UFJJVkFURSBLRV|BSSVZBVEUgS0VZ|QUklWQVRFIEtFW|"d" *: *"[A-Za-z0-9_-]{40,}"'
secret_name() {
    name=${1#/}
    while :; do
        for pattern in $SECRET_NAMES; do
            # shellcheck disable=SC2254
            case "$name" in $pattern) return 0 ;; esac
        done
        case "$name" in */*) name=${name%/*} ;; *) return 1 ;; esac
    done
}
# Control characters, which text doesn't have. A binary file only its owner can read is
# taken to be a key with no text format, as corosync's authkey or a DER key is.
CONTROL=$(printf '[\001-\010\016-\037\177]')
owner_only_binary() {
    [ -z "$(find "$1" -prune -perm -o=r)" ] && LC_ALL=C grep -qs -e "$CONTROL" "$1"
}
{
    etc_files -print | while IFS= read -r path; do
        secret_name "$path" && printf '%s\n' "$path"
    done
    etc_files -exec grep -lsE -e "$KEYS" {} +
    etc_files ! -perm -o=r -exec env LC_ALL=C grep -ls -e "$CONTROL" {} +
    sed 's|^|/|' "$TMP/include" | while IFS= read -r path; do
        if secret_name "$path" || grep -qsE -e "$KEYS" "$path" || owner_only_binary "$path"; then
            printf '%s\n' "$path"
        fi
    done
} | sort -u | secret || {
    echo "snapshot.sh: couldn't record which files to leave out (is $TMP's disk full?)," \
        "so there's no snapshot" >&2
    exit 1
}

# The lists above have a path per line, so a name with a newline in it can't be checked, and
# tar drops the whitespace at the end of the names it's told to leave out. It leaves every
# such file out, and they're recorded escaped (ls -b)
NL='
'
TAB=$(printf '\t')
CR=$(printf '\r')
etc_files \( -path "*$NL*" -o -name "* " -o -name "*$TAB" -o -name "*$CR" \) -exec ls -db {} + \
    >> "$S/odd-names.txt"

etc_files -size +1024k -print | while IFS= read -r path; do
    printf '%s\t%s\t%s\n' "$path" "$(stat -c %s "$path")" "$(sha256sum "$path" | cut -d' ' -f1)"
    printf '%s\n' "${path#/}" >> "$TMP/exclude"
done > "$S/large.tsv"

# Archive: the snapshot directory, then /etc and the included files at their own paths

sort -u "$TMP/include" | grep -vxF -f "$TMP/exclude" > "$TMP/archive"
# shellcheck disable=SC2046,SC2086
tar -czf - -C "$TMP" snapshot -C / --exclude-vcs --anchored --wildcards $(printf ' --exclude=%s' $SECRET_NAMES) \
    --exclude="*$NL*" --exclude="* " --exclude="*$TAB" --exclude="*$CR" \
    --no-wildcards --exclude-from="$TMP/exclude" etc -T "$TMP/archive" 2>"$TMP/tar-errors"
status=$?
grep -v -e 'socket ignored' -e 'Removing leading' "$TMP/tar-errors" >&2
echo "snapshot.sh: done ($(wc -l < "$S/packages/manual.txt") manual packages," \
    "$(wc -l < "$TMP/archive") extra files, $(wc -l < "$TMP/exclude") left out)" >&2
[ "$status" -le 1 ] || exit "$status"
