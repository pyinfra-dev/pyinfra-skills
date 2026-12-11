"""
Find secrets in what a snapshot captured, so the deploy doesn't copy them. It's best effort,
in two layers.

redact() replaces the values it recognises. Every line gets SECRET_PATTERNS, which find a value
by the key that names it or by a form that says what it is, and random_spans(), which find
values that look generated whatever names them. A file's path adds to that: FILE_PATTERNS for
formats of their own, CONFIG_PATTERNS outside shell, and YAML values on the lines after their
key. Passwords people chose, in formats without a key, are left to the person reviewing the
deploy: report.json lists the files that only their owner or group could read.

secret_file() fails closed: a file isn't copied at all when it holds a private key, when it's
nothing but a password, or when a key or an option still names a secret whose value redaction
didn't recognise, or an option's value looks generated. The same check leaves out command lines.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Collection, Iterator
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from snapshot_lib import Entry

REDACTED = "REDACTED-BY-SERVER-TO-PYINFRA"
RANDOM = "random-looking value"
# snapshot.sh's own pattern: it leaves out the files this matches, and so does the deploy
PRIVATE_KEY = re.compile(
    re.search(r"^KEYS='(.*)'$", Path(__file__).with_name("snapshot.sh").read_text(), re.M)[1]
)

SECRET_WORDS = (
    r"password|passwd|passphrase|secret|token|api_?key|access_?key|private_?key|preshared_?key"
    r"|credentials?|authtok|bindpw|rootpw|requirepass|masterauth|dbpass|dockerconfigjson"
)
# A key is a whole run of [\w.-], which keeps matching linear on long lines
SECRET_KEY = (
    rf"(?<![\w.-])(?=[\w.-]*?(?:{SECRET_WORDS}))[\w.-]+(?![\w.-])"
    r"|(?<![\w.-])[\w.-]*[_.-](?:key|salt)(?![\w.-])"
    r"|(?<![\w.-])[\w.-]*?(?-i:[a-z](?:Pass|Pwd|Psk|Key|Secret|Token))(?![a-z])"
    r"|(?<![a-z0-9${-])(?:pass|pwd|pw|psk)(?![a-z])|(?<![\w.-])_auth(?![\w.-])"  # npm's _auth
)
# Keys that name a setting about a secret rather than the secret
NOT_SECRET_KEY = re.compile(
    r"(?i).*[_.-]?(encryption|algo|algorithm|policy|file|path|length|prompt|dialog|command|cmd"
    r"|authentication|expiry|lifetime|timeout|ttl|type|url|uri|endpoint|nopass(?:wd)?"
    r"|public(?:_?key)?|maps?|selection|validators|query|complexity|chat|program|scheme|message"
    r"|(?:partition|sort|primary|foreign|cache|hot|shortcut|lookup|index|row|unique|group)"
    r"[_.-]?key)"
)
NOT_SECRET = re.compile(
    r"(?i)yes|no|true|false|on|off|none|null|nil|required|optional|files|compat|systemd|ldap"
    r"|-?\d+(?:\.\d+)?"
    r"|public"  # snmpd's default community
    r"|(?:new|old|your|my|some)[-_]?(?:password|passwd|pass|secret|token|key)"  # placeholders
    r"|!vault\b.*"  # encrypted by Ansible Vault
    # Variables, in one case (not $ecretPw1), without a default, and $(command)
    r"|(?-i:\$(?:[a-z_][a-z0-9_]*|[A-Z_][A-Z0-9_]*))(?:[/:].*)?|\$\{\w+(?::-)?\}|\$\(.*|\$[\d@*#]"
    r"|%[({].*|%\w{1,2}|\{\{.*|<%.*|<[^<>]*>"  # templates and placeholders
    r"|[<~.]?/[\w./${}@%+-]*"  # paths, with variables in them
    r"|[\w.-]+\.(?:pem|key|crt|cer|der|p12|pfx|jks|pub|keytab|csr)"  # certificate and key files
    r"|[\w-]+:/(?!/)[\w./-]*"  # systemd's LoadCredential=ID:PATH
    # A function call, unless a string in it could be a default, or it's Pw1(2024)
    r"|[A-Za-z_.]+\([^\"'\n]*\)|[\w.]+\((?![\d.]*\))[^\"'\n]*\)"
)

# Values, in groups named for their form: tq, dq and sq are quoted, with escapes. Only unquoted
# ones (bare, a word; phrase, the rest of the line up to a comment) need 4 characters to count.
QUOTED = r"\"\"\"(?P<tq>.+?)\"\"\"|\"(?P<dq>(?:\\.|[^\"\n])+?)\"|'(?P<sq>(?:\\.|''|[^'\n])+?)'(?!')"
VALUE = rf"(?:{QUOTED}|(?P<bare>[^\s\"'\[]\S*?)(?=[,;&][\w.-]+=|[\"']?[,;]?(?:\s|$)))"
PHRASE = r"(?P<phrase>[^\s\"'{\[](?:(?!\s[#;])[^\n])*?)(?=[,;]?\s*(?:\s[#;][^\n]*)?$)"
# quoted is an XML element's text, or the value in a quoted "KEY=value"; pin is a number that
# counts however short; array is a list whose strings are each a value
VALUE_GROUPS = ("tq", "dq", "sq", "quoted", "bare", "phrase", "pin", "array")
ARRAY_ITEM = re.compile(r"\"(?P<dq>(?:\\.|[^\"\\])+)\"|'(?P<sq>[^']+)'")
SEPARATOR = r"\s*(?::=|=>|=|,(?=\s*[\"']))"
# key: value only where a key can start, unlike "Invalid password: x" in a log line
KEY_START = r"(?:^|[\[{,(;])\s*(?:-\s+)?[\"']?"
# Flags that take a secret, but not --no-password or --ask-vault-pass
SECRET_FLAG = (
    r"(?<![\w-])--(?!(?:no|skip|ask|prompt|without|disable|use|read)-)(?:[\w-]+-)?"
    r"(?:password|passwd|pass|token|secret|api-?key|auth-?key|authtoken|access-?key|secret-?key)"
)
TOKEN_PREFIX = (
    r"gh[opsur]_|github_pat_|glpat-|gldt-|glrt-|xox[abpr]-|sk_live_|rk_live_|whsec_|npm_|pypi-"
    r"|hvs\.|SG\.|tskey-|dop_v1_|sk-(?:ant|proj)-|AIza"
)
SCHEME = r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://"
# (pattern, what to call a match: None for the key it names)
SECRET_PATTERNS = [
    (re.compile(pattern), label)
    for pattern, label in (
        # password = x, 'key' => 'x', define('DB_PASSWORD', 'x'), pass:x, keystorePass="x".
        # After a space, the value runs to a comment or the end of the line.
        (
            rf"(?i)(?P<key>{SECRET_KEY})[\"']?\]?"
            rf"(?:{SEPARATOR}[ \t]+{PHRASE}|(?:{SEPARATOR}\s*|:(?=[^\s/])){VALUE})",
            None,
        ),
        (rf"(?i){KEY_START}(?P<key>{SECRET_KEY})[\"']?\]?\s*:(?:[ \t]+{PHRASE}|\s*{VALUE})", None),
        # A directive with nothing but the value: collectd's Password "x", AuthLDAPBindPassword x
        (rf"(?i)^\s*(?P<key>{SECRET_KEY})\s+{VALUE}\s*;?\s*$", None),
        (
            r"(?i)^\s*(?P<key>requirepass|masterauth|bindpw|rootpw|auth_pass|r[ow]community6?)"
            rf"\s+{VALUE}",
            None,
        ),
        (rf"(?i)^\s*com2sec6?\s+(?:-Cn\s+\S+\s+)?\S+\s+\S+\s+{VALUE}", "snmp community"),
        (r"(?i)^\s*sentinel\s+auth-pass\s+\S+\s+(?P<bare>\S+)", "redis password"),
        # nginx's fastcgi_param, Apache's SetEnv
        (
            r"(?i)^\s*(?:fastcgi_param|uwsgi_param|scgi_param|SetEnv)"
            rf"\s+(?P<key>{SECRET_KEY})\s+{VALUE}",
            None,
        ),
        # A number as a password: Asterisk's secret=58274913, a PIN
        (
            r"(?i)(?<![\w.-])(?P<key>[\w.-]*?(?:password|passwd|secret|pwd)|pin)[\"']?"
            r"\s*(?:=>?|:)\s*[\"']?(?P<pin>\d{4,})(?![\w.])",
            None,
        ),
        (rf"(?i)<(?P<key>{SECRET_KEY})(?:\s[^>]*)?>(?P<quoted>[^<]+)</(?P=key)>", None),  # XML
        # <property name="password" value="x"/>, <entry key="db.password">x</entry>
        (
            rf"(?i)\b(?:name|key)\s*=\s*[\"'](?P<key>{SECRET_KEY})[\"'][^<>]*?\bvalue\s*=\s*"
            r"(?:\"(?P<dq>[^\"\n]+)\"|'(?P<sq>[^'\n]+)')",
            None,
        ),
        (
            rf"(?i)<entry\s+key\s*=\s*[\"'](?P<key>{SECRET_KEY})[\"']\s*>(?P<quoted>[^<]+)</entry>",
            None,
        ),
        # A list: api_tokens = ["x", "y"]
        (rf"(?i)(?P<key>{SECRET_KEY})[\"']?\s*(?:=|:)\s*\[(?P<array>[^\]\n]+)\]", None),
        # BIND's key { secret "x"; }, not OpenVPN's secret static.key
        (r'(?i)(?:^|[{;])\s*(?P<key>secret)\s+"(?P<dq>[^"\n]+)"', None),
        (rf"(?i)\blogin\s+\S+\s+password\s+{VALUE}", "password"),
        (
            r"(?:^\s*stats\s+auth\s+[^\s:]+:|\binsecure-password\s+)(?P<bare>\S+)",
            "haproxy password",
        ),
        # Redis ACLs: user NAME on >password, or #sha256-of-password
        (r"^\s*user\s+\S+\s(?:.*?\s)?(?:[<>]|#(?=[0-9a-f]{64}\b))(?P<bare>\S+)", "redis password"),
        (rf"^\s*hide\s+[\w.]+\s*=\s*{PHRASE}", "hidden option"),  # exim marks its own secrets
        # squid's login=user:password, Postfix's static:user:password
        (r"\b(?:login=|static:)[^\s:,=]+:(?P<bare>[^\s,]+)", "password"),
        (
            rf"(?:(?i:{SECRET_FLAG})[ =](?!-)|\b(?:mysql|mariadb)\w*\b.*?\s-p|\bsshpass\s+-p\s*"
            r"|\bcurl\b.*?\s(?:-u|--user)\s+[^\s:]+:|\bdocker\s+login\b.*?\s-p\s*"
            r"|(?<![\w-])-(?:\w*pass(?:word|wd|phrase|in|out)?|token|secret)[ =]\s*(?:pass:)?"
            r"|(?i:\bpassword\s+(?=[\"']))"
            r"|(?i:authorization)[\"']?\s*(?:[:=]\s*)?[\"']?(?i:bearer|basic|token)\s+"
            r"|(?i:(?<![\w-])x-(?=[\w-]*?(?:key|token|auth|secret|password))[\w-]+)"
            rf"[\"']?\s*:\s*){VALUE}",
            "password on a command line",
        ),
        (r"(?i)\bbearer\s+(?P<bare>[\w.~+/-]{16,}=*)", "token"),
        # user:password@ in a URL (up to the last @), or before a host: Go's user:pw@tcp(...)
        (
            rf"{SCHEME}[^/\s:@]*:(?P<bare>[^/\s]{{3,}})@(?=[^@/\s]+(?:[/?#\s\"',]|$))",
            "password in a URL",
        ),
        (
            r"(?<![\w.%+-])(?!(?:mailto|sip|tel|xmpp):)[\w.%+-]+:(?P<bare>[^\s:@\"'/]{3,})@[\w.-]+",
            "password in a URL",
        ),
        # A token as the user name: https://ghp_x@host, https://TOKEN:x-oauth-basic@host
        (
            rf"{SCHEME}(?P<bare>(?:{TOKEN_PREFIX})[^/\s:@]+|[A-Za-z0-9]{{32,}}"
            r"|[^/\s:@]+(?=:x-oauth-basic@))(?::[^/\s@]*)?@",
            "token in a URL",
        ),
        # Tokens that say what they are: GitHub, GitLab, Slack, Stripe, npm, PyPI, Vault, SendGrid
        (
            rf"\b(?P<bare>(?:{TOKEN_PREFIX}|AGE-SECRET-KEY-)[\w.-]{{10,}}|AKIA[0-9A-Z]{{16}})",
            "token",
        ),
        (
            r"(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/"
            r"(?P<bare>[^\s\"']+)",
            "webhook",
        ),
        # A 32-byte key in base64, as WireGuard's and Consul's are, unless it's a public one
        (
            r"(?i)(?<![\w.-])(?P<key>[\w.-]+)[\"']?\s*[:=]\s*[\"']?"
            r"(?P<bare>[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=)(?![\w+/=])",
            None,
        ),
        (r'"auth"\s*:\s*"(?P<dq>[^"\n]+)"', "registry credentials"),  # Docker's config.json
        # Password hashes, as in /etc/shadow, htpasswd, dovecot's users, smbpasswd and GRUB:
        # crypt's $id$salt$hash, argon2, {SCHEME}value, NT hashes and PBKDF2
        (
            r"\$(?:1|5|6|7|y|gy|2[aby]|apr1)\$"
            r"(?P<bare>(?:[./0-9A-Za-z+=,]+\$)+[./0-9A-Za-z+]{22,}={0,2})",
            "password hash",
        ),
        (r"(?P<bare>-pbkdf2-[0-9a-f]{40,},[0-9a-f]{32,},\d+)", "password hash"),  # CouchDB's
        (
            r"\$argon2(?:id|i|d)\$"
            r"(?P<bare>v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]{16,})",
            "password hash",
        ),
        (
            r"(?P<bare>\{(?:PLAIN|CLEAR(?:TEXT)?|SSHA(?:256|512)?|SMD5|PBKDF2[\w-]*|[A-Z0-9]+-CRYPT"
            r"|CRAM-MD5|DIGEST-MD5|SCRAM-SHA-\d+|ARGON2\w*|LANMAN|NTLM)\}[^\s:]{4,})",
            "password hash",
        ),
        (
            r"(?:^|(?<=:))(?P<bare>\{(?:SHA(?:256|512)?|MD5)\}[A-Za-z0-9+/=.$]{16,})",
            "password hash",
        ),
        (r"^[^:\s]+:\d+:(?P<bare>[0-9A-FX]{32}:[0-9A-F]{32})", "password hash"),
        (r"\b(?P<bare>grub\.pbkdf2\.\S+)", "password hash"),
    )
]
# Outside shell, which ends a value at a space, ;, && or |, KEY=value at the start of a line
# runs to its end, as INI files, systemd's EnvironmentFile, docker's --env-file and crontabs
# read it, and in Environment="DB_PASSWORD=correct horse" the value runs to the closing quote
CONFIG_PATTERNS = [
    (re.compile(rf"(?i)^\s*(?:-\s+|export\s+)?(?P<key>{SECRET_KEY})={PHRASE}"), None),
    (
        re.compile(
            rf"(?i)(?P<q>[\"'])(?P<key>{SECRET_KEY})=(?P<quoted>(?:\\.|(?!(?P=q))[^\n])+?)(?P=q)"
        ),
        None,
    ),
]
SHELL = re.compile(
    r".*\.(?:sh|bash|zsh)|/etc/(?:profile|bash\.bashrc|rc\.local|profile\.d/.+)"
    r"|.*/\.(?:bash\w*|zsh\w*|profile|kshrc|mkshrc)"
)
# Line patterns for the files whose path they match
FILE_PATTERNS = [
    (re.compile(files), re.compile(pattern), label)
    for files, pattern, label in (
        (r".*/\.?netrc", r"\bpassword\s+(?P<bare>\S+)", "password"),
        (r".*/\.?pgpass", r"^(?:(?:\\.|[^:\\\n])*:){4}(?P<bare>.+)", "password"),
        (r".*/userlist\.txt", r'^\s*"[^"]*"\s+"(?P<dq>[^"]+)"', "password"),  # pgbouncer's
        (r".*/(?:chrony|ntp)\.keys", r"^\s*\d+\s+(?:\S+\s+)?(?P<bare>\S+)\s*$", "key"),
        (r".*/resource\.cfg", rf"^\s*\$USER\d+\$\s*=\s*{PHRASE}", "nagios macro"),
        # Postfix's lookup tables: a SASL login is user:password, a transport smtp:[host]
        (
            r"/etc/postfix/(?!main\.cf$|master\.cf$)[^/]+",
            r"^\S+\s+(?!(?:smtp|lmtp|relay|local|virtual|error|discard|retry|pipe|uucp)[\w-]*:)"
            r"[^\s:]+:(?!\[)(?P<bare>\S+)\s*$",
            "password",
        ),
    )
]
YAML_FILES = re.compile(r".*\.ya?ml")
YAML_KEY = re.compile(
    rf"(?i)(?P<indent>\s*)(?:-\s+)?[\"']?(?P<key>{SECRET_KEY})[\"']?\s*:"
    r"\s*(?P<scalar>[|>][-+0-9]*)?\s*(?:#.*)?"
)
YAML_MAPPING = re.compile(r"\s*(?:-\s+)?[^\s:#-][^:#]*:(?:\s|$)")
YAML_ITEM = re.compile(r"(?P<item>\s*-\s+)(?P<value>\S.*)")
NO_SECRETS = re.compile(r".*/nsswitch\.conf")
# // starts a comment only in C-like files: not //server/share in fstab, nor .npmrc's
# //registry:4873/:_authToken=
COMMENT = re.compile(r"\s*[#;]")
SLASH_COMMENT = re.compile(r"\s*(?:#|;|//)")
C_LIKE = re.compile(r"/etc/apt/apt\.conf(?:\.d/.+)?|.*\.(?:php|js|json5|jsonc|hcl|groovy)")

# For secret_file. Words that aren't secrets however they look:
NOT_TOKEN = re.compile(
    r".*=.*|\[.*\]|\{.*|[/<$~].*"  # KEY=value, [section], JSON, paths and variables
    r"|\w+://\S+|(?i:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})"  # URLs, UUIDs
    r"|[a-z]{1,4}-[0-9a-f]{8,17}|[a-z]{2}(?:-[a-z]+)+-\d"  # cloud ids and regions
    r"|[a-z]{2,3}_[A-Z]{2}(?:\.[\w-]+)?(?:@\w+)?|[A-Z][a-z]+(?:/[A-Za-z_+-]+)+"  # locales, zones
    r"|[a-z0-9_-]+(?:\.[a-z0-9_-]+)+|\w+(?::\d+)+"  # host names, versions, subuid ranges
)
# Files that list words which aren't secrets: users, kernel modules, host names
WORD_LISTS = re.compile(
    r"/etc/(?:(?:cron|at)\.(?:allow|deny)|modules|modules-load\.d/.*|hostname|mailname)"
    r"|.*/(?:[\w.]*user_?list|ftpusers)"
)
SECRET_NAME = re.compile(r"(?i)pass|secret|token|credential|api.?key|private|psk|^auth\.txt$|\.pw$")
ID_NAME = re.compile(r"(?i).*(?:[_.-]id|md5sum|sha\d*sum|checksum|version|serial)")
BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
# For the gate: words in a key that say its value may be a secret
GATE_WORD = re.compile(r"(?i)pass|pwd|secret|token|credential|api.?key|private|psk|authtok|salt")
# Each run of whitespace is matched once, by a lookahead that can't backtrack, and the key's
# words are split by whitespace only once, which keeps matching linear
GATE_KEY = re.compile(
    r"^(?=(?P<indent>\s*(?:-\s+)?))(?P=indent)(?P<key>(?:[^=:\s]+(?:\s+[^=:\s]+)*)?)"
    r"(?=(?P<gap>\s*))(?P=gap)(?::=|=>|=|:(?=\s|$))(?P<value>.*)"
)
GATE_TOKEN = re.compile(r"\"(?:\\.|[^\"])*\"|'[^']*'|[^\s,]+")
# A command-line option, and options whose values are digests or names rather than secrets
OPTION = re.compile(r"(?P<option>-{1,2}[A-Za-z][\w-]*)(?:=(?P<value>.+))?")
NOT_SECRET_OPTION = re.compile(
    r"(?i)sha\d*|hash|sum|digest|check|(?<![a-z])(?:id|uuid|name|version|label|tag)(?![a-z])"
)
# Words for that, where quotes separate them: DAEMON_OPTS="--enroll x"
OPTION_TOKEN = re.compile(r"[^\s\"'`]+")
# What an option's value has to be made of to be taken for a password: not a path, a URL, a
# pattern or a placeholder, nor another option
PASSWORD_CHARACTERS = re.compile(r"[\w.+!#&^~][\w.+!#&^~-]*")
# Plain words, dotted names and placeholders, which aren't secrets either
PLAIN = re.compile(r"[A-Za-z]+(?:[_-][A-Za-z]+)*|[a-z0-9_-]+(?:\.[a-z0-9_-]+)+|%\w+")
URL_OR_HOST = re.compile(r"\w+://[^@\s]*|[\w.-]+:\d+")
SSH_KEY = re.compile(r"(?:^|\s)(?:ssh-|ecdsa-|sk-)\S+\s+AAAA")
# For random_spans: words split at what separates values, with base64's = padding at the end
WORD_CHARACTER = r"[^\s=:,;\"'()<>\[\]{}|%@`&]"
WORD = re.compile(rf"{WORD_CHARACTER}+(?:={{1,2}}(?!{WORD_CHARACTER}|=))?")
# What generated values are made of: base64, hex, and the symbols password generators use, but
# not $ or \, which make variables and patterns
RANDOM_CHARACTERS = re.compile(r"[A-Za-z0-9+/_.~!#^-]+=*")
# Words in a name: one between separators, as in Packet-Src-IPv6-Address, or ones that make up
# half its letters, as in msSFU30PosixMemberOf
WORD_PART = re.compile(r"(?:^|[-_./])[A-Z]?[a-z]{3,}(?=[-_./]|$)")
WORD_IN_NAME = re.compile(r"[A-Z]?[a-z]{3,}")
# Public keys, and lines that hold them, whose base64 looks generated too
PUBLIC_LINE = re.compile(
    rf"{SSH_KEY.pattern}|\b(?:DNSKEY|initial-key|static-key|initial-ds|static-ds)\b"
    r"|(?i:public[_-]?key)|\bv=DKIM1\b|\b_domainkey\b"
)
PUBLIC_BLOCK = re.compile(r"-----BEGIN (?![A-Z ]*PRIVATE)[A-Z0-9 ]+-----")
BLOCK_END = re.compile(r"-----END [A-Z0-9 ]+-----")
QUOTE_END = re.compile(r'"')
PARENTHESIS_END = re.compile(r"\)")
KEY_END = re.compile(r"\s*=(?!=)|:(?:\s|$)")


def not_secret(value: str) -> bool:
    return bool(NOT_SECRET.fullmatch(value)) or all(map(NOT_SECRET.fullmatch, value.split()))


def comment(line: str, path: str) -> bool:
    return bool((SLASH_COMMENT if C_LIKE.fullmatch(path) else COMMENT).match(line))


def random_looking(word: str) -> bool:
    """WORD looks generated, as an API key, a token or a generated password does: it mixes
    letters and digits, changing between capitals, small letters and digits about once every
    three characters or more, and isn't mostly words, as names and versions are. Hex counts
    from 20 characters to 36: shorter, it's an id; longer, a checksum."""
    value = word.rstrip("=")
    if (
        not RANDOM_CHARACTERS.fullmatch(word)
        or NOT_TOKEN.fullmatch(value)
        or not (re.search(r"\d", value) and re.search(r"[A-Za-z]", value))
        or re.fullmatch(r"0x[0-9a-fA-F]+", value)
    ):
        return False
    if re.fullmatch(r"[0-9a-fA-F]+", value):
        return 20 <= len(value) <= 36
    letters = sum(c.isalpha() for c in value)
    in_words = sum(
        len(w)
        for w in WORD_IN_NAME.findall(value)
        if len(w) >= 4 and re.search("[aeiouy]", w, re.I)
    )
    if WORD_PART.search(value) or in_words * 2 >= letters:
        return False
    kinds = ["digit" if c.isdigit() else c.isupper() for c in value if c.isalnum()]
    changes = sum(a != b for a, b in zip(kinds, kinds[1:], strict=False))
    return len(kinds) >= 10 and changes >= 0.35 * (len(kinds) - 1)


def random_spans(line: str) -> Iterator[tuple[int, int, str]]:
    """Random-looking words in LINE, or parts of a path or URL: /hooks/9fK2mQ7xLp4vR8tZ. Not
    keys, which name a value rather than hold one."""
    for match in WORD.finditer(line):
        word = match.group().rstrip(".")
        if KEY_END.match(line, match.start() + len(word)):
            continue
        if random_looking(word):
            yield match.start(), match.start() + len(word), RANDOM
            continue
        for part in re.finditer(r"[^/]+", word):
            if random_looking(part.group()):
                yield match.start() + part.start(), match.start() + part.end(), RANDOM


def secret_spans(line: str, patterns: list, random: bool = True) -> list[tuple[int, int, str]]:
    spans = []
    for pattern, label in patterns:
        for match in pattern.finditer(line):
            values = match.groupdict()
            group = next(g for g in VALUE_GROUPS if values.get(g) is not None)
            value, key = values[group], label or values["key"].lower()
            if (
                (group in ("bare", "phrase") and len(value) < 4)
                or (group != "pin" and not_secret(value))
                or (not label and NOT_SECRET_KEY.fullmatch(key))
            ):
                continue
            if group == "array":
                for item in ARRAY_ITEM.finditer(value):
                    part = "dq" if item["dq"] is not None else "sq"
                    if not not_secret(item[part]):
                        start = match.start(group)
                        spans.append((start + item.start(part), start + item.end(part), key))
                continue
            spans.append((match.start(group), match.end(group), key))
    if random:
        spans += random_spans(line)
    kept: list[tuple[int, int, str]] = []
    for span in sorted(spans, key=lambda s: (s[0], -s[1])):
        if not kept or span[0] >= kept[-1][1]:
            kept.append(span)
    return kept


def yaml_values(lines: list[str]) -> Iterator[tuple[int, str, list[tuple[int, int]]]]:
    """Secret keys whose value is on the lines after them, as (line, key, (line, column) where
    each part of the value starts). After `key: |` or `key: >`, that's every line indented
    more. After a bare `key:`, it's those lines unless they're a mapping, or a list of names."""
    for index, line in enumerate(lines):
        match = YAML_KEY.fullmatch(line.rstrip("\r\n"))
        if not match or NOT_SECRET_KEY.fullmatch(match["key"]):
            continue
        values = []
        for following in range(index + 1, len(lines)):
            content = lines[following].rstrip("\r\n")
            indent = len(content) - len(content.lstrip())
            if not content.strip() or (not match["scalar"] and content.lstrip()[:1] == "#"):
                continue
            if indent <= len(match["indent"]) or (
                not match["scalar"] and YAML_MAPPING.match(content)
            ):
                break
            item = None if match["scalar"] else YAML_ITEM.fullmatch(content)
            start = item.end("item") if item else indent
            if not not_secret(content[start:]) and not (item and PLAIN.fullmatch(content[start:])):
                values.append((following, start))
        if values:
            yield index, match["key"].lower(), values


def redact(text: str, path: str | None = None) -> tuple[str, list[tuple[int, str]]]:
    """Replace values that look like secrets. Returns the new text and (line, key) per secret
    outside comments: a comment changes nothing on the server, so needs no TODO. PATH says how
    to read a file's contents; without one, TEXT is read as command lines."""
    path = path or ""
    if NO_SECRETS.fullmatch(path):
        return text, []
    patterns = SECRET_PATTERNS + [(p, label) for f, p, label in FILE_PATTERNS if f.fullmatch(path)]
    if path and not (SHELL.fullmatch(path) or text.startswith("#!")):
        patterns += CONFIG_PATTERNS
    lines = text.splitlines(keepends=True)
    hits, done = [], set()
    blocks = yaml_values(lines) if YAML_FILES.fullmatch(path) else []
    for index, key, values in blocks:
        for value, start in values:
            content = lines[value].rstrip("\r\n")
            lines[value] = content[:start] + REDACTED + lines[value][len(content) :]
            done.add(value)
        hits.append((index + 1, key))
    public_ends = None  # in a certificate, or a public key over several lines
    for index, line in enumerate(lines):
        offset = SLASH_COMMENT.match(line).end() if comment(line, path) else 0
        public_line = bool(PUBLIC_LINE.search(line))
        random = not (public_ends or public_line)
        spans = [] if index in done else secret_spans(line[offset:], patterns, random)
        if public_ends:
            public_ends = None if public_ends.search(line) else public_ends
        elif PUBLIC_BLOCK.search(line):
            public_ends = BLOCK_END
        elif public_line and line.count("(") > line.count(")"):
            public_ends = PARENTHESIS_END
        elif public_line and line.count('"') % 2:
            public_ends = QUOTE_END
        for start, end, _key in reversed(spans):
            line = line[: offset + start] + REDACTED + line[offset + end :]
        lines[index] = line
        if not offset:
            hits += [(index + 1, key) for key in dict.fromkeys(key for _, _, key in spans)]
    return "".join(lines), sorted(hits)


def comments_only(entry: Entry) -> bool:
    """Every value redacted in ENTRY was in a comment, which the deploy's copy can differ in."""
    original = (entry.text(lenient=True) or "").splitlines()
    redacted = entry.redacted[0].splitlines() if entry.redacted else original
    return not entry.secrets and all(
        a == b or comment(a, entry.path) for a, b in zip(original, redacted, strict=True)
    )


def clear(token: str) -> bool:
    """TOKEN, a value the gate found, clearly isn't a secret: a REDACTED one, a plain word or
    words, a URL without a password, a host:port, or what not_secret says."""
    unquoted = token.strip("\"';,")
    if not_secret(token) or not_secret(unquoted) or URL_OR_HOST.fullmatch(unquoted):
        return True
    token = token.strip("\"'`;,()[]{}<>|&!-")
    if "=" in token:
        token = token.split("=", 1)[1]
    words = token.split()
    return REDACTED in token or all(not_secret(w) or PLAIN.fullmatch(w) for w in words)


def option_secret(token: str, following: str | None) -> bool:
    """TOKEN is a command-line option given a value that looks generated, as in docker login
    -p DkrL0gin-7731: redaction has a pattern for the commands it knows, this is for the rest."""
    option = OPTION.fullmatch(token)
    value = option and (option["value"] or following)
    if not value or NOT_SECRET_OPTION.search(option["option"]):
        return False
    value = value.strip("\"'")
    return bool(
        PASSWORD_CHARACTERS.fullmatch(value)
        and not (value.islower() and re.search(r"[-_.]", value))  # ufw6-before-input
        and re.search(r"\d", value)
        and re.search(r"[A-Za-z]", value)
        and generated(value)
    )


def unparsed_secret(line: str) -> bool:
    """LINE has a key, a directive or a command-line option that names a secret, with a value
    redaction left alone and that isn't clearly something else, or an option whose value looks
    generated. In `key = value` the key is checked against the value; otherwise, and in the
    value too, as in ExecStart=, each word naming a secret is checked against the two that
    follow it, as in sentinel's auth-pass NAME PASSWORD."""
    match = GATE_KEY.match(line)
    words = OPTION_TOKEN.findall(match["value"] if match else line)
    if any(
        option_secret(word, after) for word, after in zip(words, [*words[1:], None], strict=False)
    ):
        return True
    tokens = GATE_TOKEN.findall(match["value"] if match else line)
    if match:
        return (
            bool(GATE_WORD.search(match["key"]))
            and not NOT_SECRET_KEY.fullmatch(match["key"].strip("\"'[]"))
            and not all(map(clear, tokens[:1]))
        )
    return any(
        GATE_WORD.search(token)
        and token[:1] not in "\"'"
        and not NOT_SECRET_KEY.fullmatch(token)
        and not all(map(clear, tokens[number + 1 : number + 3]))
        for number, token in enumerate(tokens)
    )


def redacted_command(command: str) -> str:
    """COMMAND, a line outside any file, with its secrets redacted, or a placeholder when it may
    hold one that redaction couldn't parse."""
    text = redact(command)[0]
    return "(left out: it may hold a secret)" if unparsed_secret(text) else text


def unparsed_line(entry: Entry) -> int | None:
    """The first line of ENTRY's redacted text with a secret redaction left. That includes the
    lines after a key naming a secret with nothing after its colon, as in cloud-init's
    chpasswd:, which are its value."""
    lines = [(n, line) for n, line in enumerate(entry.redacted[0].splitlines(), 1)]
    lines = [(n, line) for n, line in lines if line.strip() and not comment(line, entry.path)]
    for index, (number, line) in enumerate(lines):
        if unparsed_secret(line):
            return number
        key = GATE_KEY.match(line)
        if (
            not key
            or key["value"].strip() not in ("", "|", ">", "{", "[")
            or not GATE_WORD.search(key["key"])
        ):
            continue
        indent = len(line) - len(line.lstrip())
        for following, nested in lines[index + 1 :]:
            if len(nested) - len(nested.lstrip()) <= indent:
                break
            value = GATE_KEY.match(nested) or YAML_ITEM.fullmatch(nested)
            if not clear(value["value"] if value else nested.strip()):
                return following
    return None


def generated(word: str) -> bool:
    """WORD looks like a password or token: long, or mixing kinds of character."""
    if NOT_TOKEN.fullmatch(word):
        return False
    kinds = sum(bool(re.search(k, word)) for k in (r"[a-z]", r"[A-Z]", r"\d", r"[\W_]"))
    return len(word) >= 20 or (len(word) >= 12 and kinds >= 2) or (len(word) >= 8 and kinds >= 3)


def only_a_secret(entry: Entry, lines: list[str], users: Collection[str]) -> bool:
    """ENTRY, which not everyone can read, is nothing but a password, a token or a key: base64
    only its owner can read (a MongoDB keyFile), or one or two lines that are a secret's name
    says, without any config syntax, or a word that looks generated."""
    name = posixpath.basename(entry.path)
    if not entry.mode & 0o077 and lines and all(map(BASE64.fullmatch, lines)):
        if max(map(len, lines)) >= 40:
            return True
    named = [key for _, key in entry.secrets if key != RANDOM]
    if not 1 <= len(lines) <= 2 or WORD_LISTS.fullmatch(entry.path) or named:
        return False
    if SECRET_NAME.search(name):
        return not any(re.search(r"[=:\[{<]", line) or line.isdigit() for line in lines)
    if ID_NAME.fullmatch(name):
        return False
    words = [word for line in lines for word in line.split()]
    return len(words) == len(lines) and any(generated(w) and w not in users for w in words)


def secret_file(entry: Entry, users: Collection[str] = ()) -> str | None:
    """Why the deploy mustn't copy ENTRY at all, not even with values redacted: it holds a
    private key, it's nothing but a secret, or a key names a secret that redaction left. None
    when it can be copied."""
    if entry.kind != "file" or entry.redacted is None:
        return None
    text = entry.text(lenient=True)
    if PRIVATE_KEY.search(text):
        return "holds a private key"
    lines = [
        line.strip() for line in text.splitlines() if line.strip() and not comment(line, entry.path)
    ]
    if not entry.mode & 0o004 and only_a_secret(entry, lines, users):
        return "can't be read by everyone and holds nothing but a password or token"
    if number := unparsed_line(entry):
        return (
            f"may hold a secret on line {number} that redaction couldn't parse (see "
            f"{entry.path.lstrip('/')} in the snapshot)"
        )
    return None


def secret_key_options(line: str) -> bool:
    """LINE, from authorized_keys, has options before its key that may hold a secret:
    environment=, a command with a password or token in it, or anything redaction finds."""
    key = SSH_KEY.search(line)
    options = line[: key.start()] if key else line
    return bool(
        re.search(r"(?i)\benvironment=", options)
        or (re.search(r"(?i)\bcommand=", options) and GATE_WORD.search(options))
        or redact(options, ".ssh/authorized_keys")[1]
    )


def deployed_data(entry: Entry) -> bytes | None:
    """A captured file's contents as the deploy copies them, with secrets redacted."""
    if entry.redacted is None:
        return None
    return entry.redacted[0].encode("utf-8" if entry.text() is not None else "latin-1")
