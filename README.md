# pyinfra skills

Agent skills for [pyinfra](https://pyinfra.com): write and test deploys and your own
operations, facts and connectors, convert Ansible playbooks and Dockerfiles to pyinfra, and turn
servers set up by hand into deploys.

| Skill | What it does |
| --- | --- |
| [pyinfra](skills/pyinfra/SKILL.md) | Writing deploys that behave: the two-phase model, `_if`, idempotency, testing. Includes `check_deploy.py`, which applies a deploy twice in a throwaway container. |
| [extending-pyinfra](skills/extending-pyinfra/SKILL.md) | Writing your own operations, facts, packaged deploys and connectors, and testing them with `check_deploy.py` and [pyinfra-testing](https://github.com/pyinfra-dev/pyinfra-testing) fixtures. |
| [ansible-to-pyinfra](skills/ansible-to-pyinfra/SKILL.md) | Converts playbooks, roles and INI inventories. |
| [dockerfile-to-pyinfra](skills/dockerfile-to-pyinfra/SKILL.md) | Turns a Dockerfile into a deploy that installs the same software on a server or VM, with a systemd service for `CMD`/`ENTRYPOINT`. |
| [server-to-pyinfra](skills/server-to-pyinfra/SKILL.md) | Turns a server set up by hand over SSH (Debian, Ubuntu, RHEL and its rebuilds, Fedora, Amazon Linux 2023) into a deploy that rebuilds it, then checks the rebuild in a container and lists what's still missing. |

## Install

The skills follow the open [Agent Skills](https://agentskills.io) format, so they work in any
agent that reads `SKILL.md` files. Install them together: the other skills build on the pyinfra
skill and test deploys with its `check_deploy.py`.

- **Any agent**, with the [skills CLI](https://skills.sh):
  `npx skills add pyinfra-dev/pyinfra-skills`.
- **By hand:** copy all the folders in `skills/` into your project's `.agents/skills/` (Codex,
  Cursor, GitHub Copilot, Gemini CLI) or `.claude/skills/` (Claude Code). User-wide locations
  work too, eg `~/.agents/skills/` for Codex.
- **Claude Code plugin:**

  ```
  /plugin marketplace add pyinfra-dev/pyinfra-skills
  /plugin install pyinfra@pyinfra
  ```

- **Codex plugin:** the repo is also a Codex plugin (`.codex-plugin/plugin.json`) with a
  marketplace in `.agents/plugins/marketplace.json`.

  ```
  codex plugin marketplace add pyinfra-dev/pyinfra-skills
  codex plugin add pyinfra@pyinfra
  ```

Each skill also has `agents/openai.yaml`, the display name and starter prompt Codex shows.

## Layout

```
skills/<name>/SKILL.md         the skill: frontmatter (name, description, license, compatibility)
skills/<name>/scripts/         scripts the skill runs
skills/<name>/references/      longer reference material, read when needed
skills/<name>/agents/openai.yaml   Codex display metadata (optional for other agents)
.claude-plugin/                Claude Code plugin and marketplace
.codex-plugin/, .agents/plugins/   Codex plugin and marketplace
```

`.agents/skills/` isn't used here on purpose. That's where agents load skills for the project
they're working in, so skills installed from this repo end up there.

## How the conversions work

There isn't always a clean translation from an Ansible module or a `RUN` line to a pyinfra
operation, so each conversion is split in two:

1. **A script does the mechanical part.** It converts everything with a clear pyinfra equivalent
   (packages, files, users, services, handlers, simple conditions and loops). Anything else
   becomes a `TODO("...")` call that raises. A half-converted deploy can't run by accident, and
   the script's report lists every TODO.
2. **The agent does the rest,** following the skill: resolving each TODO, reviewing what changed
   in meaning, and testing the result with `check_deploy.py`, which plans the deploy as `--dry`
   does and applies it twice in a container, and reports failures and steps that aren't
   idempotent.

The scripts are standalone and only need Python, apart from `convert_ansible.py`, which needs
PyYAML and Jinja2 (`uv run` installs them). `check_deploy.py` also needs Docker and pyinfra 3.10+.

The check containers run systemd, like a server, so services start for real. The first check
on an image builds a copy of it with systemd, procps and sudo added, tagged `pyinfra-check/...`,
and later checks reuse it. The containers get `CAP_SYS_ADMIN` and `CAP_NET_ADMIN`, not
`--privileged`: kernel settings changed by a deploy only change the container's own copy. Remove
the images with `docker image rm $(docker images -q --filter label=pyinfra-check)`.

The container isn't in any inventory group unless you pass `--group NAME`, which converted
playbooks need for their plays to run. A check where no operation ran fails.

## How reversing a server works

server-to-pyinfra goes the other way: from a running server to a deploy. Rather than guess
what's standard on a distribution, it leans on what the server records about itself:

1. **`snapshot.sh` reads the server.** The user runs it over SSH. It records the package
   database (packages installed on purpose, config files that no longer match their package,
   which units package scripts enabled), copies `/etc`, users' crontabs and a few dotfiles, and
   lists applications and what's running. Password hashes, keystores, files holding a private
   key and etckeeper's repository stay on the server. Values that look like passwords or tokens
   are redacted in what's generated, with a TODO for each one outside a comment, but the
   scanner can miss secrets with innocent names.
2. **A baseline removes the noise.** A fresh container from the same release gets the same
   packages, from the server's own package sources, and is snapshotted too, so what packages
   and the image create on their own isn't mistaken for a hand change.
3. **`generate_deploy.py` writes the deploy** from the difference, with `TODO(...)` calls for
   what needs a decision (secrets, unknown binaries, Docker containers, extra mounts).
4. **`check_rebuild.py` checks it.** It applies the deploy to a fresh container, snapshots that,
   and lists everything the original has that the rebuild doesn't. The deploy won't capture
   everything on a server that's been changed by hand for years, but this way you know what's
   missing.

## Development

```sh
uv sync
uv run pytest
uvx ruff check && uvx ruff format --check
```

The tests convert the fixtures in `tests/fixtures/`, compile the output, and check every
operation call against pyinfra's real signatures. server-to-pyinfra is tested on synthetic
snapshots in `tests/test_server.py`. With Docker available, `tests/test_e2e.py` also applies the
converted deploys in Ubuntu containers, and reverses Ubuntu and Rocky Linux containers changed by
`tests/fixtures/server/mangle-*.sh` and checks the rebuilds (it needs network access for packages).
Without Docker those tests are skipped; `uv run pytest -m "not docker"` skips them too.

server-to-pyinfra keeps what differs between distribution families in two places: a
`FAMILY_packages` function in `snapshot.sh` that reads the package manager, and a module in
`scripts/distros/` that reads what it wrote. Everything else is shared. There are two families so
far: `debian` (dpkg and apt) and `redhat` (rpm and dnf).

`tests/test_skills.py` checks every skill against the Agent Skills spec (name, description,
paths it refers to exist) and checks the Codex metadata.

To check the Claude Code plugin: `claude plugin validate .`
