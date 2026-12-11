"""
Check the skills follow the Agent Skills spec (https://agentskills.io/specification), so they
work in any agent that reads SKILL.md, and that the plugin manifests agree with each other.
"""

import json
import re

import pytest
import yaml
from conftest import ROOT

SKILLS = sorted(p.parent for p in (ROOT / "skills").glob("*/SKILL.md"))
NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
SKILL_PATH = re.compile(r"\.\./pyinfra/[\w./-]+|\b(?:scripts|references|assets)/[\w./-]+")


def frontmatter(path):
    text = path.read_text()
    assert text.startswith("---\n"), f"{path} has no frontmatter"
    return yaml.safe_load(text.split("\n---\n", 1)[0][4:]), text


def test_found_skills():
    assert [p.name for p in SKILLS] == [
        "ansible-to-pyinfra",
        "dockerfile-to-pyinfra",
        "extending-pyinfra",
        "pyinfra",
        "server-to-pyinfra",
    ]


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.name)
def test_frontmatter(skill):
    meta, text = frontmatter(skill / "SKILL.md")
    assert set(meta) <= {
        "name",
        "description",
        "license",
        "compatibility",
        "metadata",
        "allowed-tools",
    }

    name = meta["name"]
    assert NAME.fullmatch(name) and len(name) <= 64
    assert name == skill.name, "name must match the folder"

    assert 1 <= len(meta["description"]) <= 1024
    assert "Use when" in meta["description"], "say when to use the skill"
    assert meta["license"] == "MIT"
    assert 1 <= len(meta.get("compatibility", "x")) <= 500
    if "metadata" in meta:
        assert all(isinstance(k, str) and isinstance(v, str) for k, v in meta["metadata"].items())

    assert len(text.splitlines()) < 500, "keep SKILL.md under 500 lines"


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.name)
def test_referenced_paths_exist(skill):
    """Skills are installed together, so they can refer to the pyinfra skill's files too."""
    text = (skill / "SKILL.md").read_text()
    assert "../" not in text.replace("../pyinfra/", "")
    for path in set(SKILL_PATH.findall(text)):
        assert (skill / path).exists(), f"{skill.name} refers to missing {path}"


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.name)
def test_codex_metadata(skill):
    data = yaml.safe_load((skill / "agents" / "openai.yaml").read_text())
    interface = data["interface"]
    assert interface["display_name"]
    assert 1 <= len(interface["short_description"]) <= 64
    assert f"${skill.name}" in interface["default_prompt"]


def test_plugin_manifests_agree():
    claude = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    codex = json.loads((ROOT / ".codex-plugin" / "plugin.json").read_text())
    for key in ("name", "version", "description", "license"):
        assert claude[key] == codex[key], key

    claude_market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    codex_market = json.loads((ROOT / ".agents" / "plugins" / "marketplace.json").read_text())
    assert [p["name"] for p in claude_market["plugins"]] == [claude["name"]]
    entry = codex_market["plugins"][0]
    assert entry["name"] == codex["name"]
    assert set(entry["policy"]) == {"installation", "authentication"} and entry["category"]
