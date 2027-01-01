"""Every rule has a bad and a good example, and each behaves as documented."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app
from agentshield.rule_examples import CONFIG_NAME, EXAMPLES, Example
from agentshield.rules import REGISTRY
from agentshield.scan import scan_path

RULE_IDS = [r.id for r in REGISTRY.all()]


def _scan(example: Example, tmp_path: Path) -> list[str]:
    for name, text in example.files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    result = scan_path(tmp_path / CONFIG_NAME)
    return [f.finding.rule_id for f in result.findings]


def test_every_rule_has_examples() -> None:
    assert sorted(EXAMPLES) == sorted(RULE_IDS)


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_bad_triggers_and_good_does_not(rule_id: str, tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    good_dir = tmp_path / "good"
    bad_dir.mkdir()
    good_dir.mkdir()
    assert rule_id in _scan(EXAMPLES[rule_id].bad, bad_dir)
    assert rule_id not in _scan(EXAMPLES[rule_id].good, good_dir)


def test_explain_shows_examples() -> None:
    result = CliRunner().invoke(app, ["explain", "AS102"])
    assert result.exit_code == 0
    assert "Bad (triggers AS102)" in result.output
    assert "Good (does not trigger AS102)" in result.output
    assert '"-y", "some-mcp"' in result.output


def test_explain_json_has_examples() -> None:
    result = CliRunner().invoke(app, ["explain", "AS401", "--json"])
    data = json.loads(result.output)
    assert set(data["examples"]) == {"bad", "good"}
    assert "server.py" in data["examples"]["bad"]
