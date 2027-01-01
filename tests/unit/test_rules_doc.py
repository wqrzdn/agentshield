from pathlib import Path

from agentshield.rules import REGISTRY
from agentshield.rules_doc import render_rules_markdown

RULES_MD = Path(__file__).resolve().parents[2] / "docs" / "RULES.md"


def test_rules_md_is_up_to_date() -> None:
    actual = RULES_MD.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert actual == render_rules_markdown(), "run: python scripts/gen_rules_doc.py"


def test_every_rule_documented() -> None:
    text = render_rules_markdown()
    for rule in REGISTRY.all():
        assert f"## {rule.id} - " in text
