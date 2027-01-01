"""Rule engine, findings, fingerprints, registry guard, `rules` command, fixture meta-test."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app
from agentshield.findings import Confidence, Severity, compute_fingerprint, redact
from agentshield.loader import load_config
from agentshield.rules import REGISTRY, DuplicateRuleError, Rule, RuleContext, run_rules

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rules"


def _scan(path: Path, display: str | None = None) -> list:
    config = load_config(path)
    return run_rules(RuleContext(config, display or path.name))


def test_registry_has_rules_with_documented_metadata() -> None:
    assert len(REGISTRY) >= 2
    for rule in REGISTRY.all():
        assert rule.id.startswith("AS")
        assert all([rule.title, rule.description, rule.rationale, rule.recommendation])
        assert isinstance(rule.severity, Severity)
        assert isinstance(rule.confidence, Confidence)


def test_duplicate_id_is_rejected() -> None:
    existing = REGISTRY.all()[0]

    class Clash(Rule):
        id = existing.id
        title = "x"
        severity = Severity.LOW
        confidence = Confidence.LOW
        description = rationale = recommendation = "x"

        def check(self, ctx: RuleContext) -> list:
            return []

    with pytest.raises(DuplicateRuleError):
        REGISTRY.register(Clash())


@pytest.mark.parametrize("rule", REGISTRY.all(), ids=lambda r: r.id)
def test_every_rule_has_positive_and_negative_fixture(rule: Rule) -> None:
    directory = FIXTURES / rule.id
    positives = sorted(directory.glob("positive*.json"))
    negatives = sorted(directory.glob("negative*.json"))
    assert positives, f"{rule.id} needs at least one tests/fixtures/rules/{rule.id}/positive*.json"
    assert negatives, f"{rule.id} needs at least one tests/fixtures/rules/{rule.id}/negative*.json"
    for path in positives:
        hits = [f for f in _scan(path) if f.rule_id == rule.id]
        assert hits, f"{path.name} should trigger {rule.id}"
    for path in negatives:
        hits = [f for f in _scan(path) if f.rule_id == rule.id]
        assert not hits, f"{path.name} should not trigger {rule.id}"


def test_fixture_directories_belong_to_registered_rules() -> None:
    ids = {rule.id for rule in REGISTRY.all()}
    for directory in FIXTURES.iterdir():
        assert directory.name in ids, f"fixtures for unregistered rule {directory.name}"


def test_finding_is_located() -> None:
    (finding,) = [f for f in _scan(FIXTURES / "AS901" / "positive.json") if f.rule_id == "AS901"]
    assert finding.file == "positive.json"
    assert (finding.line, finding.column) == (4, 5)
    assert finding.json_pointer == "/mcpServers/files"
    assert finding.severity is Severity.LOW


def test_fingerprint_stable_across_reformatting(tmp_path: Path) -> None:
    compact = tmp_path / "a.json"
    compact.write_text('{"mcpServers":{"odd":5}}', encoding="utf-8")
    spaced = tmp_path / "b.json"
    spaced.write_text(
        '\n\n{\n    "mcpServers": {\n\n        "odd": 5\n    }\n}\n', encoding="utf-8"
    )
    first = _scan(compact, "cfg.json")
    second = _scan(spaced, "cfg.json")
    assert [f.fingerprint for f in first] == [f.fingerprint for f in second] != []
    assert (first[0].line, first[0].column) != (second[0].line, second[0].column)


def test_fingerprint_depends_on_rule_file_pointer_and_evidence() -> None:
    base = compute_fingerprint("AS1", "f", "/a", "e")
    assert base == compute_fingerprint("AS1", "f", "/a", " e ")
    assert base != compute_fingerprint("AS2", "f", "/a", "e")
    assert base != compute_fingerprint("AS1", "g", "/a", "e")
    assert base != compute_fingerprint("AS1", "f", "/b", "e")
    assert base != compute_fingerprint("AS1", "f", "/a", "other")


def test_redact_never_shows_short_values_in_full() -> None:
    assert "abc" not in redact("abc")
    assert redact("AKIAEXAMPLE0000FAKE1") == "AKIA... [redacted, 20 chars]"


def test_run_rules_is_deterministic_and_sorted() -> None:
    path = FIXTURES / "AS901" / "positive.json"
    assert _scan(path) == _scan(path)
    findings = _scan(
        Path(__file__).resolve().parent.parent / "fixtures" / "configs" / "unknown" / "odd.json"
    )
    keys = [f.sort_key() for f in findings]
    assert keys == sorted(keys)


def test_rules_command_text_and_json() -> None:
    runner = CliRunner()
    text = runner.invoke(app, ["rules"])
    assert text.exit_code == 0
    assert "AS901" in text.output
    assert "AS902" in text.output
    result = runner.invoke(app, ["rules", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert [item["id"] for item in payload] == sorted(item["id"] for item in payload)
    assert {"id", "title", "severity", "confidence", "rationale", "recommendation"} <= set(
        payload[0]
    )
