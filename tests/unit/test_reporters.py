from __future__ import annotations

import json
import shutil
from datetime import date
from pathlib import Path

import pytest
from sarif_structure import check_sarif

from agentshield.findings import Severity
from agentshield.reporters import (
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_USAGE,
    FAIL_ON_CHOICES,
    JSON_SCHEMA_VERSION,
    exit_code,
    render_json,
    render_sarif,
    render_text,
)
from agentshield.reporters.sarif import LEVELS
from agentshield.rules import REGISTRY
from agentshield.scan import ScanResult, scan_path
from agentshield.suppressions import Suppression

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
TODAY = date(2026, 6, 1)
FAKE_SECRETS = [
    "AKIAEXAMPLE0000FAKE1",
    "ghp_EXAMPLEFAKE0000EXAMPLEFAKE0000abcd",
    "xoxb-EXAMPLE-0000-FAKE-0000",
    "sk-EXAMPLEFAKE0000abcdefghijkl",
    "eyJFAKE0000abc.eyJEXAMPLE0000.FAKE0000sig",
]


def _tree(tmp_path: Path, *rule_ids: str) -> Path:
    root = tmp_path / "proj"
    for rule_id in rule_ids:
        sub = root / rule_id
        sub.mkdir(parents=True)
        shutil.copy(FIXTURES / "rules" / rule_id / "positive.json", sub / ".mcp.json")
    return root


def _scan(tmp_path: Path, *rule_ids: str, **kwargs: object) -> ScanResult:
    return scan_path(_tree(tmp_path, *rule_ids), today=TODAY, **kwargs)  # type: ignore[arg-type]


def test_scan_produces_sorted_findings(tmp_path: Path) -> None:
    result = _scan(tmp_path, "AS001", "AS101")
    keys = [s.finding.sort_key() for s in result.findings]
    assert keys == sorted(keys)
    assert result.files_scanned == 2
    assert {s.finding.rule_id for s in result.findings} >= {"AS001", "AS101"}
    assert all("/" in s.finding.file and "\\" not in s.finding.file for s in result.findings)


def test_json_report_shape_and_determinism(tmp_path: Path) -> None:
    result = _scan(tmp_path, "AS001", "AS301")
    text = render_json(result)
    assert text == render_json(result)
    doc = json.loads(text)
    assert doc["schema_version"] == JSON_SCHEMA_VERSION
    assert doc["tool"]["name"] == "agentshield"
    assert doc["summary"]["active"] == len(doc["findings"])
    assert sum(doc["summary"]["by_severity"].values()) == doc["summary"]["active"]
    first = doc["findings"][0]
    assert set(first) >= {"rule_id", "severity", "line", "column", "json_pointer", "fingerprint"}
    assert first["suppressed"] is False
    assert first["suppression"] is None


def test_sarif_is_structurally_valid(tmp_path: Path) -> None:
    result = _scan(tmp_path, *[r.id for r in REGISTRY.all() if r.id.startswith(("AS0", "AS1"))])
    log = json.loads(render_sarif(result))
    check_sarif(log)
    assert len(log["runs"][0]["tool"]["driver"]["rules"]) == len(REGISTRY)
    assert render_sarif(result) == render_sarif(result)


def test_checker_rejects_broken_sarif(tmp_path: Path) -> None:
    log = json.loads(render_sarif(_scan(tmp_path, "AS001")))
    log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 0
    with pytest.raises(AssertionError, match="1-based"):
        check_sarif(log)


def test_json_sarif_consistency(tmp_path: Path) -> None:
    result = _scan(tmp_path, "AS001", "AS101", "AS201", "AS301")
    doc = json.loads(render_json(result))
    log = json.loads(render_sarif(result))
    results = log["runs"][0]["results"]
    assert len(results) == len(doc["findings"])
    for finding, sarif in zip(doc["findings"], results, strict=True):
        assert sarif["ruleId"] == finding["rule_id"]
        assert sarif["level"] == LEVELS[Severity(finding["severity"])]
        region = sarif["locations"][0]["physicalLocation"]["region"]
        assert (region["startLine"], region["startColumn"]) == (finding["line"], finding["column"])
        assert sarif["partialFingerprints"]["agentshield/v1"] == finding["fingerprint"]
        assert (
            sarif["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == finding["file"]
        )
        assert sarif["properties"]["jsonPointer"] == finding["json_pointer"]
        assert bool(sarif.get("suppressions")) == finding["suppressed"]


def test_no_fake_secret_in_any_format(tmp_path: Path) -> None:
    result = _scan(tmp_path, "AS001", "AS002", "AS003", "AS302")
    outputs = [render_text(result), render_json(result), render_sarif(result)]
    assert any("AS001" in o for o in outputs)
    for output in outputs:
        for secret in FAKE_SECRETS:
            assert secret not in output


def test_suppressions_marked_in_json_sarif_and_text(tmp_path: Path) -> None:
    root = _tree(tmp_path, "AS301")
    sup = [
        Suppression("AS301", "**", None, "internal lab host", None, 1),
        Suppression("AS303", "**", None, "old", date(2026, 1, 1), 2),
    ]
    result = scan_path(root, suppressions=sup, today=TODAY)
    assert result.suppressed
    doc = json.loads(render_json(result))
    marked = [f for f in doc["findings"] if f["rule_id"] == "AS301"]
    assert marked
    assert all(
        f["suppressed"] and f["suppression"]["reason"] == "internal lab host" for f in marked
    )
    assert len(doc["expired_suppressions"]) == 1
    log = json.loads(render_sarif(result))
    check_sarif(log)
    sarif_marked = [r for r in log["runs"][0]["results"] if r["ruleId"] == "AS301"]
    assert sarif_marked[0]["suppressions"][0]["justification"] == "internal lab host"
    notes = log["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert any("expired" in n["message"]["text"] for n in notes)
    text = render_text(result)
    assert "[suppressed]" in text
    assert "expired" in text


def test_text_groups_by_file_and_colour_only_when_requested(tmp_path: Path) -> None:
    result = _scan(tmp_path, "AS001", "AS101")
    plain = render_text(result)
    assert "\x1b[" not in plain
    lines = plain.splitlines()
    assert "AS001/.mcp.json" in lines
    assert "AS101/.mcp.json" in lines
    assert lines[-1].startswith("2 file(s) scanned:")
    assert "\x1b[" in render_text(result, color=True)


def test_malformed_file_is_reported_not_raised(tmp_path: Path) -> None:
    root = _tree(tmp_path, "AS101")
    bad = root / "bad"
    bad.mkdir()
    (bad / ".mcp.json").write_text('{"mcpServers": ', encoding="utf-8")
    result = scan_path(root, today=TODAY)
    assert [e.file for e in result.errors] == ["bad/.mcp.json"]
    assert result.files_scanned == 1
    assert result.findings  # the other file was still audited
    assert "not audited" in render_text(result)
    doc = json.loads(render_json(result))
    assert doc["summary"]["errors"] == 1
    log = json.loads(render_sarif(result))
    check_sarif(log)
    assert log["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_exit_codes(tmp_path: Path) -> None:
    empty = tmp_path / "a"
    empty.mkdir()
    clean = scan_path(empty, today=TODAY)
    assert exit_code(clean, "low") == EXIT_OK
    result = _scan(tmp_path / "b", "AS301")  # medium finding
    assert max(f.severity.rank for f in result.active) == Severity.MEDIUM.rank
    assert exit_code(result, "medium") == EXIT_FINDINGS
    assert exit_code(result, "low") == EXIT_FINDINGS
    assert exit_code(result, "high") == EXIT_OK
    assert exit_code(result, "critical") == EXIT_OK
    assert exit_code(result, "never") == EXIT_OK


def test_suppressed_findings_do_not_fail_the_build(tmp_path: Path) -> None:
    root = _tree(tmp_path, "AS301")
    every = [
        Suppression(rule.id, "**", None, "accepted", None, i)
        for i, rule in enumerate(REGISTRY.all(), 1)
    ]
    result = scan_path(root, suppressions=every, today=TODAY)
    assert result.suppressed
    assert not result.active
    assert exit_code(result, "low") == EXIT_OK


def test_unaudited_file_fails_unless_never(tmp_path: Path) -> None:
    root = tmp_path / "p"
    root.mkdir()
    (root / ".mcp.json").write_text("{", encoding="utf-8")
    result = scan_path(root, today=TODAY)
    assert exit_code(result, "high") == EXIT_USAGE
    assert exit_code(result, "never") == EXIT_OK


def test_exit_code_rejects_unknown_threshold(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="fail_on"):
        exit_code(_scan(tmp_path, "AS301"), "bogus")
    assert set(FAIL_ON_CHOICES) == {"critical", "high", "medium", "low", "never"}


def test_single_file_scan_uses_file_name(tmp_path: Path) -> None:
    target = tmp_path / ".mcp.json"
    shutil.copy(FIXTURES / "rules" / "AS301" / "positive.json", target)
    result = scan_path(target, today=TODAY)
    assert {s.finding.file for s in result.findings} == {".mcp.json"}
