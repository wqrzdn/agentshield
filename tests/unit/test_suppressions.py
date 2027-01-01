from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from agentshield.errors import AgentShieldError, SuppressionConfigError
from agentshield.findings import Confidence, Finding, Severity
from agentshield.suppressions import (
    Suppression,
    apply_suppressions,
    expired_message,
    find_config,
    glob_matches,
    load_suppressions,
    suppression_json,
    suppression_sarif,
)

TODAY = date(2026, 6, 1)


def _finding(rule: str = "AS101", file: str = "cfg/.mcp.json", server: str | None = "a") -> Finding:
    return Finding(
        rule, Severity.MEDIUM, Confidence.HIGH, "m", file, 3, 5, "/x", server, "r", "f" * 32
    )


def _cfg(tmp_path: Path, body: str) -> Path:
    p = tmp_path / ".agentshield.toml"
    p.write_text(body, encoding="utf-8")
    return p


def _one(tmp_path: Path, body: str) -> list[Suppression]:
    return load_suppressions(_cfg(tmp_path, body))


def test_load_valid_entry(tmp_path: Path) -> None:
    (s,) = _one(
        tmp_path,
        '[[suppress]]\nrule = "AS101"\npath = "cfg/*.json"\nserver = "a"\n'
        'reason = "pinned upstream"\nexpires = 2026-12-31\n',
    )
    assert (s.rule, s.path, s.server, s.reason) == ("AS101", "cfg/*.json", "a", "pinned upstream")
    assert s.expires == date(2026, 12, 31)


def test_empty_config_has_no_suppressions(tmp_path: Path) -> None:
    assert _one(tmp_path, "") == []


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ('[[suppress]]\nrule = "AS999"\nreason = "x"\n', "unknown rule ID"),
        ('[[suppress]]\nreason = "x"\n', "'rule' is required"),
        ('[[suppress]]\nrule = "AS101"\n', "'reason' is required"),
        ('[[suppress]]\nrule = "AS101"\nreason = "   "\n', "'reason' is required"),
        ('[[suppress]]\nrule = "AS101"\nreason = "x"\nbogus = 1\n', "unknown key"),
        ('[[suppress]]\nrule = "AS101"\nreason = "x"\nexpires = "soon"\n', "'expires'"),
        (
            '[[suppress]]\nrule = "AS101"\nreason = "x"\nexpires = 2026-01-01T00:00:00\n',
            "'expires'",
        ),
        ('[[suppress]]\nrule = "AS101"\nreason = "x"\npath = ""\n', "'path'"),
        ("suppress = 3\n", "array of tables"),
        ("[[suppress\n", "invalid TOML"),
    ],
)
def test_invalid_configs_are_errors(tmp_path: Path, body: str, fragment: str) -> None:
    with pytest.raises(SuppressionConfigError, match=fragment) as info:
        _one(tmp_path, body)
    assert isinstance(info.value, AgentShieldError)


def test_missing_and_non_utf8_config(tmp_path: Path) -> None:
    with pytest.raises(SuppressionConfigError, match="cannot read"):
        load_suppressions(tmp_path / "nope.toml")
    bad = tmp_path / "bad.toml"
    bad.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(SuppressionConfigError, match="UTF-8"):
        load_suppressions(bad)


def test_iso_string_expiry_accepted(tmp_path: Path) -> None:
    sups = _one(tmp_path, '[[suppress]]\nrule = "AS101"\nreason = "x"\nexpires = "2026-07-01"\n')
    assert sups[0].expires == date(2026, 7, 1)


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("**", "a/b/c.json", True),
        ("*.json", "c.json", True),
        ("*.json", "a/c.json", False),
        ("**/*.json", "c.json", True),
        ("**/*.json", "a/b/c.json", True),
        ("cfg/*.json", "cfg/.mcp.json", True),
        ("cfg/**", "cfg/x/y.json", True),
        ("./cfg/?.json", "cfg/a.json", True),
        ("cfg\\*.json", "cfg/a.json", True),
        ("cfg/*.json", "other/a.json", False),
        ("a.json", "xa.json", False),
    ],
)
def test_glob(pattern: str, path: str, expected: bool) -> None:
    assert glob_matches(pattern, path) is expected


def test_apply_marks_but_retains(tmp_path: Path) -> None:
    sups = _one(tmp_path, '[[suppress]]\nrule = "AS101"\npath = "cfg/**"\nreason = "ok"\n')
    findings = [_finding(), _finding("AS102"), _finding(file="other/.mcp.json")]
    result = apply_suppressions(findings, sups, base_dir=tmp_path, today=TODAY)
    assert len(result.findings) == 3
    assert [s.suppressed for s in result.findings] == [True, False, False]
    assert result.active == findings[1:]
    assert result.expired == []


def test_absolute_file_paths_are_made_relative(tmp_path: Path) -> None:
    sups = _one(tmp_path, '[[suppress]]\nrule = "AS101"\npath = "cfg/*.json"\nreason = "ok"\n')
    f = _finding(file=str(tmp_path / "cfg" / ".mcp.json"))
    (res,) = apply_suppressions([f], sups, base_dir=tmp_path, today=TODAY).findings
    assert res.suppressed


def test_server_filter(tmp_path: Path) -> None:
    sups = _one(tmp_path, '[[suppress]]\nrule = "AS101"\nserver = "a"\nreason = "ok"\n')
    res = apply_suppressions(
        [_finding(server="a"), _finding(server="b"), _finding(server=None)],
        sups,
        base_dir=tmp_path,
        today=TODAY,
    )
    assert [s.suppressed for s in res.findings] == [True, False, False]


def test_expired_does_not_apply_and_is_reported(tmp_path: Path) -> None:
    sups = _one(tmp_path, '[[suppress]]\nrule = "AS101"\nreason = "temp"\nexpires = 2026-05-31\n')
    res = apply_suppressions([_finding()], sups, base_dir=tmp_path, today=TODAY)
    assert not res.findings[0].suppressed
    assert [e.rule for e in res.expired] == ["AS101"]
    assert "expired on 2026-05-31" in expired_message(res.expired[0])
    assert "temp" in expired_message(res.expired[0])


def test_expiry_day_itself_is_still_valid(tmp_path: Path) -> None:
    sups = _one(tmp_path, '[[suppress]]\nrule = "AS101"\nreason = "t"\nexpires = 2026-06-01\n')
    res = apply_suppressions([_finding()], sups, base_dir=tmp_path, today=TODAY)
    assert res.findings[0].suppressed
    assert res.expired == []


def test_json_and_sarif_forms(tmp_path: Path) -> None:
    sups = _one(
        tmp_path, '[[suppress]]\nrule = "AS101"\nreason = "because"\nexpires = 2026-12-31\n'
    )
    assert suppression_json(sups[0]) == {"reason": "because", "expires": "2026-12-31"}
    assert suppression_json(None) is None
    assert suppression_sarif(sups[0]) == [
        {"kind": "external", "status": "accepted", "justification": "because"}
    ]
    assert suppression_sarif(None) == []


def test_find_config_walks_up(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path, "")
    sub = tmp_path / "a" / "b"
    sub.mkdir(parents=True)
    assert find_config(sub) == cfg.resolve()
    (sub / "f.json").write_text("[]", encoding="utf-8")
    assert find_config(sub / "f.json") == cfg.resolve()
