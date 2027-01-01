"""Baseline mode: added, removed, unchanged findings and reformatted files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agentshield.baseline import BaselineError, load_baseline
from agentshield.cli import app

runner = CliRunner()

ONE = {"mcpServers": {"a": {"command": "npx", "args": ["some-pkg"]}}}
TWO = {
    "mcpServers": {
        "a": {"command": "npx", "args": ["some-pkg"]},
        "b": {"command": "uvx", "args": ["other-pkg"]},
    }
}


def _write(path: Path, data: object, indent: int | None = None) -> None:
    path.write_text(json.dumps(data, indent=indent), encoding="utf-8")


def _scan(target: Path, *extra: str) -> tuple[int, dict[str, Any]]:
    result = runner.invoke(app, ["scan", str(target), "--format", "json", *extra])
    return result.exit_code, json.loads(result.output)


def _baseline(tmp_path: Path, cfg: Path) -> Path:
    _, report = _scan(cfg, "--fail-on", "never")
    out = tmp_path / "baseline.json"
    out.write_text(json.dumps(report), encoding="utf-8")
    return out


def test_unchanged_findings_are_hidden(tmp_path: Path) -> None:
    cfg = tmp_path / "claude_desktop_config.json"
    _write(cfg, ONE)
    base = _baseline(tmp_path, cfg)
    assert _scan(cfg, "--fail-on", "low")[0] == 1  # there is something to hide
    code, report = _scan(cfg, "--baseline", str(base), "--fail-on", "low")
    assert code == 0
    assert report["findings"] == []
    assert report["summary"]["baseline"] == {"known": 1, "new": 0, "resolved": 0}


def test_added_finding_is_reported(tmp_path: Path) -> None:
    cfg = tmp_path / "claude_desktop_config.json"
    _write(cfg, ONE)
    base = _baseline(tmp_path, cfg)
    _write(cfg, TWO)
    code, report = _scan(cfg, "--baseline", str(base), "--fail-on", "low")
    assert code == 1
    assert {f["server"] for f in report["findings"]} == {"b"}
    assert report["summary"]["baseline"] == {"known": 1, "new": 1, "resolved": 0}


def test_removed_finding_counts_as_resolved(tmp_path: Path) -> None:
    cfg = tmp_path / "claude_desktop_config.json"
    _write(cfg, TWO)
    base = _baseline(tmp_path, cfg)
    _write(cfg, ONE)
    code, report = _scan(cfg, "--baseline", str(base), "--fail-on", "low")
    assert code == 0
    assert report["summary"]["baseline"] == {"known": 1, "new": 0, "resolved": 1}


def test_reformatting_does_not_make_findings_new(tmp_path: Path) -> None:
    cfg = tmp_path / "claude_desktop_config.json"
    _write(cfg, TWO)
    base = _baseline(tmp_path, cfg)
    _write(cfg, TWO, indent=8)  # every line number changes
    code, report = _scan(cfg, "--baseline", str(base), "--fail-on", "low")
    assert code == 0
    assert report["findings"] == []


def test_text_output_mentions_baseline(tmp_path: Path) -> None:
    cfg = tmp_path / "claude_desktop_config.json"
    _write(cfg, ONE)
    base = _baseline(tmp_path, cfg)
    result = runner.invoke(app, ["scan", str(cfg), "--baseline", str(base)])
    assert "baseline: 1 known finding(s) hidden, 0 new, 0 resolved" in result.output


@pytest.mark.parametrize(
    "content",
    ["not json", "[]", '{"findings": 3}', '{"findings": [{"rule_id": "AS101"}]}'],
)
def test_bad_baseline_is_a_usage_error(tmp_path: Path, content: str) -> None:
    cfg = tmp_path / "claude_desktop_config.json"
    _write(cfg, ONE)
    bad = tmp_path / "bad.json"
    bad.write_text(content, encoding="utf-8")
    result = runner.invoke(app, ["scan", str(cfg), "--baseline", str(bad)])
    assert result.exit_code == 2
    assert "baseline" in result.output


def test_missing_baseline_is_a_usage_error(tmp_path: Path) -> None:
    with pytest.raises(BaselineError):
        load_baseline(tmp_path / "nope.json")
    cfg = tmp_path / "claude_desktop_config.json"
    _write(cfg, ONE)
    result = runner.invoke(app, ["scan", str(cfg), "--baseline", str(tmp_path / "nope.json")])
    assert result.exit_code == 2
