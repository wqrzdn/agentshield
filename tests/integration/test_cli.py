"""End-to-end CLI tests against ``examples/`` and stable snapshots in ``examples/expected``."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app

ROOT = Path(__file__).resolve().parents[2]
EXPECTED = ROOT / "examples" / "expected"
VULN = "examples/vulnerable"
HARD = "examples/hardened"
FIXTURE_VALUE = "ghp_EXAMPLE0000000000000000000000000000"

runner = CliRunner()


@pytest.fixture(autouse=True)
def _in_repo_root(monkeypatch: pytest.MonkeyPatch) -> None:
    # Snapshots contain scan-root-relative paths, so run from the repository root.
    monkeypatch.chdir(ROOT)


def _snapshot(name: str) -> str:
    return (EXPECTED / name).read_text(encoding="utf-8")


def test_vulnerable_text_matches_snapshot() -> None:
    result = runner.invoke(app, ["scan", VULN, "--fail-on", "never"])
    assert result.exit_code == 0
    assert result.output.rstrip("\n") == _snapshot("vulnerable.txt").rstrip("\n")


def test_vulnerable_json_matches_snapshot() -> None:
    result = runner.invoke(app, ["scan", VULN, "-f", "json", "--fail-on", "never"])
    assert result.exit_code == 0
    assert result.output.rstrip("\n") == _snapshot("vulnerable.json").rstrip("\n")
    assert json.loads(result.output)["schema_version"] == 1


def test_vulnerable_sarif_matches_snapshot() -> None:
    result = runner.invoke(app, ["scan", VULN, "-f", "sarif", "--fail-on", "never"])
    assert result.exit_code == 0
    assert result.output.rstrip("\n") == _snapshot("vulnerable.sarif.json").rstrip("\n")
    assert json.loads(result.output)["version"] == "2.1.0"


def test_hardened_is_clean_and_matches_snapshot() -> None:
    result = runner.invoke(app, ["scan", HARD])
    assert result.exit_code == 0
    assert result.output.rstrip("\n") == _snapshot("hardened.txt").rstrip("\n")
    assert "0 finding(s)" in result.output


def test_vulnerable_fails_by_default() -> None:
    assert runner.invoke(app, ["scan", VULN]).exit_code == 1


@pytest.mark.parametrize(("threshold", "code"), [("critical", 0), ("high", 1), ("low", 1)])
def test_fail_on_threshold(threshold: str, code: int) -> None:
    assert runner.invoke(app, ["scan", VULN, "--fail-on", threshold]).exit_code == code


def test_output_file_written_and_stdout_empty(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    result = runner.invoke(app, ["scan", VULN, "-f", "json", "-o", str(out), "--fail-on", "never"])
    assert result.exit_code == 0
    assert result.output == ""
    assert out.read_text(encoding="utf-8").rstrip("\n") == _snapshot("vulnerable.json").rstrip("\n")


def test_secret_never_in_any_format() -> None:
    for fmt in ("text", "json", "sarif"):
        result = runner.invoke(app, ["scan", VULN, "-f", fmt, "--fail-on", "never"])
        assert FIXTURE_VALUE not in result.output


def test_invalid_options_exit_2() -> None:
    assert runner.invoke(app, ["scan", VULN, "-f", "xml"]).exit_code == 2
    assert runner.invoke(app, ["scan", VULN, "--fail-on", "bogus"]).exit_code == 2


def test_missing_target_is_message_not_traceback() -> None:
    result = runner.invoke(app, ["scan", "does/not/exist"])
    assert result.exit_code == 2
    assert "Traceback" not in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


def test_malformed_config_exits_2(tmp_path: Path) -> None:
    (tmp_path / "claude_desktop_config.json").write_text("{ not json", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 2
    assert "Traceback" not in result.output


def test_config_suppresses_finding(tmp_path: Path) -> None:
    target = tmp_path / "claude_desktop_config.json"
    target.write_text(
        (ROOT / VULN / "claude_desktop_config.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    cfg = tmp_path / "custom.toml"
    cfg.write_text(
        "\n".join(
            f'[[suppress]]\nrule = "{rule}"\nreason = "accepted in test"\n'
            for rule in ("AS001", "AS104", "AS201")
        ),
        encoding="utf-8",
    )
    result = runner.invoke(
        app, ["scan", str(target), "-f", "json", "--config", str(cfg), "--fail-on", "high"]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert any(f.get("suppression") for f in data["findings"])


def test_config_auto_discovered(tmp_path: Path) -> None:
    (tmp_path / "claude_desktop_config.json").write_text(
        (ROOT / VULN / "claude_desktop_config.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (tmp_path / ".agentshield.toml").write_text(
        '[[suppress]]\nrule = "AS001"\nreason = "x"\n'
        '[[suppress]]\nrule = "AS104"\nreason = "x"\n'
        '[[suppress]]\nrule = "AS201"\nreason = "x"\n',
        encoding="utf-8",
    )
    assert runner.invoke(app, ["scan", str(tmp_path)]).exit_code == 0


def test_bad_suppression_config_exits_2(tmp_path: Path) -> None:
    cfg = tmp_path / "bad.toml"
    cfg.write_text('[[suppress]]\nrule = "AS999"\nreason = "x"\n', encoding="utf-8")
    result = runner.invoke(app, ["scan", VULN, "--config", str(cfg)])
    assert result.exit_code == 2
    assert "AS999" in result.output


def test_missing_config_file_exits_2(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", VULN, "--config", str(tmp_path / "nope.toml")])
    assert result.exit_code == 2


def test_explain_known_rule() -> None:
    result = runner.invoke(app, ["explain", "as101"])
    assert result.exit_code == 0
    assert "AS101" in result.output
    assert "What to do" in result.output


def test_explain_json() -> None:
    data = json.loads(runner.invoke(app, ["explain", "AS001", "--json"]).output)
    assert data["id"] == "AS001"
    assert data["severity"]


def test_explain_unknown_rule() -> None:
    result = runner.invoke(app, ["explain", "AS999"])
    assert result.exit_code == 2
    assert "AS999" in result.output


def test_rules_lists_every_rule() -> None:
    out = runner.invoke(app, ["rules"]).output
    for rule_id in ("AS001", "AS104", "AS201", "AS301", "AS401"):
        assert rule_id in out
