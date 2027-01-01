"""Claude Code ``~/.claude.json``: user-scope and per-project MCP servers."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from agentshield.cli import app
from agentshield.loader import load_config
from agentshield.model import ConfigFormat

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "configs" / "claude-json"
FAKE_VALUE = "FAKE0000EXAMPLEtokenvalue0000"
UNRELATED = "UNRELATED_MARKER_0000"
PROJECT = "/home/example/work/app"

runner = CliRunner()


def _install(tmp_path: Path, fixture: str) -> Path:
    # Real files are called .claude.json; fixtures use neutral names in the repository.
    target = tmp_path / ".claude.json"
    shutil.copyfile(FIXTURES / fixture, target)
    return target


def test_loader_reads_user_and_project_servers() -> None:
    config = load_config(FIXTURES / "with-projects.json", ConfigFormat.CLAUDE_JSON)
    assert config.format is ConfigFormat.CLAUDE_JSON
    assert config.issues == ()
    by_name = {s.name: s for s in config.servers}
    assert set(by_name) == {"user-fs", "local-api"}
    assert by_name["user-fs"].project is None
    assert by_name["user-fs"].pointer == "/mcpServers/user-fs"
    assert by_name["local-api"].project == PROJECT
    assert (
        by_name["local-api"].pointer == "/projects/~1home~1example~1work~1app/mcpServers/local-api"
    )


def test_discovery_by_filename_and_findings_name_the_project(tmp_path: Path) -> None:
    target = _install(tmp_path, "with-projects.json")
    result = runner.invoke(app, ["scan", str(target), "-f", "json", "--fail-on", "never"])
    assert result.exit_code == 0
    report = json.loads(result.output)
    findings = report["findings"]
    assert any(f["rule_id"].startswith("AS0") for f in findings)
    local = [f for f in findings if f["server"] == "local-api"]
    assert local
    assert all(f["project"] == PROJECT for f in local)
    user = [f for f in findings if f["server"] == "user-fs"]
    assert user
    assert all("project" not in f for f in user)
    assert all(f["line"] > 1 for f in findings)


def test_text_names_project_and_nothing_secret_or_unrelated_is_printed(tmp_path: Path) -> None:
    target = _install(tmp_path, "with-projects.json")
    for fmt in ("text", "json", "sarif"):
        result = runner.invoke(app, ["scan", str(target), "-f", fmt, "--fail-on", "never"])
        assert result.exit_code == 0
        assert FAKE_VALUE not in result.output
        assert UNRELATED not in result.output
        assert "oauthAccount" not in result.output
    text = runner.invoke(app, ["scan", str(target), "--fail-on", "never"]).output
    assert f"local-api, project {PROJECT}" in text


def test_sarif_carries_project(tmp_path: Path) -> None:
    target = _install(tmp_path, "with-projects.json")
    result = runner.invoke(app, ["scan", str(target), "-f", "sarif", "--fail-on", "never"])
    results = json.loads(result.output)["runs"][0]["results"]
    projects = {r["properties"].get("project") for r in results if "local-api" in str(r)}
    assert PROJECT in projects


def test_valid_file_without_servers_reports_zero_not_as902(tmp_path: Path) -> None:
    target = _install(tmp_path, "no-servers.json")
    config = load_config(target)
    assert config.format is ConfigFormat.CLAUDE_JSON
    assert config.servers == ()
    assert config.issues == ()
    result = runner.invoke(app, ["scan", str(target), "-f", "json", "--fail-on", "never"])
    assert result.exit_code == 0
    report = json.loads(result.output)
    assert report["findings"] == []
    assert all(f["rule_id"] != "AS902" for f in report["findings"])


def test_malformed_project_entries_do_not_hide_other_servers(tmp_path: Path) -> None:
    target = tmp_path / ".claude.json"
    target.write_text(
        json.dumps(
            {
                "projects": {
                    "/a": "not an object",
                    "/b": {"mcpServers": "oops"},
                    "/c": {"mcpServers": {"ok": {"command": "python", "args": ["s.py"]}}},
                }
            }
        ),
        encoding="utf-8",
    )
    config = load_config(target)
    assert [(s.name, s.project) for s in config.servers] == [("ok", "/c")]
    assert [i.rule_id for i in config.issues] == ["AS902"]


def test_summary_reports_server_count_including_zero(tmp_path: Path) -> None:
    empty = _install(tmp_path, "no-servers.json")
    text = runner.invoke(app, ["scan", str(empty), "--fail-on", "never"]).output
    assert text.strip().splitlines()[-1] == "1 file(s) scanned: 0 finding(s); 0 server(s) found"
    data = json.loads(runner.invoke(app, ["scan", str(empty), "-f", "json"]).output)
    assert data["summary"]["servers_scanned"] == 0
    full = tmp_path / "other"
    full.mkdir()
    target = _install(full, "with-projects.json")
    data = json.loads(runner.invoke(app, ["scan", str(target), "-f", "json"]).output)
    assert data["summary"]["servers_scanned"] == 2
