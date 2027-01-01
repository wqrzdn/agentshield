"""``~/.claude.json`` holds private state, so repeated keys in it are reported only near servers."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app
from agentshield.scan import scan_path


@pytest.mark.parametrize("output", ["text", "json", "sarif"])
def test_repeated_keys_in_unrelated_state_are_not_printed(tmp_path: Path, output: str) -> None:
    (tmp_path / ".claude.json").write_text(
        '{"mcpServers": {}, "history": {"private-note": 1, "private-note": 2},'
        ' "mcpServersNotes": {"private-note": 1, "private-note": 2},'
        ' "projects": {"/private-project": {"private-note": "a", "private-note": "b"}}}',
        encoding="utf-8",
    )

    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--format", output])

    assert result.exit_code == 0
    assert "private-" not in result.output


@pytest.mark.parametrize(
    ("text", "pointer"),
    [
        ('{"mcpServers": {}, "mcpServers": {}}', "/mcpServers"),
        ('{"mcpServers": {"s": {"command": "a", "command": "b"}}}', "/mcpServers/s/command"),
        ('{"projects": {}, "projects": {}}', "/projects"),
        ('{"projects": {"/p": {"mcpServers": {}}, "/p": {}}}', "/projects/~1p"),
        (
            '{"projects": {"/p": {"mcpServers": {}, "mcpServers": {}}}}',
            "/projects/~1p/mcpServers",
        ),
        (
            '{"projects": {"/p": {"mcpServers": {"s": {"command": "a", "command": "b"}}}}}',
            "/projects/~1p/mcpServers/s/command",
        ),
    ],
)
def test_repeated_keys_that_can_hide_a_server_are_reported(
    tmp_path: Path, text: str, pointer: str
) -> None:
    (tmp_path / ".claude.json").write_text(text, encoding="utf-8")

    found = [f.json_pointer for f in scan_path(tmp_path).active if f.rule_id == "AS901"]

    assert found == [pointer]


def test_other_formats_report_every_repeated_key(tmp_path: Path) -> None:
    text = json.dumps({"mcpServers": {}})[:-1] + ', "other": {"k": 1, "k": 2}}'
    (tmp_path / "claude_desktop_config.json").write_text(text, encoding="utf-8")

    assert [f.json_pointer for f in scan_path(tmp_path).active] == ["/other/k"]
