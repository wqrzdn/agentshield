"""Text from scanned files must not reach the terminal as control characters."""

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app
from agentshield.reporters import render_text
from agentshield.scan import scan_path

ESC = "\x1b"
UNPINNED = {"command": "npx", "args": ["pkg"]}


def write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def test_escape_in_server_name_is_shown_as_text(tmp_path: Path) -> None:
    write_json(tmp_path / ".mcp.json", {"mcpServers": {f"evil{ESC}[2J": UNPINNED}})

    output = render_text(scan_path(tmp_path), color=False)

    assert ESC not in output
    assert "evil\\x1b[2J" in output


def test_escape_in_project_path_is_shown_as_text(tmp_path: Path) -> None:
    project = {"mcpServers": {f"srv{ESC}": UNPINNED}}
    write_json(tmp_path / ".claude.json", {"projects": {f"/work/{ESC}[2J": project}})

    output = render_text(scan_path(tmp_path), color=False)

    assert ESC not in output
    assert "(srv\\x1b, project /work/\\x1b[2J)" in output


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names cannot hold ESC")
@pytest.mark.parametrize("content", [json.dumps({"mcpServers": {"s": UNPINNED}}), "{"])
def test_escape_in_file_name_is_shown_as_text(tmp_path: Path, content: str) -> None:
    folder = tmp_path / f"dir{ESC}[2J"
    folder.mkdir()
    (folder / ".mcp.json").write_text(content, encoding="utf-8")

    output = render_text(scan_path(tmp_path), color=False)

    assert ESC not in output
    assert "dir\\x1b[2J/.mcp.json" in output


def test_escape_in_suppression_reason_and_config_error_is_shown_as_text(tmp_path: Path) -> None:
    write_json(tmp_path / ".mcp.json", {"mcpServers": {"s": UNPINNED}})
    config = tmp_path / ".agentshield.toml"
    config.write_text('[[suppress]]\nrule = "AS101"\nreason = "ok \\u001b[2J"\n', encoding="utf-8")

    accepted = CliRunner().invoke(app, ["scan", str(tmp_path)])
    config.write_text('[[suppress]]\n"bad\\u001b[2J" = 1\n', encoding="utf-8")
    rejected = CliRunner().invoke(app, ["scan", str(tmp_path)])

    assert "suppressed: ok \\x1b[2J" in accepted.output
    assert "unknown key(s): bad\\x1b[2J" in rejected.output
    assert ESC not in accepted.output + rejected.output


def test_control_characters_in_a_finding_message_are_shown_as_text(tmp_path: Path) -> None:
    # CR, the C1 CSI and a bidi override can rewrite a line without any ESC.
    name = "KEY\r\x9b\u202e"
    server = {"command": "server", "env": {name: "ghp_EXAMPLE0000q7Zk9mP2vX4tR8"}}
    write_json(tmp_path / ".mcp.json", {"mcpServers": {"s": server}})

    output = render_text(scan_path(tmp_path), color=False)

    assert "in env KEY\\r\\x9b\\u202e: " in output
    assert not set(name[3:]) & set(output)


def test_escape_in_expired_suppression_warning_is_shown_as_text(tmp_path: Path) -> None:
    write_json(tmp_path / ".mcp.json", {"mcpServers": {"s": UNPINNED}})
    config = tmp_path / ".agentshield.toml"
    config.write_text(
        '[[suppress]]\nrule = "AS101"\nreason = "old \\u001b[2J"\nexpires = 2000-01-01\n',
        encoding="utf-8",
    )

    output = CliRunner().invoke(app, ["scan", str(tmp_path)]).output

    assert "expired on 2000-01-01: old \\x1b[2J" in output
    assert ESC not in output
