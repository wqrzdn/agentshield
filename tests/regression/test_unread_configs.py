"""A known config file whose servers were not read must not look like a clean one."""

import json
from pathlib import Path

import pytest

from agentshield.scan import scan_path

SERVER = {"command": "npx", "args": ["pkg"]}


def scan(tmp_path: Path, name: str, text: str) -> list[tuple[str, str]]:
    path = tmp_path / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return [(f.rule_id, f.json_pointer) for f in scan_path(tmp_path).active]


@pytest.mark.parametrize(
    ("name", "data", "pointer"),
    [
        (".cursor/mcp.json", {"servers": {"s": SERVER}}, "/servers"),
        (".cursor/mcp.json", {"mcpServers": {}, "servers": {"s": SERVER}}, "/servers"),
        (".vscode/mcp.json", {"mcpServers": {"s": SERVER}}, "/mcpServers"),
        (".mcp.json", {"s": SERVER}, ""),
        (".mcp.json", {"mcp": {"servers": {"s": SERVER}}}, "/mcp"),
        ("claude_desktop_config.json", {"mcp": {"servers": {"s": SERVER}}}, "/mcp"),
        ("claude_desktop_config.json", {"mcpservers": {"s": SERVER}}, "/mcpservers"),
        ("claude_desktop_config.json", {"s": SERVER}, ""),
        ("claude_desktop_config.json", {"servers": {"s": SERVER}}, "/servers"),
        (".claude.json", {"mcp_servers": {"s": SERVER}}, "/mcp_servers"),
    ],
)
def test_servers_in_the_wrong_place_are_reported(
    tmp_path: Path, name: str, data: dict, pointer: str
) -> None:
    assert scan(tmp_path, name, json.dumps(data)) == [("AS902", pointer)]


@pytest.mark.parametrize("table", ["mcpServers", "mcp-servers"])
def test_wrong_table_name_in_codex_config_is_reported(tmp_path: Path, table: str) -> None:
    text = f'[{table}.s]\ncommand = "npx"\nargs = ["pkg"]\n'

    assert scan(tmp_path, ".codex/config.toml", text) == [("AS902", f"/{table}")]


@pytest.mark.parametrize(
    ("name", "data"),
    [
        (".mcp.json", {}),
        (".mcp.json", {"$schema": "https://example.com/s.json"}),
        (".cursor/mcp.json", {"mcpServers": {}, "servers": {}}),
        (".vscode/mcp.json", {"inputs": []}),
        ("claude_desktop_config.json", {"globalShortcut": "Ctrl+Space", "preferences": {"a": 1}}),
        (".claude.json", {"numStartups": 3, "projects": {"/p": {"history": []}}}),
    ],
)
def test_files_without_servers_stay_quiet(tmp_path: Path, name: str, data: dict) -> None:
    assert scan(tmp_path, name, json.dumps(data)) == []


def test_skipped_argument_does_not_move_later_ones(tmp_path: Path) -> None:
    token = "ghp_" + "EXAMPLE0" * 5
    server = {"command": "x", "args": [None, {"a": 1}, token]}

    found = scan(tmp_path, ".mcp.json", json.dumps({"mcpServers": {"s": server}}))

    assert ("AS001", "/mcpServers/s/args/2") in found


def test_skipped_argument_is_not_taken_for_a_package(tmp_path: Path) -> None:
    server = {"command": "npx", "args": [None, "pkg@1.0.0"]}

    found = scan(tmp_path, ".mcp.json", json.dumps({"mcpServers": {"s": server}}))

    assert found == [("AS902", "/mcpServers/s/args/0")]
