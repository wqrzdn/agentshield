"""Short secrets must not show up in any report format."""

import json
from pathlib import Path

import pytest

from agentshield.findings import redact
from agentshield.reporters import render_json, render_sarif, render_text
from agentshield.scan import scan_path


def write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize(
    ("length", "shown"),
    [(5, ""), (11, ""), (12, "abcd... ")],
)
def test_prefix_is_shown_only_when_two_thirds_stay_hidden(length: int, shown: str) -> None:
    assert redact("abcdefghijkl"[:length]) == f"{shown}[redacted, {length} chars]"


@pytest.mark.parametrize("render", [render_text, render_json, render_sarif])
def test_short_url_password_is_not_shown(tmp_path: Path, render) -> None:
    server = {"url": "https://user:q7Zk9@example.com/mcp"}
    write_json(tmp_path / ".mcp.json", {"mcpServers": {"s": server}})

    output = render(scan_path(tmp_path))

    assert "AS003" in output
    assert "q7Zk" not in output
