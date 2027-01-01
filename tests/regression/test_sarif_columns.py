"""SARIF must say what its column numbers count."""

import json
from pathlib import Path

from agentshield.reporters import render_sarif
from agentshield.scan import scan_path

UNPINNED = {"command": "npx", "args": ["pkg"]}


def write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def test_sarif_states_that_columns_count_code_points(tmp_path: Path) -> None:
    write_json(tmp_path / ".mcp.json", {"mcpServers": {"s": UNPINNED}})

    log = json.loads(render_sarif(scan_path(tmp_path)))

    assert log["runs"][0]["columnKind"] == "unicodeCodePoints"
