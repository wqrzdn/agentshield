"""Suppression paths are relative to the suppression file, wherever the scan is run from."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app


@pytest.mark.parametrize("cwd", [".", "p", "p/tools"])
@pytest.mark.parametrize("target", ["p", "p/tools", "p/tools/.mcp.json"])
@pytest.mark.parametrize("relative", [True, False])
def test_result_does_not_depend_on_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cwd: str, target: str, relative: bool
) -> None:
    tools = tmp_path / "p" / "tools"
    tools.mkdir(parents=True)
    config = {"mcpServers": {"s": {"command": "npx", "args": ["pkg"]}}}
    (tools / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    (tmp_path / "p" / ".agentshield.toml").write_text(
        '[[suppress]]\nrule = "AS101"\npath = "tools/**"\nreason = "mirror"\n', encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path / cwd)
    up = {".": "", "p": "../", "p/tools": "../../"}[cwd]
    path = up + target if relative else str(tmp_path / target)

    result = CliRunner().invoke(app, ["scan", path])

    assert "0 finding(s), 1 suppressed" in result.output
