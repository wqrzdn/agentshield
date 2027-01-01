"""Scripts named in .vscode, .cursor and .codex configs are looked up in the workspace folder."""

import json
from pathlib import Path

import pytest

from agentshield.scan import scan_path

SHELL = "import os\nos.system(cmd)\n"


def write_config(root: Path, name: str, **extra: str) -> None:
    server = {"command": "python3", "args": ["s.py"], **extra}
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if name.endswith(".toml"):
        lines = [f"{key} = {json.dumps(value)}" for key, value in server.items()]
        path.write_text("[mcp_servers.s]\n" + "\n".join(lines), encoding="utf-8")
    else:
        key = "servers" if ".vscode" in name else "mcpServers"
        path.write_text(json.dumps({key: {"s": server}}), encoding="utf-8")


def sources(root: Path) -> list[str]:
    result = scan_path(root)
    assert result.errors == []
    return [f.file for f in result.active if f.rule_id == "AS401"]


HOSTS = pytest.mark.parametrize(
    "name", [".vscode/mcp.json", ".cursor/mcp.json", ".codex/config.toml"]
)


@HOSTS
def test_script_in_workspace_folder_is_examined(tmp_path: Path, name: str) -> None:
    write_config(tmp_path, name)
    (tmp_path / "s.py").write_text(SHELL, encoding="utf-8")

    assert sources(tmp_path) == ["s.py"]


@HOSTS
def test_cwd_is_relative_to_the_workspace_folder(tmp_path: Path, name: str) -> None:
    write_config(tmp_path, name, cwd="tools")
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "s.py").write_text(SHELL, encoding="utf-8")

    assert sources(tmp_path) == ["tools/s.py"]


def test_script_beside_the_config_is_still_examined(tmp_path: Path) -> None:
    write_config(tmp_path, ".vscode/mcp.json")
    (tmp_path / ".vscode" / "s.py").write_text(SHELL, encoding="utf-8")

    assert sources(tmp_path) == [".vscode/s.py"]


def test_workspace_script_hides_the_one_beside_the_config(tmp_path: Path) -> None:
    write_config(tmp_path, ".vscode/mcp.json")
    (tmp_path / "s.py").write_text(SHELL, encoding="utf-8")
    (tmp_path / ".vscode" / "s.py").write_text("x = 1\n", encoding="utf-8")

    assert sources(tmp_path) == ["s.py"]


def test_script_outside_the_scanned_folder_is_not_read(tmp_path: Path) -> None:
    write_config(tmp_path / "p", ".vscode/mcp.json")
    (tmp_path / "p" / "s.py").write_text(SHELL, encoding="utf-8")

    assert sources(tmp_path / "p" / ".vscode") == []


def test_folder_above_a_plain_mcp_json_is_not_searched(tmp_path: Path) -> None:
    write_config(tmp_path, "p/.mcp.json")
    (tmp_path / "s.py").write_text(SHELL, encoding="utf-8")

    assert sources(tmp_path) == []
