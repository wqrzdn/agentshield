"""Special files and large numbers of findings must not hang, crash or silently cut a scan."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentshield import rules, scan
from agentshield.cli import _for_stdout
from agentshield.loader import load_config
from agentshield.parsing import json_parser
from agentshield.scan import ScanResult, scan_path

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX file types")


def write_servers(path: Path, servers: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")


def python_server(tmp_path: Path, source: bytes) -> list[tuple[str, int, int]]:
    write_servers(tmp_path / ".mcp.json", {"s": {"command": "python3", "args": ["s.py"]}})
    (tmp_path / "s.py").write_bytes(source)
    return [(f.rule_id, f.line, f.column) for f in scan_path(tmp_path).active]


@posix_only
def test_named_pipe_is_reported_and_other_files_are_scanned(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / ".mcp.json")
    write_servers(tmp_path / "sub" / ".mcp.json", {"s": {"command": "npx", "args": ["pkg"]}})

    result = scan_path(tmp_path)

    assert [(e.file, "not a regular file" in e.message) for e in result.errors] == [
        (".mcp.json", True)
    ]
    assert [f.rule_id for f in result.active] == ["AS101"]


@posix_only
def test_script_that_is_a_symlink_loop_is_ignored(tmp_path: Path) -> None:
    write_servers(tmp_path / ".mcp.json", {"s": {"command": "python3", "args": ["s.py"]}})
    (tmp_path / "s.py").symlink_to("s.py")

    assert scan_path(tmp_path).errors == []


def test_columns_count_characters_not_bytes(tmp_path: Path) -> None:
    source = 'import os\nx = "ééééé"; os.system(x); os.system(x)\n'

    found = python_server(tmp_path, source.encode())

    assert found == [("AS401", 2, 14), ("AS401", 2, 28)]


def test_source_with_a_byte_order_mark_is_analysed(tmp_path: Path) -> None:
    assert python_server(tmp_path, b"\xef\xbb\xbfimport os\nos.system(x)\n") == [("AS401", 2, 1)]


def many_servers(tmp_path: Path) -> ScanResult:
    servers = {f"s{i}": {"command": "npx", "args": ["pkg"]} for i in range(5)}
    write_servers(tmp_path / "a" / ".mcp.json", servers)
    write_servers(tmp_path / "b" / ".mcp.json", servers)
    return scan_path(tmp_path)


@pytest.mark.parametrize(("limit", "value"), [("MAX_FINDINGS", 3), ("MAX_FINDING_CHARS", 300)])
def test_reaching_the_finding_limit_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, value: int
) -> None:
    monkeypatch.setattr(rules, limit, value)

    result = many_servers(tmp_path)

    assert 0 < len(result.active) <= 3
    assert [e.file for e in result.errors] == ["a/.mcp.json", "b/.mcp.json"]
    assert "too many findings" in result.errors[0].message
    assert "not audited" in result.errors[1].message


def test_document_with_too_many_values_is_refused(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text("[" + "0," * 250_000 + "0]", encoding="utf-8")

    [error] = scan_path(tmp_path).errors

    assert "more than 250000 values" in error.message


def test_too_many_comments_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(json_parser, "MAX_ISSUES", 3)
    (tmp_path / ".mcp.json").write_text("/**/" * 4 + "{}", encoding="utf-8")

    [error] = scan_path(tmp_path).errors

    assert "too many comments" in error.message


def test_text_the_terminal_cannot_encode_is_escaped(monkeypatch: pytest.MonkeyPatch) -> None:
    class Cp1252:
        encoding = "cp1252"

    text = '"é 日本 \U0001f600"'
    monkeypatch.setattr(sys, "stdout", Cp1252())

    shown = _for_stdout(text)

    shown.encode("cp1252")
    assert json.loads(shown) == json.loads(text)


def test_cli_escapes_names_for_a_legacy_code_page(tmp_path: Path) -> None:
    write_servers(tmp_path / ".mcp.json", {"日本": {"command": "npx", "args": ["pkg"]}})
    command = [sys.executable, "-c", "from agentshield.cli import main; main()", "scan"]

    process = subprocess.run(
        [*command, str(tmp_path), "--format", "json"],
        capture_output=True,
        env={**os.environ, "PYTHONIOENCODING": "cp1252"},
        check=False,
        timeout=60,
    )

    assert process.returncode == 0, process.stderr
    assert json.loads(process.stdout.decode("cp1252"))["findings"][0]["server"] == "日本"


@pytest.mark.parametrize("literal", ["1" * 5000, "0x" + "f" * 5000, "0x" + "f" * 17])
def test_huge_toml_integer_is_an_error_for_that_file_only(tmp_path: Path, literal: str) -> None:
    config = tmp_path / ".codex" / "config.toml"
    config.parent.mkdir()
    config.write_text(f'[mcp_servers.s]\ncommand = "x"\nargs = [{literal}]\n', encoding="utf-8")
    write_servers(tmp_path / ".mcp.json", {"s": {"command": "npx", "args": ["pkg"]}})

    result = scan_path(tmp_path)

    assert [e.message for e in result.errors] == ["integer literal has too many digits"]
    assert [f.rule_id for f in result.active] == ["AS101"]


def test_unexpected_error_in_one_file_does_not_hide_the_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(path: Path, config_format: object) -> object:
        if path.parent.name == "a":
            raise KeyError("FAKE secret text")
        return load_config(path, config_format)

    monkeypatch.setattr(scan, "load_config", broken)
    for folder in ("a", "b"):
        write_servers(tmp_path / folder / ".mcp.json", {"s": {"command": "npx", "args": ["pkg"]}})

    result = scan_path(tmp_path)

    [error] = result.errors
    assert error.file == "a/.mcp.json"
    assert "KeyError" in error.message
    assert "FAKE" not in error.message
    assert [f.file for f in result.active] == ["b/.mcp.json"]
