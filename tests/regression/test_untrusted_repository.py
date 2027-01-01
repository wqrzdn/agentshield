"""Files in a scanned repository must not crash the scan, hide code or reach the terminal."""

import json
import os
import sys
import warnings
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app
from agentshield.reporters import render_json, render_sarif, render_text
from agentshield.scan import scan_path
from agentshield.suppressions import glob_matches

NPX = {"mcpServers": {"s": {"command": "npx", "args": ["pkg"]}}}


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def source_findings(tmp_path: Path, command: str, script: str, source: str) -> list[tuple]:
    config = {"mcpServers": {"s": {"command": command, "args": [script]}}}
    write(tmp_path / ".mcp.json", json.dumps(config))
    write(tmp_path / script, source)
    return [(f.rule_id, f.line) for f in scan_path(tmp_path).active]


def test_nested_expression_does_not_hide_other_statements(tmp_path: Path) -> None:
    deep = "x = " + "+".join(["1"] * 600)
    source = f"import os\nos.system(cmd)\n{deep}\nos.popen(cmd)\n"

    found = source_findings(tmp_path, "python3", "s.py", source)

    assert ("AS401", 2) in found
    assert ("AS401", 4) in found
    assert "AS404" in [rule for rule, _ in found]


@pytest.mark.parametrize(
    "calls",
    ["eval(\n" * 3000, "eval(" + "x" * 20_000 + ")\n"],
    ids=["budget-spent", "one-long-call"],
)
def test_skipped_javascript_calls_are_reported(tmp_path: Path, calls: str) -> None:
    source = "const cp = require('child_process');\n" + calls + "cp.exec(cmd)"

    assert "AS404" in [r for r, _ in source_findings(tmp_path, "node", "s.js", source)]


def test_fully_examined_javascript_is_not_reported_as_skipped(tmp_path: Path) -> None:
    source = "const cp = require('child_process');\ncp.exec(cmd);\neval("

    assert source_findings(tmp_path, "node", "s.js", source) == [("AS405", 2)]


def test_python_warnings_about_scanned_code_are_not_shown(tmp_path: Path) -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        source_findings(tmp_path, "python3", "s.py", "x = '\\d'\n")

    assert caught == []


def test_deeply_nested_suppression_file_is_a_usage_error(tmp_path: Path) -> None:
    write(tmp_path / ".mcp.json", json.dumps(NPX))
    write(tmp_path / ".agentshield.toml", "a = " + "[" * 100_000)

    result = CliRunner().invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 2
    assert "nesting deeper than the limit" in result.output


def test_long_dotted_toml_key_is_an_error_for_that_file_only(tmp_path: Path) -> None:
    write(tmp_path / ".codex/config.toml", ".".join(["a"] * 5000) + " = 1\n")
    write(tmp_path / ".mcp.json", json.dumps(NPX))

    result = scan_path(tmp_path)

    assert [e.file for e in result.errors] == [".codex/config.toml"]
    assert [f.rule_id for f in result.active] == ["AS101"]


def test_many_wildcards_in_a_suppression_path_match_in_time() -> None:
    # As a backtracking regex this does not finish.
    assert not glob_matches("**/" * 20 + "x", "a/" * 200 + "y")
    assert not glob_matches("*a" * 30 + "b", "a" * 300)
    assert glob_matches("**/" * 20 + "y", "a/" * 200 + "y")


@pytest.mark.skipif(sys.platform != "linux", reason="needs file names that are not UTF-8")
@pytest.mark.parametrize("render", [render_text, render_json, render_sarif])
def test_directory_name_that_is_not_utf8_is_escaped(tmp_path: Path, render) -> None:
    write(tmp_path / os.fsdecode(b"a\xff") / ".mcp.json", json.dumps(NPX))

    result = scan_path(tmp_path)
    render(result).encode("utf-8")

    assert [f.file for f in result.active] == ["a\\udcff/.mcp.json"]


@pytest.mark.parametrize("render", [render_json, render_sarif])
def test_json_reports_escape_terminal_controls_without_losing_them(tmp_path: Path, render) -> None:
    name = "s\x7f\x9b\u202e\u00e9"
    write(tmp_path / ".mcp.json", json.dumps({"mcpServers": {name: NPX["mcpServers"]["s"]}}))

    output = render(scan_path(tmp_path))

    assert not set("\x7f\x9b\u202e") & set(output)
    assert "\u00e9" in output
    assert name in json.dumps(json.loads(output), ensure_ascii=False).replace("\\u007f", "\x7f")
