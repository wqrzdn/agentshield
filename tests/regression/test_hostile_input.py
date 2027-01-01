"""Small or ordinary-sized files in a scanned repository must not crash or stall a scan."""

import json
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app

pytestmark = pytest.mark.slow

MIB = 1024 * 1024
BUDGET_SECONDS = 5.0


def scan(path: Path, *extra: str) -> str:
    result = CliRunner().invoke(app, ["scan", str(path), *extra])
    # An unexpected error would be stored here instead of the SystemExit of a normal run.
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    assert result.exit_code == 0, result.output
    return result.output


def server_running(tmp_path: Path, command: str, script: str, source: str) -> Path:
    config = {"mcpServers": {"s": {"command": command, "args": [script]}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    (tmp_path / script).write_text(source, encoding="utf-8")
    return tmp_path


def test_deeply_nested_python_expression_is_reported_as_not_analysed(tmp_path: Path) -> None:
    source = "x = " + "+".join(["1"] * 600) + "\n"

    output = scan(server_running(tmp_path, "python3", "s.py", source))

    assert "AS404" in output
    assert "Traceback" not in output


@pytest.mark.parametrize(
    "source",
    [
        "a" + " " * (MIB - 1),
        "const {" * (MIB // len("const {")),
        "import {" * (MIB // len("import {")),
        "const {a" + " " * (MIB - 100) + "b} = require('child_process')",
        "import {a" + " " * (MIB - 100) + "b} from 'child_process'",
    ],
    ids=["name-then-spaces", "const-brace", "import-brace", "require-clause", "import-clause"],
)
def test_hostile_javascript_scans_in_time(tmp_path: Path, source: str) -> None:
    root = server_running(tmp_path, "node", "s.js", source[:MIB])
    started = time.perf_counter()

    output = scan(root)

    assert time.perf_counter() - started < BUDGET_SECONDS
    assert "AS404" not in output  # the file was analysed, not skipped for size


def test_many_duplicate_keys_scan_in_time(tmp_path: Path) -> None:
    pairs = [f'"k{i}": 0' for i in range(20_000)]
    config = tmp_path / ".mcp.json"
    config.write_text("{" + ", ".join(pairs + pairs) + "}", encoding="utf-8")
    assert config.stat().st_size < 5 * MIB
    started = time.perf_counter()

    output = scan(config, "--format", "json")

    assert time.perf_counter() - started < BUDGET_SECONDS
    found = [f["rule_id"] for f in json.loads(output)["findings"]]
    assert found.count("AS901") == 20_000
