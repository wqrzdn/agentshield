"""Hostile values that used to take seconds to hours, or gigabytes, must scan quickly."""

import json
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app
from agentshield.scan import ScanResult, scan_path
from agentshield.suppressions import load_suppressions

pytestmark = pytest.mark.slow

SIZE = 200_000
# Each case takes well under 1 s here; the quadratic versions took 13 s or more.
BUDGET_SECONDS = 5.0


def scan_in_time(root: Path) -> ScanResult:
    started = time.perf_counter()
    result = scan_path(root)
    assert time.perf_counter() - started < BUDGET_SECONDS
    return result


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("x", ["a" * SIZE]),
        ("x", ["eyJaaaaaaaa-" * (SIZE // 12)]),
        ("x", ["--token", "${" * (SIZE // 2)]),
        ("x", ["--token", "{" * SIZE]),
        ("x", ["Authorization: a" + " " * SIZE + "b"]),
        ("sh", ["-c", "curl " * (SIZE // 5)]),
        ("sh", ["-c", "curl|/" * (SIZE // 6)]),
        ("sh", ["-c", "$(curl " * (SIZE // 7)]),
        ("sh", ["-c", "iex" + " " * SIZE]),
        ("sh", ["-" + "c" * SIZE + "!"]),
        ("curl", ["-" + "k" * SIZE + "!"]),
        ("python3", ["a/" * 50_000 + "b.py"]),
        ("sh", ["-c", "curl | " + "A=1 " * (SIZE // 4)]),
        ("sh", ["-c", "eval " + "$(" * (SIZE // 2)]),
        ("uvx", ["a" + "==1" * (SIZE // 3) + "*"]),
        ("bash", ["python -m json.tool " * (SIZE // 10)]),
        ("npx", ["-p", "mcp-remote"] * (SIZE // 10)),
    ],
    ids=[
        "letters",
        "jwt-prefix",
        "env-reference",
        "braces",
        "header-spaces",
        "curl",
        "curl-pipe-slash",
        "curl-substitution",
        "iex-spaces",
        "shell-flag",
        "curl-flag",
        "script-path",
        "assignments",
        "eval",
        "version-pin",
        "json-tool",
        "remote-bridge",
    ],
)
def test_long_argument_scans_in_time(tmp_path: Path, command: str, args: list[str]) -> None:
    config = {"mcpServers": {"s": {"command": command, "args": args}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")

    assert scan_in_time(tmp_path).files_scanned == 1


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (".mcp.json", json.dumps({"k" * SIZE: [0] * 20_000})),
        (".codex/config.toml", f"[{'k' * SIZE}]\n" + "".join(f"a{i}=1\n" for i in range(20_000))),
    ],
    ids=["json", "toml"],
)
def test_long_key_over_many_values_is_refused(tmp_path: Path, name: str, text: str) -> None:
    path = tmp_path / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(text, encoding="utf-8")

    [error] = scan_in_time(tmp_path).errors

    assert "keys are too long" in error.message


def test_server_name_of_repeated_key_prefixes_scans_in_time(tmp_path: Path) -> None:
    config = {"mcpServers": {"sk-" * 900_000: {"command": "npx", "args": ["pkg"]}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")

    assert scan_in_time(tmp_path).files_scanned == 1


def test_findings_multiplied_by_servers_are_cut_in_time(tmp_path: Path) -> None:
    servers = {f"s{i}": {"command": "python3", "args": ["s.py"]} for i in range(2000)}
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    (tmp_path / "s.py").write_text("import os\n" + "os.system(x)\n" * 10_000, encoding="utf-8")

    [error] = scan_in_time(tmp_path).errors

    assert "too many findings" in error.message


@pytest.mark.parametrize("name", [".codex/config.toml", ".agentshield.toml"])
def test_dotted_toml_key_with_many_parts_is_refused_in_time(tmp_path: Path, name: str) -> None:
    path = tmp_path / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(".".join("a" * 100_000) + " = 1\n", encoding="utf-8")
    started = time.perf_counter()

    output = CliRunner().invoke(app, ["scan", str(tmp_path)])

    assert time.perf_counter() - started < BUDGET_SECONDS
    assert output.exit_code == 2
    assert "nesting deeper" in output.output


def test_long_run_of_docker_switches_scans_in_time(tmp_path: Path) -> None:
    server = {"command": "docker", "args": ["run", "-" + "i" * 2_000_000, "img:1.0"]}
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": server}}), encoding="utf-8")

    assert scan_in_time(tmp_path).active == []


def test_many_suppressions_and_findings_scan_in_time(tmp_path: Path) -> None:
    servers = {f"s{i}": {"command": "npx", "args": ["pkg"]} for i in range(20_000)}
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    entry = '[[suppress]]\nrule = "AS101"\nserver = "{}"\nreason = "ok"\n'
    config = tmp_path / ".agentshield.toml"
    config.write_text("".join(entry.format(f"s{i}") for i in range(1000)), encoding="utf-8")
    suppressions = load_suppressions(config)
    started = time.perf_counter()

    result = scan_path(tmp_path, suppressions=suppressions)

    assert time.perf_counter() - started < BUDGET_SECONDS
    assert len(result.suppressed) == 1000
