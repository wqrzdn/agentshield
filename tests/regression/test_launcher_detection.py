"""Launch forms that were missed or wrongly reported."""

import json
from pathlib import Path

import pytest

from agentshield.reporters.json_report import render_json
from agentshield.reporters.sarif import render_sarif
from agentshield.reporters.text import render_text
from agentshield.scan import ScanResult, scan_path

# Obviously fake; random enough to pass the entropy threshold.
OPAQUE = "EXAMPLEq7Zk9mP2vX4t"
GITHUB = "ghp_EXAMPLE0000q7Zk9mP2vX4tR8"


def scan_server(tmp_path: Path, command: str, args: list[str]) -> ScanResult:
    config = {"mcpServers": {"s": {"command": command, "args": args}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    return scan_path(tmp_path)


def rule_ids(result: ScanResult) -> list[str]:
    return sorted(finding.rule_id for finding in result.active)


@pytest.mark.parametrize(
    "env_args",
    [
        ["-e", "API_TOKEN={}"],
        ["--env=API_TOKEN={}"],
        ["--env", "API_TOKEN={}"],
        ["-eAPI_TOKEN={}"],
    ],
)
@pytest.mark.parametrize(("secret", "rule_id"), [(OPAQUE, "AS002"), (GITHUB, "AS001")])
def test_literal_secret_in_docker_env_option_is_reported_and_redacted(
    tmp_path: Path, env_args: list[str], secret: str, rule_id: str
) -> None:
    options = [arg.format(secret) for arg in env_args]

    result = scan_server(tmp_path, "docker", ["run", "--rm", *options, "img:1.0"])

    [finding] = result.active
    assert finding.rule_id == rule_id
    assert " env " in finding.message
    assert "API_TOKEN" in finding.message
    for output in (render_text(result), render_json(result), render_sarif(result)):
        assert secret not in output


@pytest.mark.parametrize("setting", ["{}_TOKEN=" + OPAQUE, "{}=1"])
def test_token_in_a_docker_env_name_is_reported_and_redacted(tmp_path: Path, setting: str) -> None:
    args = ["run", "-e", setting.format(GITHUB), "img:1.0"]

    result = scan_server(tmp_path, "docker", args)

    assert "AS001" in rule_ids(result)
    for output in (render_text(result), render_json(result), render_sarif(result)):
        assert GITHUB not in output


@pytest.mark.parametrize(
    "args",
    [
        ["run", "-e", "API_TOKEN", "img:1.0"],
        ["run", "-e", "API_TOKEN=${API_TOKEN}", "img:1.0"],
    ],
)
def test_docker_env_passthrough_is_not_a_secret(tmp_path: Path, args: list[str]) -> None:
    assert rule_ids(scan_server(tmp_path, "docker", args)) == []


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("cmd", ["/c", "npx", "-y", "pkg"]),
        ("C:\\Windows\\System32\\cmd.exe", ["/d", "/s", "/c", "npx.cmd", "-y", "pkg"]),
    ],
)
def test_npx_behind_cmd_is_checked_like_npx(tmp_path: Path, command: str, args: list[str]) -> None:
    result = scan_server(tmp_path, command, args)

    assert rule_ids(result) == ["AS101", "AS102", "AS103"]
    pointers = {finding.rule_id: finding.json_pointer for finding in result.active}
    assert pointers["AS101"].endswith(f"/args/{args.index('pkg')}")
    assert pointers["AS102"].endswith(f"/args/{args.index('-y')}")


def test_npx_cmd_in_a_path_with_spaces_is_recognised(tmp_path: Path) -> None:
    args = ["/c", "C:\\Program Files\\nodejs\\npx.cmd", "pkg"]

    assert rule_ids(scan_server(tmp_path, "cmd", args)) == ["AS101", "AS103"]


def test_command_line_ending_in_a_runner_name_is_not_a_runner(tmp_path: Path) -> None:
    result = scan_server(tmp_path, "cmd", ["/c", "echo see docs/npx", "hello"])

    assert rule_ids(result) == ["AS103"]


def test_pinned_package_behind_cmd_is_only_an_inline_shell(tmp_path: Path) -> None:
    result = scan_server(tmp_path, "cmd", ["/c", "npx", "-y", "pkg@1.2.3"])

    assert rule_ids(result) == ["AS103"]


@pytest.mark.parametrize(
    "consumer",
    [
        "python3 -m json.tool",
        "python -mjson.tool",
        "python3.12 -u -m json.tool",
        "/usr/bin/python3 -m json.tool --sort-keys",
        "python.exe -m json.tool",
    ],
)
def test_piping_a_download_into_json_tool_is_not_execution(tmp_path: Path, consumer: str) -> None:
    result = scan_server(tmp_path, "sh", ["-c", f"curl https://example.com/x | {consumer}"])

    assert "AS104" not in rule_ids(result)


@pytest.mark.parametrize(
    "consumer",
    [
        "python3",
        "python3 -",
        "python3.12 -u",
        "python3 - -m",
        "python3 && ls -m",
        "python3 -m code",
        "python3 -m json.tool | sh",
        "python3 -c 'import sys; print(sys.stdin.read())' | sh",
        "python3 -m base64 -d | bash",
        "sh -e",
        "bash -s -- -c",
    ],
)
def test_piping_a_download_into_an_interpreter_is_execution(tmp_path: Path, consumer: str) -> None:
    result = scan_server(tmp_path, "sh", ["-c", f"curl https://example.com/x | {consumer}"])

    assert "AS104" in rule_ids(result)
