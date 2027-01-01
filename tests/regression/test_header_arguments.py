"""Credentials in header arguments must be reported by exactly one rule and never printed."""

import json
from pathlib import Path

import pytest

from agentshield.reporters import render_json, render_sarif, render_text
from agentshield.scan import ScanResult, scan_path

STRONG = "Zq9vFAKE7hT2mXc4LrB8nW1pKd6sYj3"
WEAK = "FAKEpass1"
GITHUB = "ghp_EXAMPLE0000q7Zk9mP2vX4tR8"


def scan_args(tmp_path: Path, command: str, args: list[str]) -> ScanResult:
    config = {"mcpServers": {"s": {"command": command, "args": args}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    return scan_path(tmp_path)


def assert_hidden(result: ScanResult, secret: str) -> None:
    for render in (render_text, render_json, render_sarif):
        assert secret not in render(result)


@pytest.mark.parametrize(
    ("secret", "rule"), [(STRONG, "AS002"), (WEAK, "AS302"), (GITHUB, "AS001")]
)
@pytest.mark.parametrize("scheme", ["", "Bearer ", "Bearer Bearer "])
@pytest.mark.parametrize(
    "form",
    [
        ["--header", "Authorization: {}"],
        ["--header=Authorization: {}"],
        ["-HAuthorization: {}"],
        ["-H", "X-Api-Key:{}"],
    ],
)
def test_header_credential_is_reported_once(
    tmp_path: Path, form: list[str], scheme: str, secret: str, rule: str
) -> None:
    args = ["-y", "mcp-remote@1.2.3", *(a.format(scheme + secret) for a in form)]

    result = scan_args(tmp_path, "npx", args)

    [finding] = result.active
    assert finding.rule_id == rule or scheme == "Bearer Bearer "
    assert_hidden(result, secret)


def test_header_with_a_reference_is_not_reported(tmp_path: Path) -> None:
    args = ["mcp-remote@1.2.3", "--header", "Authorization: Bearer ${TOKEN}"]

    assert scan_args(tmp_path, "npx", args).active == []


@pytest.mark.parametrize(
    "arg",
    [f"-HX-Api-Token: FAKEsecretpart99={STRONG}", f"-pFAKEsecretpart99:x={GITHUB}"],
)
def test_text_before_an_equals_sign_is_not_taken_for_a_flag_name(tmp_path: Path, arg: str) -> None:
    result = scan_args(tmp_path, "curl", [arg])

    assert result.active
    assert_hidden(result, "FAKEsecretpart99")


def test_docker_env_value_after_a_space_is_not_quoted_as_the_image(tmp_path: Path) -> None:
    result = scan_args(tmp_path, "docker", ["run", "--env", "API_KEY", STRONG, "img:1.0"])

    assert [f.rule_id for f in result.active] == ["AS101"]
    assert_hidden(result, STRONG)
