"""Secrets in places no secret rule reads must not be quoted by other findings."""

import json
from pathlib import Path

import pytest

from agentshield.reporters import render_json, render_sarif, render_text
from agentshield.scan import ScanResult, scan_path

PLAIN = "examplefakepw"
GITHUB = "ghp_EXAMPLE0000q7Zk9mP2vX4tR8"


def scan_server(tmp_path: Path, server: dict, name: str = "s") -> ScanResult:
    config = {"mcpServers": {name: server}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    return scan_path(tmp_path)


def assert_hidden(result: ScanResult, secret: str) -> None:
    assert result.active
    for render in (render_text, render_json, render_sarif):
        assert secret not in render(result)


@pytest.mark.parametrize("secret", [PLAIN, GITHUB])
@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("npx", ["--auth", "{}", "pkg"]),
        ("npx", ["-y", "--auth", "{}", "pkg"]),
        ("cmd", ["/c", "npx", "--auth", "{}", "pkg"]),
        ("uvx", ["--auth", "{}", "pkg"]),
        ("docker", ["run", "--auth", "{}", "img:1.0"]),
        ("docker", ["run", "-X", "{}", "img:1.0"]),
        ("docker", ["run", "--rm", "NAME={}"]),
    ],
)
def test_value_of_an_unknown_option_is_not_quoted(
    tmp_path: Path, command: str, args: list[str], secret: str
) -> None:
    result = scan_server(tmp_path, {"command": command, "args": [a.format(secret) for a in args]})

    assert "AS101" in [f.rule_id for f in result.active]
    assert_hidden(result, secret)


@pytest.mark.parametrize(
    ("command", "args", "name"),
    [
        ("npx", ["-y", "--registry", "https://r.example", "pkg"], "'pkg'"),
        ("npx", ["--unknown=1", "pkg"], "'pkg'"),
        ("npm", ["exec", "--yes", "--", "pkg"], "'pkg'"),
        ("uv", ["tool", "run", "pkg"], "'pkg'"),
        ("yarn", ["dlx", "pkg"], "'pkg'"),
        ("bun", ["x", "pkg"], "'pkg'"),
        ("pnpx", ["pkg"], "'pkg'"),
        ("uvx", ["--unknown", "x", "--from", "pkg", "tool"], "[name not shown"),
        ("docker", ["run", "-it", "--rm", "img"], "'img'"),
        ("docker", ["run", "--unknown", "x", "--", "img"], "[name not shown"),
        ("docker", ["run", "--unknown=x", "--", "img"], "'img'"),
    ],
)
def test_package_name_is_quoted_when_it_is_certain(
    tmp_path: Path, command: str, args: list[str], name: str
) -> None:
    result = scan_server(tmp_path, {"command": command, "args": args})

    assert name in next(f.message for f in result.active if f.rule_id == "AS101")


def test_bundled_docker_flags_are_split(tmp_path: Path) -> None:
    secret = "EXAMPLEq7Zk9mP2vX4t"  # noqa: S105
    args = ["run", "-ie", f"API_TOKEN={secret}", "-itv", "/:/host", "img:1.0"]

    result = scan_server(tmp_path, {"command": "docker", "args": args})

    assert sorted(f.rule_id for f in result.active) == ["AS002", "AS105"]
    assert_hidden(result, secret)


@pytest.mark.parametrize("url", ["http://admin:12345/x@h.com/mcp", "http://12345/x@h.com:9000/"])
def test_url_password_with_an_unencoded_slash_is_not_quoted(tmp_path: Path, url: str) -> None:
    result = scan_server(tmp_path, {"url": url})

    assert "AS301" in [f.rule_id for f in result.active]
    assert_hidden(result, "12345")


def test_token_used_as_a_name_is_redacted(tmp_path: Path) -> None:
    server = {"command": "npx", "args": ["pkg"], "env": {GITHUB: None}}

    result = scan_server(tmp_path, server, name=GITHUB)

    assert sorted(f.rule_id for f in result.active) == ["AS101", "AS902"]
    assert_hidden(result, GITHUB)
