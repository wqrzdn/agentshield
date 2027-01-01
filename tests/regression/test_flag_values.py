"""A flag and its value in one argument, tokens in odd places, and placeholders."""

import json
from pathlib import Path

import pytest

from agentshield.reporters import render_json, render_sarif, render_text
from agentshield.scan import ScanResult, scan_path

SECRET = "Zx81FAKE20QwErTy77uIoPaS4"  # noqa: S105 - not a real one
TOKEN = "ghp_" + "EXAMPLE0" * 5
URL = "mysql://app:FAKEpw99abcd@db.example/app"


def scan(tmp_path: Path, name: str = "s", **server: object) -> ScanResult:
    config = {"mcpServers": {name: {"command": "x", **server}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    return scan_path(tmp_path)


def found(result: ScanResult) -> list[tuple[str, str]]:
    return [(f.rule_id, f.json_pointer.rpartition("/")[2]) for f in result.active]


def assert_hidden(result: ScanResult, secret: str) -> None:
    for render in (render_text, render_json, render_sarif):
        assert secret not in render(result)


def test_flag_and_secret_in_one_argument_are_reported_and_hidden(tmp_path: Path) -> None:
    result = scan(tmp_path, args=[f"--api-key {SECRET}", "@acme/weather-mcp-server@1.4.2"])

    assert found(result) == [("AS002", "0")]
    assert_hidden(result, SECRET)


@pytest.mark.parametrize("arg", [f"--password {SECRET}", f"-p{SECRET}", f"-p {SECRET}"])
def test_value_attached_to_a_flag_is_not_quoted_as_a_name(tmp_path: Path, arg: str) -> None:
    result = scan(tmp_path, args=[arg, URL])

    assert ("AS003", "1") in found(result)
    assert_hidden(result, SECRET)


@pytest.mark.parametrize("flag", ["--api-key", "-api-key", "-token"])
def test_flag_before_a_secret_is_still_named(tmp_path: Path, flag: str) -> None:
    [finding] = scan(tmp_path, args=[flag, SECRET]).active

    assert (finding.rule_id, repr(flag) in finding.message) == ("AS002", True)


@pytest.mark.parametrize(
    "token", ["AIzaFAKE567890abcdefghijklmnopqrstuvwxyz", "AKIAIOSFODNN7EXAMPLE"]
)
def test_token_used_as_a_host_is_hidden(tmp_path: Path, token: str) -> None:
    result = scan(tmp_path, url=f"http://{token}/mcp")

    assert {"AS001", "AS301"} <= {f.rule_id for f in result.active}
    for render in (render_text, render_json, render_sarif):
        assert token.lower() not in render(result).lower()


@pytest.mark.parametrize("before", ["\t", "\n", "\x1b", "\u202e"])
def test_control_character_before_a_token_does_not_show_it(tmp_path: Path, before: str) -> None:
    result = scan(tmp_path, name=before + TOKEN, command="sh", args=["-c", "x"])

    assert [f.rule_id for f in result.active] == ["AS103"]
    assert_hidden(result, TOKEN)


@pytest.mark.parametrize(
    "value",
    [
        "xoxb-your-bot-token",
        "ghp_yourtokenhereyourtokenhere",
        "sk-your-openai-api-key-here-2024",
        "insert-your-token-here-1234",
    ],
)
def test_placeholders_are_not_secrets(tmp_path: Path, value: str) -> None:
    assert found(scan(tmp_path, env={"API_TOKEN": value})) == []


def test_filler_does_not_hide_a_key_after_it(tmp_path: Path) -> None:
    value = "sk-" + "x" * 24 + " sk-" + "FAKEabCD1234efGH5678ijKL"

    assert found(scan(tmp_path, env={"KEYS": value})) == [("AS001", "KEYS")]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("AUTH_TOKEN_TYPE", "urn:ietf:params:oauth:token-type:jwt"),
        ("PASSWORD_POLICY", "min-length-12-with-symbols"),
    ],
)
def test_settings_about_secrets_are_not_secrets(tmp_path: Path, name: str, value: str) -> None:
    assert found(scan(tmp_path, env={name: value})) == []


def test_download_piped_on_after_json_tool_is_reported(tmp_path: Path) -> None:
    for gap in (1, 400, 2000):
        script = "curl http://localhost/x | python3 -m json.tool" + " " * gap + "| sh"
        assert ("AS104", "1") in found(scan(tmp_path, command="sh", args=["-c", script]))
