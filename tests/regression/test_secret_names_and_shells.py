"""Names and values that were wrongly reported, or wrongly passed over."""

import hashlib
import json
from pathlib import Path

import pytest

from agentshield.reporters import render_json, render_sarif, render_text
from agentshield.scan import scan_path

LITERAL = "FAKEq7Zk9Lm2Xw4Rt8Vb"


def rules(tmp_path: Path, **server: object) -> set[str]:
    config = {"mcpServers": {"s": {"command": "x", **server}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    return {f.rule_id for f in scan_path(tmp_path).active}


@pytest.mark.parametrize(
    "name", ["CACHE_KEY", "PARTITION_KEY", "STRIPE_PUBLISHABLE_KEY", "SORT_KEY", "SSH_PUBLIC_KEY"]
)
def test_keys_that_are_not_secret_are_not_reported(tmp_path: Path, name: str) -> None:
    assert rules(tmp_path, env={name: LITERAL}) == set()


@pytest.mark.parametrize("name", ["OPENAI_KEY", "CACHE_API_KEY", "CACHE_SECRET_KEY", "GITLAB_PAT"])
def test_secret_keys_are_still_reported(tmp_path: Path, name: str) -> None:
    assert rules(tmp_path, env={name: LITERAL}) == {"AS002"}


@pytest.mark.parametrize("length", [16, 32, 40, 64])
def test_random_hex_keys_are_reported(tmp_path: Path, length: int) -> None:
    env = {f"K{i}_TOKEN": hashlib.sha256(bytes([i])).hexdigest()[:length] for i in range(50)}
    config = {"mcpServers": {"s": {"command": "x", "env": env}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")

    assert len(scan_path(tmp_path).active) >= 49


@pytest.mark.parametrize("value", ["deadbeefdeadbeef", "0000000000000001", "aaaaaaaabbbbbbbb"])
def test_repetitive_hex_is_not_reported(tmp_path: Path, value: str) -> None:
    assert rules(tmp_path, env={"API_TOKEN": value}) == set()


def test_secret_in_name_value_argument_is_reported_and_hidden(tmp_path: Path) -> None:
    assert rules(tmp_path, command="env", args=[f"API_TOKEN={LITERAL}", "node"]) == {"AS002"}
    result = scan_path(tmp_path)
    for render in (render_text, render_json, render_sarif):
        assert LITERAL not in render(result)


@pytest.mark.parametrize("arg", ["API_TOKEN=${API_TOKEN}", "MODE=" + LITERAL, "a b=" + LITERAL])
def test_other_name_value_arguments_are_not_reported(tmp_path: Path, arg: str) -> None:
    assert rules(tmp_path, command="env", args=[arg, "node"]) == set()


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("bash", ["./run.sh", "-c", "x"]),
        ("bash", ["-e", "./run.sh", "-c", "x"]),
        ("bash", ["--", "-c"]),
        ("pwsh", ["-File", "run.ps1", "-c", "x"]),
        ("pwsh", ["./run.ps1", "-Command", "x"]),
    ],
)
def test_options_of_a_script_are_not_an_inline_shell(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    assert "AS103" not in rules(tmp_path, command=command, args=args)


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("bash", ["-euo", "pipefail", "-c", "x"]),
        ("bash", ["-o", "pipefail", "-c", "x"]),
        ("bash", ["+o", "history", "-c", "x"]),
        ("bash", ["--rcfile", "rc", "-c", "x"]),
        ("bash", ["--norc", "-lc", "x"]),
        ("fish", ["-C", "set x 1", "-c", "x"]),
        ("powershell", ["-ExecutionPolicy", "Bypass", "-Command", "x"]),
    ],
)
def test_inline_shell_after_options_is_reported(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    assert "AS103" in rules(tmp_path, command=command, args=args)


@pytest.mark.parametrize("value", ["CAP_SYS_ADMIN", "SYS_ADMIN", "all"])
def test_broad_container_capabilities_are_reported(tmp_path: Path, value: str) -> None:
    args = ["run", "--cap-add", value, "img:1.0"]

    assert rules(tmp_path, command="docker", args=args) == {"AS105"}


@pytest.mark.parametrize("call", ["getoutput", "getstatusoutput"])
def test_subprocess_shell_helpers_are_reported(tmp_path: Path, call: str) -> None:
    (tmp_path / "s.py").write_text(f"import subprocess\nsubprocess.{call}(cmd)\n", encoding="utf-8")

    assert rules(tmp_path, command="python3", args=["s.py"]) == {"AS401"}


@pytest.mark.parametrize("mark", ["/", "?", "#"])
def test_url_password_cut_short_by_a_delimiter_is_not_shown(tmp_path: Path, mark: str) -> None:
    rules(tmp_path, url=f"http://user:12{mark}FAKEpass@example.com:9999/mcp")
    result = scan_path(tmp_path)

    assert "AS301" in {f.rule_id for f in result.active}
    for render in (render_text, render_json, render_sarif):
        output = render(result)
        assert "FAKEpass" not in output
        assert "user:12" not in output
