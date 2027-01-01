"""Names quoted in findings must not carry a secret, and ordinary values are not secrets."""

import json
from pathlib import Path

import pytest

from agentshield.reporters import render_json, render_sarif, render_text
from agentshield.scan import ScanResult, scan_path

SECRET = "FAKEvR2mK9pLw4TzB8nYc"  # noqa: S105 - not a real one
JWT = "eyJhbGciOiJGQUtFIn0." + "eyJFWEFNUExF" + "a1B2" * 15 + ".FAKEsignature0000"


def scan(tmp_path: Path, **server: object) -> ScanResult:
    config = {"mcpServers": {"s": {"command": "x", **server}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    return scan_path(tmp_path)


def assert_hidden(result: ScanResult, secret: str) -> None:
    for render in (render_text, render_json, render_sarif):
        assert secret not in render(result)


@pytest.mark.parametrize("runner", ["npx", "uvx", "bunx"])
@pytest.mark.parametrize(
    "args",
    [
        [f"API_KEY={SECRET}", "pkg@1.0.0"],
        [f"DB_PASSWORD=={SECRET}", "pkg"],
        [f"DB_PASSWORD==7{SECRET}", "pkg"],
        [f"DB_PASSWORD>=1.0{SECRET}", "pkg"],
        [f"tavily-mcp --api-key {SECRET}"],
        [f"pkg@1 {SECRET}"],
        ["--package", f"--token={SECRET}", "pkg"],
        ["--from", f"-eAPI_KEY={SECRET}", "pkg"],
    ],
)
def test_text_that_is_not_a_package_name_is_not_quoted(
    tmp_path: Path, runner: str, args: list[str]
) -> None:
    result = scan(tmp_path, command=runner, args=args)

    assert result.active
    assert_hidden(result, SECRET)


@pytest.mark.parametrize(
    ("runner", "spec"),
    [
        ("npx", "@scope/pkg"),
        ("npx", "pkg@latest"),
        ("npx", "pkg@^1.2"),
        ("uvx", "pkg>=1.0,<2"),
        ("uvx", "pkg[cli,extra]==1.*"),
        ("uvx", "pkg~=1.4"),
        ("uvx", "pkg>=2.0rc1,!=2.1.dev3"),
    ],
)
def test_package_names_are_still_quoted(tmp_path: Path, runner: str, spec: str) -> None:
    [finding] = [
        f for f in scan(tmp_path, command=runner, args=[spec]).active if f.rule_id == "AS101"
    ]

    assert repr(spec) in finding.message


def test_token_used_as_a_repeated_key_is_hidden(tmp_path: Path) -> None:
    text = f'{{"mcpServers": {{"s": {{"command": "x", "env": {{"{JWT}": "1", "{JWT}": "2"}}}}}}}}'
    (tmp_path / ".mcp.json").write_text(text, encoding="utf-8")

    result = scan_path(tmp_path)

    assert [f.rule_id for f in result.active] == ["AS901"]
    assert_hidden(result, JWT[:30])


def test_token_used_as_a_server_name_is_hidden(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {JWT: 1}}), encoding="utf-8")

    result = scan_path(tmp_path)

    assert [f.rule_id for f in result.active] == ["AS902"]
    assert_hidden(result, JWT[:30])


def test_token_in_a_toml_error_is_hidden(tmp_path: Path) -> None:
    token = "ghp_" + "EXAMPLE0" * 5
    path = tmp_path / ".codex" / "config.toml"
    path.parent.mkdir()
    path.write_text(f"[mcp_servers.{token}]\n" * 2, encoding="utf-8")

    result = scan_path(tmp_path)

    assert "twice" in result.errors[0].message
    assert_hidden(result, token)


def test_vault_secret_id_is_reported(tmp_path: Path) -> None:
    env = {"VAULT_SECRET_ID": "3f2b8c1e-7a4d-4e9b-8c61-5d0f9a2b7e13"}

    assert [f.rule_id for f in scan(tmp_path, env=env).active] == ["AS002"]


def test_token_in_the_command_is_reported_and_hidden(tmp_path: Path) -> None:
    token = "ghp_" + "EXAMPLE0" * 5
    result = scan(tmp_path, command=f"GITHUB_TOKEN={token} npx x")

    assert [(f.rule_id, f.json_pointer) for f in result.active] == [
        ("AS001", "/mcpServers/s/command")
    ]
    assert_hidden(result, token)


@pytest.mark.parametrize(
    "name", ["COSMOS_PRIMARY_KEY", "AZURE_SEARCH_INDEX_KEY", "REDIS_CACHE_KEY"]
)
def test_cloud_keys_are_reported(tmp_path: Path, name: str) -> None:
    assert [f.rule_id for f in scan(tmp_path, env={name: SECRET}).active] == ["AS002"]


@pytest.mark.parametrize(
    "args",
    [
        ["--tls-key", "config/certs/server-key.pem"],
        ["--key", "certs\\client-private.pem"],
        ["--ssh-key", "id_ed25519_github_work"],
        ["--project-key", "acme-corp_billing-service"],
        ["--token-id", "3f2b8c1e-7a4d-4e9b-8c61-5d0f9a2b7e13"],
        ["--project", "sk-learn-experiments-dashboard"],
    ],
)
def test_paths_and_identifiers_are_not_secrets(tmp_path: Path, args: list[str]) -> None:
    assert scan(tmp_path, args=args).active == []


@pytest.mark.parametrize("args", [["--command", "x"], ["--command=x"]])
def test_fish_long_command_option_is_an_inline_shell(tmp_path: Path, args: list[str]) -> None:
    assert [f.rule_id for f in scan(tmp_path, command="fish", args=args).active] == ["AS103"]
