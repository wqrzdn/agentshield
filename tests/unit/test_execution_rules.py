"""AS101-AS105: execution and supply-chain rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentshield.findings import Severity
from agentshield.loader import load_config
from agentshield.rules import RuleContext, run_rules
from agentshield.rules.execution import command_name, docker_image_unpinned

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rules"


def _servers(rule_id: str, name: str = "positive.json") -> dict[str, list]:
    config = load_config(FIXTURES / rule_id / name)
    result: dict[str, list] = {}
    for finding in run_rules(RuleContext(config, name)):
        if finding.rule_id == rule_id and finding.server is not None:
            result.setdefault(finding.server, []).append(finding)
    return result


@pytest.mark.parametrize(
    ("rule_id", "expected"),
    [
        ("AS101", set("abcdefgh")),
        ("AS102", {"a", "b"}),
        ("AS103", set("abcde")),
        ("AS104", set("abcde")),
        ("AS105", set("abcdef")),
    ],
)
def test_every_positive_server_is_flagged(rule_id: str, expected: set[str]) -> None:
    assert set(_servers(rule_id)) == expected


@pytest.mark.parametrize("rule_id", ["AS101", "AS102", "AS103", "AS104", "AS105"])
def test_negative_fixture_has_no_findings(rule_id: str) -> None:
    assert _servers(rule_id, "negative.json") == {}


def test_as101_points_at_the_package_argument() -> None:
    (finding,) = _servers("AS101")["b"]
    assert finding.json_pointer == "/mcpServers/b/args/1"
    assert finding.severity is Severity.MEDIUM
    assert "^1.2.0" in finding.message


def test_as101_docker_points_at_image() -> None:
    (finding,) = _servers("AS101")["g"]
    assert finding.json_pointer == "/mcpServers/g/args/5"


def test_as102_points_at_flag_and_is_separate_from_as101() -> None:
    (finding,) = _servers("AS102")["a"]
    assert finding.json_pointer == "/mcpServers/a/args/0"


def test_as103_encoded_command_is_high_severity_and_hides_script() -> None:
    servers = _servers("AS103")
    (encoded,) = servers["e"]
    assert encoded.severity is Severity.HIGH
    assert "RkFLRTAwMDA" not in encoded.message
    (plain,) = servers["a"]
    assert plain.severity is Severity.MEDIUM
    assert "cd /srv" not in plain.message


def test_as104_message_does_not_quote_the_script() -> None:
    (finding,) = _servers("AS104")["a"]
    assert "example.com" not in finding.message
    assert finding.json_pointer == "/mcpServers/a/args/1"


def test_as105_severities_and_pointers() -> None:
    servers = _servers("AS105")
    assert servers["a"][0].severity is Severity.HIGH
    assert servers["b"][0].json_pointer == "/mcpServers/b/args/2"
    assert servers["c"][0].severity is Severity.MEDIUM
    assert servers["d"][0].severity is Severity.MEDIUM
    assert servers["e"][0].severity is Severity.HIGH
    assert servers["f"][0].severity is Severity.HIGH  # Windows drive root, glued -v form


def _single(tmp_path: Path, server: str) -> list:
    path = tmp_path / "c.json"
    path.write_text('{"mcpServers": {"s": ' + server + "}}", encoding="utf-8")
    return run_rules(RuleContext(load_config(path), "c.json"))


@pytest.mark.parametrize(
    "server",
    [
        '{"command": "C:\\\\Program Files\\\\nodejs\\\\NPX.CMD", "args": ["pkg"]}',
        '{"command": "npx", "args": ["--registry", "https://r.example", "pkg"]}',
        '{"command": "npx", "args": ["--package=pkg@^1", "cmd"]}',
        '{"command": "uvx", "args": ["--python", "3.12", "pkg"]}',
    ],
)
def test_runner_variants_are_detected(tmp_path: Path, server: str) -> None:
    assert [f.rule_id for f in _single(tmp_path, server) if f.rule_id == "AS101"] == ["AS101"]


@pytest.mark.parametrize(
    "server",
    [
        '{"command": "npx", "args": ["--registry", "https://r.example", "pkg@1.0.0"]}',
        '{"command": "npx", "args": ["-p", "pkg@1.0.0", "cmd"]}',
        '{"command": "npx", "args": ["${PKG}"]}',
        '{"command": "npx", "args": ["github:owner/repo"]}',
        '{"command": "uvx", "args": ["--python", "3.12", "pkg==1.0"]}',
        '{"command": "docker", "args": ["run", "${IMAGE}"]}',
        '{"command": "docker", "args": ["ps"]}',
        '{"command": "docker", "args": ["run"]}',
        '{"command": "npx"}',
    ],
)
def test_pinned_or_unjudgeable_runners_are_not_flagged(tmp_path: Path, server: str) -> None:
    assert [f for f in _single(tmp_path, server) if f.rule_id.startswith("AS1")] == []


def test_docker_value_flags_do_not_hide_the_image(tmp_path: Path) -> None:
    server = (
        '{"command": "docker", "args": ["run", "-i", "--memory", "512m", "-p", "80:80", "img"]}'
    )
    (finding,) = [f for f in _single(tmp_path, server) if f.rule_id == "AS101"]
    assert finding.json_pointer == "/mcpServers/s/args/6"


def test_command_name_and_image_helpers() -> None:
    assert command_name("C:\\x\\NPX.CMD") == "npx"
    assert command_name("/usr/bin/uvx") == "uvx"
    assert command_name(None) == ""
    assert docker_image_unpinned("img")
    assert docker_image_unpinned("img:latest")
    assert docker_image_unpinned("reg:5000/img")
    assert not docker_image_unpinned("reg:5000/img:1")
    assert not docker_image_unpinned("img@sha256:abc")
