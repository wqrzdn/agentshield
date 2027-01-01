"""AS301-AS304: network rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentshield.findings import Finding, Severity
from agentshield.loader import load_config
from agentshield.rules import RuleContext, run_rules
from agentshield.rules.network import is_auth_header, parse_endpoint

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rules"
RULES = ("AS301", "AS302", "AS303", "AS304")


def _findings(rule_id: str, name: str = "positive.json") -> dict[str, list[Finding]]:
    config = load_config(FIXTURES / rule_id / name)
    result: dict[str, list[Finding]] = {}
    for finding in run_rules(RuleContext(config, name)):
        if finding.rule_id == rule_id and finding.server is not None:
            result.setdefault(finding.server, []).append(finding)
    return result


def _scan_text(tmp_path: Path, text: str) -> list[Finding]:
    path = tmp_path / "c.json"
    path.write_text(text, encoding="utf-8")
    return run_rules(RuleContext(load_config(path), "c.json"))


@pytest.mark.parametrize(
    ("rule_id", "expected"),
    [
        ("AS301", set("abcd")),
        ("AS302", set("abcd")),
        ("AS303", set("abcd")),
        ("AS304", set("abcdefgh")),
    ],
)
def test_every_positive_server_is_flagged(rule_id: str, expected: set[str]) -> None:
    assert set(_findings(rule_id)) == expected


@pytest.mark.parametrize("rule_id", RULES)
def test_negative_fixture_has_no_findings(rule_id: str) -> None:
    assert _findings(rule_id, "negative.json") == {}


@pytest.mark.parametrize("rule_id", RULES)
def test_one_finding_per_positive_server(rule_id: str) -> None:
    for server, found in _findings(rule_id).items():
        assert len(found) == 1, (rule_id, server)


def test_pointers_and_locations() -> None:
    as301 = _findings("AS301")
    assert as301["a"][0].json_pointer == "/mcpServers/a/url"
    assert as301["a"][0].line == 3
    as302 = _findings("AS302")
    assert as302["a"][0].json_pointer == "/mcpServers/a/headers/Authorization"
    assert as302["c"][0].json_pointer == "/mcpServers/c/args/3"
    as304 = _findings("AS304")
    assert as304["a"][0].json_pointer == "/mcpServers/a/env/NODE_TLS_REJECT_UNAUTHORIZED"
    assert as304["e"][0].json_pointer == "/mcpServers/e/args/2"


def test_severities() -> None:
    assert _findings("AS301")["a"][0].severity is Severity.MEDIUM
    assert _findings("AS303")["a"][0].severity is Severity.LOW
    assert _findings("AS304")["a"][0].severity is Severity.MEDIUM


def test_as302_never_prints_the_credential() -> None:
    for found in _findings("AS302").values():
        text = found[0].message + repr(found[0])
        assert "FAKE-EXAMPLE-0000" not in text
        assert "FAKEEXAMPLE0000" not in text
        assert "redacted" in found[0].message


def test_as302_does_not_duplicate_secret_rules(tmp_path: Path) -> None:
    ids = [
        f.rule_id
        for f in _scan_text(
            tmp_path,
            '{"mcpServers":{"a":{"url":"https://x.example.com","headers":'
            '{"Authorization":"Bearer ghp_EXAMPLE0000000000000000000000FAKE"}}}}',
        )
    ]
    assert "AS001" in ids
    assert "AS302" not in ids


def test_as301_message_omits_userinfo_path_and_query(tmp_path: Path) -> None:
    found = [
        f
        for f in _scan_text(
            tmp_path,
            '{"mcpServers":{"a":{"url":"http://user:pw-EXAMPLE@mcp.example.com/p?token=FAKE0000"}}}',
        )
        if f.rule_id == "AS301"
    ]
    assert len(found) == 1
    assert "pw-EXAMPLE" not in found[0].message
    assert "FAKE0000" not in found[0].message


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://localhost:1/x", True),
        ("http://LOCALHOST./x", True),
        ("http://127.1.2.3/x", True),
        ("http://0.0.0.0:80/x", True),
        ("http://[::1]/x", True),
        ("http://a.localhost/x", True),
        ("http://localhost.example.com/x", False),
        ("http://10.0.0.5/x", False),
        ("http://127.0.0.1.example.com/x", False),
    ],
)
def test_loopback_detection(url: str, expected: bool) -> None:
    endpoint = parse_endpoint(url)
    assert endpoint is not None
    assert endpoint.is_loopback is expected


@pytest.mark.parametrize(
    "url", [None, "", "not a url", "${env:URL}", "http://", "http://h:99999999/"]
)
def test_parse_endpoint_tolerates_odd_input(url: str | None) -> None:
    parse_endpoint(url)  # must not raise


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Authorization", True),
        ("x-api-key", True),
        ("X-Auth-Token", True),
        ("Content-Type", False),
        ("Accept", False),
    ],
)
def test_is_auth_header(name: str, expected: bool) -> None:
    assert is_auth_header(name) is expected
