"""AS001-AS003: secret detection, placeholders, redaction."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from agentshield.loader import load_config
from agentshield.rules import RuleContext, run_rules
from agentshield.rules.secrets import (
    credential_like_name,
    is_placeholder,
    shannon_entropy,
    url_credentials,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rules"

# Every fake secret in the AS00x positive fixtures. None may appear in any output.
FAKE_SECRETS = [
    "AKIAEXAMPLE0000FAKE1",
    "ghp_EXAMPLEFAKE0000EXAMPLEFAKE0000abcd",
    "xoxb-EXAMPLE-0000-FAKE-0000",
    "sk-EXAMPLEFAKE0000abcdefghijkl",
    "FAKE0000",
    "eyJFAKE0000abc.eyJEXAMPLE0000.FAKE0000sig",
    "EXAMPLEFAKE0000q7Zr9Lm2Xv4Wp",
    "EXAMPLEFAKE0000q7Zr9Lm2Xv",
    "EXAMPLEFAKE0000q7Zr",
    "EXAMPLEFAKE0000",
]


def _findings(rule_id: str, name: str = "positive.json") -> list:
    config = load_config(FIXTURES / rule_id / name)
    return [f for f in run_rules(RuleContext(config, name)) if f.rule_id == rule_id]


def test_as001_flags_each_format_at_the_right_pointer() -> None:
    pointers = {f.json_pointer for f in _findings("AS001")}
    assert pointers == {
        "/mcpServers/aws/env/AWS_ACCESS_KEY_ID",
        "/mcpServers/gh/env/X",
        "/mcpServers/slack/args/1",
        "/mcpServers/llm/env/K",
        "/mcpServers/key/env/PEM",
        "/mcpServers/jwt/headers/X-Session",
    }


def test_as002_flags_arg_env_and_bearer_header() -> None:
    pointers = {f.json_pointer for f in _findings("AS002")}
    assert pointers == {
        "/mcpServers/svc/args/0",
        "/mcpServers/svc/env/SERVICE_SECRET",
        "/mcpServers/remote/headers/Authorization",
    }


def test_as003_flags_userinfo_and_query() -> None:
    pointers = {f.json_pointer for f in _findings("AS003")}
    assert pointers == {"/mcpServers/db/args/0", "/mcpServers/remote/url"}


def test_rules_do_not_double_report_one_value() -> None:
    config = load_config(FIXTURES / "AS001" / "positive.json")
    per_pointer: dict[str, set[str]] = {}
    for finding in run_rules(RuleContext(config, "p.json")):
        per_pointer.setdefault(finding.json_pointer, set()).add(finding.rule_id)
    assert all(len(ids) == 1 for ids in per_pointer.values())


def test_full_secret_appears_in_no_output() -> None:
    outputs: list[str] = []
    for rule_id in ("AS001", "AS002", "AS003"):
        for finding in _findings(rule_id):
            outputs.append(json.dumps(dataclasses.asdict(finding)))
            outputs.append(repr(finding))
            outputs.append(finding.message)
    assert outputs
    blob = "\n".join(outputs)
    for secret in FAKE_SECRETS:
        assert secret not in blob
    # The redacted form is shown instead.
    assert "[redacted," in blob


def test_fingerprint_does_not_depend_on_line_numbers(tmp_path: Path) -> None:
    body = '{"mcpServers": {"a": {"command": "c", "env": {"K": "AKIAEXAMPLE0000FAKE1"}}}}'
    one = tmp_path / "one.json"
    one.write_text(body, encoding="utf-8")
    two = tmp_path / "two.json"
    two.write_text("\n\n\n" + body.replace(", ", ",\n  "), encoding="utf-8")

    def prints(path: Path) -> list[str]:
        cfg = load_config(path)
        return [f.fingerprint for f in run_rules(RuleContext(cfg, "x.json"))]

    assert prints(one) == prints(two) != []


@pytest.mark.parametrize(
    "value",
    ["", "  ", "${TOKEN}", "${env:TOKEN}", "${input:key}", "$TOKEN", "%TOKEN%", "{{ token }}",
     "<your-key>", "[token]", "xxx", "XXXXXXXX", "changeme", "ChangeMe", "your-api-key"],
)  # fmt: skip
def test_placeholders_and_references(value: str) -> None:
    assert is_placeholder(value)


def test_real_looking_value_is_not_placeholder() -> None:
    assert not is_placeholder("EXAMPLEFAKE0000q7Zr9Lm2Xv4Wp")


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("API_KEY", True),
        ("githubToken", True),
        ("Authorization", True),
        ("DB_PASSWORD", True),
        ("x-api-key", True),
        ("DB_PWD", True),
        ("TOKEN_FILE", False),
        ("DEBUG", False),
        ("NODE_ENV", False),
        ("PATH", False),
    ],
)
def test_credential_like_name(name: str, expected: bool) -> None:
    assert credential_like_name(name) is expected


def test_entropy_threshold_separates_words_from_random() -> None:
    assert shannon_entropy("aaaaaaaaaaaaaaaa") == 0.0
    assert shannon_entropy("abcdefghijklmnop") == 4.0
    assert shannon_entropy("") == 0.0


def test_url_credentials_handles_malformed_urls() -> None:
    assert url_credentials("http://[bad") == []
    assert url_credentials("not a url") == []
    assert url_credentials("https://u:p4ssw0rd@h/") == [("password in URL userinfo", "p4ssw0rd")]


def test_secret_rules_never_crash_on_odd_values(tmp_path: Path) -> None:
    path = tmp_path / "odd.json"
    path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "s": {
                        "command": "c",
                        "args": ["--token", "--key=", "=", "-", "http://:@/?=&&%zz"],
                        "env": {"": "", "TOKEN": "\u0000" * 20},
                        "headers": {"Authorization": "Bearer "},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    run_rules(RuleContext(load_config(path), "odd.json"))
