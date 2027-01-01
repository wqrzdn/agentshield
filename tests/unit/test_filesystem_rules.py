"""AS201-AS203: filesystem and permission rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentshield.findings import Severity
from agentshield.loader import load_config
from agentshield.rules import RuleContext, run_rules
from agentshield.rules.filesystem import classify_broad_path, sensitive_path_kind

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
        ("AS201", set("abcdefghijk")),
        ("AS202", set("abcdefghi")),
        ("AS203", set("abcdef")),
    ],
)
def test_every_positive_server_is_flagged(rule_id: str, expected: set[str]) -> None:
    assert set(_servers(rule_id)) == expected


@pytest.mark.parametrize("rule_id", ["AS201", "AS202", "AS203"])
def test_negative_fixture_has_no_findings(rule_id: str) -> None:
    assert _servers(rule_id, "negative.json") == {}


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("/", "root"),
        ("//", "root"),
        ("/.", "root"),
        ("/srv/..", "root"),
        ("/mnt/c", "root"),
        ("C:", "root"),
        ("c:\\", "root"),
        ("C:/", "root"),
        ("C:\\Windows\\..", "root"),
        ("~", "home"),
        ("~/", "home"),
        ("$HOME", "home"),
        ("${HOME}/", "home"),
        ("${env:USERPROFILE}", "home"),
        ("%USERPROFILE%\\", "home"),
        ("/root", "home"),
        ("/home", "home"),
        ("/Users/bob/", "home"),
        ("C:\\Users\\bob", "home"),
        ("~/work/..", "home"),
        ("./", None),
        (".", None),
        ("src", None),
        ("~/work", None),
        ("$HOME/work", None),
        ("/home/bob/work", None),
        ("C:\\Users\\bob\\work", None),
        ("/usr/local", None),
        ("", None),
        ("~bob", None),
    ],
)
def test_classify_broad_path(path: str, kind: str | None) -> None:
    assert classify_broad_path(path) == kind


def test_sensitive_path_matches_whole_segments_only() -> None:
    assert sensitive_path_kind("~/.ssh/id_ed25519") == "SSH keys"
    assert sensitive_path_kind("C:\\Users\\a\\.aws\\credentials") == "AWS credentials"
    assert sensitive_path_kind("/x/.ssh:/root/.ssh:ro") == "SSH keys"
    assert sensitive_path_kind("type=bind,source=/home/a/.kube,target=/k") == (
        "Kubernetes credentials"
    )
    assert sensitive_path_kind("my.ssh") is None
    assert sensitive_path_kind("https://example.com/.aws/x") is None
    assert sensitive_path_kind(".envrc") is None
    assert sensitive_path_kind(".env.sample") is None
    assert sensitive_path_kind("C") is None


def test_as201_pointer_and_severity() -> None:
    findings = _servers("AS201")
    (root,) = findings["a"]
    assert root.json_pointer == "/mcpServers/a/args/2"
    assert root.severity is Severity.HIGH
    (home,) = findings["b"]
    assert home.severity is Severity.MEDIUM
    (flag,) = findings["h"]
    assert flag.json_pointer == "/mcpServers/h/args/2"
    (volume,) = findings["i"]
    assert volume.json_pointer == "/mcpServers/i/args/2"


def test_as201_does_not_duplicate_as105_for_docker_root_mount(tmp_path: Path) -> None:
    path = tmp_path / "c.json"
    path.write_text(
        '{"mcpServers":{"a":{"command":"docker","args":["run","-v","/:/host","img:1"]}}}',
        encoding="utf-8",
    )
    ids = {f.rule_id for f in run_rules(RuleContext(load_config(path), "c.json"))}
    assert "AS105" in ids
    assert "AS201" not in ids


def test_as202_points_at_the_argument() -> None:
    (finding,) = _servers("AS202")["b"]
    assert finding.json_pointer == "/mcpServers/b/args/2"
    assert finding.severity is Severity.HIGH


def test_as203_severities_and_pointers() -> None:
    findings = _servers("AS203")
    (env,) = findings["a"]
    assert env.json_pointer == "/mcpServers/a/env/AWS_SECRET_ACCESS_KEY"
    assert env.severity is Severity.MEDIUM
    (dotenv,) = findings["e"]
    assert dotenv.severity is Severity.LOW
    assert findings["d"][0].severity is Severity.MEDIUM
