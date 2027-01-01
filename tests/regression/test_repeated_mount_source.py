"""``--mount`` takes its last ``source=``/``src=`` value in the filesystem rules."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentshield.loader import load_config
from agentshield.rules import RuleContext, run_rules


@pytest.mark.parametrize("key", ["source", "src"])
@pytest.mark.parametrize(
    ("first", "last", "flagged"),
    [("/home/alice", "/srv/data", False), ("/srv/data", "/home/alice", True)],
)
def test_home_mount_is_judged_by_the_last_source(
    tmp_path: Path, key: str, first: str, last: str, flagged: bool
) -> None:
    mount = f"type=bind,{key}={first},{key}={last},target=/data"
    server = {"command": "docker", "args": ["run", "--mount", mount, "img:1.0"]}
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {"s": server}}), encoding="utf-8")

    findings = run_rules(RuleContext(load_config(path), "mcp.json"))

    assert ("AS201" in {f.rule_id for f in findings}) is flagged
