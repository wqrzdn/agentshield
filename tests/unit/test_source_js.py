"""AS405/AS406: heuristic JS/TS source scan (low confidence by design)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentshield.findings import Confidence, Finding
from agentshield.loader import load_config
from agentshield.rules import RuleContext, run_rules
from agentshield.rules.source import MAX_SOURCE_BYTES
from agentshield.rules.source_js import mask, scan_js

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "rules"


def _whats(src: str) -> list[tuple[str, str]]:
    return [(h.rule_id, h.what) for h in scan_js(src)]


def test_template_string_exec_is_flagged() -> None:
    src = 'const { exec } = require("child_process");\nexec(`ls ${x}`);\n'
    hit = scan_js(src)[0]
    assert hit.rule_id == "AS405"
    assert (hit.line, hit.column) == (2, 1)


@pytest.mark.parametrize(
    "src",
    [
        'const { exec } = require("child_process");\nexec("ls");\n',
        'const { exec } = require("child_process");\nexec(`ls`);\n',
        'const { execFile } = require("child_process");\nexecFile("ls", [x]);\n',
        'const { exec } = require("child_process");\n// exec(`ls ${x}`)\n',
        'const { exec } = require("child_process");\n/* exec(x) */\n',
        "const s = 'exec(`ls ${x}`)';\n",
        "exec(`ls ${x}`);\n",  # not imported from child_process
        "const o = { exec() {} };\no.exec(`ls ${x}`);\n",
        "eval('1');\n",
        "new Function('a', 'return a');\n",
        "evaluate(x);\nobj.eval(x);\n",
    ],
)
def test_negatives(src: str) -> None:
    assert scan_js(src) == []


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        ('import { exec as sh } from "node:child_process";\nsh(cmd);\n', "exec"),
        ('import * as cp from "child_process";\ncp.execSync("a" + b);\n', "execSync"),
        ('import cp from "child_process";\ncp.exec(cmd);\n', "exec"),
        ('require("child_process").exec(cmd);\n', "exec"),
        ('const { spawn } = require("child_process");\nspawn(c, [], { shell: true });\n', "spawn"),
        ('const { exec } = require("child_process");\nexec(f(a, b), cb);\n', "exec"),
        ('const { exec: run } = require("child_process");\nrun(cmd);\n', "exec"),
        ('import { exec as run } from "child_process";\nrun(cmd);\n', "exec"),
    ],
)
def test_import_styles(src: str, expected: str) -> None:
    found = _whats(src)
    assert len(found) == 1
    assert found[0][0] == "AS405"
    assert expected in found[0][1]


def test_spawn_without_shell_true_is_not_flagged() -> None:
    src = 'const { spawn } = require("child_process");\nspawn(c, [], { shell: false });\n'
    assert scan_js(src) == []


def test_eval_and_new_function() -> None:
    found = _whats("eval(x);\nconst f = new Function('a', body);\n")
    assert [r for r, _ in found] == ["AS406", "AS406"]


def test_comment_masking_keeps_offsets_and_strings() -> None:
    src = "a // c\nb /* x\ny */ c '//not'\n"
    masked = mask(src)[0]
    assert len(masked) == len(src)
    assert masked.count("\n") == src.count("\n")
    assert "'//not'" in masked
    assert "x" not in masked.split("\n")[1]


def test_hostile_text_never_raises() -> None:
    for src in ["exec(" * 50_000, "`" * 10_000, "(" * 100_000, "\x00" * 10, ""]:
        scan_js(src)
    scan_js('const { exec } = require("child_process");\n' + "exec(" * 20_000)


def _scan(name: str, which: str) -> dict[str, list[Finding]]:
    config = load_config(FIXTURES / name / f"{which}.json")
    out: dict[str, list[Finding]] = {}
    for f in run_rules(RuleContext(config, f"{which}.json")):
        if f.rule_id == name and f.server is not None:
            out.setdefault(f.server, []).append(f)
    return out


@pytest.mark.parametrize("rule_id", ["AS405", "AS406"])
def test_fixtures_both_ways_and_low_confidence(rule_id: str) -> None:
    pos = _scan(rule_id, "positive")
    assert pos, f"{rule_id} positive fixture produced nothing"
    assert all(f.confidence == Confidence.LOW for items in pos.values() for f in items)
    assert _scan(rule_id, "negative") == {}


def test_ts_fixture_and_launcher_variants() -> None:
    pos = _scan("AS405", "positive")
    assert {"a", "b", "c"} <= set(pos)
    assert all(f.file.endswith(".ts") for f in pos["b"])


def test_oversized_js_is_reported_by_as404(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_bytes(b"x" * (MAX_SOURCE_BYTES + 1))
    cfg = {"mcpServers": {"s": {"command": "node", "args": ["server.js"]}}}
    (tmp_path / "c.json").write_text(json.dumps(cfg), encoding="utf-8")
    findings = run_rules(RuleContext(load_config(tmp_path / "c.json"), "c.json"))
    assert "AS404" in {f.rule_id for f in findings}
