"""Identical calls in one source file must stay distinct to baselines and SARIF."""

import json
from pathlib import Path

import pytest

from agentshield.baseline import apply_baseline, load_baseline
from agentshield.findings import compute_fingerprint
from agentshield.reporters.json_report import render_json
from agentshield.scan import ScanResult, scan_path

PYTHON_CALL = "os.system(cmd)\n"
NODE_CALL = "exec(cmd);\n"
SOURCES = {
    "server.py": ("python", "import os\n", PYTHON_CALL),
    "server.js": ("node", 'const { exec } = require("child_process");\n', NODE_CALL),
}


def scan_script(tmp_path: Path, script: str, body: str) -> ScanResult:
    command = SOURCES[script][0]
    config = {"mcpServers": {"s": {"command": command, "args": [script]}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    (tmp_path / script).write_text(body, encoding="utf-8")
    return scan_path(tmp_path)


def fingerprints(result: ScanResult) -> list[str]:
    return [finding.fingerprint for finding in result.active]


@pytest.mark.parametrize("script", SOURCES)
def test_identical_calls_get_distinct_fingerprints_that_ignore_line_numbers(
    tmp_path: Path, script: str
) -> None:
    _, header, call = SOURCES[script]

    before = scan_script(tmp_path, script, header + call * 3)
    after = scan_script(tmp_path, script, "\n\n" + header + "\n" + (call + "\n\n") * 3)

    assert len(set(fingerprints(before))) == 3
    assert fingerprints(after) == fingerprints(before)


@pytest.mark.parametrize("script", SOURCES)
def test_baseline_with_one_call_reports_the_second(tmp_path: Path, script: str) -> None:
    _, header, call = SOURCES[script]
    report = tmp_path / "baseline.json"
    report.write_text(render_json(scan_script(tmp_path, script, header + call)), encoding="utf-8")

    result = apply_baseline(
        scan_script(tmp_path, script, header + call + call), load_baseline(report)
    )

    [finding] = result.active
    assert finding.line == 3


def test_first_call_keeps_the_fingerprint_older_baselines_hold(tmp_path: Path) -> None:
    _, header, call = SOURCES["server.py"]

    first = fingerprints(scan_script(tmp_path, "server.py", header + call + call))[0]

    old = compute_fingerprint("AS401", "server.py", "/mcpServers/s/args/0", "s|os.system()")
    assert first == old
