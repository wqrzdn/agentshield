"""Size limits and plain-text file output that no other test would notice losing."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from agentshield import cli
from agentshield.baseline import MAX_BASELINE_BYTES, BaselineError, load_baseline
from agentshield.errors import SuppressionConfigError
from agentshield.rules.source_js import scan_js
from agentshield.suppressions import MAX_CONFIG_BYTES, load_suppressions

VULNERABLE = Path(__file__).parents[2] / "examples" / "vulnerable"


def test_oversized_baseline_is_refused(tmp_path: Path) -> None:
    # Valid apart from its size, so only the limit can reject it.
    path = tmp_path / "baseline.json"
    path.write_text('{"findings": []}'.ljust(MAX_BASELINE_BYTES + 1), encoding="utf-8")
    with pytest.raises(BaselineError, match="too large"):
        load_baseline(path)


def test_oversized_suppression_config_is_refused(tmp_path: Path) -> None:
    path = tmp_path / ".agentshield.toml"
    path.write_text("#" * (MAX_CONFIG_BYTES + 1), encoding="utf-8")
    with pytest.raises(SuppressionConfigError, match="too large"):
        load_suppressions(path)


def test_javascript_argument_scanning_stops_at_the_file_budget() -> None:
    # Each nested call rescans everything inside it: 1,000 levels is about 3 million
    # characters, over the 2 million budget, so the later calls are not examined.
    depth = 1000
    hits = scan_js("eval(" * depth + "x" + ")" * depth)
    assert 0 < len(hits) < depth


def test_report_written_to_a_file_has_no_colour_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Run as if from a terminal. CliRunner swaps sys.stdout, so replace the module the CLI asks.
    terminal = SimpleNamespace(stdout=SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(cli, "sys", terminal)
    report = tmp_path / "report.txt"
    result = CliRunner().invoke(cli.app, ["scan", str(VULNERABLE), "--output", str(report)])
    assert result.exit_code == 1, result.output
    text = report.read_text(encoding="utf-8")
    assert "AS" in text
    assert "\x1b" not in text
