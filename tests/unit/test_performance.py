"""Slow-marked performance budgets. Budgets are ~50x the measured times (docs/PERFORMANCE.md)
so they catch accidental quadratic behaviour, not machine noise."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from agentshield.scan import scan_path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from perf_inputs import build_big_config, build_tree

pytestmark = pytest.mark.slow


def _elapsed(path: Path) -> tuple[float, int]:
    start = time.perf_counter()
    result = scan_path(path)
    return time.perf_counter() - start, len(result.findings)


def test_thousand_server_config_within_budget(tmp_path: Path) -> None:
    cfg = tmp_path / ".mcp.json"
    build_big_config(cfg, 1000)
    secs, found = _elapsed(cfg)
    assert found == 750
    assert secs < 3.0


def test_scaling_is_not_quadratic(tmp_path: Path) -> None:
    small, large = tmp_path / "small" / ".mcp.json", tmp_path / "large" / ".mcp.json"
    small.parent.mkdir()
    large.parent.mkdir()
    build_big_config(small, 500)
    build_big_config(large, 4000)  # 8x the servers
    t_small, _ = _elapsed(small)
    t_large, _ = _elapsed(large)
    # linear would be ~8x; allow 40x for noise on tiny timings before flagging
    assert t_large < max(t_small, 0.01) * 40


def test_large_directory_tree_within_budget(tmp_path: Path) -> None:
    build_tree(tmp_path, 2000)
    secs, found = _elapsed(tmp_path)
    assert found == 200
    assert secs < 5.0
