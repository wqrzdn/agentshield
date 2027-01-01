"""Measure scan time on synthetic inputs (used for docs/PERFORMANCE.md)."""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

from agentshield.scan import scan_path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from perf_inputs import build_big_config, build_tree


def timed(path: Path) -> tuple[float, int]:
    start = time.perf_counter()
    result = scan_path(path)
    return time.perf_counter() - start, len(result.findings)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        big = root / "big.mcp.json"
        for n in (100, 1000, 5000):
            build_big_config(big, n)
            secs, found = timed(big)
            print(f"{n} servers: {secs:.3f}s, {found} findings, {big.stat().st_size} bytes")
        tree = root / "tree"
        tree.mkdir()
        build_tree(tree, 2000)
        secs, found = timed(tree)
        print(f"tree of 2000 project dirs: {secs:.3f}s, {found} findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
