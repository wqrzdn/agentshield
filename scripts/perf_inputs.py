"""Synthetic input builders shared by measure_perf.py and the performance budget test."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def build_big_config(path: Path, servers: int) -> None:
    entries: dict[str, Any] = {}
    for i in range(servers):
        kind = i % 4
        if kind == 0:
            entries[f"s{i}"] = {"command": "npx", "args": ["some-pkg", "--flag"]}
        elif kind == 1:
            entries[f"s{i}"] = {
                "command": "uvx",
                "args": [f"pkg{i}==1.0.0"],
                "env": {"API_KEY": "${API_KEY}"},
            }
        elif kind == 2:
            entries[f"s{i}"] = {"url": f"http://example.com/{i}", "headers": {"X": "y"}}
        else:
            entries[f"s{i}"] = {"command": "sh", "args": ["-c", "echo hi"]}
    path.write_text(json.dumps({"mcpServers": entries}, indent=2), encoding="utf-8")


def build_tree(root: Path, dirs: int) -> None:
    for i in range(dirs):
        d = root / f"d{i // 20}" / f"p{i}"
        d.mkdir(parents=True)
        (d / "README.md").write_text("x\n", encoding="utf-8")
        (d / "mod.py").write_text("x = 1\n", encoding="utf-8")
        if i % 10 == 0:
            (d / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"a": {"command": "npx", "args": ["pkg"]}}}),
                encoding="utf-8",
            )
