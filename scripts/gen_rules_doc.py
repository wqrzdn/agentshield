"""Regenerate docs/RULES.md from the rule registry."""

from __future__ import annotations

from pathlib import Path

from agentshield.rules_doc import render_rules_markdown

target = Path(__file__).resolve().parent.parent / "docs" / "RULES.md"
target.write_text(render_rules_markdown(), encoding="utf-8", newline="\n")
print(f"wrote {target}")
