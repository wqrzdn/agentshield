"""Output formats and exit codes. All reporters are pure functions of a ScanResult and
produce deterministic output (findings are sorted by file, position, rule, pointer)."""

from __future__ import annotations

from agentshield.reporters.exit_codes import (
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_USAGE,
    FAIL_ON_CHOICES,
    exit_code,
)
from agentshield.reporters.json_report import JSON_SCHEMA_VERSION, render_json
from agentshield.reporters.sarif import render_sarif
from agentshield.reporters.text import printable, render_text

__all__ = [
    "EXIT_FINDINGS",
    "EXIT_OK",
    "EXIT_USAGE",
    "FAIL_ON_CHOICES",
    "JSON_SCHEMA_VERSION",
    "exit_code",
    "printable",
    "render_json",
    "render_sarif",
    "render_text",
]
