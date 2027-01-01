"""Versioned JSON report. Schema: docs/REPORT_FORMAT.md."""

from __future__ import annotations

import json
from typing import Any

from agentshield import __version__
from agentshield.findings import Severity
from agentshield.scan import ScanResult
from agentshield.suppressions import SuppressedFinding, expired_message, suppression_json

JSON_SCHEMA_VERSION = 1


def _finding(item: SuppressedFinding) -> dict[str, Any]:
    f = item.finding
    data: dict[str, Any] = {
        "rule_id": f.rule_id,
        "severity": f.severity.value,
        "confidence": f.confidence.value,
        "message": f.message,
        "file": f.file,
        "line": f.line,
        "column": f.column,
        "json_pointer": f.json_pointer,
        "server": f.server,
        "recommendation": f.recommendation,
        "fingerprint": f.fingerprint,
        "suppressed": item.suppressed,
        "suppression": suppression_json(item.suppression),
    }
    if f.project is not None:
        # Only present for Claude Code local-scope servers (~/.claude.json).
        data["project"] = f.project
    return data


def report_dict(result: ScanResult) -> dict[str, Any]:
    """The report as a plain dict (what :func:`render_json` serializes)."""
    by_severity = {s.value: 0 for s in reversed(list(Severity))}
    for finding in result.active:
        by_severity[finding.severity.value] += 1
    summary: dict[str, Any] = {
        "files_scanned": result.files_scanned,
        "servers_scanned": result.servers_scanned,
        "active": len(result.active),
        "suppressed": len(result.suppressed),
        "by_severity": by_severity,
        "errors": len(result.errors),
    }
    if result.baseline is not None:
        summary["baseline"] = {
            "known": result.baseline.known,
            "new": result.baseline.new,
            "resolved": result.baseline.resolved,
        }
    return {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool": {"name": "agentshield", "version": __version__},
        "root": result.root,
        "summary": summary,
        "findings": [_finding(item) for item in result.findings],
        "expired_suppressions": [
            {
                "index": s.index,
                "rule": s.rule,
                "path": s.path,
                "expires": s.expires.isoformat() if s.expires else None,
                "message": expired_message(s),
            }
            for s in result.expired
        ],
        "errors": [
            {"file": e.file, "message": e.message, "line": e.line, "column": e.column}
            for e in result.errors
        ],
    }


def dump_json(data: dict[str, Any]) -> str:
    """Deterministic JSON text (sorted keys, 2-space indent, trailing newline).

    Readable text stays as it is. Characters that could act on a terminal or reorder the line
    (C1 controls, bidirectional overrides) are written as JSON escapes, which parse back to
    the same string.
    """
    text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False)
    if text.isascii() and "\x7f" not in text:
        return text + "\n"
    return "".join(c if c.isprintable() or c == "\n" else json.dumps(c)[1:-1] for c in text) + "\n"


def render_json(result: ScanResult) -> str:
    """The report as JSON text."""
    return dump_json(report_dict(result))
