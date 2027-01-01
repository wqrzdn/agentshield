"""SARIF 2.1.0 report. Structure is checked offline by tests/unit/sarif_structure.py."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from agentshield import __version__
from agentshield.findings import Severity
from agentshield.reporters.json_report import dump_json
from agentshield.rules.base import REGISTRY, Rule
from agentshield.scan import ScanResult
from agentshield.suppressions import SuppressedFinding, expired_message, suppression_sarif

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
FINGERPRINT_KEY = "agentshield/v1"

LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
"""SARIF level per severity. Documented in docs/REPORT_FORMAT.md."""

# GitHub code scanning ranks results by this CVSS-like number (as a string).
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def _rule_descriptor(rule: Rule) -> dict[str, Any]:
    help_text = (
        f"{rule.description}\n\nWhy this severity: {rule.rationale}\n\n"
        f"Recommendation: {rule.recommendation}"
    )
    return {
        "id": rule.id,
        "name": rule.title.title().replace(" ", ""),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {"text": help_text},
        "defaultConfiguration": {"level": LEVELS[rule.severity]},
        "properties": {
            "tags": ["security", "mcp"],
            "precision": rule.confidence.value,
            "security-severity": _SECURITY_SEVERITY[rule.severity],
        },
    }


def _uri(file: str) -> str:
    return quote(file, safe="/")


def _result(item: SuppressedFinding, index_by_id: dict[str, int]) -> dict[str, Any]:
    f = item.finding
    result: dict[str, Any] = {
        "ruleId": f.rule_id,
        "ruleIndex": index_by_id[f.rule_id],
        "level": LEVELS[f.severity],
        "message": {"text": f"{f.message} Recommendation: {f.recommendation}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(f.file), "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": f.line, "startColumn": f.column},
                },
                "logicalLocations": [
                    {"name": f.server or "", "fullyQualifiedName": f.json_pointer, "kind": "member"}
                ],
            }
        ],
        "partialFingerprints": {FINGERPRINT_KEY: f.fingerprint},
        "properties": {
            "severity": f.severity.value,
            "confidence": f.confidence.value,
            "jsonPointer": f.json_pointer,
            "server": f.server,
        },
    }
    if f.project is not None:
        result["properties"]["project"] = f.project
    suppressions = suppression_sarif(item.suppression)
    if suppressions:
        result["suppressions"] = suppressions
    return result


def sarif_dict(result: ScanResult) -> dict[str, Any]:
    """The SARIF log as a plain dict."""
    rules = REGISTRY.all()
    index_by_id = {rule.id: i for i, rule in enumerate(rules)}
    notifications: list[dict[str, Any]] = [
        {
            "level": "error",
            "message": {"text": f"{e.file} was not audited: {e.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _uri(e.file), "uriBaseId": "%SRCROOT%"},
                        **(
                            {"region": {"startLine": e.line, "startColumn": e.column or 1}}
                            if e.line is not None
                            else {}
                        ),
                    }
                }
            ],
        }
        for e in result.errors
    ]
    notifications.extend(
        {"level": "warning", "message": {"text": expired_message(s)}} for s in result.expired
    )
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "columnKind": "unicodeCodePoints",
                "tool": {
                    "driver": {
                        "name": "AgentShield",
                        "version": __version__,
                        "rules": [_rule_descriptor(rule) for rule in rules],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": not result.errors,
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "results": [_result(item, index_by_id) for item in result.findings],
            }
        ],
    }


def render_sarif(result: ScanResult) -> str:
    """Deterministic SARIF 2.1.0 text."""
    return dump_json(sarif_dict(result))
