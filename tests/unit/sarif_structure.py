"""Offline structural checker for the SARIF 2.1.0 subset AgentShield emits.

No schema file is vendored (no network, no new dependency). Instead this checks, by hand,
every property GitHub code scanning and the SARIF spec require of what we produce:
required members, types, enum values, 1-based regions, rule references that resolve and
fingerprint/suppression shapes. It is a documented checker, not a full JSON-Schema
validation; see docs/REPORT_FORMAT.md.
"""

from __future__ import annotations

from typing import Any

LEVELS = {"none", "note", "warning", "error"}
SUPPRESSION_KINDS = {"inSource", "external"}
SUPPRESSION_STATUSES = {"accepted", "underReview", "rejected"}


def _require(cond: bool, message: str) -> None:
    if not cond:
        raise AssertionError(f"SARIF structure: {message}")


def _text(obj: Any, where: str) -> None:
    _require(isinstance(obj, dict) and isinstance(obj.get("text"), str), f"{where}.text")
    _require(bool(obj["text"]), f"{where}.text is empty")


def check_sarif(log: dict[str, Any]) -> None:
    """Raise AssertionError describing the first structural problem in ``log``."""
    _require(log.get("version") == "2.1.0", "version must be 2.1.0")
    _require(isinstance(log.get("$schema"), str), "$schema missing")
    runs = log.get("runs")
    _require(isinstance(runs, list) and len(runs) == 1, "exactly one run expected")
    run = runs[0]
    driver = run["tool"]["driver"]
    _require(driver.get("name") == "AgentShield", "driver.name")
    _require(isinstance(driver.get("version"), str), "driver.version")
    rules = driver["rules"]
    ids = [r["id"] for r in rules]
    _require(len(ids) == len(set(ids)) and ids, "rule ids must be unique and non-empty")
    for rule in rules:
        _text(rule["shortDescription"], f"{rule['id']}.shortDescription")
        _text(rule["fullDescription"], f"{rule['id']}.fullDescription")
        _text(rule["help"], f"{rule['id']}.help")
        _require(rule["defaultConfiguration"]["level"] in LEVELS, f"{rule['id']} level")
        float(rule["properties"]["security-severity"])
    for result in run["results"]:
        _require(result["ruleId"] in ids, f"unknown ruleId {result['ruleId']}")
        _require(ids[result["ruleIndex"]] == result["ruleId"], "ruleIndex must match ruleId")
        _require(result["level"] in LEVELS, "result.level")
        _text(result["message"], "result.message")
        (location,) = result["locations"]
        physical = location["physicalLocation"]
        _require(bool(physical["artifactLocation"]["uri"]), "artifactLocation.uri")
        _require("\\" not in physical["artifactLocation"]["uri"], "uri must use forward slashes")
        region = physical["region"]
        _require(region["startLine"] >= 1 and region["startColumn"] >= 1, "region is 1-based")
        fingerprints = result["partialFingerprints"]
        _require(
            bool(fingerprints) and all(isinstance(v, str) and v for v in fingerprints.values()),
            "partialFingerprints",
        )
        for suppression in result.get("suppressions", []):
            _require(suppression["kind"] in SUPPRESSION_KINDS, "suppression.kind")
            _require(suppression["status"] in SUPPRESSION_STATUSES, "suppression.status")
            _require(bool(suppression["justification"]), "suppression.justification")
    for invocation in run["invocations"]:
        _require(isinstance(invocation["executionSuccessful"], bool), "executionSuccessful")
        for note in invocation["toolExecutionNotifications"]:
            _require(note["level"] in LEVELS, "notification.level")
            _text(note["message"], "notification.message")
