"""Findings: the unit of output of the rule engine.

A :class:`Finding` is a fully located, redacted observation. Fingerprints are derived from
the rule, the file, the JSON pointer and normalized evidence, never from line numbers, so
they survive reformatting (baselines and SARIF deduplication rely on this).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    """How bad the declared capability or weakness is if the config is used as written."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)


_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


class Confidence(StrEnum):
    """How sure the rule is that the finding is real (not a false positive)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


def redact(value: str, *, visible: int = 4) -> str:
    """Redacted form of a secret: first ``visible`` characters plus the length.

    Values shorter than three times ``visible`` show no characters, so at least two thirds
    of a secret stays hidden.
    """
    if len(value) < 3 * visible:
        return f"[redacted, {len(value)} chars]"
    return f"{value[:visible]}... [redacted, {len(value)} chars]"


def encodable(text: str) -> str:
    """``text`` with undecodable file name bytes (surrogates) as escapes such as ``\\udcff``.

    A name that is not UTF-8 is legal on Linux, but cannot be hashed or written to a report.
    """
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def compute_fingerprint(rule_id: str, file: str, json_pointer: str, evidence: str) -> str:
    """Stable fingerprint: SHA-256 over rule, file, pointer and normalized evidence.

    ``evidence`` must already be normalized and must never be a raw secret (pass the
    redacted form or a non-secret identifier). Whitespace is collapsed so reformatting
    does not change the result.
    """
    normalized = " ".join(evidence.split())
    payload = "\x1f".join((rule_id, file, json_pointer, normalized))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True, slots=True)
class Finding:
    """One rule hit. ``line`` and ``column`` are 1-based (columns in code points)."""

    rule_id: str
    severity: Severity
    confidence: Confidence
    message: str
    file: str
    line: int
    column: int
    json_pointer: str
    server: str | None
    recommendation: str
    fingerprint: str
    project: str | None = None
    """Project path for Claude Code local-scope servers (``~/.claude.json``), else None."""

    def sort_key(self) -> tuple[str, int, int, str, str]:
        """Deterministic ordering: file, position, rule, pointer."""
        return (self.file, self.line, self.column, self.rule_id, self.json_pointer)
