"""Baseline mode: report only findings whose fingerprint is not in a previous JSON report.

A baseline is a report produced by ``agentshield scan --format json``. Fingerprints do not
contain line numbers, so reformatting a file does not make old findings look new.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from pathlib import Path

from agentshield.errors import AgentShieldError
from agentshield.scan import ScanResult

MAX_BASELINE_BYTES = 20 * 1024 * 1024


class BaselineError(AgentShieldError):
    """The baseline file is missing, unreadable or not an AgentShield JSON report."""


@dataclass(frozen=True, slots=True)
class BaselineInfo:
    """What the baseline did to a result."""

    known: int  # current findings matched by the baseline (hidden)
    new: int  # current findings not in the baseline (reported)
    resolved: int  # baseline fingerprints no longer present


def load_baseline(path: Path) -> frozenset[str]:
    """Fingerprints from a JSON report. Raises :class:`BaselineError` on anything else."""
    hint = "create one with `agentshield scan <target> --format json --output FILE`"
    try:
        if path.stat().st_size > MAX_BASELINE_BYTES:
            raise BaselineError(f"baseline {path} is too large", hint=hint)
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BaselineError(
            f"cannot read baseline {path}: {exc.strerror or exc}", hint=hint
        ) from exc
    except (ValueError, RecursionError) as exc:
        raise BaselineError(f"baseline {path} is not valid JSON", hint=hint) from exc
    findings = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(findings, list):
        raise BaselineError(f"baseline {path} is not an AgentShield JSON report", hint=hint)
    prints: set[str] = set()
    for item in findings:
        fp = item.get("fingerprint") if isinstance(item, dict) else None
        if not isinstance(fp, str):
            raise BaselineError(f"baseline {path} has a finding without a fingerprint", hint=hint)
        prints.add(fp)
    return frozenset(prints)


def apply_baseline(result: ScanResult, baseline: frozenset[str]) -> ScanResult:
    """Drop findings already in ``baseline`` (suppressed or not) and record the counts."""
    current = {s.finding.fingerprint for s in result.findings}
    kept = [s for s in result.findings if s.finding.fingerprint not in baseline]
    info = BaselineInfo(
        known=len(result.findings) - len(kept),
        new=len(kept),
        resolved=len(baseline - current),
    )
    return replace(result, findings=kept, baseline=info)
