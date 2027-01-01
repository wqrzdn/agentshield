"""Exit codes and ``--fail-on`` thresholds.

* ``0`` - nothing at or above the threshold (or ``--fail-on never``).
* ``1`` - at least one *active* (unsuppressed) finding at or above the threshold.
* ``2`` - usage error, or a config file could not be audited (unreadable or malformed),
  unless ``--fail-on never``. An unaudited file must never look like a clean one.

Suppressed findings and expired-suppression notices never affect the exit code.
"""

from __future__ import annotations

from agentshield.findings import Severity
from agentshield.scan import ScanResult

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "never")


def exit_code(result: ScanResult, fail_on: str = "high") -> int:
    """Exit code for ``result`` under threshold ``fail_on`` (one of FAIL_ON_CHOICES)."""
    if fail_on not in FAIL_ON_CHOICES:
        raise ValueError(f"fail_on must be one of {', '.join(FAIL_ON_CHOICES)}; got {fail_on!r}")
    if fail_on == "never":
        return EXIT_OK
    if result.errors:
        return EXIT_USAGE
    threshold = Severity(fail_on).rank
    if any(f.severity.rank >= threshold for f in result.active):
        return EXIT_FINDINGS
    return EXIT_OK
