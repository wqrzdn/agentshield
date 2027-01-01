"""Scan pipeline: discover, load, run rules, apply suppressions.

:func:`scan_path` never raises for hostile file *content*: an unreadable or malformed
config becomes a :class:`ScanError` entry so the remaining files are still audited.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING

from agentshield.discovery import discover
from agentshield.errors import AgentShieldError, JSONParseError
from agentshield.findings import Finding, encodable
from agentshield.loader import load_config
from agentshield.rules import FindingBudget, RuleContext, run_rules
from agentshield.suppressions import (
    SuppressedFinding,
    Suppression,
    apply_suppressions,
)

if TYPE_CHECKING:
    from agentshield.baseline import BaselineInfo


INTERNAL_ERROR = "not audited: internal error, please report it"


@dataclass(frozen=True, slots=True)
class ScanError:
    """A file that could not be audited (unreadable, too large, malformed)."""

    file: str
    message: str
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Everything a reporter needs. ``findings`` includes suppressed ones, sorted."""

    root: str
    files_scanned: int
    findings: list[SuppressedFinding]
    expired: list[Suppression]
    errors: list[ScanError]
    baseline: BaselineInfo | None = None
    servers_scanned: int = 0

    @property
    def active(self) -> list[Finding]:
        return [s.finding for s in self.findings if not s.suppressed]

    @property
    def suppressed(self) -> list[Finding]:
        return [s.finding for s in self.findings if s.suppressed]


def _display_path(path: Path, root: Path) -> str:
    base = root.parent if os.path.isfile(root) else root
    shown = path.relative_to(base) if path.is_relative_to(base) else path
    return encodable(shown.as_posix())


def scan_path(
    root: Path,
    *,
    suppressions: list[Suppression] | None = None,
    suppression_base: Path | None = None,
    today: date | None = None,
) -> ScanResult:
    """Audit ``root`` (a config file or a directory tree).

    ``suppression_base`` is the directory suppression globs are relative to (normally the
    directory of ``.agentshield.toml``); it defaults to the scan root's directory.
    Raises :class:`~agentshield.errors.ConfigReadError` only if ``root`` does not exist.
    """
    discovered = discover(root)
    findings: list[Finding] = []
    errors: list[ScanError] = []
    scanned = 0
    servers = 0
    budget = FindingBudget()
    for item in discovered:
        display = _display_path(item.path, root)
        if budget.spent():
            errors.append(ScanError(display, "not audited: the scan reached its finding limit"))
            continue
        try:
            config = load_config(item.path, item.format)
            found = run_rules(RuleContext(config, display), budget=budget)
        except JSONParseError as exc:
            errors.append(ScanError(display, exc.message, exc.line, exc.column))
            continue
        except AgentShieldError as exc:
            errors.append(ScanError(display, encodable(str(exc))))
            continue
        except MemoryError:
            errors.append(ScanError(display, "needs too much memory to audit"))
            continue
        except Exception as exc:
            # A bug met in one file must not hide the findings of the others. Only the type is
            # shown: the text of an unexpected error can quote the file.
            errors.append(ScanError(display, f"{INTERNAL_ERROR} ({type(exc).__name__})"))
            continue
        if budget.spent():
            errors.append(ScanError(display, "too many findings; the rest are not reported"))
        scanned += 1
        servers += len(config.servers)
        findings.extend(found)
    findings.sort(key=lambda f: f.sort_key())
    scan_dir = root.parent if os.path.isfile(root) else root
    result = apply_suppressions(
        findings,
        suppressions or [],
        base_dir=suppression_base or scan_dir,
        scan_dir=scan_dir,
        today=today or date.today(),
    )
    return ScanResult(
        root=encodable(root.as_posix()),
        files_scanned=scanned,
        findings=result.findings,
        expired=result.expired,
        errors=errors,
        servers_scanned=servers,
    )
