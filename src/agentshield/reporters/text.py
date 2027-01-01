"""Human-readable report grouped by file. Colour only when ``color`` is true."""

from __future__ import annotations

from itertools import groupby

from agentshield.findings import Severity
from agentshield.scan import ScanResult
from agentshield.suppressions import expired_message

_COLORS = {
    Severity.CRITICAL: "1;31",
    Severity.HIGH: "31",
    Severity.MEDIUM: "33",
    Severity.LOW: "36",
    Severity.INFO: "2",
}


def _paint(text: str, code: str, color: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if color else text


def printable(text: str) -> str:
    """``text`` with control and other unprintable characters shown as escapes.

    Names, paths and reasons come from the scanned files, so printed raw they could move
    the cursor, rewrite earlier lines or forge findings on the reader's terminal.
    """
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def render_text(result: ScanResult, *, color: bool = False) -> str:
    """Findings grouped by file, then a one-line summary. Suppressed findings are marked."""
    lines: list[str] = []
    for file, group in groupby(result.findings, key=lambda s: s.finding.file):
        lines.append(_paint(printable(file), "1", color))
        for item in group:
            f = item.finding
            sev = _paint(f"{f.severity.value:<8}", _COLORS[f.severity], color)
            tag = " [suppressed]" if item.suppressed else ""
            server = f" ({printable(f.server)})" if f.server else ""
            if f.project is not None:
                server = f" ({printable(f.server or '')}, project {printable(f.project)})"
            lines.append(
                f"  {f.line}:{f.column}  {sev} {f.rule_id}{server}{tag}  {printable(f.message)}"
                f"  [confidence: {f.confidence.value}]"
            )
            lines.append(f"      at {printable(f.json_pointer or '/')}  fix: {f.recommendation}")
            if item.suppression is not None:
                lines.append(f"      suppressed: {printable(item.suppression.reason)}")
        lines.append("")
    for err in result.errors:
        where = f":{err.line}:{err.column}" if err.line is not None else ""
        error = printable(f"error: {err.file}{where}: {err.message}")
        lines.append(_paint(error, "1;31", color))
    for s in result.expired:
        lines.append(_paint(printable(f"warning: {expired_message(s)}"), "33", color))
    active, suppressed = len(result.active), len(result.suppressed)
    summary = (
        f"{result.files_scanned} file(s) scanned: {active} finding(s)"
        + (f", {suppressed} suppressed" if suppressed else "")
        + (f", {len(result.errors)} file(s) not audited" if result.errors else "")
        + f"; {result.servers_scanned} server(s) found"
    )
    lines.append(summary)
    if result.baseline is not None:
        b = result.baseline
        lines.append(
            f"baseline: {b.known} known finding(s) hidden, {b.new} new, {b.resolved} resolved"
        )
    return "\n".join(lines) + "\n"
