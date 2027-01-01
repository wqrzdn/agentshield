"""Suppressions: ``[[suppress]]`` entries in ``.agentshield.toml``.

A suppression silences one rule for files matching a glob (optionally one server) and must
carry a non-empty ``reason``. Suppressed findings are never dropped: they are returned with
the suppression attached so reporters can mark them (JSON ``suppression`` object, SARIF
``suppressions`` array). An expired suppression no longer applies and is reported.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path, PurePosixPath

from agentshield.errors import JSONParseError, SuppressionConfigError
from agentshield.findings import Finding
from agentshield.parsing import parse_toml
from agentshield.rules.base import REGISTRY

CONFIG_FILENAME = ".agentshield.toml"
MAX_CONFIG_BYTES = 256 * 1024
MAX_PATH_CHARS = 1000
MAX_ENTRIES = 1000
MAX_MATCH_STEPS = 30_000_000
"""Most path positions examined for one scan, over all entries and files. Takes
seconds, or tens of seconds on a busy machine."""
_ALLOWED_KEYS = frozenset({"rule", "path", "server", "reason", "expires"})


@dataclass(frozen=True, slots=True)
class Suppression:
    """One validated ``[[suppress]]`` entry."""

    rule: str
    path: str
    server: str | None
    reason: str
    expires: date | None
    index: int  # 1-based position in the config file, for messages

    def is_expired(self, today: date) -> bool:
        return self.expires is not None and self.expires < today


@dataclass(frozen=True, slots=True)
class SuppressedFinding:
    """A finding plus the suppression (if any) that silences it."""

    finding: Finding
    suppression: Suppression | None

    @property
    def suppressed(self) -> bool:
        return self.suppression is not None


@dataclass(frozen=True, slots=True)
class SuppressionResult:
    """Outcome of applying suppressions: every finding, plus expired entries to report."""

    findings: list[SuppressedFinding]
    expired: list[Suppression]

    @property
    def active(self) -> list[Finding]:
        return [s.finding for s in self.findings if not s.suppressed]


def _fail(
    path: Path, index: int | None, message: str, hint: str | None = None
) -> SuppressionConfigError:
    where = f"{path}" if index is None else f"{path}: [[suppress]] #{index}"
    return SuppressionConfigError(f"{where}: {message}", hint=hint)


def _parse_expires(path: Path, index: int, value: object) -> date:
    # TOML local dates load as datetime.date; datetimes are rejected to avoid timezone traps.
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    raise _fail(path, index, "'expires' must be a date such as 2026-12-31", "use YYYY-MM-DD")


def _parse_entry(path: Path, index: int, raw: object) -> Suppression:
    if not isinstance(raw, dict):
        raise _fail(path, index, "entry must be a table")
    unknown = sorted(set(raw) - _ALLOWED_KEYS)
    if unknown:
        raise _fail(
            path,
            index,
            f"unknown key(s): {', '.join(unknown)}",
            f"allowed keys: {', '.join(sorted(_ALLOWED_KEYS))}",
        )
    rule = raw.get("rule")
    if not isinstance(rule, str) or not rule.strip():
        raise _fail(path, index, "'rule' is required and must be a rule ID such as AS101")
    rule = rule.strip()
    if REGISTRY.get(rule) is None:
        raise _fail(
            path, index, f"unknown rule ID {rule!r}", "run `agentshield rules` for valid IDs"
        )
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise _fail(
            path, index, "'reason' is required and must be non-empty", "say why this is acceptable"
        )
    glob = raw.get("path", "**")
    if not isinstance(glob, str) or not glob.strip():
        raise _fail(path, index, "'path' must be a non-empty glob string")
    if len(glob) > MAX_PATH_CHARS:
        raise _fail(path, index, f"'path' is longer than {MAX_PATH_CHARS} characters")
    server = raw.get("server")
    if server is not None and (not isinstance(server, str) or not server):
        raise _fail(path, index, "'server' must be a non-empty string")
    expires = _parse_expires(path, index, raw["expires"]) if "expires" in raw else None
    return Suppression(rule, glob.strip(), server, reason.strip(), expires, index)


def load_suppressions(path: Path) -> list[Suppression]:
    """Load and validate ``path``. Raises :class:`SuppressionConfigError` on any problem."""
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise _fail(
                path, None, "config file is too large", f"limit is {MAX_CONFIG_BYTES} bytes"
            )
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise _fail(path, None, f"cannot read config ({exc.strerror or exc})") from exc
    except UnicodeDecodeError as exc:
        raise _fail(path, None, "config is not valid UTF-8") from exc
    try:
        data = parse_toml(text).value
    except JSONParseError as exc:
        raise _fail(path, None, str(exc)) from None
    assert isinstance(data, dict)  # noqa: S101 - a TOML document is always a table
    entries = data.get("suppress", [])
    if not isinstance(entries, list):
        raise _fail(path, None, "'suppress' must be an array of tables ([[suppress]])")
    if len(entries) > MAX_ENTRIES:
        raise _fail(path, None, f"more than {MAX_ENTRIES} suppressions")
    return [_parse_entry(path, i, raw) for i, raw in enumerate(entries, start=1)]


def find_config(start: Path) -> Path | None:
    """Nearest ``.agentshield.toml`` in ``start`` (or its directory) and its parents."""
    here = Path(os.path.realpath(start))
    directory = here if os.path.isdir(here) else here.parent
    for candidate in (directory, *directory.parents):
        config = candidate / CONFIG_FILENAME
        if os.path.isfile(config):
            return config
    return None


class _MatchBudget:
    """Matching work left for one scan. The cost is entries times files, so limits on either
    one alone do not bound it."""

    def __init__(self) -> None:
        self.left = MAX_MATCH_STEPS

    def spend(self, steps: int) -> None:
        self.left -= steps
        if self.left < 0:
            raise SuppressionConfigError(
                "matching the suppression paths against the findings is too much work",
                hint="use fewer or simpler 'path' globs, or pass another file with --config",
            )


@lru_cache(maxsize=MAX_ENTRIES)
def _glob_parts(pattern: str) -> tuple[str, ...]:
    pattern = pattern.replace("\\", "/")
    while pattern.startswith("./"):
        pattern = pattern[2:]
    pattern = re.sub(r"(?:\*\*/)+", "**/", pattern)  # repeating it changes nothing
    return tuple(re.findall(r"\*\*/|\*\*|.", pattern, re.DOTALL))


def glob_matches(pattern: str, path: str, budget: _MatchBudget | None = None) -> bool:
    """Match a path glob: ``*``/``?`` stay within a segment, ``**`` spans segments.

    Tracks the set of positions in ``path`` reachable after each part of the pattern. A regex would
    backtrack for hours on a pattern such as ``**/**/**/**/...``, and the suppression file can
    come from the repository being scanned.
    """
    reached = {0}
    for part in _glob_parts(pattern):
        if not reached:
            return False
        if budget is not None:
            budget.spend(len(path) if part.startswith("*") else len(reached))
        first = min(reached)
        if part == "**/":  # nothing, or everything up to some later "/"
            reached |= {i + 1 for i in range(first, len(path)) if path[i] == "/"}
        elif part == "**":
            reached = set(range(first, len(path) + 1))
        elif part == "*":
            for i in range(first, len(path)):
                if i in reached and path[i] != "/":
                    reached.add(i + 1)
        elif part == "?":
            reached = {i + 1 for i in reached if i < len(path) and path[i] != "/"}
        else:
            reached = {i + 1 for i in reached if path[i : i + 1] == part}
    return len(path) in reached


def _relative_path(file: str, scan_dir: Path, base: Path) -> str:
    """``file`` (relative to ``scan_dir``) relative to ``base``, or as given if outside it."""
    try:
        rel = Path(os.path.realpath(scan_dir / file)).relative_to(os.path.realpath(base))
    except ValueError:
        return str(PurePosixPath(file.replace("\\", "/")))
    return rel.as_posix()


def apply_suppressions(
    findings: list[Finding],
    suppressions: list[Suppression],
    *,
    base_dir: Path,
    scan_dir: Path | None = None,
    today: date,
) -> SuppressionResult:
    """Attach the first matching, unexpired suppression to each finding.

    ``base_dir`` is the directory of the config file; globs match paths relative to it.
    ``scan_dir`` is what the findings' paths are relative to (default: ``base_dir``).
    Expired suppressions never apply; they are returned in ``expired`` for reporting.
    Raises :class:`SuppressionConfigError` if matching the globs takes too much work.
    """
    live: dict[str, list[Suppression]] = {}
    for s in suppressions:
        if not s.is_expired(today):
            live.setdefault(s.rule, []).append(s)
    expired = [s for s in suppressions if s.is_expired(today)]
    budget = _MatchBudget()
    by_target: dict[tuple[str, str], dict[str | None, Suppression]] = {}
    out: list[SuppressedFinding] = []
    for finding in findings:
        # One lookup table per rule and file, so the cost is not findings times suppressions.
        target = (finding.rule_id, finding.file)
        if target not in by_target:
            path = _relative_path(finding.file, scan_dir or base_dir, base_dir)
            table: dict[str | None, Suppression] = {}
            for s in live.get(finding.rule_id, ()):
                if glob_matches(s.path, path, budget):
                    table.setdefault(s.server, s)
            by_target[target] = table
        table = by_target[target]
        candidates = [table[key] for key in {None, finding.server} if key in table]
        match = min(candidates, key=lambda s: s.index, default=None)
        out.append(SuppressedFinding(finding, match))
    return SuppressionResult(out, expired)


def suppression_json(s: Suppression | None) -> dict[str, str | None] | None:
    """JSON form for the ``suppression`` key of a finding (None if the finding is active)."""
    if s is None:
        return None
    return {"reason": s.reason, "expires": s.expires.isoformat() if s.expires else None}


def suppression_sarif(s: Suppression | None) -> list[dict[str, str]]:
    """SARIF ``suppressions`` array for a result (empty list if the finding is active)."""
    if s is None:
        return []
    return [{"kind": "external", "status": "accepted", "justification": s.reason}]


def expired_message(s: Suppression) -> str:
    """Human-readable report line for an expired suppression."""
    when = s.expires.isoformat() if s.expires else "?"
    return f"suppression #{s.index} for {s.rule} (path {s.path!r}) expired on {when}: {s.reason}"
