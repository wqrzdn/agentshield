"""Exception hierarchy. Every expected failure raised by AgentShield derives from
:class:`AgentShieldError`, so the CLI can render it as a message instead of a traceback."""

from __future__ import annotations


class AgentShieldError(Exception):
    """Base class for all expected AgentShield failures.

    ``hint`` tells the user what they can do about the problem.
    """

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint

    def __str__(self) -> str:
        if self.hint:
            return f"{self.message} ({self.hint})"
        return self.message


class ConfigReadError(AgentShieldError):
    """A configuration file could not be read (missing, unreadable, too large)."""


class JSONParseError(AgentShieldError):
    """A JSON/JSONC document is malformed or exceeds a safety limit.

    ``reason`` is a stable machine-readable code (``syntax``, ``too-large``, ``too-deep``,
    ``encoding``). ``line`` and ``column`` are 1-based (columns count Unicode code points);
    they are ``None`` only when the failure has no meaningful position (e.g. size limit).
    """

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        line: int | None = None,
        column: int | None = None,
        offset: int | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message, hint=hint)
        self.reason = reason
        self.line = line
        self.column = column
        self.offset = offset

    def __str__(self) -> str:
        where = f"line {self.line}, column {self.column}: " if self.line is not None else ""
        base = f"{where}{self.message}"
        return f"{base} ({self.hint})" if self.hint else base


class SuppressionConfigError(AgentShieldError):
    """``.agentshield.toml`` is unreadable, malformed or contains an invalid suppression."""
