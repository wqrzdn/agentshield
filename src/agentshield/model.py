"""Normalized, format-independent model of an agent / MCP configuration file.

Loaders (:mod:`agentshield.loader`) turn a parsed document from any supported host
application into a :class:`ConfigFile` holding :class:`ServerConfig` entries. Rules work on
this model only, so a rule written once applies to Claude Desktop, Claude Code, Cursor and
VS Code configurations alike.

Every server and every field keeps its RFC 6901 JSON pointer, and the
:class:`ConfigFile` keeps the pointer -> location map of the source document, so a rule can
always report file, line, column and pointer for the exact value it inspected.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from agentshield.parsing import NodeLocation, ParsedDocument, Span, escape_pointer_token


class ConfigFormat(StrEnum):
    """The host application a configuration file belongs to."""

    CLAUDE_DESKTOP = "claude-desktop"
    CLAUDE_CODE = "claude-code"
    CLAUDE_JSON = "claude-json"
    """Claude Code ``~/.claude.json``: user-scope ``mcpServers`` plus per-project ones."""
    CURSOR = "cursor"
    VSCODE = "vscode"
    CODEX = "codex"
    """OpenAI Codex ``config.toml``: ``[mcp_servers.<name>]`` tables."""
    GENERIC_MCP_SERVERS = "mcp-servers"
    """A file with a top-level ``mcpServers`` object but no recognised filename."""
    UNKNOWN = "unknown"


class Transport(StrEnum):
    """How the host application talks to the server."""

    STDIO = "stdio"
    HTTP = "http"
    SSE = "sse"
    UNKNOWN = "unknown"


AS902 = "AS902"
"""Rule ID for configuration shapes the loader does not understand (severity ``info``)."""


@dataclass(frozen=True, slots=True)
class LoadIssue:
    """A non-fatal observation made while normalizing a configuration.

    The rule engine turns these into findings. ``span`` is ``None`` only when the
    affected value has no location (which cannot happen for parsed documents, but keeps
    the type honest for synthetic input).
    """

    rule_id: str
    severity: str
    message: str
    pointer: str
    span: Span | None


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """One MCP server entry, normalized.

    ``args`` and ``env``/``headers`` values are strings. Scalar JSON values (numbers,
    booleans) are converted to their JSON text, because host applications pass them on as
    text. Values that cannot be represented (``null``, arrays, objects) are dropped, or are
    ``""`` in ``args`` so that indices match the file, and an AS902 issue is recorded.
    """

    name: str
    pointer: str
    transport: Transport
    command: str | None = None
    args: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    cwd: str | None = None
    project: str | None = None
    """Project path for a Claude Code local-scope server (``~/.claude.json`` only)."""
    headers_key: str = "headers"
    """Source spelling of the headers table (``http_headers`` in Codex TOML)."""

    def field_pointer(self, *tokens: str | int) -> str:
        """JSON pointer of a value inside this server, e.g. ``field_pointer("args", 2)``.

        Only meaningful for fields that exist in the source file: normalized names are
        the source key names (``headers`` is spelled ``http_headers`` in Codex TOML, so
        pass the source spelling).
        """
        suffix = "".join("/" + escape_pointer_token(str(token)) for token in tokens)
        return self.pointer + suffix

    def header_pointer(self, name: str) -> str:
        """JSON pointer of the value of header ``name`` (source key spelling aware)."""
        return self.field_pointer(self.headers_key, name)


@dataclass(frozen=True, slots=True)
class ConfigFile:
    """A loaded configuration file: servers and everything needed for locations."""

    path: Path
    format: ConfigFormat
    document: ParsedDocument
    servers: tuple[ServerConfig, ...] = ()
    issues: tuple[LoadIssue, ...] = ()

    def location(self, pointer: str) -> NodeLocation | None:
        """Source location of the value at ``pointer``, or ``None`` if it does not exist."""
        return self.document.location(pointer)
