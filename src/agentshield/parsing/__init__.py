"""Safe, location-aware parsers for configuration files."""

from __future__ import annotations

from agentshield.parsing.json_parser import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_DEPTH,
    IssueKind,
    JSONValue,
    NodeLocation,
    ParsedDocument,
    ParseIssue,
    Position,
    Span,
    escape_pointer_token,
    parse_json,
    parse_json_file,
)
from agentshield.parsing.toml_parser import parse_toml, parse_toml_file

__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_DEPTH",
    "IssueKind",
    "JSONValue",
    "NodeLocation",
    "ParseIssue",
    "ParsedDocument",
    "Position",
    "Span",
    "escape_pointer_token",
    "parse_json",
    "parse_json_file",
    "parse_toml",
    "parse_toml_file",
]
