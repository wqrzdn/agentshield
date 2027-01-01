"""Bounded, location-aware JSON / JSONC parser.

Why a hand-written parser instead of :mod:`json`: the standard library discards source
positions, silently keeps the last of duplicate keys and rejects the comments and trailing
commas that Claude Desktop, Cursor and VS Code tolerate. Findings need a line, column and
JSON pointer, so this module records a :class:`NodeLocation` for every value (and its key)
under its RFC 6901 pointer.

Safety properties (see docs/DESIGN_DECISIONS.md):

* Input size is checked before parsing (``max_bytes``) and nesting depth is bounded
  (``max_depth``), so hostile input cannot exhaust the stack.
* Any malformed input raises :class:`~agentshield.errors.JSONParseError` with a reason code
  and a 1-based line/column. No other exception escapes for ``str``/``bytes`` input.
* Error messages never echo document content beyond a single offending character, so a
  malformed file cannot leak a secret into an error message.
"""

from __future__ import annotations

import os
import re
from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import NoReturn, TypeAlias

from agentshield.credentials import redact_known
from agentshield.errors import ConfigReadError, JSONParseError

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
"""Largest accepted document (5 MiB). Real MCP configs are a few KiB."""

DEFAULT_MAX_DEPTH = 64
"""Deepest accepted container nesting. Real MCP configs nest fewer than 10 levels."""

MAX_ISSUES = 100_000
"""Most comments, trailing commas and duplicate keys recorded for one document."""

MAX_VALUES = 250_000
"""Most values in one document. Each keeps a location, so 5 MiB of ``0,0,0`` is slow."""

MAX_POINTER_CHARS = 100_000_000
"""Total length of all location pointers of one document. Every value repeats the keys above
it, so without a limit a long key over a long array needs gigabytes."""

JSONValue: TypeAlias = "dict[str, JSONValue] | list[JSONValue] | str | int | float | bool | None"

_WHITESPACE = frozenset(" \t\n\r")
_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_STRING_CHUNK_RE = re.compile(r'[^"\\\x00-\x1f]*')
_HEX4_RE = re.compile(r"[0-9a-fA-F]{4}")
_NEWLINE_RE = re.compile(r"\r\n|\r|\n")
_SIMPLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
_LITERALS: tuple[tuple[str, bool | None], ...] = (("true", True), ("false", False), ("null", None))
_MAX_KEY_IN_MESSAGE = 64
_HIGH_SURROGATES = range(0xD800, 0xDC00)
_LOW_SURROGATES = range(0xDC00, 0xE000)
_REPLACEMENT_CHARACTER = chr(0xFFFD)


@dataclass(frozen=True, slots=True)
class Position:
    """A point in the decoded text. ``offset`` is 0-based; ``line``/``column`` are 1-based
    and columns count Unicode code points."""

    offset: int
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class Span:
    """Half-open range ``[start, end)`` in the decoded text."""

    start: Position
    end: Position


@dataclass(frozen=True, slots=True)
class NodeLocation:
    """Where a value lives. ``key`` is the span of the object key that names it, or ``None``
    for the root value and for array elements."""

    value: Span
    key: Span | None


class IssueKind(StrEnum):
    """Non-fatal observations made while parsing."""

    COMMENT = "comment"
    TRAILING_COMMA = "trailing-comma"
    DUPLICATE_KEY = "duplicate-key"


_ISSUE_RULE_IDS: dict[IssueKind, str] = {IssueKind.DUPLICATE_KEY: "AS901"}


@dataclass(frozen=True, slots=True)
class ParseIssue:
    """A non-fatal parse observation.

    ``pointer`` is the JSON pointer of the affected value (for duplicate keys) or of the
    innermost enclosing container (for comments and trailing commas). ``related`` holds a
    second location where relevant (the first occurrence of a duplicate key).
    """

    kind: IssueKind
    message: str
    span: Span
    pointer: str
    related: Span | None = None

    @property
    def severity(self) -> str:
        """``low`` for duplicate keys (behaviour differs between JSON implementations),
        ``info`` for JSONC extensions that the host applications accept."""
        return "low" if self.kind is IssueKind.DUPLICATE_KEY else "info"

    @property
    def rule_id(self) -> str | None:
        """Rule ID this issue maps to, if it is reported as a finding."""
        return _ISSUE_RULE_IDS.get(self.kind)


@dataclass(frozen=True, slots=True)
class ParsedDocument:
    """Result of a successful parse."""

    value: JSONValue
    locations: Mapping[str, NodeLocation]
    issues: tuple[ParseIssue, ...]
    filename: str | None = None

    def location(self, pointer: str) -> NodeLocation | None:
        """Location of the value at ``pointer`` (RFC 6901), or ``None`` if absent."""
        return self.locations.get(pointer)


def escape_pointer_token(token: str) -> str:
    """Escape one reference token for a JSON pointer (RFC 6901 section 3)."""
    return token.replace("~", "~0").replace("/", "~1")


def _short_key(key: str) -> str:
    key = redact_known(key)  # before the cut, which would hide the token's format
    shown = key if len(key) <= _MAX_KEY_IN_MESSAGE else key[:_MAX_KEY_IN_MESSAGE] + "..."
    return repr(shown)


class PointerBudget:
    """Refuses a document above :data:`MAX_VALUES` or :data:`MAX_POINTER_CHARS`."""

    def __init__(self) -> None:
        self.values = MAX_VALUES
        self.chars = MAX_POINTER_CHARS

    def spend(self, pointer: str) -> None:
        """Count one value, located at ``pointer``."""
        self.values -= 1
        self.chars -= len(pointer)
        if self.values < 0:
            raise JSONParseError(
                f"more than {MAX_VALUES} values",
                reason="too-large",
                hint="check that this is the right file",
            )
        if self.chars < 0:
            raise JSONParseError(
                "keys are too long for the number of values below them",
                reason="too-large",
                hint="shorten the keys; check that this is the right file",
            )


class _Parser:
    def __init__(self, text: str, max_depth: int) -> None:
        self.text = text
        self.length = len(text)
        self.index = 0
        self.max_depth = max_depth
        self.locations: dict[str, NodeLocation] = {}
        self.issues: list[ParseIssue] = []
        self.pointer_budget = PointerBudget()
        self._line_starts = [0, *(m.end() for m in _NEWLINE_RE.finditer(text))]

    # -- positions and errors -------------------------------------------------------------

    def position(self, offset: int) -> Position:
        line_index = bisect_right(self._line_starts, offset) - 1
        return Position(offset, line_index + 1, offset - self._line_starts[line_index] + 1)

    def span(self, start: int, end: int) -> Span:
        return Span(self.position(start), self.position(end))

    def error(self, message: str, offset: int | None = None, *, reason: str = "syntax") -> NoReturn:
        pos = self.position(self.index if offset is None else offset)
        raise JSONParseError(
            message,
            reason=reason,
            line=pos.line,
            column=pos.column,
            offset=pos.offset,
            hint="fix the document at the reported location",
        )

    def describe_current(self) -> str:
        if self.index >= self.length:
            return "end of input"
        return f"character {self.text[self.index]!r}"

    # -- lexical helpers ------------------------------------------------------------------

    def skip_whitespace_and_comments(self, pointer: str) -> None:
        text = self.text
        while self.index < self.length:
            char = text[self.index]
            if char in _WHITESPACE:
                self.index += 1
            elif text.startswith("//", self.index):
                start = self.index
                newline = _NEWLINE_RE.search(text, start)
                self.index = self.length if newline is None else newline.start()
                self.add_comment_issue(start, pointer)
            elif text.startswith("/*", self.index):
                start = self.index
                close = text.find("*/", start + 2)
                if close == -1:
                    self.error("unterminated block comment", start)
                self.index = close + 2
                self.add_comment_issue(start, pointer)
            else:
                return

    def add_issue(self, issue: ParseIssue) -> None:
        if len(self.issues) >= MAX_ISSUES:
            self.error("too many comments or duplicate keys", reason="too-large")
        self.issues.append(issue)

    def add_comment_issue(self, start: int, pointer: str) -> None:
        self.add_issue(
            ParseIssue(
                IssueKind.COMMENT,
                "comment (JSONC extension; not valid strict JSON)",
                self.span(start, self.index),
                pointer,
            )
        )

    def expect(self, char: str, what: str) -> None:
        if self.index < self.length and self.text[self.index] == char:
            self.index += 1
            return
        self.error(f"expected {what}, found {self.describe_current()}")

    # -- grammar --------------------------------------------------------------------------

    def parse_document(self) -> JSONValue:
        value = self.parse_value("", 0, None)
        self.skip_whitespace_and_comments("")
        if self.index < self.length:
            self.error(f"unexpected {self.describe_current()} after the top-level value")
        return value

    def parse_value(self, pointer: str, depth: int, key_span: Span | None) -> JSONValue:
        self.pointer_budget.spend(pointer)
        self.skip_whitespace_and_comments(pointer)
        if self.index >= self.length:
            self.error("unexpected end of input, expected a value")
        start = self.index
        char = self.text[start]
        value: JSONValue
        if char == "{":
            value = self.parse_object(pointer, depth + 1)
        elif char == "[":
            value = self.parse_array(pointer, depth + 1)
        elif char == '"':
            value = self.parse_string()
        elif char == "-" or "0" <= char <= "9":
            value = self.parse_number()
        else:
            value = self.parse_literal()
        self.locations[pointer] = NodeLocation(self.span(start, self.index), key_span)
        return value

    def check_depth(self, depth: int) -> None:
        if depth > self.max_depth:
            self.error(
                f"nesting deeper than the limit of {self.max_depth} levels",
                reason="too-deep",
            )

    def parse_object(self, pointer: str, depth: int) -> dict[str, JSONValue]:
        self.check_depth(depth)
        self.index += 1  # '{'
        result: dict[str, JSONValue] = {}
        key_spans: dict[str, Span] = {}
        self.skip_whitespace_and_comments(pointer)
        if self.index < self.length and self.text[self.index] == "}":
            self.index += 1
            return result
        while True:
            self.skip_whitespace_and_comments(pointer)
            if self.index >= self.length or self.text[self.index] != '"':
                self.error(f"expected a string key, found {self.describe_current()}")
            key_start = self.index
            key = self.parse_string()
            key_span = self.span(key_start, self.index)
            child = f"{pointer}/{escape_pointer_token(key)}"
            if key in result:
                self.record_duplicate(key, child, key_span, key_spans[key])
                # The earlier value is discarded, so its locations are too.
                self.forget_locations(child, result[key])
            key_spans[key] = key_span
            self.skip_whitespace_and_comments(pointer)
            self.expect(":", "':' after object key")
            result[key] = self.parse_value(child, depth, key_span)
            self.skip_whitespace_and_comments(pointer)
            if self.index < self.length and self.text[self.index] == ",":
                comma = self.index
                self.index += 1
                self.skip_whitespace_and_comments(pointer)
                if self.index < self.length and self.text[self.index] == "}":
                    self.add_trailing_comma_issue(comma, pointer)
                    self.index += 1
                    return result
                continue
            self.expect("}", "',' or '}' in object")
            return result

    def record_duplicate(self, key: str, child: str, span: Span, first: Span) -> None:
        self.add_issue(
            ParseIssue(
                IssueKind.DUPLICATE_KEY,
                f"duplicate key {_short_key(key)} (first defined at line {first.start.line}, "
                f"column {first.start.column}); most JSON parsers keep the last value, "
                "but behaviour differs between implementations",
                span,
                child,
                related=first,
            )
        )

    def forget_locations(self, pointer: str, value: JSONValue) -> None:
        """Drop the locations of ``value`` and everything in it.

        Walks the value rather than the location map, which would cost the size of the whole
        document for every duplicate key.
        """
        del self.locations[pointer]
        if isinstance(value, dict):
            for key, item in value.items():
                self.forget_locations(f"{pointer}/{escape_pointer_token(key)}", item)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                self.forget_locations(f"{pointer}/{index}", item)

    def parse_array(self, pointer: str, depth: int) -> list[JSONValue]:
        self.check_depth(depth)
        self.index += 1  # '['
        result: list[JSONValue] = []
        self.skip_whitespace_and_comments(pointer)
        if self.index < self.length and self.text[self.index] == "]":
            self.index += 1
            return result
        while True:
            result.append(self.parse_value(f"{pointer}/{len(result)}", depth, None))
            self.skip_whitespace_and_comments(pointer)
            if self.index < self.length and self.text[self.index] == ",":
                comma = self.index
                self.index += 1
                self.skip_whitespace_and_comments(pointer)
                if self.index < self.length and self.text[self.index] == "]":
                    self.add_trailing_comma_issue(comma, pointer)
                    self.index += 1
                    return result
                continue
            self.expect("]", "',' or ']' in array")
            return result

    def add_trailing_comma_issue(self, comma: int, pointer: str) -> None:
        self.add_issue(
            ParseIssue(
                IssueKind.TRAILING_COMMA,
                "trailing comma (JSONC extension; not valid strict JSON)",
                self.span(comma, comma + 1),
                pointer,
            )
        )

    def parse_string(self) -> str:
        start = self.index
        self.index += 1  # opening quote
        parts: list[str] = []
        text = self.text
        while True:
            match = _STRING_CHUNK_RE.match(text, self.index)
            if match is not None:  # always matches (possibly empty); guard for the type checker
                parts.append(match.group())
                self.index = match.end()
            if self.index >= self.length:
                self.error("unterminated string", start)
            char = text[self.index]
            if char == '"':
                self.index += 1
                return "".join(parts)
            if char == "\\":
                parts.append(self.parse_escape())
            else:
                self.error("unescaped control character in string")

    def parse_escape(self) -> str:
        escape_start = self.index
        self.index += 1  # backslash
        if self.index >= self.length:
            self.error("unterminated escape sequence", escape_start)
        char = self.text[self.index]
        simple = _SIMPLE_ESCAPES.get(char)
        if simple is not None:
            self.index += 1
            return simple
        if char != "u":
            self.error(f"invalid escape sequence \\{char}", escape_start)
        code = self.read_hex4(escape_start)
        if code in _HIGH_SURROGATES and self.text.startswith("\\u", self.index):
            saved = self.index
            low = self.read_hex4(self.index, skip=2)
            if low in _LOW_SURROGATES:
                return chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00))
            self.index = saved
        if code in _HIGH_SURROGATES or code in _LOW_SURROGATES:
            # Lone surrogates cannot be encoded as UTF-8 and would crash reporters later.
            return _REPLACEMENT_CHARACTER
        return chr(code)

    def read_hex4(self, escape_start: int, *, skip: int = 1) -> int:
        self.index += skip  # 'u' (or '\\u' for the low half of a pair)
        match = _HEX4_RE.match(self.text, self.index)
        if match is None:
            self.error("invalid \\u escape: expected 4 hex digits", escape_start)
        self.index = match.end()
        return int(match.group(), 16)

    def parse_number(self) -> int | float:
        start = self.index
        match = _NUMBER_RE.match(self.text, start)
        if match is None:
            self.error("invalid number")
        literal = match.group()
        self.index = match.end()
        if any(c in literal for c in ".eE"):
            return float(literal)
        try:
            return int(literal)
        except ValueError:  # exceeds sys.int_max_str_digits
            self.error("integer literal has too many digits", start)

    def parse_literal(self) -> bool | None:
        for name, literal in _LITERALS:
            if self.text.startswith(name, self.index):
                self.index += len(name)
                return literal
        self.error(f"unexpected {self.describe_current()}, expected a value")


def _too_large(max_bytes: int) -> JSONParseError:
    return JSONParseError(
        f"document is larger than the size limit of {max_bytes} bytes",
        reason="too-large",
        hint="MCP configuration files are normally a few KiB; check that this is the right file",
    )


def _decode(data: bytes) -> str:
    codec = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        return data.decode(codec)
    except UnicodeDecodeError as exc:
        prefix = data[: exc.start].decode(codec, errors="replace")
        lines = _NEWLINE_RE.split(prefix)
        raise JSONParseError(
            f"invalid {codec.removesuffix('-sig').upper()} byte sequence",
            reason="encoding",
            line=len(lines),
            column=len(lines[-1]) + 1,
            offset=len(prefix),
            hint="save the file as UTF-8",
        ) from None


def parse_json(
    source: str | bytes,
    *,
    filename: str | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> ParsedDocument:
    """Parse JSON or JSONC text into values plus a pointer -> location map.

    Raises :class:`JSONParseError` for malformed input or exceeded limits.
    """
    if isinstance(source, bytes):
        if len(source) > max_bytes:
            raise _too_large(max_bytes)
        text = _decode(source)
    else:
        if len(source) > max_bytes:
            raise _too_large(max_bytes)
        if len(source.encode("utf-8", errors="surrogatepass")) > max_bytes:
            raise _too_large(max_bytes)
        text = source.removeprefix("﻿")
    parser = _Parser(text, max_depth)
    value = parser.parse_document()
    return ParsedDocument(value, parser.locations, tuple(parser.issues), filename)


def read_bounded(path: Path, max_bytes: int) -> bytes:
    """Contents of the regular file ``path``, reading at most ``max_bytes + 1`` bytes."""
    try:
        if path.exists() and not os.path.isfile(path):
            # Opening a named pipe would block for ever.
            raise ConfigReadError(f"cannot read {path}: not a regular file")
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise ConfigReadError(
            f"cannot read {path}: {exc.strerror or exc}",
            hint="check that the file exists and is readable",
        ) from None
    if len(data) > max_bytes:
        raise _too_large(max_bytes)
    return data


def parse_json_file(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> ParsedDocument:
    """Read and parse ``path`` without ever reading more than ``max_bytes + 1`` bytes.

    Raises :class:`ConfigReadError` if the file cannot be read and :class:`JSONParseError`
    if it is malformed or too large.
    """
    data = read_bounded(path, max_bytes)
    return parse_json(data, filename=str(path), max_bytes=max_bytes, max_depth=max_depth)
