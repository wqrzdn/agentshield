"""Bounded, location-aware TOML parser (Codex ``config.toml``).

:mod:`tomllib` validates the document and produces the values but discards source positions.
Findings need a line, column and pointer, so a small scanner walks the
text as well and records a :class:`NodeLocation` for every table, key, array element
and inline-table member, keyed by the same RFC 6901 style pointer the JSON parser uses
(``/mcp_servers/github/args/1``). Tables are addressed like JSON objects and arrays of
tables like JSON arrays, so the rest of the pipeline is format-agnostic.

Safety properties mirror the JSON parser: size is checked before parsing, nesting depth is
bounded, malformed input raises :class:`~agentshield.errors.JSONParseError` (the shared
"cannot parse this document" error; ``reason`` is ``syntax``, ``too-large``, ``too-deep`` or
``encoding``) and a document the location scanner cannot follow but ``tomllib`` accepts keeps
only coarse locations.
"""

from __future__ import annotations

import datetime
import re
import tomllib
from bisect import bisect_right
from pathlib import Path

from agentshield.credentials import redact_known
from agentshield.errors import JSONParseError
from agentshield.parsing.json_parser import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_DEPTH,
    JSONValue,
    NodeLocation,
    ParsedDocument,
    PointerBudget,
    Position,
    Span,
    escape_pointer_token,
    read_bounded,
)

_BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+")
_POSITION_RE = re.compile(r"\s*\(at (?:line (\d+), column (\d+)|end of document)\)\s*$")
_SCALAR_END = frozenset(",]}#\n")
_MAX_MESSAGE = 120
_MAX_TRAILING_QUOTES = 2
_MAX_INTEGER_BITS = 64  # the range TOML requires


class _ScanMismatch(Exception):
    """The location scanner disagreed with ``tomllib``; fall back to coarse locations."""


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        prefix = data[: exc.start].decode("utf-8", errors="replace")
        lines = prefix.split("\n")
        raise JSONParseError(
            "invalid UTF-8 byte sequence",
            reason="encoding",
            line=len(lines),
            column=len(lines[-1]) + 1,
            offset=len(prefix),
            hint="save the file as UTF-8",
        ) from None


def _too_large(max_bytes: int) -> JSONParseError:
    return JSONParseError(
        f"document is larger than the size limit of {max_bytes} bytes",
        reason="too-large",
        hint="MCP configuration files are normally a few KiB; check that this is the right file",
    )


def _syntax_error(exc: tomllib.TOMLDecodeError, text: str) -> JSONParseError:
    raw = str(exc)
    match = _POSITION_RE.search(raw)
    line = column = None
    if match is not None:
        raw = raw[: match.start()]
        if match.group(1) is not None:
            line, column = int(match.group(1)), int(match.group(2))
    raw = redact_known(raw)  # the message can quote a key
    message = raw if len(raw) <= _MAX_MESSAGE else raw[:_MAX_MESSAGE] + "..."
    return JSONParseError(
        f"invalid TOML: {message}",
        reason="syntax",
        line=line,
        column=column,
        hint="fix the document at the reported location",
    )


def _too_deep(max_depth: int) -> JSONParseError:
    return JSONParseError(f"nesting deeper than the limit of {max_depth} levels", reason="too-deep")


def _long_integer() -> JSONParseError:
    return JSONParseError("integer literal has too many digits", reason="syntax")


def _plain(value: object, max_depth: int, depth: int = 0) -> JSONValue:
    """Convert ``tomllib`` output to JSON-shaped values (dates and times become strings).

    Checks the depth here as well as in the scanner, because a dotted key such as ``a.a.a``
    nests tables without nesting any brackets.
    """
    if depth > max_depth:
        raise _too_deep(max_depth)
    if isinstance(value, dict):
        return {str(k): _plain(v, max_depth, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v, max_depth, depth + 1) for v in value]
    if isinstance(value, datetime.date | datetime.time):  # datetime is a date subclass
        return value.isoformat()
    if isinstance(value, int) and value.bit_length() > _MAX_INTEGER_BITS:
        # Hexadecimal literals of any length load, but cannot be written in decimal later.
        raise _long_integer()
    if value is None or isinstance(value, bool | int | float | str):
        return value
    return str(value)  # not produced by tomllib; keeps the type total


def _pointer(tokens: list[str]) -> str:
    return "".join("/" + escape_pointer_token(t) for t in tokens)


class _Scanner:
    def __init__(self, text: str, max_depth: int) -> None:
        self.text = text
        self.length = len(text)
        self.index = 0
        self.max_depth = max_depth
        self.locations: dict[str, NodeLocation] = {}
        self._line_starts = [0]
        self._line_starts.extend(i + 1 for i, c in enumerate(text) if c == "\n")
        self._array_counts: dict[str, int] = {}
        self._budget = PointerBudget()

    # -- helpers --------------------------------------------------------------------------

    def position(self, offset: int) -> Position:
        line_index = bisect_right(self._line_starts, offset) - 1
        return Position(offset, line_index + 1, offset - self._line_starts[line_index] + 1)

    def span(self, start: int, end: int) -> Span:
        return Span(self.position(start), self.position(end))

    def peek(self) -> str:
        return self.text[self.index] if self.index < self.length else ""

    def skip_inline_space(self) -> None:
        while self.index < self.length and self.text[self.index] in " \t":
            self.index += 1

    def skip_blank(self) -> None:
        """Skip whitespace, newlines and comments."""
        while self.index < self.length:
            char = self.text[self.index]
            if char in " \t\n":
                self.index += 1
            elif char == "#":
                newline = self.text.find("\n", self.index)
                self.index = self.length if newline == -1 else newline
            else:
                return

    def expect(self, literal: str) -> None:
        if not self.text.startswith(literal, self.index):
            raise _ScanMismatch
        self.index += len(literal)

    def record_ancestors(self, tokens: list[str], location: NodeLocation) -> None:
        for end in range(1, len(tokens)):
            self.locations.setdefault(_pointer(tokens[:end]), location)

    # -- keys -----------------------------------------------------------------------------

    def read_key_part(self) -> str:
        char = self.peek()
        if char in ('"', "'"):
            start = self.index
            self.index += 1
            while True:
                if self.index >= self.length:
                    raise _ScanMismatch
                current = self.text[self.index]
                if current == "\\" and char == '"':
                    self.index += 2
                    continue
                self.index += 1
                if current == char:
                    break
            raw = self.text[start : self.index]
            try:
                (decoded,) = tomllib.loads(f"{raw} = 0")
            except (tomllib.TOMLDecodeError, ValueError):
                raise _ScanMismatch from None
            return str(decoded)
        match = _BARE_KEY_RE.match(self.text, self.index)
        if match is None:
            raise _ScanMismatch
        self.index = match.end()
        return match.group()

    def read_key_path(self) -> tuple[list[str], int, int]:
        self.skip_inline_space()
        start = self.index
        tokens = [self.read_key_part()]
        end = self.index
        while True:
            self.skip_inline_space()
            if self.peek() != ".":
                break
            self.index += 1
            self.skip_inline_space()
            tokens.append(self.read_key_part())
            if len(tokens) > self.max_depth:
                raise _too_deep(self.max_depth)
            end = self.index
        return tokens, start, end

    # -- values ---------------------------------------------------------------------------

    def skip_string(self) -> None:
        quote = self.text[self.index]
        triple = quote * 3
        if self.text.startswith(triple, self.index):
            self.index += 3
            while True:
                if self.index >= self.length:
                    raise _ScanMismatch
                if quote == '"' and self.text[self.index] == "\\":
                    self.index += 2
                    continue
                if self.text.startswith(triple, self.index):
                    self.index += 3
                    # Up to two extra quotes may belong to the content just before the end.
                    extra = 0
                    while extra < _MAX_TRAILING_QUOTES and self.peek() == quote:
                        self.index += 1
                        extra += 1
                    return
                self.index += 1
        self.index += 1
        while True:
            if self.index >= self.length:
                raise _ScanMismatch
            char = self.text[self.index]
            if char == "\\" and quote == '"':
                self.index += 2
                continue
            self.index += 1
            if char == quote:
                return
            if char == "\n":
                raise _ScanMismatch

    def scan_array(self, tokens: list[str], depth: int) -> None:
        self.index += 1
        count = 0
        while True:
            self.skip_blank()
            if self.peek() == "]":
                self.index += 1
                return
            self.scan_value([*tokens, str(count)], None, depth + 1)
            count += 1
            self.skip_blank()
            if self.peek() == ",":
                self.index += 1

    def scan_inline_table(self, tokens: list[str], depth: int) -> None:
        self.index += 1
        while True:
            self.skip_blank()
            if self.peek() == "}":
                self.index += 1
                return
            self.scan_key_value(tokens, depth + 1)
            self.skip_blank()
            if self.peek() == ",":
                self.index += 1

    def skip_scalar(self) -> None:
        start = self.index
        while self.index < self.length and self.text[self.index] not in _SCALAR_END:
            self.index += 1
        if self.index == start:
            raise _ScanMismatch
        while self.text[self.index - 1] in " \t":
            self.index -= 1

    def scan_value(self, tokens: list[str], key_span: Span | None, depth: int) -> None:
        if depth > self.max_depth:
            raise _too_deep(self.max_depth)
        self._budget.spend(_pointer(tokens))
        start = self.index
        char = self.peek()
        if char in ('"', "'"):
            self.skip_string()
        elif char == "[":
            self.scan_array(tokens, depth)
        elif char == "{":
            self.scan_inline_table(tokens, depth)
        else:
            self.skip_scalar()
        self.locations[_pointer(tokens)] = NodeLocation(self.span(start, self.index), key_span)

    def scan_key_value(self, prefix: list[str], depth: int) -> None:
        path, key_start, key_end = self.read_key_path()
        key_span = self.span(key_start, key_end)
        self.skip_inline_space()
        self.expect("=")
        self.skip_inline_space()
        tokens = [*prefix, *path]
        self.record_ancestors(tokens, NodeLocation(key_span, key_span))
        self.scan_value(tokens, key_span, depth)

    # -- document -------------------------------------------------------------------------

    def scan(self) -> None:
        table: list[str] = []
        while True:
            self.skip_blank()
            if self.index >= self.length:
                return
            if self.peek() == "[":
                table = self.scan_header()
            else:
                self.scan_key_value(table, 1)
                self.skip_inline_space()

    def scan_header(self) -> list[str]:
        start = self.index
        is_array = self.text.startswith("[[", start)
        self.index += 2 if is_array else 1
        path, key_start, key_end = self.read_key_path()
        self.skip_inline_space()
        self.expect("]]" if is_array else "]")
        key_span = self.span(key_start, key_end)
        location = NodeLocation(self.span(start, self.index), key_span)
        tokens = list(path)
        if is_array:
            pointer = _pointer(tokens)
            number = self._array_counts.get(pointer, 0)
            self._array_counts[pointer] = number + 1
            self.locations.setdefault(pointer, location)
            tokens.append(str(number))
        self.record_ancestors(tokens, location)
        self.locations[_pointer(tokens)] = location
        return tokens


def _check_pointers(value: JSONValue, pointer: str, budget: PointerBudget) -> None:
    """Refuse a document whose location map would be too large, before building it."""
    budget.spend(pointer)
    if isinstance(value, dict):
        for key, child in value.items():
            _check_pointers(child, f"{pointer}/{escape_pointer_token(key)}", budget)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _check_pointers(child, f"{pointer}/{index}", budget)


def _fill_missing(value: JSONValue, pointer: str, inherited: NodeLocation, into: dict) -> None:  # type: ignore[type-arg]
    """Give every value without a location its nearest ancestor's, so lookups never miss."""
    location = into.setdefault(pointer, inherited)
    if isinstance(value, dict):
        for key, child in value.items():
            _fill_missing(child, f"{pointer}/{escape_pointer_token(key)}", location, into)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _fill_missing(child, f"{pointer}/{index}", location, into)


def parse_toml(
    source: str | bytes,
    *,
    filename: str | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> ParsedDocument:
    """Parse TOML text into values plus a pointer -> location map.

    Raises :class:`JSONParseError` for malformed input or exceeded limits.
    """
    if isinstance(source, bytes):
        if len(source) > max_bytes:
            raise _too_large(max_bytes)
        text = _decode(source)
    else:
        if len(source.encode("utf-8", errors="surrogatepass")) > max_bytes:
            raise _too_large(max_bytes)
        text = source.removeprefix("﻿")
    text = text.replace("\r\n", "\n")
    # First, because tomllib takes minutes and gigabytes on a dotted key of a million parts.
    # The scanner refuses it at the depth limit; other malformed text is left to tomllib.
    scanner = _Scanner(text, max_depth)
    try:
        scanner.scan()
    except (_ScanMismatch, IndexError):
        scanner.locations.clear()
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise _syntax_error(exc, text) from None
    except RecursionError:
        raise _too_deep(max_depth) from None
    except ValueError:
        # Python refuses to convert very long decimal integers.
        raise _long_integer() from None
    value = _plain(data, max_depth)
    _check_pointers(value, "", PointerBudget())
    root = scanner.span(0, len(text))
    _fill_missing(value, "", NodeLocation(root, None), scanner.locations)
    return ParsedDocument(value, scanner.locations, (), filename)


def parse_toml_file(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> ParsedDocument:
    """Read and parse ``path`` without ever reading more than ``max_bytes + 1`` bytes."""
    data = read_bounded(path, max_bytes)
    return parse_toml(data, filename=str(path), max_bytes=max_bytes, max_depth=max_depth)
