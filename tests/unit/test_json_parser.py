from __future__ import annotations

from pathlib import Path

import pytest

from agentshield.errors import AgentShieldError, ConfigReadError, JSONParseError
from agentshield.parsing import (
    IssueKind,
    ParsedDocument,
    Position,
    escape_pointer_token,
    parse_json,
    parse_json_file,
)

SAMPLE = """{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "pkg"]
    }
  }
}
"""


def _start(doc: ParsedDocument, pointer: str) -> tuple[int, int]:
    loc = doc.location(pointer)
    assert loc is not None, pointer
    return loc.value.start.line, loc.value.start.column


def _key_start(doc: ParsedDocument, pointer: str) -> tuple[int, int]:
    loc = doc.location(pointer)
    assert loc is not None, pointer
    assert loc.key is not None, pointer
    return loc.key.start.line, loc.key.start.column


# -- locations ------------------------------------------------------------------------------


def test_value_and_key_locations() -> None:
    doc = parse_json(SAMPLE)
    assert doc.value == {"mcpServers": {"files": {"command": "npx", "args": ["-y", "pkg"]}}}
    assert _start(doc, "") == (1, 1)
    assert doc.location("") is not None
    assert doc.locations[""].key is None
    assert _key_start(doc, "/mcpServers") == (2, 3)
    assert _start(doc, "/mcpServers") == (2, 17)
    assert _key_start(doc, "/mcpServers/files/command") == (4, 7)
    assert _start(doc, "/mcpServers/files/command") == (4, 18)
    assert _start(doc, "/mcpServers/files/args/0") == (5, 16)
    assert _start(doc, "/mcpServers/files/args/1") == (5, 22)
    assert doc.locations["/mcpServers/files/args/1"].key is None
    assert doc.issues == ()


def test_value_end_is_exclusive() -> None:
    doc = parse_json('{"a": "xyz"}')
    span = doc.locations["/a"].value
    assert (span.start.offset, span.end.offset) == (6, 11)
    assert span.end == Position(offset=11, line=1, column=12)


def test_every_value_has_a_location() -> None:
    doc = parse_json('{"a": [1, {"b": null}, [true]], "c": {}}')
    assert set(doc.locations) == {"", "/a", "/a/0", "/a/1", "/a/1/b", "/a/2", "/a/2/0", "/c"}


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_line_endings(newline: str) -> None:
    text = newline.join(["{", '  "a": 1,', '  "b": 2', "}"])
    doc = parse_json(text)
    assert _start(doc, "/a") == (2, 8)
    assert _start(doc, "/b") == (3, 8)


def test_columns_count_code_points() -> None:
    doc = parse_json('{"\U0001f600é": "v"}')
    assert _start(doc, "/\U0001f600é") == (1, 8)


def test_pointer_escaping() -> None:
    doc = parse_json('{"a/b": {"m~n": 1}, "": 2}')
    assert escape_pointer_token("a/b") == "a~1b"
    assert escape_pointer_token("m~n") == "m~0n"
    assert escape_pointer_token("~/") == "~0~1"
    assert _start(doc, "/a~1b/m~0n") == (1, 17)
    assert _start(doc, "/") == (1, 25)


def test_utf8_bom_is_ignored() -> None:
    doc = parse_json(b'\xef\xbb\xbf{"a": 1}')
    assert doc.value == {"a": 1}
    assert _start(doc, "/a") == (1, 7)
    assert parse_json('﻿{"a": 1}').value == {"a": 1}


def test_utf16_with_bom_is_decoded() -> None:
    doc = parse_json('{"a": "b"}'.encode("utf-16"))
    assert doc.value == {"a": "b"}


# -- values ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("0", 0),
        ("-12", -12),
        ("1.5", 1.5),
        ("-0.25e2", -25.0),
        ("1E+3", 1000.0),
        ("true", True),
        ("false", False),
        ("null", None),
        ('"a\\"b\\\\c\\/d\\b\\f\\n\\r\\t"', 'a"b\\c/d\b\f\n\r\t'),
        ('"\\u0041\\u00e9"', "Aé"),
        ('"\\ud83d\\ude00"', "\U0001f600"),
        ('"\\ud83d"', "�"),
        ('"\\ude00x"', "�x"),
        ('"\\ud83d\\u0041"', "�A"),
        ("[]", []),
        ("{}", {}),
        ("  [ 1 , 2 ]  ", [1, 2]),
    ],
)
def test_scalar_and_container_values(text: str, expected: object) -> None:
    assert parse_json(text).value == expected


def test_float_overflow_becomes_infinity_not_error() -> None:
    assert parse_json("1e999").value == float("inf")


# -- JSONC extensions -----------------------------------------------------------------------


def test_comments_are_accepted_and_reported_as_info() -> None:
    text = '// header\n{\n  /* block\n  comment */ "a": 1 // trailing\n}'
    doc = parse_json(text)
    assert doc.value == {"a": 1}
    comments = [i for i in doc.issues if i.kind is IssueKind.COMMENT]
    assert [(c.span.start.line, c.span.start.column) for c in comments] == [
        (1, 1),
        (3, 3),
        (4, 21),
    ]
    assert all(c.severity == "info" and c.rule_id is None for c in comments)
    assert [c.pointer for c in comments] == ["", "", ""]
    assert _start(doc, "/a") == (4, 19)


def test_comment_pointer_is_enclosing_container() -> None:
    doc = parse_json('{"a": [1, /* x */ 2]}')
    (issue,) = doc.issues
    assert issue.pointer == "/a"


def test_trailing_commas_are_accepted_and_reported_as_info() -> None:
    doc = parse_json('{\n  "a": [1, 2,],\n  "b": 3,\n}')
    assert doc.value == {"a": [1, 2], "b": 3}
    commas = [i for i in doc.issues if i.kind is IssueKind.TRAILING_COMMA]
    assert [(c.pointer, c.span.start.line, c.span.start.column) for c in commas] == [
        ("/a", 2, 13),
        ("", 3, 9),
    ]
    assert all(c.severity == "info" for c in commas)


# -- duplicate keys (AS901) -----------------------------------------------------------------


def test_duplicate_key_reported_last_value_wins() -> None:
    doc = parse_json('{\n  "a": {"x": 1},\n  "a": "second"\n}')
    assert doc.value == {"a": "second"}
    (issue,) = doc.issues
    assert issue.kind is IssueKind.DUPLICATE_KEY
    assert issue.rule_id == "AS901"
    assert issue.severity == "low"
    assert issue.pointer == "/a"
    assert (issue.span.start.line, issue.span.start.column) == (3, 3)
    assert issue.related is not None
    assert (issue.related.start.line, issue.related.start.column) == (2, 3)
    assert "line 2, column 3" in issue.message
    # The location map points at the value that won and has no stale children.
    assert _start(doc, "/a") == (3, 8)
    assert "/a/x" not in doc.locations


def test_duplicate_detection_is_per_object() -> None:
    doc = parse_json('{"a": {"k": 1}, "b": {"k": 2}}')
    assert doc.issues == ()


def test_duplicate_key_message_truncates_long_keys() -> None:
    key = "k" * 500
    doc = parse_json(f'{{"{key}": 1, "{key}": 2}}')
    (issue,) = doc.issues
    assert len(issue.message) < 300


# -- errors ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "line", "column", "fragment"),
    [
        ("", 1, 1, "unexpected end of input"),
        ("   \n  ", 2, 3, "unexpected end of input"),
        ("{", 1, 2, "expected a string key"),
        ('{"a" 1}', 1, 6, "expected ':'"),
        ('{"a": 1 "b": 2}', 1, 9, "expected ',' or '}'"),
        ("[1 2]", 1, 4, "expected ',' or ']'"),
        ("[1,,2]", 1, 4, "expected a value"),
        ("{,}", 1, 2, "expected a string key"),
        ("{'a': 1}", 1, 2, "expected a string key"),
        ("{a: 1}", 1, 2, "expected a string key"),
        ('{"a": 1}}', 1, 9, "after the top-level value"),
        ('{"a": 1} {"b": 2}', 1, 10, "after the top-level value"),
        ('{\n  "a": "unterminated\n}', 2, 21, "unescaped control character"),
        ('"abc', 1, 1, "unterminated string"),
        ('"\\x"', 1, 2, "invalid escape"),
        ('"\\u12g4"', 1, 2, "invalid \\u escape"),
        ('"abc\\', 1, 5, "unterminated escape"),
        ("01", 1, 2, "after the top-level value"),
        ("-", 1, 1, "invalid number"),
        ("1.", 1, 2, "after the top-level value"),
        ("NaN", 1, 1, "unexpected character 'N'"),
        ("Infinity", 1, 1, "unexpected character 'I'"),
        ("tru", 1, 1, "unexpected character 't'"),
        ("[1] /* open", 1, 5, "unterminated block comment"),
        (" {}", 1, 1, "unexpected character"),  # noqa: RUF001 - NBSP is not JSON whitespace
    ],
)
def test_malformed_input_gives_structured_error(
    text: str, line: int, column: int, fragment: str
) -> None:
    with pytest.raises(JSONParseError) as info:
        parse_json(text)
    err = info.value
    assert err.reason == "syntax"
    assert fragment in err.message
    assert (err.line, err.column) == (line, column)
    assert isinstance(err, AgentShieldError)
    assert f"line {line}, column {column}" in str(err)


def test_error_message_does_not_echo_document_content() -> None:
    secret = "sk-FAKE0000EXAMPLE0000000000000000"  # noqa: S105 - obviously fake fixture
    with pytest.raises(JSONParseError) as info:
        parse_json(f'{{"key": "{secret}" oops}}')
    assert secret not in str(info.value)


def test_integer_with_too_many_digits_is_a_parse_error() -> None:
    with pytest.raises(JSONParseError) as info:
        parse_json("1" * 5000)
    assert "too many digits" in info.value.message


def test_invalid_utf8_reports_location() -> None:
    with pytest.raises(JSONParseError) as info:
        parse_json(b'{\n  "a": "\xff"\n}')
    err = info.value
    assert err.reason == "encoding"
    assert (err.line, err.column) == (2, 9)


def test_truncated_utf16_is_an_encoding_error() -> None:
    with pytest.raises(JSONParseError) as info:
        parse_json(b"\xff\xfe{\x00\x00")
    assert info.value.reason == "encoding"


# -- limits ---------------------------------------------------------------------------------


def test_depth_limit_boundary() -> None:
    assert parse_json("[" * 5 + "]" * 5, max_depth=5).value == [[[[[]]]]]
    with pytest.raises(JSONParseError) as info:
        parse_json("[" * 6 + "]" * 6, max_depth=5)
    assert info.value.reason == "too-deep"
    assert (info.value.line, info.value.column) == (1, 6)


def test_mixed_nesting_counts_objects_and_arrays() -> None:
    with pytest.raises(JSONParseError):
        parse_json('{"a": [{"b": []}]}', max_depth=3)
    assert parse_json('{"a": [{"b": []}]}', max_depth=4).value == {"a": [{"b": []}]}


def test_hostile_nesting_does_not_hit_recursion_limit() -> None:
    with pytest.raises(JSONParseError) as info:
        parse_json("[" * 200_000)
    assert info.value.reason == "too-deep"


@pytest.mark.parametrize("source", ["[1, 2, 3]", b"[1, 2, 3]"])
def test_size_limit(source: str | bytes) -> None:
    assert parse_json(source, max_bytes=9).value == [1, 2, 3]
    with pytest.raises(JSONParseError) as info:
        parse_json(source, max_bytes=8)
    assert info.value.reason == "too-large"
    assert info.value.line is None


def test_size_limit_counts_utf8_bytes_for_str() -> None:
    text = '"éé"'  # 4 characters, 6 bytes
    assert parse_json(text, max_bytes=6).value == "éé"
    with pytest.raises(JSONParseError):
        parse_json(text, max_bytes=5)


# -- files ----------------------------------------------------------------------------------


def test_parse_json_file(tmp_path: Path) -> None:
    path = tmp_path / "mcp.json"
    path.write_text('{"a": [1]}', encoding="utf-8")
    doc = parse_json_file(path)
    assert doc.value == {"a": [1]}
    assert doc.filename == str(path)


def test_parse_json_file_too_large(tmp_path: Path) -> None:
    path = tmp_path / "big.json"
    path.write_bytes(b"[" + b"1," * 100 + b"1]")
    with pytest.raises(JSONParseError) as info:
        parse_json_file(path, max_bytes=50)
    assert info.value.reason == "too-large"


def test_parse_json_file_missing(tmp_path: Path) -> None:
    with pytest.raises(ConfigReadError) as info:
        parse_json_file(tmp_path / "nope.json")
    assert "cannot read" in info.value.message
    assert info.value.hint


def test_parse_json_file_directory(tmp_path: Path) -> None:
    with pytest.raises(ConfigReadError):
        parse_json_file(tmp_path)
