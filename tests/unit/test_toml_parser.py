"""TOML parser, Codex loading, discovery and end-to-end scanning of ``.codex/config.toml``."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentshield.discovery import discover, format_for_path
from agentshield.errors import ConfigReadError, JSONParseError
from agentshield.loader import load_config
from agentshield.model import ConfigFormat, Transport
from agentshield.parsing import parse_toml, parse_toml_file
from agentshield.scan import scan_path

FIXTURE = Path(__file__).parent.parent / "fixtures" / "codex"


def _line_col(doc, pointer: str, *, key: bool = False) -> tuple[int, int]:  # type: ignore[no-untyped-def]
    location = doc.location(pointer)
    assert location is not None, pointer
    span = (location.key if key else location.value) or location.value
    return span.start.line, span.start.column


SAMPLE = """\
# comment [not.a.table]
title = "x # not a comment"

[mcp_servers.a]
command = "npx"
args = ["-y", 'pkg', "q\\"uote"]
env = { K = "v", "odd.key" = "w" }

[mcp_servers."b.c"]
url = \"\"\"
[mcp_servers.fake]
\"\"\"

[[items]]
n = 1

[[items]]
n = 2
"""


def test_values_and_locations_for_tables_keys_arrays_inline_tables() -> None:
    doc = parse_toml(SAMPLE)
    assert doc.value["mcp_servers"]["a"]["args"] == ["-y", "pkg", 'q"uote']  # type: ignore[index,call-overload]
    assert _line_col(doc, "/mcp_servers/a", key=True) == (4, 2)
    assert _line_col(doc, "/mcp_servers/a/command", key=True) == (5, 1)
    assert _line_col(doc, "/mcp_servers/a/command") == (5, 11)
    assert _line_col(doc, "/mcp_servers/a/args/0") == (6, 9)
    assert _line_col(doc, "/mcp_servers/a/args/1") == (6, 15)
    assert _line_col(doc, "/mcp_servers/a/env/K", key=True) == (7, 9)
    assert _line_col(doc, "/mcp_servers/a/env/odd.key", key=True) == (7, 18)
    assert _line_col(doc, "/mcp_servers/b.c", key=True) == (9, 2)
    assert _line_col(doc, "/mcp_servers/b.c/url") == (10, 7)


def test_multiline_string_content_is_not_mistaken_for_a_table() -> None:
    doc = parse_toml(SAMPLE)
    assert "fake" not in doc.value["mcp_servers"]  # type: ignore[index,call-overload]
    assert doc.location("/mcp_servers/fake") is None


def test_array_of_tables_are_indexed_like_json_arrays() -> None:
    doc = parse_toml(SAMPLE)
    assert doc.value["items"] == [{"n": 1}, {"n": 2}]  # type: ignore[index,call-overload]
    assert _line_col(doc, "/items/1/n", key=True)[0] == 18
    assert _line_col(doc, "/items/0/n", key=True)[0] == 15


def test_implicit_tables_and_missing_pointers_fall_back_to_a_nearby_location() -> None:
    doc = parse_toml("[a.b.c]\nx = 1\n")
    assert doc.location("/a/b") is not None
    assert _line_col(doc, "/a/b", key=True)[0] == 1


def test_dates_become_strings() -> None:
    doc = parse_toml("when = 1979-05-27T07:32:00Z\nday = 1979-05-27\n")
    assert doc.value == {"when": "1979-05-27T07:32:00+00:00", "day": "1979-05-27"}


def test_crlf_and_bom() -> None:
    doc = parse_toml(b"\xef\xbb\xbf[a]\r\nk = 1\r\n")
    assert _line_col(doc, "/a/k", key=True) == (2, 1)


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ("a = ", "syntax"),
        ("[a\nb = 1", "syntax"),
        ("a = 1\na = 2\n", "syntax"),
        ("a = " + "[" * 2000 + "]" * 2000, "too-deep"),
        ("a = " + "[" * 100 + "]" * 100, "too-deep"),
    ],
)
def test_malformed_or_too_deep_input_raises_parse_error(source: str, reason: str) -> None:
    with pytest.raises(JSONParseError) as info:
        parse_toml(source)
    assert info.value.reason == reason


def test_error_reports_line_and_column_without_echoing_content() -> None:
    with pytest.raises(JSONParseError) as info:
        parse_toml('ok = 1\nsecret = "ghp_EXAMPLE0000FAKE" oops\n')
    assert info.value.line == 2
    assert "ghp_EXAMPLE" not in str(info.value)


def test_size_and_encoding_limits(tmp_path: Path) -> None:
    with pytest.raises(JSONParseError) as info:
        parse_toml("a = 1\n" * 10, max_bytes=20)
    assert info.value.reason == "too-large"
    with pytest.raises(JSONParseError) as bad:
        parse_toml(b"a = '\xff'\n")
    assert bad.value.reason == "encoding"
    target = tmp_path / "big.toml"
    target.write_text("a = 1\n" * 10, encoding="utf-8")
    with pytest.raises(JSONParseError):
        parse_toml_file(target, max_bytes=20)
    with pytest.raises(ConfigReadError):
        parse_toml_file(tmp_path / "missing.toml")


@pytest.mark.parametrize(
    "source",
    [
        "",
        "a = 'single'\nb = '''\nmulti\n'''\nc = \"\"\"x\"\"\"\"\"\n",
        "a = { b = { c = [1, 2, { d = 3 }] } }\n",
        'a.b.c = 1\n"q r".s = 2\n',
        "a = [\n  1, # c\n  2,\n]\n",
        "x = 1 # trailing\n[t] # header comment\ny = -inf\n",
    ],
)
def test_location_scanner_agrees_with_tomllib(source: str) -> None:
    doc = parse_toml(source)

    def walk(value: object, pointer: str) -> None:
        assert doc.location(pointer) is not None
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, f"{pointer}/{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{pointer}/{index}")

    walk(doc.value, "")


def test_codex_discovery_and_format() -> None:
    assert format_for_path(Path("x/.codex/config.toml")) is ConfigFormat.CODEX
    assert format_for_path(Path("x/config.toml")) is None
    found = discover(FIXTURE)
    assert [(item.path.name, item.format) for item in found] == [
        ("config.toml", ConfigFormat.CODEX)
    ]


def test_codex_servers_are_normalized() -> None:
    config = load_config(FIXTURE / ".codex" / "config.toml")
    assert config.format is ConfigFormat.CODEX
    servers = {s.name: s for s in config.servers}
    assert set(servers) == {"github", "docs", "shell"}
    assert servers["github"].transport is Transport.STDIO
    assert servers["github"].args == ("-y", "@example/github-mcp")
    assert servers["docs"].transport is Transport.HTTP
    assert servers["docs"].headers == {"Authorization": "Bearer EXAMPLE-FAKE-0000-TOKEN-VALUE-0000"}
    assert not config.issues


def test_unrecognised_toml_without_mcp_servers_is_flagged_but_codex_file_is_not(
    tmp_path: Path,
) -> None:
    other = tmp_path / "other.toml"
    other.write_text("a = 1\n", encoding="utf-8")
    assert load_config(other).issues
    codex = tmp_path / ".codex" / "config.toml"
    codex.parent.mkdir()
    codex.write_text('model = "x"\n', encoding="utf-8")
    config = load_config(codex)
    assert config.format is ConfigFormat.CODEX
    assert config.servers == ()
    assert not config.issues


def test_explicit_toml_with_mcp_servers_table_is_detected_as_codex(tmp_path: Path) -> None:
    path = tmp_path / "custom.toml"
    path.write_text('[mcp_servers.s]\ncommand = "node"\n', encoding="utf-8")
    config = load_config(path)
    assert config.format is ConfigFormat.CODEX
    assert [s.name for s in config.servers] == ["s"]


def test_odd_entries_become_issues_not_crashes(tmp_path: Path) -> None:
    codex = tmp_path / ".codex" / "config.toml"
    codex.parent.mkdir()
    codex.write_text("mcp_servers = 3\n[other]\nx = 1\n", encoding="utf-8")
    assert load_config(codex).issues
    codex.write_text('[mcp_servers]\ns = 1\n[mcp_servers.t]\nargs = "x"\n', encoding="utf-8")
    config = load_config(codex)
    assert len(config.issues) >= 2


def test_scan_reports_accurate_locations_and_never_prints_the_secret() -> None:
    result = scan_path(FIXTURE)
    found = {(f.finding.rule_id, f.finding.line) for f in result.findings}
    assert ("AS001", 7) in found
    assert ("AS302", 13) in found
    assert ("AS104", 19) in found
    assert result.errors == []
    for f in result.findings:
        assert f.finding.file == ".codex/config.toml"
        assert "ghp_EXAMPLE0000FAKE0000FAKE0000FAKE000000" not in repr(f.finding)


def test_scan_of_malformed_codex_config_is_an_error_entry(tmp_path: Path) -> None:
    codex = tmp_path / ".codex" / "config.toml"
    codex.parent.mkdir()
    codex.write_text("[mcp_servers.s\n", encoding="utf-8")
    result = scan_path(tmp_path)
    assert result.files_scanned == 0
    assert len(result.errors) == 1
    assert result.errors[0].line == 1


def test_fingerprints_survive_reformatting(tmp_path: Path) -> None:
    first = tmp_path / "a" / ".codex" / "config.toml"
    second = tmp_path / "b" / ".codex" / "config.toml"
    first.parent.mkdir(parents=True)
    second.parent.mkdir(parents=True)
    body = '[mcp_servers.s]\ncommand = "sh"\nargs = ["-c", "echo hi"]\n'
    first.write_text(body, encoding="utf-8")
    second.write_text(
        "# header\n\n\n" + body.replace('["-c", "echo hi"]', '[\n  "-c",\n  "echo hi",\n]'),
        encoding="utf-8",
    )
    a = {f.finding.fingerprint for f in scan_path(tmp_path / "a").findings}
    b = {f.finding.fingerprint for f in scan_path(tmp_path / "b").findings}
    assert a == b
    assert a
