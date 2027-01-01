"""Slow-marked fuzzing: hostile input must yield findings or a documented error, never a crash.

The example count defaults to a size that keeps the gate fast; set
``AGENTSHIELD_FUZZ_EXAMPLES=10000`` for the full run (see docs/DEVELOPMENT.md).
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agentshield.errors import AgentShieldError
from agentshield.loader import load_config
from agentshield.parsing import parse_json, parse_toml
from agentshield.reporters import render_json, render_sarif, render_text
from agentshield.scan import INTERNAL_ERROR, scan_path

pytestmark = pytest.mark.slow

EXAMPLES = int(os.environ.get("AGENTSHIELD_FUZZ_EXAMPLES", "300"))
FUZZ = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)

_scalar = (
    st.none()
    | st.booleans()
    | st.integers(min_value=-(10**6), max_value=10**6)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=40)
    | st.sampled_from(
        [
            "npx",
            "-y",
            "sh",
            "-c",
            "/",
            "~",
            "${HOME}",
            "${env:X}",
            "http://0.0.0.0:1/",
            "sk-FAKE0000",
        ]
    )
)
_value = st.recursive(
    _scalar,
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=10), c, max_size=4),
    max_leaves=25,
)
_KEYS = st.sampled_from(["command", "args", "env", "url", "headers", "type", "cwd", "x"])
_server = st.dictionaries(_KEYS, _value, max_size=6)
_servers = st.dictionaries(st.text(max_size=8), _server | _value, max_size=4)
_root = st.dictionaries(
    st.sampled_from(["mcpServers", "servers", "inputs", "other"]),
    _servers | _value,
    max_size=3,
)

_JSON_FILES = [".mcp.json", ".vscode/mcp.json", ".cursor/mcp.json", "claude_desktop_config.json"]
_ALL_FILES = [*_JSON_FILES, ".codex/config.toml"]


def _scan_and_render(name: str, payload: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        result = scan_path(root)
        assert not [e for e in result.errors if INTERNAL_ERROR in e.message]
        render_text(result)
        render_json(result)
        render_sarif(result)


@FUZZ
@given(root=_root, name=st.sampled_from(_JSON_FILES))
def test_structured_json_never_crashes(root: object, name: str) -> None:
    _scan_and_render(name, json.dumps(root).encode("utf-8"))


@FUZZ
@given(payload=st.binary(max_size=400), name=st.sampled_from(_ALL_FILES))
def test_random_bytes_never_crash_scan(payload: bytes, name: str) -> None:
    _scan_and_render(name, payload)


@FUZZ
@given(text=st.text(alphabet='{}[]",:/*\\ \n\t0123456789abcdeftrunl.-=#', max_size=300))
def test_json_like_text_only_raises_documented_errors(text: str) -> None:
    with contextlib.suppress(AgentShieldError):
        parse_json(text)


@FUZZ
@given(text=st.text(alphabet="[]'\"=.#\n \\abc01_-{},", max_size=300))
def test_toml_like_text_only_raises_documented_errors(text: str) -> None:
    with contextlib.suppress(AgentShieldError):
        parse_toml(text)


@FUZZ
@given(depth=st.integers(min_value=1, max_value=3000), opener=st.sampled_from(["[", '{"a":']))
def test_deep_nesting_is_bounded(depth: int, opener: str) -> None:
    with contextlib.suppress(AgentShieldError):
        parse_json(opener * depth)


def test_load_config_reports_errors_as_agentshield_errors(tmp_path: Path) -> None:
    path = tmp_path / ".mcp.json"
    path.write_bytes(b"\xff\xfe\x00{")
    with pytest.raises(AgentShieldError):
        load_config(path)
