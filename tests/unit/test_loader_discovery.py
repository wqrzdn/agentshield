from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from agentshield.discovery import discover, format_for_path
from agentshield.errors import ConfigReadError, JSONParseError
from agentshield.loader import load_config, normalize
from agentshield.model import AS902, ConfigFormat, Transport
from agentshield.parsing import parse_json

FIXTURES = Path(__file__).parent.parent / "fixtures" / "configs"


def _install(fixture: str, tmp_path: Path, relative: str) -> Path:
    """Copy a fixture to the file name the host application uses (discovery is name based)."""
    target = tmp_path / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(FIXTURES / fixture, target)
    return target


def test_claude_desktop() -> None:
    cfg = load_config(FIXTURES / "claude-desktop" / "claude_desktop_config.json")
    assert cfg.format is ConfigFormat.CLAUDE_DESKTOP
    fs, remote = cfg.servers
    assert fs.name == "filesystem"
    assert fs.transport is Transport.STDIO
    assert fs.command == "npx"
    assert fs.args[-1] == "/workspace/project"
    assert fs.env == {"DEBUG": "1", "PORT": "8080"}
    assert fs.pointer == "/mcpServers/filesystem"
    assert remote.transport is Transport.HTTP
    assert remote.headers == {"X-Team": "demo"}
    assert not cfg.issues
    assert cfg.document.issues  # comment and trailing comma reported by the parser


def test_locations_point_at_values() -> None:
    cfg = load_config(FIXTURES / "claude-desktop" / "claude_desktop_config.json")
    loc = cfg.location(cfg.servers[0].field_pointer("args", 2))
    assert loc is not None
    assert loc.value.start.line == 6


def test_claude_code_transports(tmp_path: Path) -> None:
    cfg = load_config(_install("claude-code.json", tmp_path, ".mcp.json"))
    assert cfg.format is ConfigFormat.CLAUDE_CODE
    assert [s.transport for s in cfg.servers] == [Transport.SSE, Transport.HTTP, Transport.STDIO]
    assert cfg.servers[2].cwd == "tools"


def test_cursor_inferred_transport() -> None:
    cfg = load_config(FIXTURES / "cursor" / ".cursor" / "mcp.json")
    assert cfg.format is ConfigFormat.CURSOR
    assert [s.transport for s in cfg.servers] == [Transport.SSE, Transport.HTTP, Transport.STDIO]


def test_vscode_servers_and_inputs(tmp_path: Path) -> None:
    cfg = load_config(_install("vscode.json", tmp_path, ".vscode/mcp.json"))
    assert cfg.format is ConfigFormat.VSCODE
    assert [s.name for s in cfg.servers] == ["svc", "web"]
    assert cfg.servers[0].env == {"TOKEN": "${input:api-key}"}
    assert cfg.issues == ()


def test_malformed_vscode_inputs_and_env_file_are_reported() -> None:
    # Entries without a usable id are reported once; their other keys are not checked.
    inputs = '[1, {"type": []}, {"id": 2, "type": []}, {"id": "a", "type": [], "description": {}}]'
    servers = '{"s": {"command": "run", "envFile": []}}'
    text = f'{{"servers": {servers}, "inputs": {inputs}}}'
    cfg = normalize(parse_json(text), Path("mcp.json"))
    assert sorted(i.pointer for i in cfg.issues) == [
        "/inputs/0",
        "/inputs/1",
        "/inputs/2/id",
        "/inputs/3/description",
        "/inputs/3/type",
        "/servers/s/envFile",
    ]


def test_vscode_inputs_that_are_not_a_list_are_reported() -> None:
    cfg = normalize(parse_json('{"servers": {}, "inputs": {}}'), Path("mcp.json"))
    assert [(i.rule_id, i.pointer) for i in cfg.issues] == [(AS902, "/inputs")]


def test_unknown_document_is_info_issue() -> None:
    cfg = load_config(FIXTURES / "unknown" / "other.json")
    assert cfg.format is ConfigFormat.UNKNOWN
    assert not cfg.servers
    assert [i.rule_id for i in cfg.issues] == [AS902]
    assert cfg.issues[0].severity == "info"
    assert cfg.issues[0].span is not None


def test_odd_entries_never_crash() -> None:
    cfg = load_config(FIXTURES / "unknown" / "odd.json")
    assert cfg.format is ConfigFormat.GENERIC_MCP_SERVERS
    names = [s.name for s in cfg.servers]
    assert "a" not in names
    assert {"b", "c", "d", "e"} <= set(names)
    assert all(i.rule_id == AS902 for i in cfg.issues)
    pointers = {i.pointer for i in cfg.issues}
    assert "/mcpServers/a" in pointers
    assert "/mcpServers/d/type" in pointers
    e = next(s for s in cfg.servers if s.name == "e")
    assert e.args == ("1", "", "true")
    assert e.env == {}
    d = next(s for s in cfg.servers if s.name == "d")
    assert d.transport is Transport.UNKNOWN


@pytest.mark.parametrize("text", ["[]", "5", '"s"', "null", "{}", '{"mcpServers": 3}'])
def test_arbitrary_json_shapes(text: str) -> None:
    cfg = normalize(parse_json(text), Path("x.json"))
    assert not cfg.servers
    assert cfg.issues


def test_vscode_with_mcpservers_key_warns() -> None:
    doc = parse_json('{"mcpServers": {"a": {"command": "x"}}}')
    cfg = normalize(doc, Path("mcp.json"), ConfigFormat.VSCODE)
    assert not cfg.servers
    assert cfg.issues[0].pointer == "/mcpServers"


def test_pointer_escaping_in_server_names() -> None:
    doc = parse_json('{"mcpServers": {"a/b~c": {"command": "x"}}}')
    cfg = normalize(doc, Path("x.json"))
    assert cfg.servers[0].pointer == "/mcpServers/a~1b~0c"
    assert cfg.location(cfg.servers[0].pointer) is not None


def test_parse_error_propagates_structured(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(JSONParseError):
        load_config(bad)


def test_format_for_path() -> None:
    assert format_for_path(Path("a/.cursor/mcp.json")) is ConfigFormat.CURSOR
    assert format_for_path(Path("a/.vscode/mcp.json")) is ConfigFormat.VSCODE
    assert format_for_path(Path("a/.mcp.json")) is ConfigFormat.CLAUDE_CODE
    assert format_for_path(Path("a/mcp.json")) is None
    assert format_for_path(Path("a/package.json")) is None


def test_discover_tree_skips_ignored_dirs(tmp_path: Path) -> None:
    for relative in (
        ".cursor/mcp.json",
        ".mcp.json",
        "sub/claude_desktop_config.json",
        "node_modules/.mcp.json",
        ".git/.mcp.json",
        ".venv/.mcp.json",
        "sub/node_modules/.mcp.json",
    ):
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("{}", encoding="utf-8")
    found = discover(tmp_path)
    rel = [p.path.relative_to(tmp_path).as_posix() for p in found]
    assert rel == [".cursor/mcp.json", ".mcp.json", "sub/claude_desktop_config.json"]


def test_discover_explicit_file_and_missing(tmp_path: Path) -> None:
    f = tmp_path / "whatever.json"
    f.write_text("{}", encoding="utf-8")
    (found,) = discover(f)
    assert found.format is ConfigFormat.UNKNOWN
    with pytest.raises(ConfigReadError):
        discover(tmp_path / "nope")


def test_discover_does_not_follow_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ".mcp.json").write_text("{}", encoding="utf-8")
    root = tmp_path / "root"
    root.mkdir()
    try:
        (root / "link").symlink_to(outside, target_is_directory=True)
        (root / ".mcp.json").symlink_to(outside / ".mcp.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    assert discover(root) == []
