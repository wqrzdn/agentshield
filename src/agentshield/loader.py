"""Turn parsed configuration documents into the normalized model.

Supported shapes:

* Codex ``config.toml`` (``.codex/config.toml``): ``[mcp_servers.<name>]`` tables with
  ``command``/``args``/``env``/``cwd`` or ``url``/``http_headers``. Other Codex settings are
  ignored. TOML is parsed by :mod:`agentshield.parsing.toml_parser` into the same pointer
  model (tables are objects), so rules are format-agnostic.
* Claude Code ``~/.claude.json``: top-level ``mcpServers`` (user scope) and
  ``projects.<path>.mcpServers`` (local scope; servers carry the project path). Nothing else
  in that file is read.
* ``mcpServers`` object (Claude Desktop, Claude Code ``.mcp.json``, Cursor): each member is
  a server with ``command``/``args``/``env``/``cwd`` (stdio) or ``url``/``headers`` (remote),
  optionally ``type``.
* VS Code ``.vscode/mcp.json``: ``servers`` object with the same server fields plus
  ``envFile``, and an ``inputs`` array of prompted values.

The loader never raises on a well-formed JSON document of any shape. Anything it cannot
interpret becomes an :data:`~agentshield.model.AS902` info issue and is skipped, so one odd
entry never hides the rest of the file.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

from agentshield.credentials import redact_known
from agentshield.discovery import format_for_path
from agentshield.model import (
    AS902,
    ConfigFile,
    ConfigFormat,
    LoadIssue,
    ServerConfig,
    Transport,
)
from agentshield.parsing import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_DEPTH,
    JSONValue,
    ParsedDocument,
    escape_pointer_token,
    parse_json_file,
    parse_toml_file,
)

_DECLARED_TYPES: dict[str, Transport] = {
    "stdio": Transport.STDIO,
    "http": Transport.HTTP,
    "streamable-http": Transport.HTTP,
    "streamablehttp": Transport.HTTP,
    "sse": Transport.SSE,
}
_MCP_SERVERS_FORMATS = frozenset(
    {
        ConfigFormat.CLAUDE_DESKTOP,
        ConfigFormat.CLAUDE_CODE,
        ConfigFormat.CURSOR,
        ConfigFormat.GENERIC_MCP_SERVERS,
    }
)
_MAX_NAME_IN_MESSAGE = 64
_SERVER_KEYS = {"mcpservers", "servers", "mcp"}
"""Top-level keys that hold servers in some format, without case, ``-`` and ``_``."""
_KEYS_BESIDE_SERVERS = frozenset({"$schema", "inputs"})
_SETTINGS_FORMATS = frozenset(
    {ConfigFormat.CLAUDE_DESKTOP, ConfigFormat.CLAUDE_JSON, ConfigFormat.CODEX}
)
"""Files that hold many other settings, so one without servers is normal."""


def _child(pointer: str, token: str | int) -> str:
    return f"{pointer}/{escape_pointer_token(str(token))}"


def _short(name: str) -> str:
    name = redact_known(name)  # before the cut, which would hide the token's format
    shown = name if len(name) <= _MAX_NAME_IN_MESSAGE else name[:_MAX_NAME_IN_MESSAGE] + "..."
    return repr(shown)


def _json_type(value: JSONValue) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


@dataclass(slots=True)
class _Normalizer:
    document: ParsedDocument
    issues: list[LoadIssue] = field(default_factory=list)

    def issue(self, pointer: str, message: str) -> None:
        location = self.document.location(pointer)
        span = location.value if location is not None else None
        self.issues.append(LoadIssue(AS902, "info", message, pointer, span))

    # Field readers. Each returns the normalized value, or None/empty when the field is
    # absent or unusable (recording an AS902 issue in the latter case).

    def string(self, obj: dict[str, JSONValue], key: str, pointer: str) -> str | None:
        if key not in obj:
            return None
        value = obj[key]
        if isinstance(value, str):
            return value
        self.issue(_child(pointer, key), f"'{key}' should be a string, got {_json_type(value)}")
        return None

    def scalar_text(self, value: JSONValue, pointer: str, what: str) -> str | None:
        if isinstance(value, str):
            return value
        if isinstance(value, bool | int | float):
            return json.dumps(value)
        self.issue(pointer, f"{what} should be a string, got {_json_type(value)}; ignored")
        return None

    def string_list(self, obj: dict[str, JSONValue], key: str, pointer: str) -> tuple[str, ...]:
        value = obj.get(key)
        if value is None and key not in obj:
            return ()
        here = _child(pointer, key)
        if not isinstance(value, list):
            self.issue(here, f"'{key}' should be an array, got {_json_type(value)}; ignored")
            return ()
        # An unusable element stays as "", so the index of every later one matches the file.
        return tuple(
            self.scalar_text(item, _child(here, index), f"'{key}' element {index}") or ""
            for index, item in enumerate(value)
        )

    def string_map(self, obj: dict[str, JSONValue], key: str, pointer: str) -> dict[str, str]:
        value = obj.get(key)
        if value is None and key not in obj:
            return {}
        here = _child(pointer, key)
        if not isinstance(value, dict):
            self.issue(here, f"'{key}' should be an object, got {_json_type(value)}; ignored")
            return {}
        result: dict[str, str] = {}
        for name, item in value.items():
            text = self.scalar_text(item, _child(here, name), f"'{key}' entry {_short(name)}")
            if text is not None:
                result[name] = text
        return result

    def server(
        self, name: str, entry: JSONValue, pointer: str, headers_key: str = "headers"
    ) -> ServerConfig | None:
        if not isinstance(entry, dict):
            self.issue(
                pointer,
                f"server {_short(name)} should be an object, got {_json_type(entry)}; ignored",
            )
            return None
        declared = self.string(entry, "type", pointer)
        command = self.string(entry, "command", pointer)
        url = self.string(entry, "url", pointer)
        # No rule reads envFile, but a wrong type is still reported as AS902.
        self.string(entry, "envFile", pointer)
        server = ServerConfig(
            name=name,
            pointer=pointer,
            transport=self.transport(name, declared, command, url, pointer),
            command=command,
            args=self.string_list(entry, "args", pointer),
            env=self.string_map(entry, "env", pointer),
            url=url,
            headers=self.string_map(entry, headers_key, pointer),
            cwd=self.string(entry, "cwd", pointer),
            headers_key=headers_key,
        )
        return server

    def transport(
        self, name: str, declared: str | None, command: str | None, url: str | None, pointer: str
    ) -> Transport:
        if declared is not None:
            transport = _DECLARED_TYPES.get(declared.strip().lower())
            if transport is None:
                self.issue(
                    _child(pointer, "type"),
                    f"server {_short(name)} has an unrecognised type",
                )
                return Transport.UNKNOWN
            if transport is Transport.STDIO and command is None:
                self.issue(pointer, f"stdio server {_short(name)} has no 'command'")
            if transport is not Transport.STDIO and url is None:
                self.issue(pointer, f"{transport} server {_short(name)} has no 'url'")
            return transport
        if command is not None:
            return Transport.STDIO
        if url is not None:
            # Without a declared type, hosts such as Cursor pick the remote protocol
            # themselves. An endpoint path ending in /sse is the common SSE convention.
            path = urlsplit(url).path if _safe_url(url) else ""
            return Transport.SSE if path.rstrip("/").endswith("/sse") else Transport.HTTP
        self.issue(pointer, f"server {_short(name)} has neither 'command' nor 'url'")
        return Transport.UNKNOWN

    def servers(
        self,
        root: dict[str, JSONValue],
        key: str,
        headers_key: str = "headers",
        prefix: str = "",
    ) -> tuple[ServerConfig, ...]:
        if key not in root:
            return ()
        pointer = _child(prefix, key)
        container = root[key]
        if not isinstance(container, dict):
            self.issue(pointer, f"'{key}' should be an object, got {_json_type(container)}")
            return ()
        result = []
        for name, entry in container.items():
            server = self.server(name, entry, _child(pointer, name), headers_key)
            if server is not None:
                result.append(server)
        return tuple(result)

    def check_unread_servers(
        self, root: dict[str, JSONValue], key: str, config_format: ConfigFormat
    ) -> None:
        """Report content that looks like servers but is not under ``key``, where this format
        has them. Otherwise a file nobody audited would look like a clean one."""
        misplaced = [
            other
            for other, value in root.items()
            if other != key and value and re.sub("[-_]", "", other).lower() in _SERVER_KEYS
        ]
        for other in misplaced:
            self.issue(
                _child("", other),
                f"servers are expected under '{key}'; "
                f"entries under {_short(other)} are not audited",
            )
        if misplaced or key in root:
            return
        if config_format in _SETTINGS_FORMATS:
            unread = any(isinstance(v, dict) and "command" in v for v in root.values())
        else:
            unread = not root.keys() <= _KEYS_BESIDE_SERVERS
        if unread:
            self.issue("", f"no '{key}' object found, so no server was audited")

    def claude_json_servers(self, root: dict[str, JSONValue]) -> tuple[ServerConfig, ...]:
        """User-scope ``/mcpServers`` and local-scope ``/projects/<path>/mcpServers``.

        ``~/.claude.json`` holds a lot of unrelated state; only these two places are read
        and nothing else from the file reaches a finding.
        """
        result = list(self.servers(root, "mcpServers"))
        projects = root.get("projects")
        if not isinstance(projects, dict):
            return tuple(result)
        for project_path, project in projects.items():
            if not isinstance(project, dict) or "mcpServers" not in project:
                continue
            base = _child("/projects", project_path)
            for server in self.servers(project, "mcpServers", prefix=base):
                result.append(replace(server, project=project_path))
        return tuple(result)

    def check_inputs(self, root: dict[str, JSONValue]) -> None:
        """Report malformed VS Code ``inputs``. No rule reads the values themselves."""
        if "inputs" not in root:
            return
        pointer = "/inputs"
        value = root["inputs"]
        if not isinstance(value, list):
            self.issue(pointer, f"'inputs' should be an array, got {_json_type(value)}")
            return
        for index, entry in enumerate(value):
            here = _child(pointer, index)
            if not isinstance(entry, dict):
                self.issue(here, f"input {index} should be an object, got {_json_type(entry)}")
                continue
            if self.string(entry, "id", here) is None:
                if "id" not in entry:
                    self.issue(here, f"input {index} has no 'id'")
                continue
            self.string(entry, "type", here)
            self.string(entry, "description", here)


def _safe_url(url: str) -> bool:
    try:
        urlsplit(url)
    except ValueError:
        return False
    return True


def normalize(
    document: ParsedDocument, path: Path, config_format: ConfigFormat | None = None
) -> ConfigFile:
    """Build a :class:`ConfigFile` from an already parsed document.

    ``config_format`` is the format implied by the file name (see
    :func:`agentshield.discovery.format_for_path`). When it is ``None`` or ``UNKNOWN`` the
    shape decides: a top-level ``mcpServers`` object means the generic ``mcpServers``
    format, a top-level ``servers`` object the VS Code format and a top-level ``mcp_servers``
    table the Codex format.
    """
    normalizer = _Normalizer(document)
    root = document.value
    if not isinstance(root, dict):
        normalizer.issue("", f"top-level value should be an object, got {_json_type(root)}")
        return ConfigFile(
            path, config_format or ConfigFormat.UNKNOWN, document, issues=tuple(normalizer.issues)
        )
    if config_format in (None, ConfigFormat.UNKNOWN):
        if "mcpServers" in root:
            config_format = ConfigFormat.GENERIC_MCP_SERVERS
        elif "servers" in root:
            config_format = ConfigFormat.VSCODE
        elif "mcp_servers" in root:
            config_format = ConfigFormat.CODEX
        else:
            normalizer.issue(
                "",
                "no 'mcpServers', 'servers' or 'mcp_servers' object found; "
                "not a recognised MCP config",
            )
            return ConfigFile(path, ConfigFormat.UNKNOWN, document, issues=tuple(normalizer.issues))

    if config_format is ConfigFormat.VSCODE:
        key = "servers"
        servers = normalizer.servers(root, key)
        normalizer.check_inputs(root)
    elif config_format is ConfigFormat.CODEX:
        # A Codex config.toml holds many unrelated settings; no MCP table is normal.
        key = "mcp_servers"
        servers = normalizer.servers(root, key, "http_headers")
    elif config_format is ConfigFormat.CLAUDE_JSON:
        # ~/.claude.json is mostly unrelated state; having no servers is normal.
        key = "mcpServers"
        servers = normalizer.claude_json_servers(root)
    else:
        assert config_format in _MCP_SERVERS_FORMATS  # noqa: S101 - exhaustive enum branch
        key = "mcpServers"
        servers = normalizer.servers(root, key)
    normalizer.check_unread_servers(root, key, config_format)
    return ConfigFile(path, config_format, document, servers, tuple(normalizer.issues))


def load_config(
    path: Path,
    config_format: ConfigFormat | None = None,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> ConfigFile:
    """Read, parse and normalize ``path``.

    The format defaults to the one implied by the file name; a ``.toml`` file is parsed as
    TOML, anything else as JSON/JSONC. Raises
    :class:`~agentshield.errors.ConfigReadError` or
    :class:`~agentshield.errors.JSONParseError`; never anything else for file content.
    """
    resolved = config_format or format_for_path(path)
    if resolved is ConfigFormat.CODEX or path.suffix.lower() == ".toml":
        document = parse_toml_file(path, max_bytes=max_bytes, max_depth=max_depth)
    else:
        document = parse_json_file(path, max_bytes=max_bytes, max_depth=max_depth)
    return normalize(document, path, resolved)
