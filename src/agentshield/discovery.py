"""Find known agent / MCP configuration files in a directory tree.

Discovery only looks at file names; it never opens a file. Contents are read later by
:func:`agentshield.loader.load_config`, which enforces the parser's size and depth limits.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from agentshield.errors import ConfigReadError
from agentshield.model import ConfigFormat

SKIPPED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
"""Directory names never descended into: version-control metadata, dependency and tool
caches. Configs there belong to third-party code, not to the project being audited."""


_FORMATS_BY_NAME = {
    "claude_desktop_config.json": ConfigFormat.CLAUDE_DESKTOP,
    ".claude.json": ConfigFormat.CLAUDE_JSON,
    ".mcp.json": ConfigFormat.CLAUDE_CODE,
}
_FORMATS_BY_PARENT = {".cursor": ConfigFormat.CURSOR, ".vscode": ConfigFormat.VSCODE}


@dataclass(frozen=True, slots=True)
class DiscoveredConfig:
    """A file whose name identifies it as a configuration of ``format``."""

    path: Path
    format: ConfigFormat


def format_for_path(path: Path) -> ConfigFormat | None:
    """Host application implied by a file's name and parent directory, or ``None``.

    Name matching is case-sensitive except on the directory part, so ``.VSCode/mcp.json``
    on a case-insensitive file system is still recognised.
    """
    name = path.name
    by_name = _FORMATS_BY_NAME.get(name)
    if by_name is not None:
        return by_name
    parent = path.parent.name.lower()
    if name == "mcp.json":
        return _FORMATS_BY_PARENT.get(parent)
    if name == "config.toml" and parent == ".codex":
        return ConfigFormat.CODEX
    return None


def discover(root: Path) -> list[DiscoveredConfig]:
    """Return the known configuration files under ``root``, sorted by path.

    If ``root`` is a file it is returned as is (with format ``UNKNOWN`` when its name is
    not recognised): an explicitly named file is always scanned. Directories in
    :data:`SKIPPED_DIRECTORIES` are not entered, and symbolic links (to files or
    directories) found while walking are not followed, so discovery never leaves the tree
    it was given. Unreadable subdirectories are skipped silently.

    Raises :class:`ConfigReadError` if ``root`` does not exist.
    """
    # os.path instead of Path: the Path methods raise PermissionError before Python 3.14.
    if os.path.isfile(root):
        return [DiscoveredConfig(root, format_for_path(root) or ConfigFormat.UNKNOWN)]
    if not os.path.isdir(root):
        raise ConfigReadError(
            f"{root} does not exist or is not a file or directory",
            hint="pass the path of a configuration file or of a directory to scan",
        )
    found: list[DiscoveredConfig] = []
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        subdirectories[:] = sorted(d for d in subdirectories if d not in SKIPPED_DIRECTORIES)
        base = Path(directory)
        for filename in files:
            path = base / filename
            config_format = format_for_path(path)
            if config_format is None or path.is_symlink():
                continue
            found.append(DiscoveredConfig(path, config_format))
    found.sort(key=lambda item: item.path.as_posix())
    return found
