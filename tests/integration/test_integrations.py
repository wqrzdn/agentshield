"""Smoke tests for the pre-commit hook entry point and the GitHub Action example."""

from __future__ import annotations

import shlex
from pathlib import Path

from typer.testing import CliRunner

from agentshield.cli import app

ROOT = Path(__file__).resolve().parents[2]
runner = CliRunner()


def _hook_field(name: str) -> str:
    for raw in (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8").splitlines():
        line = raw.lstrip("- ").strip()
        if line.startswith(f"{name}:"):
            return line.split(":", 1)[1].strip()
    raise AssertionError(f"hook field {name} missing")


def _run_entry(target: Path, *extra: str) -> int:
    argv = shlex.split(_hook_field("entry"))
    assert argv[0] == "agentshield"
    args = [str(target) if a == "." else a for a in argv[1:]] + list(extra)
    return runner.invoke(app, args).exit_code


def test_hook_definition_fields() -> None:
    assert _hook_field("id") == "agentshield"
    assert _hook_field("language") == "python"
    assert _hook_field("pass_filenames") == "false"


def test_hook_entry_fails_on_vulnerable_example() -> None:
    assert _run_entry(ROOT / "examples" / "vulnerable") == 1


def test_hook_entry_passes_on_hardened_example() -> None:
    assert _run_entry(ROOT / "examples" / "hardened") == 0


def test_hook_fail_on_override_is_accepted() -> None:
    assert _run_entry(ROOT / "examples" / "vulnerable", "--fail-on", "never") == 0


def test_action_example_uses_real_cli_options() -> None:
    text = (ROOT / "examples" / "integrations" / "github-action.yml").read_text(encoding="utf-8")
    assert "using: composite" in text
    for token in ("agentshield scan", "--format sarif", "--output", "--fail-on", "upload-sarif"):
        assert token in text
