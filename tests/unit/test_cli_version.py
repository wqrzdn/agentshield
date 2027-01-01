from __future__ import annotations

import re
import subprocess
import sys

from typer.testing import CliRunner

import agentshield
from agentshield.cli import app
from agentshield.errors import AgentShieldError

runner = CliRunner()


def test_version_is_pep440_like() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+([.\-]?(a|b|rc|dev)\d+)*", agentshield.__version__)


def test_version_flag_prints_version_and_exits_zero() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"agentshield {agentshield.__version__}"


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    # Click exits with 2 when no_args_is_help shows help for a group.
    assert result.exit_code in (0, 2)
    assert "Usage" in result.output


def test_python_dash_m_entry_point() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "agentshield", "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == f"agentshield {agentshield.__version__}"


def test_error_includes_hint() -> None:
    err = AgentShieldError("file not found", hint="check the path")
    assert str(err) == "file not found (check the path)"
    assert str(AgentShieldError("plain")) == "plain"
    assert isinstance(err, Exception)
