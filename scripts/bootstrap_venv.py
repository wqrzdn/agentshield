"""Create the project-local virtual environment and install agentshield editable.

Usage: python3 scripts/bootstrap_venv.py
Cross-platform: works with both POSIX (.venv/bin) and Windows (.venv/Scripts) layouts.
"""

from __future__ import annotations

import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENV = ROOT / ".venv"


def venv_python() -> Path:
    for candidate in (VENV / "Scripts" / "python.exe", VENV / "bin" / "python"):
        if candidate.exists():
            return candidate
    raise SystemExit("venv python not found after creation")


def main() -> int:
    if not VENV.exists():
        venv.create(VENV, with_pip=True)
    py = str(venv_python())
    subprocess.run([py, "-m", "pip", "install", "--upgrade", "pip"], check=True, cwd=ROOT)
    subprocess.run([py, "-m", "pip", "install", "-e", ".[dev]"], check=True, cwd=ROOT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
