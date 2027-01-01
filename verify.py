#!/usr/bin/env python3
"""Run lint, format, type checks and tests. Exit code 0 means all passed."""
from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
STEPS = [
    ("ruff lint", ["-m", "ruff", "check", "src", "tests"]),
    ("ruff format", ["-m", "ruff", "format", "--check", "src", "tests"]),
    ("mypy", ["-m", "mypy", "src"]),
    ("pytest", ["-m", "pytest", "-q", "-m", "not live", "-p", "no:cacheprovider"]),
]


def venv_python() -> str | None:
    for p in (ROOT / ".venv" / "Scripts" / "python.exe", ROOT / ".venv" / "bin" / "python"):
        if p.exists():
            return str(p)
    return None


def main() -> int:
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass
    py = venv_python()
    if py is None:
        print("FAIL: .venv not found (run scripts/bootstrap_venv.py first)")
        return 2
    for d in ("src", "tests"):
        if not (ROOT / d).is_dir():
            print(f"FAIL: '{d}/' directory missing")
            return 2
    all_ok = True
    for name, args in STEPS:
        try:
            r = subprocess.run(
                [py, *args], cwd=ROOT, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=1200,
            )
            ok, out = r.returncode == 0, (r.stdout + r.stderr).strip()
        except subprocess.TimeoutExpired:
            ok, out = False, "TIMEOUT after 1200s"
        all_ok &= ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
        lines = out.splitlines()
        if not ok:
            print("\n".join(lines[-40:]))
        elif name == "pytest" and lines:
            print(lines[-1])
    print("All checks passed" if all_ok else "Some checks failed")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
