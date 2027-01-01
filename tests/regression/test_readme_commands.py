"""README shell blocks must work in a clean clone where no virtual environment is activated."""

import re
from pathlib import Path

import pytest

README = Path(__file__).resolve().parents[2] / "README.md"


def commands(heading: str) -> list[str]:
    text = README.read_text(encoding="utf-8")
    section = text.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    return [
        line.split("#", 1)[0].strip()
        for block in re.findall(r"```console\n(.*?)```", section, re.DOTALL)
        for line in block.splitlines()
        if line.strip()
    ]


@pytest.mark.parametrize("heading", ["Install and run", "Development"])
def test_commands_do_not_depend_on_an_activated_venv(heading: str) -> None:
    lines = commands(heading)

    assert lines
    # `python` is missing on many Linux systems and `agentshield` is only inside .venv.
    assert [c for c in lines if c.split()[0] not in {"python3", ".venv/bin/agentshield"}] == []


def test_nothing_installs_the_package_from_pypi() -> None:
    # The `agentshield` name on PyPI is not ours, so a bare name would install other code.
    root = README.parent
    files = [README, root / "CONTRIBUTING.md", root / "SECURITY.md"]
    files += [*root.glob("docs/*.md"), *root.glob("examples/**/*.yml")]
    # The bare name, with any pip or pipx options; a Git URL or a path does not match.
    by_name = re.compile(r"\bpipx? +install\b[^\n#]*(?<![\w./-])agentshield(?![\w./\[-])")

    assert [f.name for f in files if by_name.search(f.read_text("utf-8"))] == []


def test_readme_warns_that_a_scanned_repository_can_suppress_findings() -> None:
    text = README.read_text(encoding="utf-8")

    assert "A `.agentshield.toml` inside a scanned repository can suppress findings there." in text
