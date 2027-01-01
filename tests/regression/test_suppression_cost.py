"""The suppression file can come from the scanned repository, so its total cost is bounded."""

import json
import time
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentshield.cli import app
from agentshield.scan import scan_path
from agentshield.suppressions import MAX_ENTRIES, glob_matches, load_suppressions

# The unbounded version needs minutes; this leaves room for a busy machine.
BUDGET_SECONDS = 30.0
ENTRY = '[[suppress]]\nrule = "AS101"\nreason = "r"\npath = "{}"\n'


def write_tree(root: Path, folders: int, depth: int = 1) -> None:
    config = json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["pkg"]}}})
    for i in range(folders):
        folder = root.joinpath(*["a"] * (depth - 1), f"p{i}")
        folder.mkdir(parents=True)
        (folder / ".mcp.json").write_text(config, encoding="utf-8")


@pytest.mark.slow
@pytest.mark.parametrize(
    "path",
    ["**/" * 330, "**/a" * 250, "*a" * 400, "**" + "?" * 900, "**/*" * 240 + "x"],
    ids=["repeated", "literals", "stars", "questions", "mixed"],
)
def test_many_costly_suppressions_stop_the_scan_in_time(tmp_path: Path, path: str) -> None:
    write_tree(tmp_path, 1000, depth=40)
    (tmp_path / ".agentshield.toml").write_text(ENTRY.format(path) * 240, encoding="utf-8")
    started = time.perf_counter()

    result = CliRunner().invoke(app, ["scan", str(tmp_path)])

    assert time.perf_counter() - started < BUDGET_SECONDS
    # Either every path was matched, or the run says it was not; never a quiet clean result.
    assert "1000 finding(s)" in result.output or (
        result.exit_code == 2 and "too much work" in result.output
    )


@pytest.mark.parametrize("fail_on", ["high", "never"])
def test_reaching_the_work_limit_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_on: str
) -> None:
    write_tree(tmp_path, 2)
    (tmp_path / ".agentshield.toml").write_text(ENTRY.format("**/zzz"), encoding="utf-8")
    monkeypatch.setattr("agentshield.suppressions.MAX_MATCH_STEPS", 10)

    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--fail-on", fail_on])

    assert result.exit_code == 2
    assert "too much work" in result.output
    assert "finding(s)" not in result.output


@pytest.mark.slow
def test_many_ordinary_suppressions_still_apply(tmp_path: Path) -> None:
    write_tree(tmp_path, 1000)
    entries = "".join(ENTRY.format(f"**/p{i}/**") for i in range(1000))
    (tmp_path / ".agentshield.toml").write_text(entries, encoding="utf-8")

    result = scan_path(
        tmp_path,
        suppressions=load_suppressions(tmp_path / ".agentshield.toml"),
        today=date(2027, 1, 1),
    )

    assert (len(result.active), len(result.suppressed)) == (0, 1000)


@pytest.mark.parametrize("path", ["x", "a/x", "a/b/x", "ax", ""])
def test_repeated_wildcards_mean_the_same_as_one(path: str) -> None:
    assert glob_matches("**/**/**/x", path) is glob_matches("**/x", path)
    assert glob_matches("a/**/**", path) is glob_matches("a/**", path)


def test_too_many_entries_are_refused(tmp_path: Path) -> None:
    write_tree(tmp_path, 1)
    config = tmp_path / ".agentshield.toml"
    config.write_text(ENTRY.format("x") * (MAX_ENTRIES + 1), encoding="utf-8")

    result = CliRunner().invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 2
    assert "more than 1000 suppressions" in result.output


def test_first_matching_suppression_is_the_one_shown(tmp_path: Path) -> None:
    write_tree(tmp_path, 1)
    config = tmp_path / ".agentshield.toml"
    for servers in (("", ""), ('server = "s"\n', ""), ("", 'server = "s"\n')):
        config.write_text(
            "".join(
                f'[[suppress]]\nrule = "AS101"\nreason = "{reason}"\n{server}'
                for reason, server in zip(("first", "second"), servers, strict=True)
            ),
            encoding="utf-8",
        )

        [finding] = scan_path(tmp_path, suppressions=load_suppressions(config)).findings

        assert finding.suppression is not None
        assert finding.suppression.reason == "first"
