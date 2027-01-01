"""AS401-AS404: static Python source capability scan."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentshield.findings import Confidence, Finding, Severity
from agentshield.loader import load_config
from agentshield.model import ServerConfig, Transport
from agentshield.rules import RuleContext, run_rules
from agentshield.rules.source import MAX_SOURCE_BYTES, analyse_source, script_argument

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rules"
CAPABILITY_RULES = ("AS401", "AS402", "AS403")


def _findings(rule_id: str, name: str = "positive.json") -> dict[str, list[Finding]]:
    config = load_config(FIXTURES / rule_id / name)
    result: dict[str, list[Finding]] = {}
    for finding in run_rules(RuleContext(config, name)):
        if finding.rule_id == rule_id and finding.server is not None:
            result.setdefault(finding.server, []).append(finding)
    return result


def _scan_tree(tmp_path: Path, script: str, *, args: list[str] | None = None) -> list[Finding]:
    (tmp_path / "server.py").write_text(script, encoding="utf-8")
    config = {"mcpServers": {"s": {"command": "python", "args": args or ["server.py"]}}}
    (tmp_path / "c.json").write_text(json.dumps(config), encoding="utf-8")
    return run_rules(RuleContext(load_config(tmp_path / "c.json"), "c.json"))


@pytest.mark.parametrize("rule_id", [*CAPABILITY_RULES, "AS404"])
def test_negative_fixture_has_no_findings(rule_id: str) -> None:
    assert _findings(rule_id, "negative.json") == {}


@pytest.mark.parametrize("rule_id", CAPABILITY_RULES)
def test_every_positive_server_is_flagged(rule_id: str) -> None:
    assert set(_findings(rule_id)) == {"a", "b", "c"}


def test_as401_locations_and_counts() -> None:
    found = _findings("AS401")
    a = found["a"]
    assert [f.line for f in a] == [8, 9, 10]  # after the 2-line fixture header
    assert all(f.file == "pos_a.py" for f in a)
    assert a[0].json_pointer == "/mcpServers/a/args/0"
    assert found["b"][0].json_pointer == "/mcpServers/b/args/1"
    assert found["c"][0].json_pointer == "/mcpServers/c/args/1"
    assert len(found["b"]) == 2


def test_finding_points_at_the_source_file_and_column() -> None:
    first = _findings("AS401")["a"][0]
    assert first.file.endswith("pos_a.py")
    assert first.column == 5
    assert "subprocess.run(shell=True)" in first.message
    assert "capability" in first.message


def test_literal_command_has_lower_confidence() -> None:
    a = _findings("AS401")["a"]
    assert any(f.confidence is Confidence.LOW and "os.popen" in f.message for f in a)
    assert any(f.confidence is Confidence.MEDIUM and "os.system" in f.message for f in a)


@pytest.mark.parametrize("rule_id", CAPABILITY_RULES)
def test_severity_is_medium(rule_id: str) -> None:
    for found in _findings(rule_id).values():
        assert all(f.severity is Severity.MEDIUM for f in found)


def test_as402_reports_only_non_literals() -> None:
    a = _findings("AS402")["a"]
    assert len(a) == 3
    assert not any("literal_eval" in f.message for f in a)


def test_as403_variants() -> None:
    a, b = _findings("AS403")["a"], _findings("AS403")["b"]
    assert {"pickle.loads()", "yaml.load() without SafeLoader"} == {
        w for f in a for w in ("pickle.loads()", "yaml.load() without SafeLoader") if w in f.message
    }
    text = " ".join(f.message for f in b)
    for what in ("marshal.loads()", "yaml.unsafe_load()", "pickle.load()", "yaml.load()"):
        assert what in text


def test_as404_reports_unparseable_source_as_info() -> None:
    found = _findings("AS404")["deep"]
    assert len(found) == 1
    assert found[0].severity is Severity.INFO
    assert "not valid Python" in found[0].message


def test_oversized_file_is_skipped_not_parsed(tmp_path: Path) -> None:
    path = tmp_path / "big.py"
    path.write_text("x = 1\n" * (MAX_SOURCE_BYTES // 6 + 10), encoding="utf-8")
    result = analyse_source(path)
    assert result.problem is not None
    assert "limit" in result.problem
    assert result.capabilities == ()


def test_null_bytes_and_bad_encoding_do_not_raise(tmp_path: Path) -> None:
    path = tmp_path / "bad.py"
    path.write_bytes(b"import os\nos.system(\xff)\n\x00")
    assert analyse_source(path).problem is not None
    path.write_bytes(b"import os\nos.system('x')  # \xff\xfe\n")
    assert len(analyse_source(path).capabilities) == 1


def test_source_is_never_imported_or_executed(tmp_path: Path) -> None:
    marker = tmp_path / "executed.txt"
    script = f"open({str(marker)!r}, 'w').write('x')\nimport os\nos.system('echo')\n"
    findings = _scan_tree(tmp_path, script)
    assert any(f.rule_id == "AS401" for f in findings)
    assert not marker.exists()


def test_alias_resolution(tmp_path: Path) -> None:
    findings = _scan_tree(
        tmp_path,
        "import os as o\nfrom subprocess import Popen as P\no.system(x)\nP(cmd, shell=True)\n",
    )
    assert sum(f.rule_id == "AS401" for f in findings) == 2


def test_shadowed_or_imported_eval_is_not_flagged(tmp_path: Path) -> None:
    findings = _scan_tree(tmp_path, "from mylib import eval\neval(expr)\n")
    assert not any(f.rule_id == "AS402" for f in findings)


def test_scripts_outside_root_or_missing_are_ignored(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside.py").write_text("import os\nos.system(x)\n", encoding="utf-8")
    config = {"mcpServers": {"s": {"command": "python", "args": ["../outside.py"]}}}
    (root / "c.json").write_text(json.dumps(config), encoding="utf-8")
    findings = run_rules(RuleContext(load_config(root / "c.json"), "c.json"))
    assert not [f for f in findings if f.rule_id.startswith("AS4")]


def test_cwd_is_honoured_and_variables_are_not_resolved(tmp_path: Path) -> None:
    sub = tmp_path / "srv"
    sub.mkdir()
    (sub / "main.py").write_text("import os\nos.system(x)\n", encoding="utf-8")
    config = {
        "mcpServers": {
            "ok": {"command": "python", "args": ["main.py"], "cwd": "srv"},
            "var": {"command": "python", "args": ["${workspaceFolder}/srv/main.py"]},
        }
    }
    (tmp_path / "c.json").write_text(json.dumps(config), encoding="utf-8")
    findings = run_rules(RuleContext(load_config(tmp_path / "c.json"), "c.json"))
    assert {f.server for f in findings if f.rule_id == "AS401"} == {"ok"}
    assert next(f for f in findings if f.rule_id == "AS401").file == "srv/main.py"


def test_fingerprint_ignores_line_numbers(tmp_path: Path) -> None:
    before = _scan_tree(tmp_path, "import os\nos.system(x)\n")
    after = _scan_tree(tmp_path, "import os\n\n\n# moved\nos.system(x)\n")
    assert [f.fingerprint for f in before if f.rule_id == "AS401"] == [
        f.fingerprint for f in after if f.rule_id == "AS401"
    ]
    assert before[0].line != after[0].line


@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        ("python", ["s.py"], "s.py"),
        ("python3.12", ["-u", "s.py", "--x"], "s.py"),
        ("C:\\Python\\python.exe", ["s.py"], "s.py"),
        ("uv", ["run", "--with", "mcp", "s.py"], "s.py"),
        ("./s.py", [], "./s.py"),
        ("python", ["-m", "pkg"], None),
        ("python", ["-c", "print(1)"], None),
        ("node", ["s.py"], None),
        ("uv", ["pip", "s.py"], None),
        ("python", ["notes.txt"], None),
    ],
)
def test_script_argument(command: str, args: list[str], expected: str | None) -> None:
    server = ServerConfig("s", "/mcpServers/s", Transport.STDIO, command=command, args=tuple(args))
    found = script_argument(server)
    assert (found[0] if found else None) == expected
