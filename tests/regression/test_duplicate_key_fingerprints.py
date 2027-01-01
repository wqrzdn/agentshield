"""AS901 fingerprints must survive reformatting and tell repeated duplicates apart."""

from pathlib import Path

from agentshield.scan import scan_path


def fingerprints(tmp_path: Path, text: str) -> list[str]:
    (tmp_path / ".mcp.json").write_text(text, encoding="utf-8")
    return [f.fingerprint for f in scan_path(tmp_path).active if f.rule_id == "AS901"]


def test_blank_lines_do_not_change_the_fingerprint(tmp_path: Path) -> None:
    before = fingerprints(tmp_path, '{"mcpServers": {}, "a": 1, "a": 2, "a": 3}')
    after = fingerprints(tmp_path, '{"mcpServers": {},\n\n "a": 1,\n "a": 2,\n\n "a": 3}')

    assert before == after
    assert len(set(before)) == 2
