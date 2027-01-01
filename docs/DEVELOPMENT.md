# Development

```console
python3 scripts/bootstrap_venv.py     # .venv + editable install with dev extras
python3 verify.py                     # the gate: ruff, ruff format --check, mypy src, pytest
.venv/bin/python -m pytest -m "not live"      # Windows: .venv/Scripts/python.exe
.venv/bin/python scripts/gen_rules_doc.py     # regenerate docs/RULES.md after rule edits
.venv/bin/python -m build                     # wheel + sdist into dist/
```

Tests: `tests/unit`, `tests/integration`, `tests/regression`, fixtures in `tests/fixtures`.
Every rule needs a positive and a negative fixture under `tests/fixtures/rules/<ID>/`
(enforced by a meta-test). Fixture secrets must look fake (EXAMPLE / FAKE / 0000).
Tests are deterministic: no network, no sleeps, `tmp_path` for files.

Adding a rule: subclass `Rule`, set metadata including a rationale, register it, add
fixtures and tests, regenerate `docs/RULES.md`, add a CHANGELOG line.

Example snapshots in `examples/expected/` are produced by running the CLI on
`examples/vulnerable` and `examples/hardened` from the repository root.

Coverage (measured 2027-01-01 with `pytest --cov=agentshield --cov-branch`, 894 tests, Python
3.14.4 on Linux): 98% total (3239 statements, 1100 branches). Every module is above 90% except
`__main__.py` (0%, a 4-line `python -m` shim not exercised by tests). Lowest others:
`config_issues.py` 91%, `cli.py` 95%.

## Fuzzing

`tests/unit/test_fuzz.py` (marked `slow`; the gate runs it at 300 examples per test) feeds
hypothesis-generated structured configs, random bytes (for every config file name), JSON-like
and TOML-like text and deeply nested input through `scan_path` and all three reporters. The
only acceptable outcomes are findings or an `AgentShieldError`. Full run:

```
AGENTSHIELD_FUZZ_EXAMPLES=10000 .venv/bin/python -m pytest tests/unit/test_fuzz.py
```

The 10,000-example run (about two minutes, 2027-01-01) found no crashes.

## AI handoff

For a person or coding assistant picking up the work: read `docs/ARCHITECTURE.md`,
`docs/DESIGN_DECISIONS.md` and `docs/LIMITATIONS.md`, then run `python3 verify.py` before
changing anything. Do not weaken tests or lint settings to get a pass, do not claim in the
docs what the code does not do, and never execute scanned content.
