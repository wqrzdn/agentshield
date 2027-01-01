# Contributing

1. Set up: `python3 scripts/bootstrap_venv.py`.
2. Make a focused change with tests alongside it. Prefer fewer, well-supported findings over
   many questionable ones; every rule needs a positive and a negative fixture.
3. Run `python3 verify.py` (ruff, ruff format --check, mypy strict, pytest). It must pass.
4. If you changed a rule's metadata, run `.venv/bin/python scripts/gen_rules_doc.py`.
5. Add a line to `CHANGELOG.md`. Record non-obvious choices in `docs/DESIGN_DECISIONS.md`.

Do not weaken tests or lint settings to get green. Fixture secrets must be obviously fake.
See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for details.
