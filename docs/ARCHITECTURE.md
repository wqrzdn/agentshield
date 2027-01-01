# Architecture

Pipeline (`agentshield.scan.scan_path`):

1. **discover** (`discovery.py`): find known config filenames in a tree, skipping `.git`,
   `node_modules`, `.venv`.
2. **parse** (`parsing/`): own bounded JSON/JSONC tokenizer. Every key and value has a
   (line, column) span and a JSON pointer. Size and depth limits; failures are structured
   `JSONParseError`s, never tracebacks.
3. **load** (`loader.py`, `model.py`): normalize `mcpServers` / VS Code `servers` into
   `ServerConfig` (transport, command, args, env, url, headers, cwd, locations) inside a
   `ConfigFile`. Unknown shapes become AS902 info findings.
4. **rules** (`rules/`): each `Rule` subclass declares id, title, severity, confidence,
   description, rationale, recommendation and implements `check(ctx)`. Registration in
   `REGISTRY` guards against duplicate IDs. Families: secrets (AS0xx), execution (AS1xx),
   filesystem (AS2xx), network (AS3xx), static source (AS4xx), config issues (AS9xx).
5. **findings** (`findings.py`): `Finding` carries location and a fingerprint derived from
   rule + file + JSON pointer + normalized, non-secret evidence (not line numbers).
6. **suppressions** (`suppressions.py`): `.agentshield.toml` entries are applied; suppressed
   findings are retained and marked.
7. **reporters** (`reporters/`): pure functions of `ScanResult` producing text, versioned
   JSON and SARIF 2.1.0, plus `exit_code()`.
8. **CLI** (`cli.py`): Typer commands `scan`, `rules`, `explain`.

Safety invariants: nothing from the target is executed or imported; Python sources are read
with `ast`; secrets are redacted before they reach any finding; output ordering is
deterministic. `docs/RULES.md` is generated from the registry by
`scripts/gen_rules_doc.py` and a test fails if it is stale. Rationale for individual
choices: [DESIGN_DECISIONS.md](DESIGN_DECISIONS.md).
