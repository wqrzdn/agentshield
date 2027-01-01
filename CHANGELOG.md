# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project aims to follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- README commands run from a clean clone without activating the virtual environment.
- README and the GitHub Action example no longer install from PyPI, where the
  `agentshield` name is not this project.
- A deeply nested Python expression no longer crashes the scan; the file is reported as AS404.
- JavaScript files with long blank runs or repeated unclosed braces, and JSON files with many
  duplicate keys, no longer make scan time grow quadratically.
- Literal secrets in docker/podman `-e NAME=value` and `--env=NAME=value` are reported.
- Package runners wrapped in `cmd /c` are checked for unpinned packages.
- A download piped into `python -m json.tool` is no longer reported as AS104.
- Calls to the same function in one source file get different fingerprints, so a baseline now
  reports one more finding when another such call is added.
- The text report and CLI error messages show control characters from scanned files as
  escapes such as `\x1b` instead of sending them to the terminal.
- Secrets shorter than 12 characters are redacted in full; before, a 5 character password
  showed 4 of its characters. A baseline entry for such a secret will be reported again,
  and a baseline no longer tells apart two such secrets of the same length.
- SARIF output declares `columnKind: unicodeCodePoints`.
- A `--mount` that repeats `source=` is now judged by the last value in the filesystem rules,
  as the container rule already did.
- AS101 and AS102 no longer quote an argument that may be the value of an unknown option, such
  as a token after `npx --auth`, and AS301 and AS303 no longer quote part of a URL password
  that contains `/`. Credentials in a known format are redacted anywhere in a finding.
- Bundled docker flags such as `-ie NAME=value` are split the way docker does.
- Long or repetitive arguments, keys and suppression paths no longer stall a scan or exhaust
  memory. A document whose keys are too long for its size is reported as not audited.
- Deeply nested `.agentshield.toml` files, long dotted TOML keys and file names that are not
  UTF-8 no longer crash the scan.
- Suppression paths are relative to the folder of `.agentshield.toml` wherever the scan is run.
- AS404 is also reported when only part of a source file was examined, and the examined part
  still gives findings.
- AS901 fingerprints no longer depend on line numbers, so baselined AS901 findings are
  reported again once. The same holds for AS301 and AS303 findings on URLs with an `@` after the
  host, which are no longer quoted.
- JSON and SARIF reports write invisible control characters as JSON escapes.
- A high-entropy token in a `--header 'Name: value'`, `--header=...` or `-H...` argument is
  reported (AS002); before, no rule reported it.
- Named pipes, symlink loops, unreadable folders and names stdout cannot encode no longer hang
  or crash the scan.
- A scan stops with an error at 50,000 findings, and a file with more than 250,000 values is
  not audited.
- Columns of Python source findings count characters, not bytes, and source files with a UTF-8
  byte order mark are analysed.
- A very long integer in a TOML file, or a script path with thousands of parts, no longer
  crashes or stalls the scan. An unexpected error in one file no longer ends the scan.
- AS002 no longer reports secret ARNs, tokenizer and model names, or keys such as `CACHE_KEY`
  and `STRIPE_PUBLISHABLE_KEY`, relative key file paths and `*_ID` names. It now reports random hex keys and `NAME=value` arguments.
- Many costly suppression paths over many files stop the scan with an error instead of stalling.
- A `.mcp.json`, Cursor or VS Code file without the expected servers key gets AS902 instead of a
  clean result, as do common wrong server keys in the other formats. The AS902 message for VS Code files with `mcpServers` changed, so a
  baselined one is reported again once.
- Scripts named in `.vscode`, `.cursor` and `.codex` configs are looked up in the workspace folder.
- A null or nested value in `args` no longer shifts the location of later arguments.
- AS101 and AS102 quote an argument only if it has the form of a package name; before, a secret in
  `API_KEY=...` after `npx` was printed. Long tokens used as names are redacted before they are cut.
- `--flag value` in one argument is read as that flag and its value. Before, the secret in it was
  missed, and printed if the next argument held another one.
- Tokens after a control character in a name, or used as a URL host, are redacted.
- Repeated `mcp-remote` or `python -m json.tool` arguments no longer stall the scan.
- Values such as `xoxb-your-bot-token`, and `*_TYPE` and `*_POLICY` names, are not reported.
- AS001 and AS003 also read `command`. AS001 no longer takes `sk-learn-...` names for keys.
- AS103 no longer reports `-c` given to a script (`bash ./run.sh -c x`).
- AS901 no longer shows repeated keys from unrelated parts of `~/.claude.json`.

### Added
- AS001 knows Stripe, GitLab, Hugging Face, npm and Google keys; AS002 also reads `*_KEY` and
  `*_PAT` names; AS003 covers any credential-named query parameter and a token as user name.
- AS105 covers the Docker and Podman socket, `--pid host` and broad `--cap-add`.
- AS301 and AS303 read the URL given to `mcp-remote`; AS104 and AS401 cover more forms.
- AS101 and AS102 also cover `npm exec`, `bun x`, `pnpx`, `yarn dlx` and `uv tool run`.

### Removed
- The `pydantic` dependency, which was not used.

## [0.1.1] - 2026-11-30

### Added
- Claude Code `~/.claude.json` support (`.claude.json` is discovered by name): user-scope
  `mcpServers` and local-scope `projects.<path>.mcpServers`. Findings for project servers carry
  the project path (text, JSON `project`, SARIF `properties.project`; omitted for other
  servers). Only those two places are read; a valid file with no servers reports 0 servers
  instead of AS902.
- pre-commit hook (`.pre-commit-hooks.yaml`), a composite GitHub Action example and
  `docs/INTEGRATIONS.md`; the hook entry point is smoke-tested through the CLI.
- AS405 / AS406: low-confidence text heuristics for JS/TS MCP server sources launched via
  `node`, `bun`, `tsx` or `ts-node` (`child_process.exec` with a non-literal command,
  `shell: true`, `eval`, `new Function`). Not a parser; see `docs/LIMITATIONS.md`.
- `explain` shows a bad and a good example for every rule (also under `examples` in
  `--json`); a test scans each example to prove the bad one triggers and the good one does not.
- `docs/PERFORMANCE.md`, `scripts/measure_perf.py` and slow-marked performance budget tests
  (1,000-server config, 2,000-directory tree, non-quadratic scaling).
- Slow-marked hypothesis fuzzing of the JSON/TOML parsers, scan pipeline and reporters
  (`AGENTSHIELD_FUZZ_EXAMPLES` sets the example count; a 10,000-example run was clean).
- `scan --baseline FILE`: report only findings whose fingerprint is not in an earlier JSON
  report; JSON `summary.baseline` and a text summary line show known/new/resolved counts.
- Codex `.codex/config.toml` support (`[mcp_servers.<name>]`, `http_headers`): location-aware
  TOML parser built on `tomllib` (no new dependency), discovery, loader, fixtures and tests.
  Files named `*.toml` passed explicitly are parsed as TOML; non-MCP Codex settings are ignored.

## [0.1.0] - 2026-11-30

First release candidate. Everything below is implemented and covered by tests; Codex TOML,
baselines and JS/TS heuristics are roadmap items, not shipped.

### Added
- Project scaffold: `src/` layout, hatchling build, Typer CLI with `--version`,
  ruff / mypy strict / pytest configuration, MIT license.
- `agentshield.parsing`: bounded, location-aware JSON/JSONC parser (line/column and
  JSON pointer for every key and value; comments and trailing commas reported as info;
  duplicate keys reported for AS901; size and depth limits; structured `JSONParseError`).
- Execution and supply-chain rules AS101 (unpinned runner/image), AS102 (auto-confirmed
  install of unpinned package), AS103 (inline shell), AS104 (download-and-execute) and
  AS105 (privileged / host-root / host-network containers).
- Static source scan of local Python MCP servers (`ast` only, never executed): AS401 shell
  execution, AS402 dynamic eval/exec, AS403 unsafe deserialization, AS404 source not analysed.
- Rules reference generated from the registry (docs/RULES.md), README threat model and exit codes, ARCHITECTURE, LIMITATIONS, DEVELOPMENT, SECURITY, CONTRIBUTING, GitHub Actions CI (3.11-3.13, ubuntu + windows).
- Secret rules AS001-AS003, filesystem rules AS201-AS203, network rules AS301-AS304,
  parse/config findings AS901-AS902.
- Suppressions via `.agentshield.toml` (expiry, glob, server), shown in JSON and SARIF.
- Text, versioned JSON and SARIF 2.1.0 reporters; `--fail-on` exit codes.
- CLI: `scan`, `rules`, `explain`; examples with output snapshots.
