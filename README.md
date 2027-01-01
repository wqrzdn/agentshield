# AgentShield

Static security auditing for AI agent and MCP (Model Context Protocol) configuration files.
It reports findings as text, JSON or SARIF 2.1.0 with file, line, column and JSON pointer.
Pre-alpha: interfaces may change.

It reads `claude_desktop_config.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
`.codex/config.toml` and `~/.claude.json` (from the last, only MCP servers and repeated keys that can hide one).

## Install and run

Needs Python 3.11 or newer. Run these from the root of a clone:

```console
python3 scripts/bootstrap_venv.py                     # creates .venv, installs agentshield[dev] editable
.venv/bin/agentshield scan examples/vulnerable        # text report, exit code 1
.venv/bin/agentshield scan examples/hardened          # no findings, exit code 0
.venv/bin/agentshield scan . --format sarif --output agentshield.sarif  # or json; exit code 1
.venv/bin/agentshield rules                           # list rules (add --json for machine output)
.venv/bin/agentshield explain AS101                   # rationale, fix and bad/good examples for one rule
```

On Windows, use `python` and `.venv\Scripts\agentshield` instead.
See [rules](docs/RULES.md), [report formats](docs/REPORT_FORMAT.md) and
[pre-commit, GitHub Actions and SARIF upload](docs/INTEGRATIONS.md).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No active finding at or above `--fail-on` (default `high`), or `--fail-on never`. |
| 1 | At least one active (unsuppressed) finding at or above the threshold. |
| 2 | Usage or suppression file error. Also a config that could not be audited, even if there are findings (but 0 with `--fail-on never`). |

`--fail-on` accepts `critical`, `high`, `medium`, `low`, `never`.
Suppressed findings do not count, but stay in JSON and SARIF with their reason.

## Suppressions

Put a `.agentshield.toml` in the scanned directory or any above it, or pass `--config FILE`:

```toml
[[suppress]]
rule = "AS101"
path = "tools/**"               # optional, relative to this file's folder
server = "internal-docs"        # optional
reason = "Pinned by our internal mirror"   # required
expires = 2027-03-01            # optional; afterwards the finding is active again
```

A `.agentshield.toml` inside a scanned repository can suppress findings there. When you scan
code you do not trust, pass `--config` with your own file (an empty file suppresses nothing).

## Threat model: what static scanning can and cannot establish

AgentShield reads configuration and the source of local Python servers inside the scan root
(via `ast`; JS/TS gets a weaker text heuristic). It **never executes or imports** anything from
the target. (`python -m agentshield` makes Python import from the current folder; avoid it there.)
A finding is a **capability or risk** that a file declares, **not a demonstrated exploit**. The
tool cannot tell whether a server is malicious or what it does at runtime, and is not a sandbox.
A clean scan means "none of these checks fired", not "safe".

## Known limits

- Secrets without a known format are missed in `Cookie` headers, in JSON or a shell script inside
  one argument, in a header split over several arguments, and if they start with `/` or `my-`.
- Secrets guessed by randomness: weak ones are missed and some harmless text is flagged.
- Python `subprocess.run(["bash", "-c", x])`, `shell=variable` and `os.exec*` are not reported.
- Names, such as servers and URL query parameters, are shown in full unless they match a known secret format.
- SARIF paths are relative to the scanned folder, so scan the repository root for GitHub upload.
- Symlinked configs and unreadable folders are skipped without a warning. More: [limitations](docs/LIMITATIONS.md).

## Development

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) and [CONTRIBUTING.md](CONTRIBUTING.md). Security reports:
[SECURITY.md](SECURITY.md). License: [MIT](LICENSE).

```console
python3 verify.py   # ruff, ruff format --check, mypy --strict, pytest -m "not live"
```
