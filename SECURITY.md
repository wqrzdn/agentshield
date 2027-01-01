# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities in AgentShield privately to the maintainer (Waqar Shaik)
through the repository host's private security advisory feature, rather than a public issue.
Include the version, the input that triggers the problem and what you expected. This is a
pre-alpha project with no service-level commitment; reports will be handled on a best-effort
basis.

## Safe parsing guarantees

AgentShield is designed to be safe to point at untrusted files:

- It never executes, imports or evaluates anything from a scanned target. Python sources
  are read with `ast` only. Run the `agentshield` command for this: with
  `python -m agentshield`, Python itself imports modules from the current folder first.
- Config parsing is bounded (5 MiB, depth 64, 250,000 values), source analysis is capped at
  1 MiB and a scan at 50,000 findings; hostile input yields a structured error, not an unhandled exception (a hypothesis
  test feeds random text and bytes to the parser).
- Secrets the rules recognise are redacted in every output format (tested for text, JSON and
  SARIF). Names, hosts and paths are shown; see LIMITATIONS for what that can expose.
- `--output` overwrites its target and follows symlinks, so write the report outside a
  repository you do not trust.
- It makes no network requests.

These are design goals backed by tests, not a formal audit. A static scanner is not a
sandbox; see [docs/LIMITATIONS.md](docs/LIMITATIONS.md).
