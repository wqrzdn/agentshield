# Integrations

## pre-commit

`.pre-commit-hooks.yaml` at the repository root defines the hook `agentshield`. In your repo:

```yaml
repos:
  - repo: https://github.com/OWNER/agentshield   # replace with where you host this project
    rev: REF                                     # a commit or tag of that repository
    hooks:
      - id: agentshield
```

The hook runs `agentshield scan .` once per commit (`pass_filenames: false`, `always_run: true`)
because findings depend on whole files plus suppression config, not on the staged diff. It
fails the commit on exit code 1 (an active finding at or above `high`) or 2 (a file could
not be audited). Override severity with `args: ["--fail-on", "medium"]`.
Arguments are appended after `.`, so only options (not extra paths) are meaningful.

## GitHub Actions

`examples/integrations/github-action.yml` is a composite action example that installs the
package from a Git repository, writes SARIF and uploads it for code scanning. It is an example
to copy, not a published action, and it has not been run on GitHub from this project.

To upload SARIF from your own workflow instead:

```yaml
- run: python -m pip install "git+https://github.com/OWNER/agentshield@REF"
- run: agentshield scan . --format sarif --output agentshield.sarif --fail-on never
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: agentshield.sarif
```

The job needs `security-events: write`. Use `--fail-on never` for the scan step so the upload
runs, and gate the build with a second `agentshield scan` if you want it to fail.

## Tested

`tests/integration/test_integrations.py` reads the hook's `entry` from `.pre-commit-hooks.yaml`
and runs it through the CLI against the vulnerable and hardened examples (exit 1 and 0), and
checks the action example's structure. pre-commit itself and GitHub are not exercised.
