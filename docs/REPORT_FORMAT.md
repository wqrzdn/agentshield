# Report formats and exit codes

All reporters (`agentshield.reporters`) are pure functions of a `ScanResult`. Output is
deterministic: findings are sorted by file, line, column, rule ID and JSON pointer; JSON keys
are sorted; paths use `/` and are relative to the scan root (or the file name for a single
file). Suppressed findings are always included and marked (see D12).

The `scan` command exposes them via `--format`, `--fail-on` and `--output`.

## Text

Grouped by file. Each finding shows `line:column`, severity, rule ID, server, a
`[suppressed]` tag if applicable, the message, confidence, JSON pointer and the fix.
Files that could not be audited and expired suppressions are listed after the findings,
followed by a one-line summary. ANSI colour is added only when the caller asks for it
(the CLI will enable it only on a TTY).
Control and other unprintable characters in names, paths, messages and suppression reasons
are shown as escapes such as `\x1b`, so a scanned file cannot drive the terminal.

## JSON (`schema_version` 1)

Top-level keys:

- `schema_version`: integer, currently 1.
- `tool`: `{name, version}`.
- `root`: the scan root as given.
- `summary`: `files_scanned`, `servers_scanned`, `active`, `suppressed`, `errors` (integers) and
  `by_severity` (`critical`, `high`, `medium`, `low`, `info` counts of active findings).
- `findings`: list of `rule_id`, `severity`, `confidence`, `message`, `file`, `line`,
  `column`, `json_pointer`, `server` (or null), `recommendation`, `fingerprint`,
  `suppressed` (bool) and `suppression` (null or `{reason, expires}`).
- `expired_suppressions`: list of `index`, `rule`, `path`, `expires`, `message`.
- `errors`: list of `file`, `message`, `line`, `column` for files that were not audited.

`by_severity` and `active` count unsuppressed findings only. `line`/`column` are 1-based.
Adding keys is backwards compatible; removing or renaming one bumps `schema_version`.

## SARIF 2.1.0

- `columnKind` is `unicodeCodePoints`, because columns count code points.
- `tool.driver.rules`: every registered rule with `shortDescription`, `fullDescription`,
  `help` (description, severity rationale, recommendation), `defaultConfiguration.level`,
  `properties.precision` (the rule's confidence) and `properties.security-severity`.
- `results`: `ruleId`, `ruleIndex`, `level`, `message`, one location with
  `artifactLocation.uri` (+ `uriBaseId` `%SRCROOT%`) and `region.startLine/startColumn`, a
  logical location carrying the server and JSON pointer, `partialFingerprints`
  (`agentshield/v1` = the finding fingerprint) and `suppressions` (kind `external`, status
  `accepted`, justification = reason) for suppressed findings.
- Level mapping: critical, high -> `error`; medium -> `warning`; low, info -> `note`.
  `security-severity`: 9.5 / 8.0 / 5.5 / 3.0 / 1.0.
- Files that could not be audited and expired suppressions appear as
  `invocations[0].toolExecutionNotifications`; `executionSuccessful` is false if any file
  was not audited.

Validation is offline: `tests/unit/sarif_structure.py` is a hand-written structural checker
(required members, types, enums, 1-based regions, resolvable rule indexes, fingerprint and
suppression shapes). It is not a full JSON-Schema validation; no schema is vendored.

## Exit codes and `--fail-on`

| Code | Meaning |
| ---- | ------- |
| 0 | No active finding at or above the threshold (or `--fail-on never`) |
| 1 | At least one active finding at or above the threshold |
| 2 | Usage error, or a config file could not be audited (unless `--fail-on never`) |

Thresholds: `critical`, `high` (default), `medium`, `low`, `never`. Suppressed findings and
expired-suppression notices never change the exit code. Confidence does not affect it.

## Baseline mode

`agentshield scan TARGET --baseline REPORT.json` hides findings whose `fingerprint` appears in an earlier JSON report. With a baseline, `summary.baseline` is added to the JSON report: `{"known": n, "new": n, "resolved": n}` (resolved = baseline fingerprints no longer found). Exit codes are computed from the findings that remain.
