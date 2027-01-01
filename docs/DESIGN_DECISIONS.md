# Design decisions

Each entry records what was decided, why, and what was rejected. Newest at the bottom.

## D1 - Runtime dependency: typer only

- **typer**: the CLI. It gives typed options, `--help` and testing via `CliRunner` with
  little code. It pulls in click, which would be needed anyway.
- Everything else (JSON/JSONC parsing, TOML via `tomllib`, SARIF output, `ast` source scans)
  uses the standard library.

## D2 - Own JSON/JSONC parser instead of `json` or a third-party library

`agentshield.parsing.json_parser` is a hand-written recursive-descent parser.

- The standard `json` module discards source positions, which every finding needs
  (line, column, JSON pointer). It also silently keeps the last duplicate key and rejects the
  comments and trailing commas that Claude Desktop, Cursor and VS Code tolerate.
- Third-party JSONC parsers with positions exist, but none is small, typed and widely
  audited enough to justify a runtime dependency in a security tool that must treat its
  input as hostile. The grammar is small. Correctness is checked by a property test that
  compares the result with `json.loads` on generated documents and checks that every
  pointer's recorded span re-parses to the same value.
- Rejected: `json.JSONDecoder` with `object_pairs_hook`. It still gives no positions.

## D3 - Parser conventions

- **Lines and columns are 1-based. Columns count Unicode code points**, not bytes or
  UTF-16 code units. `\n`, `\r\n` and a lone `\r` each end a line. SARIF's default
  `columnKind` is UTF-16 code units, so the SARIF reporter declares
  `columnKind: "unicodeCodePoints"`.
- **Spans are half-open** `[start, end)` and also carry 0-based offsets into the decoded text.
- **JSON pointers** follow RFC 6901 (`~` -> `~0`, `/` -> `~1`). The root is `""`.
  Each pointer maps to a `NodeLocation` with the value span and, for object members,
  the key span.
- **Duplicate keys**: the last occurrence wins, as in `json.loads` and JavaScript, so the
  model matches what most host applications see. Each duplicate becomes a `ParseIssue`
  mapped to rule **AS901** (severity `low`). It records the location of the first
  occurrence, because different parsers may disagree on which value is used, and a
  reviewer may read the first value while the application uses the last. Locations of the
  discarded value and its descendants are removed so the pointer map never goes stale.
- **Comments and trailing commas** are accepted and recorded as `info` issues. They have
  no rule ID.
- **Encoding**: bytes are decoded as UTF-8 (an optional BOM is stripped). A UTF-16 BOM
  selects UTF-16, because Windows editors sometimes save that way. Invalid byte sequences
  are a parse error (`reason="encoding"`) with a location.
- **Escaped lone surrogates** (`"\ud800"`) decode to U+FFFD instead of a lone surrogate,
  because a lone surrogate cannot be encoded as UTF-8 and would crash the text, JSON or
  SARIF output later. This is the only place the parser deliberately differs from
  `json.loads` on valid input.
- **Numbers**: integers without `.`/exponent become `int`, others `float`. Overflowing
  floats become `inf` (as in `json`). Integers longer than `sys.int_max_str_digits` are a
  parse error, not a `ValueError`. `NaN` and `Infinity` are rejected.
- **Whitespace** is exactly JSON's four characters. A NBSP, for example, is a syntax error.

## D4 - Parser safety limits

- `max_bytes` defaults to 5 MiB, measured in UTF-8 bytes. For files, at most
  `max_bytes + 1` bytes are ever read. Real MCP configs are a few KiB. A 4 MB generated
  config with 20,000 servers parses in about 2 s on the development machine, so the limit
  is not a performance bottleneck.
- `max_depth` defaults to 64 nested containers, far below Python's recursion limit, so
  hostile nesting (`[[[[...`) raises a `JSONParseError(reason="too-deep")` instead of
  `RecursionError`.
- For `str`/`bytes` input, the only exception that can escape is `JSONParseError`
  (a subclass of `AgentShieldError`). Hypothesis tests on random text, grammar-heavy text and
  random bytes enforce this. File reading failures raise `ConfigReadError`.
- Error messages show at most one offending character, never a range of document
  content, so a malformed config cannot leak a secret through an error message.
  Duplicate-key messages include the key name, truncated to 64 characters. Key names are
  identifiers, not secret values.

## D5 - Normalization and discovery conventions

- Rules see only `ServerConfig`; every field keeps its JSON pointer so findings stay
  precisely located. Scalars (numbers, booleans) in `args`/`env`/`headers` become their JSON
  text; `null`, arrays and objects are dropped with an AS902 info issue.
- Without a `type`, a server with `command` is stdio; one with only `url` is SSE if the URL
  path ends in `/sse`, otherwise HTTP. An unrecognised `type` is `unknown` plus AS902.
- Discovery matches file names only (`claude_desktop_config.json`, `.mcp.json`,
  `.cursor/mcp.json`, `.vscode/mcp.json`), skips VCS/dependency/cache directories and never
  follows symlinks, so a scan cannot leave the tree it was given. An explicitly named file is
  always scanned; if its shape is unrecognised the result is an AS902 info issue.
- The loader records plain `LoadIssue` objects; the rule engine turns them into findings.
- Test fixtures for `.mcp.json` and `.vscode/mcp.json` are stored as `claude-code.json` and
  `vscode.json` and copied to the real names in `tmp_path`.

## D6 - Rule engine and findings

- Rules are `Rule` subclasses with class-level metadata, registered via `@register` into a
  global `REGISTRY` that raises `DuplicateRuleError` on a repeated ID. New rule modules must
  be imported in `agentshield/rules/__init__.py`.
- AS901 (duplicate key) and AS902 (unrecognised shape) are registered rules fed by the
  parser/loader issue lists. JSONC comment and trailing-comma notes stay parser info.
- Fingerprint = first 32 hex chars of SHA-256 over rule, display path, JSON pointer and
  whitespace-normalized evidence. Rules must pass non-secret (redacted) evidence.
- Fixture convention: `tests/fixtures/rules/<ID>/positive*.json` must trigger the rule,
  `negative*.json` must not; a meta-test enforces both and rejects orphan fixture dirs.
- Findings report the key span start when a pointer has one, else the value span.

## D7 - Secret detection heuristics

- AS001 uses specific formats only (AWS key ID, GitHub, Slack, sk-, private key block, JWT). Filler such as sk-xxxx (3 or fewer distinct characters) is skipped.
- AS002 needs a credential-like name AND a literal of at least 16 characters with Shannon entropy >= 3.5 bits/char (2.5 for hex digits, which cannot score above 4). Paths, URLs, names ending in _FILE/_PATH/_URL, env references and placeholders are skipped. Thresholds are constants in rules/secrets.py.
- AS003 covers URL userinfo passwords and credential-named query parameters (>= 8 chars).
- A value reported by AS001 is not re-reported by AS002/AS003, so one secret yields one finding. Messages and fingerprints use only redact() output.
- redact() shows the first 4 characters only for values of 12 or more, so at least two thirds of a secret stays hidden.
  Fingerprints use that form and never a hash of the secret, which could be guessed offline.
  So a baseline does not notice a secret replaced by one with the same redacted form (for
  values under 12, any of the same length), and two such secrets in one argument share a
  fingerprint.
- Known gap: when an args element is a non-scalar the loader drops it and later argument pointers shift; such files already carry an AS902 finding.

## D8 - Execution and supply-chain rules

- All AS1xx logic lives in `rules/execution.py`. Launchers are recognised by command basename (case-insensitive, `.exe/.cmd/.bat/.ps1` stripped, so `C:\...\NPX.CMD` is `npx`). Nothing is executed or resolved.
- A package counts as pinned only with an exact version (`@1.2.3`, `==1.2.3`, uvx `@1.2.3`). Ranges, `latest`, dist-tags and no version are unpinned. Paths, URLs, VCS/GitHub shorthand and env references are not judged (not registry packages, or unknowable statically).
- AS101 and AS102 can both fire on `npx -y pkg`: AS101 locates the package argument, AS102 locates the flag. AS102 requires an unpinned package; `-y` with a pinned one is not reported.
- Docker images are unpinned when there is no digest and the tag is missing or `latest`. Docker option parsing knows which flags take a value so `--memory 512m` is not mistaken for the image; flags after the image belong to the container and are ignored.
- AS103: plain inline shell is MEDIUM, `-EncodedCommand` is raised to HIGH per finding. AS105: `--privileged` and root/drive-root bind mounts are HIGH, `--network host` is MEDIUM (per-finding override).
- Messages never quote script text, since inline scripts can contain credentials. Evidence for fingerprints is pattern-level, so fingerprints are stable under reformatting.
- AS104 uses regexes per argument; curl/wget piped into a shell or interpreter, `bash <(curl ...)`, `$(curl ...)` and PowerShell iwr/irm|iex forms. Piping into data tools (jq) and plain downloads are negatives. Download-and-execute split across several args is not detected (documented gap).

## D9 - Filesystem and permission rules

- All AS2xx logic lives in `rules/filesystem.py`. Paths are normalized lexically only (backslashes to slashes, `.`/`..`/empty segments resolved); nothing touches the disk or expands variables.
- AS201 (root HIGH, home MEDIUM; confidence medium) checks bare args, `--flag=value` and docker `-v/--mount` sources. Home forms: `~`, `$HOME`, `${HOME}`, `${env:HOME}`, `%USERPROFILE%`, `${userHome}`, `/home/<u>`, `/Users/<u>`, `/root`, `C:\Users\<u>`; WSL `/mnt/<drive>` counts as a drive root. `~/x/..` resolves to home. Subdirectories are never flagged. Docker root mounts stay AS105's finding (no duplicate); docker home mounts are AS201's.
- AS202 matches whole path segments (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.azure`, gcloud, `.docker`, browser profiles, `.netrc`, `.npmrc`, `.pgpass`, `.env`/`.env.<x>`); `.env.example/.sample/.template/.dist/.defaults` and URLs do not match. `--env-file X` is AS203's, not AS202's.
- AS203 is deliberately narrow to stay low-noise: it reports forwarding of ambient credential variables (AWS secret/session, SSH_AUTH_SOCK, KUBECONFIG, GOOGLE_APPLICATION_CREDENTIALS, `*PRIVATE_KEY`, `*_SECRET_KEY`) by pure reference, and docker `--env-file` of `/proc/*/environ` (MEDIUM) or a `.env` file (LOW). Passing one scoped token like `${GITHUB_TOKEN}` is not reported. VS Code `envFile` is not flagged (documented gap).

## D10 - Network rules

- All AS3xx logic lives in `rules/network.py`. Only the declared `url` is judged; no DNS or connection. "Loopback" = `localhost`, `*.localhost`, 127.0.0.0/8, `::1` and `0.0.0.0`. Messages show only scheme://host[:port], never userinfo, path or query.
- AS301 (MEDIUM, high confidence): `http://` or `ws://` to a non-loopback host. Env-reference URLs have no scheme and are skipped.
- AS302 (MEDIUM, medium confidence): literal value in an auth-like header (Authorization, Proxy-Authorization, X-API-Key, credential-named headers) in `headers` or in a `--header "Name: value"` arg. Values AS001 (known format) or AS002 (name + entropy) already report are skipped, so one secret gives one finding; AS302 adds short / low-entropy literals. Bare scheme words (`Bearer`), values under 6 chars, references and placeholders are skipped.
- AS303 (LOW, low confidence): non-loopback IP-literal host or a port outside {80, 443, 8080, 8443}; one finding per URL listing the reasons.
- AS304 (MEDIUM, high confidence): NODE_TLS_REJECT_UNAUTHORIZED=0, PYTHONHTTPSVERIFY=0, GIT_SSL_NO_VERIFY, NPM_CONFIG_STRICT_SSL=false (env or docker `-e`), `--insecure`, `--no-check-certificate`, `--strict-ssl/--ssl-verify/--tls-verify=false`; `-k` only when the command is curl. Flags inside inline shell scripts are not detected (AS103 covers those launches).

## D11 - Static source capability scan

- `rules/source.py`. A stdio server is followed to a Python file when launched as `python[3[.x]] [flags] file.py`, `py`, `uv run [flags] file.py`, or a command that itself ends in `.py`. `-m`/`-c` launches are not followed. The file must be a regular file that resolves (symlinks included) inside the scan root, relative to the config directory or the server's `cwd`; paths with variables are skipped. Only that one file is read; imports are not followed (documented limit).
- Parsing is `ast.parse` on text only (never import/compile/exec), 1 MiB cap, undecodable bytes replaced. Results are cached per (path, mtime, size) so the four rules share one parse.
- AS401 (MEDIUM, medium; low confidence when the command is a plain string literal): `subprocess.run/call/check_call/check_output/Popen(..., shell=True)` with a literal `True`, `os.system`, `os.popen`. AS402 (MEDIUM, medium): builtin `eval`/`exec`/`compile` whose source argument is not a string literal. AS403 (MEDIUM, medium): pickle/cPickle/_pickle/dill/cloudpickle `load`/`loads`/`Unpickler`, `marshal.load(s)`, `yaml.unsafe_load`, and `yaml.load(_all)` with no Loader or an unsafe one (Loader, UnsafeLoader, FullLoader and C variants); a Loader we cannot name statically is not flagged (low noise).
- Import aliases are resolved syntactically (`import os as o`, `from subprocess import run`); a name imported from elsewhere is not treated as the builtin.
- Findings keep the config pointer of the launching arg (`/mcpServers/x/args/0`) but `file`/`line`/`column` point at the call in the Python source, so SARIF can show the code. One finding per call per launching server; fingerprint = rule + source file + pointer + server + call description (no line numbers). Second and later calls to the same function (arguments are not compared) add their position among them; the first does not, so older baselines still match. The cost: when a call is added above another to the same function, the finding reported as new is the last of them, not the added one.
- AS404 (INFO, high): new coverage-note rule for sources that are oversized, not valid Python or unreadable, so a silent skip is never mistaken for "clean".
- Fixture `.py` files carry `# ruff: noqa` because they are deliberately unsafe; lint config is unchanged. `AS404/deep.py` is valid for ruff but rejected by CPython ("too many nested parentheses").

## D12 - Suppressions

- `suppressions.py`. `.agentshield.toml` is parsed with stdlib `tomllib` (no new dependency), 256 KiB cap. Each `[[suppress]]` needs `rule` (must be registered, else `SuppressionConfigError`) and a non-empty `reason`; `path` (glob, default `**`), `server` and `expires` are optional; unknown keys are errors so typos cannot silently disable a suppression.
- Globs match paths relative to the config directory with `/` separators: `*`/`?` stay in a segment, `**` spans segments. Finding paths are resolved against the scanned directory, so the result does not depend on where the scan is run from; paths outside the config directory match as given. Matching tracks reachable positions instead of building a regex, which would backtrack for hours on `**/**/**/...` in a hostile repository's file.
- `expires` is a TOML date (or ISO string); datetimes are rejected. A suppression is valid through its expiry day; afterwards it no longer applies (the finding is active again) and is returned in `SuppressionResult.expired` for reporters to surface. `today` is injected for deterministic tests.
- Suppressed findings are retained (`SuppressedFinding`). `suppression_json` and `suppression_sarif` (kind `external`, status `accepted`, justification = reason) are the serialisation helpers the reporters use. First matching live suppression wins. Glob matching has one work limit per scan (`MAX_MATCH_STEPS`), because its cost is entries times files and the file can come from the scanned repository; going over it is an error, not a partial result.

## D13 - Reporters, scan pipeline and exit codes

- `scan.py` holds the pipeline (discover, load_config, run_rules, apply_suppressions) so reporters and the CLI share one code path. A malformed or unreadable config becomes a `ScanError`, never an exception, and the other files are still audited.
- Exit code 2 is used when any file was not audited (unless `--fail-on never`): an unaudited file must not look like a clean scan. Default threshold is `high`. Suppressed findings never fail the build.
- SARIF `security-severity` values and the severity-to-level mapping are fixed constants documented in `docs/REPORT_FORMAT.md`. `informationUri` is omitted because there is no published project URL yet. Offline validation is a hand-written structural checker (`tests/unit/sarif_structure.py`) rather than a vendored schema; the limitation is stated in the docs.
- JSON uses `schema_version` 1, sorted keys and findings in the engine order. The no-secret-in-output test now covers text, JSON and SARIF.

## D14 - CLI and examples

- `scan` auto-discovers the nearest `.agentshield.toml` above the target unless `--config` is given; suppression globs are relative to that config's directory. Invalid options, a missing config, a bad suppression file or a missing target exit 2 with a one-line `error:` message on stderr.
- Example configs are named `claude_desktop_config.json` (a supported format) rather than `.mcp.json`. Snapshots live in `examples/expected/` and are generated with the CLI itself from the repository root.
- Text colour is only used on a TTY when writing to stdout.

## D15 - Docs generation and packaging

- `docs/RULES.md` is rendered by `agentshield.rules_doc` from the registry; `scripts/gen_rules_doc.py` writes it and a unit test fails when it is stale. The CI workflow is written but has not been run on GitHub; the SARIF upload example is documented only. sdist includes docs, examples and scripts so tests that read them work from the sdist.

## D16 - Codex TOML

- `tomllib` validates and decodes; a second small scanner (`parsing/toml_parser.py`) walks the validated text only to record line/column for tables, keys, array elements and inline-table members under JSON-style pointers (tables = objects, arrays of tables = arrays). If the scanner ever disagrees with `tomllib` the document keeps coarse locations (nearest ancestor) instead of failing. Missing pointers always fall back to the nearest ancestor so findings never land at 1:1 by accident.
- TOML failures reuse `JSONParseError` (reason `syntax|too-large|too-deep|encoding`) so scan error handling is unchanged; `tomllib` messages are truncated and carry no document text beyond what tomllib itself reports.
- Dates/times are converted to strings so the model stays JSON-shaped. Only `.codex/config.toml` is auto-discovered (other `config.toml` files are unrelated). A missing `[mcp_servers]` table is not an issue in a Codex file because it holds many other settings.
- Codex `http_headers` maps to `headers`; `ServerConfig.headers_key` keeps finding pointers pointing at the real key. `env_http_headers`, `bearer_token_env_var` and `env_vars` hold environment variable *names*, so they are deliberately not treated as secret values.
- The Codex fixture lives under `tests/fixtures/codex/.codex/`; scanning the repository root now also reports its intentional findings (as for `examples/vulnerable`).


## D17 - Baseline mode

- `--baseline FILE` takes a previous `--format json` report (no new file format). Matching is by fingerprint only, so reformatting does not resurface old findings. Baselined findings (suppressed or not) are removed from the report; known/new/resolved counts appear as `summary.baseline` (JSON, only when a baseline is used) and a text summary line. Exit code is computed from the remaining findings. SARIF output omits baselined findings. A missing or malformed baseline is a usage error (exit 2), never silently ignored.

## D18 - JS/TS heuristics

- No JS parser is in the standard library and a runtime dependency (tree-sitter, esprima) is not justified for two low-value rules, so `rules/source_js.py` is a lexical scan: comments and string contents are blanked (same length, so line/column stay exact), then call shapes are matched with regexes on the blanked copy and the first argument is judged literal or not on the original text.
- AS405 (LOW, low): `child_process.exec/execSync` with a non-literal command string, or `spawn/spawnSync/execFile/execFileSync` with `shell: true`. AS406 (LOW, low): `eval` / `new Function` on a non-literal. Severity is below the Python equivalents (MEDIUM/medium) because there is no parser behind the match. Literal arguments are never reported.
- `exec` is only tracked when bound from `child_process` by `require`/`import` (destructuring, `as` renames, namespace and default imports, and `require(...).exec`), so a user-defined `exec` or `obj.exec` is not flagged. `name(args) {` is treated as a method definition, not a call (found by the negative fixture).
- Launchers recognised: `node`, `nodejs`, `bun`, `tsx`, `ts-node` followed by a JS/TS file. `npx tsx x.ts` is not (documented in LIMITATIONS).
- Hostile input: argument splitting is bounded per call (10,000 chars) and per file (2,000,000 chars), and a call skipped for that reason is reported as AS404; a naive version took 8 s on 20,000 unclosed `exec(` calls, the bounded one 0.16 s.
- AS404 now also covers oversized/unreadable JS/TS files; its description and the SARIF snapshot were updated accordingly.

## D19 - Claude Code ~/.claude.json
- `.claude.json` is its own format (`claude-json`). Only `/mcpServers` and `/projects/<path>/mcpServers` are read; the rest of the file (history, account data) is parsed but not used. AS901 covers only the keys that can hide a server there: those two places, `projects` and the project paths. Non-object project entries are skipped silently since they are unrelated state; a wrongly typed `mcpServers` is an AS902.
- `Finding.project` / `ServerConfig.project` carry the project path; JSON and SARIF include it only when set, so existing reports and snapshots are unchanged. Pointers include the escaped project path, so fingerprints stay stable and distinct per project.
- Fixtures use neutral file names (`with-projects.json`); tests load them with an explicit format or copy them to `tmp_path/.claude.json` to cover name-based discovery. Fixture state holds only fake UNRELATED_MARKER values, and a test asserts none are printed.

## D20 - Untrusted values in findings and in patterns

- Secret rules redact what they recognise, but other rules quote names and values too. `Rule.make_finding` therefore redacts every known credential format in the message, server name, project and pointer.
- A value in no known format cannot be recognised, so it is not quoted where its meaning is uncertain: the argument after a runner or docker flag that is not in the known-flag tables (it may be that flag's value), and the host of a URL with an `@` after the authority (`http://user:12/34@host`). The finding is still reported. The cost is that a real package name after an unknown flag is not shown.
- Patterns run on scanned text must take linear time. Where a regex would rescan the rest of the text from every possible start, it stops at the next start instead, or the text is walked from delimiter to delimiter (`_piped` in `execution.py`). `tests/regression/test_scan_time.py` holds one input per case.
- The location map repeats every key above a value, so a long key over a long array needs gigabytes. The total length of all pointers in a document is limited to 100,000,000 characters; above it the file is reported as not audited.
- AS901 fingerprints use the pointer and the order of the duplicate. They used the message before, which holds line numbers.

## D21 - Scan-wide limits

- Findings multiply: 200 servers that launch one file with 4,000 calls are 800,000 findings from 64 KB. A scan stops at 50,000 findings or 20,000,000 characters of finding text. The file that reached the limit and every later one are listed as errors and the exit code is 2, so a flood in one file cannot make the others look clean.
- The TOML location scanner runs before `tomllib`, because `tomllib` needs gigabytes for a dotted key of 50,000 parts and the scanner refuses it at the depth limit.
- Only regular files are opened; opening a named pipe blocks for ever.
- AS302 decides whether AS001 or AS002 reports a header with the same functions on the same value. Before, it assumed they did, and a strong token after `--header` was reported by no rule.
- An unexpected exception in one file becomes an error entry for that file (exit code 2) instead of ending the scan, so it cannot hide findings in other files or look like exit code 1. The fuzz tests fail on that entry, so it does not hide bugs from us.
