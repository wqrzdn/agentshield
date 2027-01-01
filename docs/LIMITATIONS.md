# Limitations

AgentShield is a static scanner. These are the things it does not do.

- **No runtime isolation.** It cannot sandbox, restrict or monitor an MCP server or agent.
- **No prompt-injection defence.** Tool descriptions, tool outputs and model behaviour are
  not analysed.
- **No guaranteed malicious-server detection.** A server with a clean config and clean
  source can still be malicious; a flagged one can be benign. Findings are capabilities or
  risks, never proof of exploitation.
- **Configs only, plus local Python and JS/TS source.** Only the formats listed in the README
  are parsed. Source analysis covers Python files named by a stdio server's command, inside
  the scan root, up to 1 MiB, via `ast` (JS/TS: see below). Other languages, installed packages (`npx`, `uvx`),
  containers and remote servers are not inspected. Python analysis matches
  call names without data flow and can miss indirection (dynamic imports, aliases of aliases).
  `shell=variable`, `subprocess.run(["bash", "-c", x])` and `os.exec*` are not reported.
- **Heuristic secret detection.** The formats listed under AS001, and entropy for names such as
  `*_TOKEN`, `*_KEY`, `*_PAT`, `*SECRET*` and `*PASSWORD*`. Other names and formats are missed. A
  value discarded because its key is repeated is not examined; only AS901 is reported. Low
  entropy or unusually formatted secrets are missed; placeholders and env references are
  deliberately not flagged. `CACHE_KEY`, `PRIMARY_KEY` and similar
  two-word names, and `*_KEY` names with `PUBLIC`, `PUBLISHABLE` or `PROJECT`, are taken for
  identifiers. A URL password with an unencoded `/`, `?`, `#` or `[` is not detected,
  because the URL standard ends the host part there.
- **Secrets in some places are missed** unless their format is known: in JSON or a shell script
  inside one argument, in a header split over several arguments, in `Cookie` headers, and values
  that look like a path (start with `/`, or `a/b.ext`) or a placeholder (`my-`). `sk-` keys
  without a digit or capital are taken for names.
- **Some secrets look like references.** A value holding `$name` or `${name}` anywhere is
  taken for an environment reference, so a password such as `pa$sword99` is not reported.
- **A baseline can hide a replaced secret.** Fingerprints use the redacted form, so a new
  token with the same first four characters and length (any two `ghp_` tokens) counts as known.
  A baseline also holds findings that were suppressed when it was made, so they stay hidden
  after the suppression expires; only the expiry is reported.
- **Limits end a scan early, with an error.** Above 50,000 findings or 20,000,000 characters of
  finding text, or 250,000 values in one file, the rest is listed as not audited (exit code 2). Suppression paths
  that take too much matching work end the whole scan with exit code 2.
- **SARIF paths are relative to the scanned folder.** Scan the repository root if the report is
  uploaded to GitHub, or the files will not match.
- **A folder without configs is a clean scan.** It exits 0 with `0 file(s) scanned`, so check
  the path you pass in CI.
- **Misplaced servers are recognised only in likely places.** In files that hold other settings
  (Claude Desktop, `.claude.json`, Codex), servers under an unexpected name or nested deeper are
  not reported. In every format, this also
  applies beside an existing servers key.
  Misplaced servers are an info finding, so the exit code stays 0.
- **Names are shown as written.** Server names, URL hosts, home directory paths, env keys, query parameter names, option names, paths and file names
  appear in reports. Only known credential formats are redacted in them (file names are never
  redacted), so do not put other secrets in names. A secret typed where an image or
  package name belongs is also shown if it looks like a valid name.
- **Symlinks and unreadable folders are skipped silently** when a directory is scanned.
- **`command` must be one program.** A whole command line in `command` (`"npx -y pkg"`) is not
  split, so the launcher rules do not see it. Secrets in it are found only in a known format or
  a URL.
- **Container mounts are judged by a short list.** Root, home, credential folders and the engine
  socket are reported; other sensitive folders such as `/etc` are not.
- **Scripts are found only in simple launches.** A script path with a variable
  (`${workspaceFolder}/s.py`), one outside the scan root, or `uv` options before `run` mean the
  source is not examined, without a note. Relative scripts of `.vscode`, `.cursor` and `.codex`
  configs are looked up in the folder above, then beside the config. If you scan only such a
  config file or folder, scripts above it are outside the scan root. How each host application
  resolves these paths was not verified.
- **Pinned is not safe.** AS101/AS102 check that a version is pinned, not that the pinned
  version is trustworthy or free of vulnerabilities. No CVE or registry lookups are made
  (the tool never uses the network).
- **Launcher unwrapping is narrow.** Package runners are recognised behind `cmd /c` only when
  the runner and its arguments are separate `args` entries, not one string. Other wrappers
  (`sh -c`, `env`), `docker` behind `cmd /c` and options before the subcommand
  (`docker --context c run`, `npm --silent exec`) are not handled.
- **AS104 knows one data-only Python module.** A download piped into `python -m json.tool` is
  not reported; other ways of reading it as data, such as `python -c`, are still reported.
- **Path rules are lexical.** AS201/AS202 normalize paths textually; symlinks and mounts are
  not resolved.
- **SARIF validation is structural.** Output is checked by a hand-written offline checker,
  not the official JSON schema (see D13).
- **JS/TS source is a text heuristic, not a parse.** For `node`, `nodejs`, `bun`, `tsx` and
  `ts-node` launches of a `.js/.mjs/.cjs/.ts/.mts/.cts/.jsx/.tsx` file (same scan-root and
  1 MiB limits), AS405 and AS406 match a few call shapes (`child_process.exec/execSync` with a
  non-literal command, `spawn/execFile` with `shell: true`, `eval`, `new Function`) after
  blanking comments and string contents. There is no JS parser: regular-expression literals
  containing quotes or `//`, nested template literals, calls through objects, re-exports or
  dynamic `import()`, and `npx tsx script.ts` style launchers are not handled, and an
  `exec` imported from `child_process` is only tracked under the names bound by `require` /
  `import`. A destructuring clause with a brace inside a quoted key
  (`{ '{': a, exec }`) is not matched. Both rules therefore report low severity and low
  confidence, can miss real calls and can match code that never receives untrusted input. A total scan budget of
  2,000,000 characters per file bounds the work on hostile input; beyond it calls
  are not examined, and the file is reported as AS404.
