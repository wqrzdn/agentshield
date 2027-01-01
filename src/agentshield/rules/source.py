"""AS4xx rules: capabilities visible in a local Python MCP server's source.

When a stdio server is launched as ``python server.py`` (or ``uv run server.py`` and similar)
and ``server.py`` is a regular file inside the scan root, it is read as text and parsed with
:mod:`ast`. The source is never imported, compiled to bytecode or executed. Reading is
bounded (size limit) and every parse failure is reported as coverage info
(AS404) instead of raising.

Everything reported here is a *declared capability* of the code, not a demonstrated
vulnerability: whether attacker-controlled data can reach ``eval`` or ``shell=True`` is a
data-flow question a static, single-file scan does not answer.
"""

from __future__ import annotations

import ast
import os
import posixpath
import re
import warnings
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from functools import cached_property, lru_cache
from pathlib import Path, PurePosixPath
from typing import ClassVar

from agentshield.findings import Confidence, Finding, Severity, compute_fingerprint, encodable
from agentshield.model import ConfigFormat, ServerConfig
from agentshield.rules.base import Rule, RuleContext, register
from agentshield.rules.execution import command_name
from agentshield.rules.source_js import JS_SUFFIXES, ScanBudget, scan_js

MAX_SOURCE_BYTES = 1024 * 1024
"""Largest Python file that is parsed; bigger files are reported by AS404 and skipped."""

AS404 = "AS404"

_MAX_PATH_CHARS = 4096
_WORKSPACE_FORMATS = {ConfigFormat.VSCODE, ConfigFormat.CURSOR, ConfigFormat.CODEX}
"""Hosts whose config is in a dot folder (``.vscode/mcp.json``) of the workspace."""

_NODE_NAMES = {"node", "nodejs", "bun", "tsx", "ts-node"}
_PYTHON_NAMES = {"python", "python3", "py", "pythonw"}
_SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
_SHELL_FUNCS = {
    "os.system",
    "os.popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
}
_PICKLE_MODULES = {"pickle", "cPickle", "_pickle", "dill", "cloudpickle"}
_UNSAFE_YAML_LOADERS = {
    "Loader",
    "UnsafeLoader",
    "FullLoader",
    "CLoader",
    "CUnsafeLoader",
    "CFullLoader",
}


# --- locating the script -------------------------------------------------------------------


def _is_python_command(name: str) -> bool:
    if name in _PYTHON_NAMES:
        return True
    return name.startswith("python") and name[6:].replace(".", "").isdigit()


def _node_script_argument(server: ServerConfig) -> tuple[str, str] | None:
    """``node [flags] server.js`` style launches (also bun, tsx, ts-node)."""
    for index, arg in enumerate(server.args):
        if arg.startswith("-"):
            continue
        if arg.lower().endswith(JS_SUFFIXES):
            return arg, f"args/{index}"
        return None
    return None


def script_argument(server: ServerConfig) -> tuple[str, str] | None:
    """``(script text, pointer token)`` of a Python or JS/TS file the server launches, if any.

    Recognised: ``python[3] [flags] script.py``, ``py ...``, ``uv run [flags] script.py`` and a
    command that itself ends in ``.py``. ``-m module`` launches are not followed.
    """
    name = command_name(server.command)
    if server.command and name.endswith(".py"):
        return server.command, "command"
    if name in _NODE_NAMES:
        return _node_script_argument(server)
    return _python_script_argument(server, name)


def _python_script_argument(server: ServerConfig, name: str) -> tuple[str, str] | None:
    args = server.args
    if _is_python_command(name):
        start = 0
    elif name == "uv" and args[:1] == ("run",):
        start = 1
    else:
        return None
    for index in range(start, len(args)):
        arg = args[index]
        if arg in {"-m", "-c"}:
            return None
        if arg.startswith("-") or args[index - 1 : index] in {("-W",), ("-X",)}:
            continue
        if arg.lower().endswith(".py"):
            return arg, f"args/{index}"
        if name == "uv":
            continue  # could be a flag value such as `--with pkg`
        return None
    return None


def _has_variable(value: str) -> bool:
    return "${" in value or value.startswith(("$", "~")) or value.count("%") > 1


def _scan_root(ctx: RuleContext) -> Path:
    """Directory the display path is relative to (the directory that was scanned)."""
    resolved = Path(os.path.realpath(ctx.config.path))
    depth = len(PurePosixPath(ctx.display_path).parts)
    parents = resolved.parents
    return parents[depth - 1] if 0 < depth <= len(parents) else resolved.parent


def resolve_script(ctx: RuleContext, server: ServerConfig, script: str) -> Path | None:
    """Existing regular file for ``script`` inside the scan root, else ``None``.

    For a config in a dot folder such as ``.vscode``, the workspace folder above is tried first.
    """
    if _has_variable(script) or (server.cwd is not None and _has_variable(server.cwd)):
        return None
    if len(script) + len(server.cwd or "") > _MAX_PATH_CHARS:
        return None  # no such file can exist, and pathlib is quadratic in the path's length
    config_dir = Path(os.path.realpath(ctx.config.path)).parent
    folders = [config_dir]
    if ctx.config.format in _WORKSPACE_FORMATS and config_dir.name.startswith("."):
        folders.insert(0, config_dir.parent)
    root = _scan_root(ctx)
    for folder in folders:
        try:
            # Not Path.resolve: it raises RuntimeError on a symlink loop before Python 3.13.
            candidate = Path(os.path.realpath(folder / (server.cwd or "") / script))
        except ValueError:  # a NUL character in the path
            return None
        if candidate.is_relative_to(root) and os.path.isfile(candidate):
            return candidate
    return None


# --- analysis ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Capability:
    rule_id: str
    line: int
    column: int
    what: str
    """Short, non-secret description, e.g. ``subprocess.run(shell=True)``."""
    literal: bool
    """True when the dangerous argument is a plain literal (weaker evidence)."""


@dataclass(frozen=True)
class SourceAnalysis:
    capabilities: tuple[Capability, ...] = ()
    problem: str | None = None
    """Why the file, or part of it, could not be analysed (oversized, syntax error ...)."""

    @cached_property
    def by_rule(self) -> dict[str, list[Capability]]:
        """Grouped once: each rule reads only its own, for every server launching the file."""
        grouped: dict[str, list[Capability]] = {}
        for cap in self.capabilities:
            grouped.setdefault(cap.rule_id, []).append(cap)
        return grouped


class _Visitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}
        self.calls: list[ast.Call] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                root = alias.name.split(".")[0]
                self.aliases[root] = root

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and node.level == 0:
            for alias in node.names:
                self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def visit_Call(self, node: ast.Call) -> None:
        self.calls.append(node)
        self.generic_visit(node)

    def dotted(self, func: ast.expr) -> str | None:
        parts: list[str] = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if not isinstance(func, ast.Name):
            return None
        root = self.aliases.get(func.id, func.id)
        return ".".join([root, *reversed(parts)])


def _is_literal_text(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str | bytes)


def _first_arg(call: ast.Call, keyword: str | None = None) -> ast.expr | None:
    if call.args:
        return call.args[0]
    for kw in call.keywords:
        if kw.arg == keyword:
            return kw.value
    return None


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _yaml_load_is_unsafe(call: ast.Call) -> bool:
    loader = call.args[1] if len(call.args) > 1 else _keyword(call, "Loader")
    if loader is None:
        return True
    name = loader.attr if isinstance(loader, ast.Attribute) else getattr(loader, "id", None)
    return name in _UNSAFE_YAML_LOADERS


def _classify_exec(visitor: _Visitor, call: ast.Call, name: str) -> Capability | None:
    line, column = call.lineno, call.col_offset + 1
    module, _, func = name.rpartition(".")
    if module == "subprocess" and func in _SUBPROCESS_FUNCS:
        flag = _keyword(call, "shell")
        if not (isinstance(flag, ast.Constant) and flag.value is True):
            return None
        command = _first_arg(call, "args")
        literal = command is not None and _is_literal_text(command)
        return Capability("AS401", line, column, f"subprocess.{func}(shell=True)", literal)
    if name in _SHELL_FUNCS:
        command = _first_arg(call)
        literal = command is not None and _is_literal_text(command)
        return Capability("AS401", line, column, f"{name}()", literal)
    if name in {"eval", "exec", "compile"} and name not in visitor.aliases:
        command = _first_arg(call, "source")
        if command is None or _is_literal_text(command):
            return None
        return Capability("AS402", line, column, f"{name}() on a non-literal", False)
    return None


def _classify_load(call: ast.Call, name: str) -> Capability | None:
    line, column = call.lineno, call.col_offset + 1
    module, _, func = name.rpartition(".")
    what: str | None = None
    if module in _PICKLE_MODULES and func in {"load", "loads", "Unpickler"}:
        what = f"{module}.{func}()"
    elif module == "marshal" and func in {"load", "loads"}:
        what = f"marshal.{func}()"
    elif module == "yaml" and func == "unsafe_load":
        what = "yaml.unsafe_load()"
    elif module == "yaml" and func in {"load", "load_all"} and _yaml_load_is_unsafe(call):
        what = f"yaml.{func}() without SafeLoader"
    return Capability("AS403", line, column, what, False) if what else None


def _classify(visitor: _Visitor, call: ast.Call) -> Capability | None:
    name = visitor.dotted(call.func)
    if name is None:
        return None
    return _classify_exec(visitor, call, name) or _classify_load(call, name)


def _with_character_columns(found: list[Capability], text: str) -> tuple[Capability, ...]:
    """``found`` (sorted) with columns in characters; :mod:`ast` counts UTF-8 bytes."""
    if text.isascii():
        return tuple(found)
    lines = re.split(r"\r\n|\r|\n", text)
    result = []
    line, done, column = 0, 0, 1
    encoded = b""
    for cap in found:
        if cap.line != line:
            line, done, column = cap.line, 0, 1
            encoded = lines[line - 1].encode("utf-8")
        # Count on from the previous call, so one long line with many calls stays linear.
        column += len(encoded[done : cap.column - 1].decode("utf-8", errors="replace"))
        done = cap.column - 1
        result.append(replace(cap, column=column))
    return tuple(result)


def analyse_source(path: Path) -> SourceAnalysis:
    """Analyse ``path`` (``ast`` for Python, text heuristics for JS/TS). Never raises."""
    is_js = path.suffix.lower() in JS_SUFFIXES
    try:
        size = path.stat().st_size
        if size > MAX_SOURCE_BYTES:
            return SourceAnalysis(
                problem=f"it is {size} bytes, over the {MAX_SOURCE_BYTES} byte limit"
            )
        text = path.read_bytes().decode("utf-8-sig", errors="replace")
        if is_js:
            budget = ScanBudget()
            hits = scan_js(text, budget)
            return SourceAnalysis(
                capabilities=tuple(
                    Capability(h.rule_id, h.line, h.column, h.what, False) for h in hits
                ),
                problem="some calls are too long to examine" if budget.exceeded else None,
            )
        with warnings.catch_warnings():
            # Otherwise Python prints warnings about the scanned code (bad escapes) to stderr.
            warnings.simplefilter("ignore")
            tree = ast.parse(text, filename=path.name)
    except SyntaxError as exc:
        return SourceAnalysis(problem=f"it is not valid Python ({exc.msg}, line {exc.lineno})")
    except (OSError, ValueError, RecursionError, MemoryError) as exc:
        return SourceAnalysis(problem=f"it could not be read or parsed ({type(exc).__name__})")
    visitor = _Visitor()
    problem = None
    for statement in tree.body:
        try:
            visitor.visit(statement)
        except RecursionError:
            # ast.parse accepts expressions nested far deeper than the recursive visitor can
            # walk. The other statements are still examined, so this cannot hide them.
            problem = "part of it is nested too deeply to walk"
    found = [c for call in visitor.calls if (c := _classify(visitor, call)) is not None]
    found.sort(key=lambda c: (c.line, c.column, c.rule_id))
    return SourceAnalysis(capabilities=_with_character_columns(found, text), problem=problem)


@lru_cache(maxsize=4096)
def _cached_analysis(path: str, mtime_ns: int, size: int) -> SourceAnalysis:
    return analyse_source(Path(path))


def _analysis_for(path: Path) -> SourceAnalysis:
    try:
        stat = path.stat()
    except OSError:
        return SourceAnalysis(problem="it could not be read (OSError)")
    return _cached_analysis(str(path), stat.st_mtime_ns, stat.st_size)


@dataclass(frozen=True, slots=True)
class _Target:
    server: ServerConfig
    pointer: str
    display: str
    analysis: SourceAnalysis = field(default_factory=SourceAnalysis)


def _targets(ctx: RuleContext) -> Iterator[_Target]:
    root = _scan_root(ctx)
    for server in ctx.config.servers:
        found = script_argument(server)
        if found is None:
            continue
        script, token = found
        path = resolve_script(ctx, server, script)
        if path is None:
            continue
        display = encodable(posixpath.normpath(path.relative_to(root).as_posix()))
        yield _Target(
            server,
            server.field_pointer(*token.split("/")),
            display,
            _analysis_for(path),
        )


class _SourceRule(Rule):
    """Shared plumbing: yields one finding per matching call per launching server."""

    capability_text: ClassVar[str]

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for target in _targets(ctx):
            seen: Counter[str] = Counter()
            for cap in target.analysis.by_rule.get(self.id, ()):
                seen[cap.what] += 1
                yield self._finding(ctx, target, cap, seen[cap.what])

    def _finding(
        self, ctx: RuleContext, target: _Target, cap: Capability, occurrence: int
    ) -> Finding:
        confidence = Confidence.LOW if cap.literal else self.confidence
        base = self.make_finding(
            ctx,
            pointer=target.pointer,
            server=target.server,
            message=(
                f"Server {target.server.name!r} runs {target.display}, which calls "
                f"{cap.what} at line {cap.line}: {self.capability_text}"
            ),
            evidence=f"{target.display}|{cap.what}",
            confidence=confidence,
        )
        # Line numbers would break on reformatting, so calls to the same function are told
        # apart by their order. The first keeps the plain form, so older baselines still match.
        evidence = f"{target.server.name}|{cap.what}"
        if occurrence > 1:
            evidence += f"|{occurrence}"
        return replace(
            base,
            file=target.display,
            line=cap.line,
            column=cap.column,
            fingerprint=compute_fingerprint(self.id, target.display, target.pointer, evidence),
        )


@register
class ShellExecutionSourceRule(_SourceRule):
    id = "AS401"
    title = "Server source can run shell commands"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "A local Python MCP server calls subprocess with shell=True, os.system, os.popen, "
        "subprocess.getoutput or asyncio.create_subprocess_shell. "
        "The code can hand a string to a shell, so any tool argument that reaches it may be "
        "interpreted as shell syntax."
    )
    rationale = (
        "Medium: shell execution is a declared capability, and tool arguments are "
        "model-controlled, but a static scan does not show that untrusted data reaches "
        "the call. Confidence is medium because the call is exact but its inputs are not "
        "tracked; it drops to low when the command is a plain literal."
    )
    recommendation = (
        "Pass an argument list to subprocess without shell=True and validate inputs; "
        "avoid os.system and os.popen."
    )
    capability_text = "a shell command string can be executed (capability, not a proven flaw)."


@register
class DynamicEvalSourceRule(_SourceRule):
    id = "AS402"
    title = "Server source evaluates dynamic code"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "A local Python MCP server calls eval, exec or compile on a value that is not a "
        "string literal, so it can run code assembled at run time."
    )
    rationale = (
        "Medium: dynamic evaluation is a declared capability that turns any controllable "
        "input into code execution, but whether the input is controllable is not "
        "established. Literal arguments are not reported. Confidence is medium because "
        "names are resolved syntactically only."
    )
    recommendation = (
        "Replace eval/exec with explicit parsing (for example ast.literal_eval or json) "
        "or a dispatch table."
    )
    capability_text = "code built at run time can be executed (capability, not a proven flaw)."


@register
class UnsafeDeserializationSourceRule(_SourceRule):
    id = "AS403"
    title = "Server source uses unsafe deserialization"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "A local Python MCP server calls pickle/marshal loaders or yaml.load without a "
        "safe loader. Deserializing untrusted bytes with these can execute code."
    )
    rationale = (
        "Medium: the loaders are code-execution capable by design, but many uses read "
        "only trusted local files, which a static scan cannot tell apart. Confidence is "
        "medium for that reason."
    )
    recommendation = (
        "Use json or yaml.safe_load for untrusted data; only unpickle data you produced "
        "and can authenticate."
    )
    capability_text = (
        "untrusted data passed here could execute code (capability, not a proven flaw)."
    )


@register
class NodeShellExecutionSourceRule(_SourceRule):
    id = "AS405"
    title = "Node server source may run shell commands"
    severity = Severity.LOW
    confidence = Confidence.LOW
    description = (
        "A local JavaScript/TypeScript MCP server appears to call child_process.exec or "
        "execSync with a command string that is not a literal (template string with "
        "substitutions, concatenation or a variable), or spawn/execFile with shell: true. "
        "Found by a text heuristic, not a parser."
    )
    rationale = (
        "Low severity and low confidence: shell execution is a declared capability, but this "
        "is a lexical match without a JS parser or data flow, so it can miss calls and can "
        "match code that never receives untrusted input. Literal command strings are not "
        "reported."
    )
    recommendation = (
        "Use execFile or spawn with an argument array and no shell, and validate any tool "
        "argument before it reaches a command."
    )
    capability_text = (
        "a shell command string can be executed (heuristic match, capability not a proven flaw)."
    )


@register
class NodeDynamicEvalSourceRule(_SourceRule):
    id = "AS406"
    title = "Node server source may evaluate dynamic code"
    severity = Severity.LOW
    confidence = Confidence.LOW
    description = (
        "A local JavaScript/TypeScript MCP server appears to call eval or new Function on a "
        "value that is not a string literal. Found by a text heuristic, not a parser."
    )
    rationale = (
        "Low severity and low confidence: dynamic evaluation is a declared capability, but "
        "this is a lexical match without a JS parser or data flow. Literal arguments are not "
        "reported."
    )
    recommendation = "Replace eval/new Function with JSON.parse or an explicit dispatch table."
    capability_text = (
        "code built at run time can be executed (heuristic match, capability not a proven flaw)."
    )


@register
class SourceNotAnalysedRule(Rule):
    id = AS404
    title = "Server source file not fully analysed"
    severity = Severity.INFO
    confidence = Confidence.HIGH
    description = (
        "A local Python or JS/TS file launched by a server could not be analysed (too large, "
        "not valid Python or unreadable), or only in part (a statement nested too deeply, a JS "
        "call too long to examine), so AS401-AS406 may have missed calls in it."
    )
    rationale = (
        "Info: a coverage note, not a weakness. High confidence: the reason is known exactly."
    )
    recommendation = "Review the file manually, or fix the syntax error and scan again."

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for target in _targets(ctx):
            if target.analysis.problem is None:
                continue
            yield self.make_finding(
                ctx,
                pointer=target.pointer,
                server=target.server,
                message=(
                    f"Source {target.display} of server {target.server.name!r} was not "
                    f"fully analysed: {target.analysis.problem}."
                ),
                evidence=f"{target.display}|not-analysed",
            )
