"""Heuristic, text-level scan of JavaScript/TypeScript server sources (AS405, AS406).

There is no JS/TS parser in the standard library and the project keeps runtime dependencies
minimal, so this is a *lexical heuristic*, not a parse: comments are blanked out, then a few
call shapes are matched with regular expressions and their first argument is classified as a
string literal or not. The source is only read as text, never executed.

Known blind spots (documented in docs/LIMITATIONS.md): regular-expression literals that contain
quote characters or ``//`` can confuse comment masking, nested template literals are not
tracked, aliasing through objects or re-exports is not followed, and no data flow is done.
That is why every finding from this module is reported with low confidence.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass

JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
MAX_ARG_SCAN = 10_000
"""Characters examined per call when splitting arguments."""
MAX_TOTAL_SCAN = 2_000_000
"""Characters examined across all calls in one file, so the scan stays linear-ish."""

_MODULE = r"""['"](?:node:)?child_process['"]"""
_IDENT = r"[A-Za-z_$][\w$]*"
_EXEC_FUNCS = {"exec", "execSync"}
_SHELL_OPT_FUNCS = {"spawn", "spawnSync", "execFile", "execFileSync"}
_CHILD_FUNCS = _EXEC_FUNCS | _SHELL_OPT_FUNCS

_NS_REQUIRE = re.compile(rf"(?:const|let|var)\s+({_IDENT})\s*=\s*require\(\s*{_MODULE}\s*\)")
_NS_IMPORT = re.compile(rf"import\s+(?:\*\s+as\s+)?({_IDENT})\s+from\s*{_MODULE}")
# The clause excludes "{" so that a run of unclosed braces is not rescanned from every one.
_NAMES_REQUIRE = re.compile(
    rf"(?:const|let|var)\s*\{{([^{{}}]*)\}}\s*=\s*require\(\s*{_MODULE}\s*\)"
)
_NAMES_IMPORT = re.compile(rf"import\s*\{{([^{{}}]*)\}}\s*from\s*{_MODULE}")
_DIRECT = re.compile(rf"require\(\s*{_MODULE}\s*\)\s*\.\s*({_IDENT})\s*\(")
# The second \s* sits inside the group: two adjacent ones backtrack quadratically.
_CALL = re.compile(rf"(?<![\w$.])({_IDENT})\s*(?:\.\s*({_IDENT})\s*)?\(")
_NEW_FUNCTION = re.compile(r"(?<![\w$.])new\s+Function\s*\(")
_SHELL_TRUE = re.compile(r"\bshell\s*:\s*true\b")
_LITERAL = re.compile(
    r"""'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\$]|\\.|\$(?!\{))*`""", re.DOTALL
)
_DECLARATION = re.compile(r"(?:function\s*\*?|class)\s+$")


@dataclass(frozen=True, slots=True)
class JsHit:
    rule_id: str
    line: int
    column: int
    what: str


def _blank(chunk: str) -> str:
    return "".join("\n" if c == "\n" else " " for c in chunk)


def _string_end(text: str, start: int) -> int:
    """Index just past the string literal opening at ``start`` (or the end of the text)."""
    quote = text[start]
    n = len(text)
    j = start + 1
    while j < n and text[j] != quote:
        if text[j] == "\\":
            j += 1
        elif text[j] == "\n" and quote != "`":
            return j  # unterminated single-line string: stop at the line end
        j += 1
    return min(j + 1, n)


def mask(text: str) -> tuple[str, str]:
    """``(no_comments, code)``: both the same length as ``text``.

    ``no_comments`` has ``//`` and ``/* */`` comments blanked. ``code`` additionally blanks
    string and template contents (delimiters stay), so a call-shaped text inside a string is
    never mistaken for a call. Newlines are always kept, so offsets map to lines.
    """
    plain: list[str] = []
    code: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "'\"`":
            j = _string_end(text, i)
            plain.append(text[i:j])
            closed = j - i >= 2 and text[j - 1] == ch  # noqa: PLR2004
            code.append(ch + _blank(text[i + 1 : j - 1]) + ch if closed else _blank(text[i:j]))
            i = j
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            plain.append(" " * (j - i))
            code.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            plain.append(_blank(text[i:j]))
            code.append(_blank(text[i:j]))
            i = j
        else:
            plain.append(ch)
            code.append(ch)
            i += 1
    return "".join(plain), "".join(code)


class ScanBudget:
    """Characters that may still be examined while splitting call arguments in one file."""

    def __init__(self) -> None:
        self.left = MAX_TOTAL_SCAN
        self.exceeded = False
        """True once a limit stopped the scan of a call, so that call was not classified."""


def _split_args(code: str, open_index: int, budget: ScanBudget) -> list[tuple[int, int]] | None:
    """Top-level argument spans of the call whose ``(`` is at ``open_index`` in ``code``.

    ``None`` when the call is unterminated, too long or the file's budget is spent.
    """
    spans: list[tuple[int, int]] = []
    depth = 0
    start = open_index + 1
    end = min(len(code), start + MAX_ARG_SCAN, start + budget.left)
    for i in range(start, end):
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                budget.left -= i - start
                if code[start:i].strip() or spans:
                    spans.append((start, i))
                return spans
            depth -= 1
        elif ch == "," and depth == 0:
            spans.append((start, i))
            start = i + 1
    budget.left -= end - open_index
    budget.exceeded |= end < len(code)
    return None


def _is_literal(arg: str) -> bool:
    return _LITERAL.fullmatch(arg.strip()) is not None


def _binding_names(clause: str, *, import_syntax: bool) -> dict[str, str]:
    """Local name -> original export for ``{ a, b as c }`` / ``{ a, b: c }``."""
    names: dict[str, str] = {}
    for part in clause.split(","):
        # Plain string splits: a regex with leading whitespace is quadratic on long blank runs.
        if import_syntax:
            match part.split():
                case [original, "as", local]:
                    pieces = [original, local]
                case _:
                    pieces = [part.strip()]
        else:
            pieces = [p.strip() for p in part.split(":")]
        if all(re.fullmatch(_IDENT, p) for p in pieces):
            names[pieces[-1]] = pieces[0]  # `a` -> a:a ; `a as b` / `a: b` -> b:a
    return names


def _child_process_bindings(text: str, code: str) -> tuple[set[str], dict[str, str]]:
    """Local names bound to ``child_process`` (or its functions) by require/import."""
    namespaces: set[str] = set()
    names: dict[str, str] = {}
    for pattern in (_NS_REQUIRE, _NS_IMPORT):
        namespaces.update(m.group(1) for m in pattern.finditer(text) if code[m.start()] != " ")
    for pattern, import_syntax in ((_NAMES_REQUIRE, False), (_NAMES_IMPORT, True)):
        for m in pattern.finditer(text):
            if code[m.start()] == " ":
                continue  # inside a string or comment
            names.update(_binding_names(m.group(1), import_syntax=import_syntax))
    return namespaces, {k: v for k, v in names.items() if v in _CHILD_FUNCS}


def _is_definition(code: str, spans: list[tuple[int, int]]) -> bool:
    """True for ``name(args) {`` / ``name(args): T {``: a method definition, not a call."""
    if not spans:
        return False
    rest = code[spans[-1][1] + 1 : spans[-1][1] + 200].lstrip()
    return rest.startswith("{") or (
        rest.startswith(":") and "{" in rest.split(";")[0].split("\n")[0]
    )


def _classify_child(func: str, text: str, code: str, spans: list[tuple[int, int]]) -> str | None:
    if func in _EXEC_FUNCS:
        if spans and not _is_literal(text[spans[0][0] : spans[0][1]]):
            return f"child_process.{func}() with a non-literal command string"
        return None
    if func in _SHELL_OPT_FUNCS and any(_SHELL_TRUE.search(code[s:e]) for s, e in spans):
        return f"child_process.{func}(shell: true)"
    return None


def scan_js(source: str, budget: ScanBudget | None = None) -> list[JsHit]:
    """Heuristic capability hits in JS/TS ``source``, sorted by position. Never raises.

    Pass a fresh ``budget`` to learn from its ``exceeded`` whether calls were skipped.
    """
    text, code = mask(source)
    starts = [0]
    starts.extend(m.end() for m in re.finditer("\n", text))
    budget = budget or ScanBudget()

    def hit(rule_id: str, offset: int, what: str) -> JsHit:
        line = bisect_right(starts, offset)
        return JsHit(rule_id, line, offset - starts[line - 1] + 1, what)

    def child(func: str, m: re.Match[str]) -> JsHit | None:
        spans = _split_args(code, m.end() - 1, budget)
        if spans is None or _is_definition(code, spans):
            return None
        what = _classify_child(func, text, code, spans)
        return hit("AS405", m.start(), what) if what else None

    hits: list[JsHit | None] = []
    namespaces, names = _child_process_bindings(text, code)
    for m in _DIRECT.finditer(text):
        if code[m.start()] != " " and m.group(1) in _CHILD_FUNCS:
            hits.append(child(m.group(1), m))
    for m in _CALL.finditer(code):
        if _DECLARATION.search(code[max(0, m.start() - 12) : m.start()]):
            continue
        first, second = m.group(1), m.group(2)
        if second is None and first == "eval":
            spans = _split_args(code, m.end() - 1, budget)
            if (
                spans
                and not _is_definition(code, spans)
                and not _is_literal(text[spans[0][0] : spans[0][1]])
            ):
                hits.append(hit("AS406", m.start(), "eval() on a non-literal"))
        elif second is None and first in names:
            hits.append(child(names[first], m))
        elif second is not None and first in namespaces and second in _CHILD_FUNCS:
            hits.append(child(second, m))
    for m in _NEW_FUNCTION.finditer(code):
        spans = _split_args(code, m.end() - 1, budget)
        if spans and not all(_is_literal(text[s:e]) for s, e in spans):
            hits.append(hit("AS406", m.start(), "new Function() on a non-literal"))
    found = [h for h in hits if h is not None]
    found.sort(key=lambda h: (h.line, h.column, h.rule_id))
    return found
