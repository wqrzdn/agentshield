"""Known credential formats, and the redaction of any that reach a report."""

from __future__ import annotations

import re

from agentshield.findings import redact

_ESCAPE = re.compile(r"(\\(?:[abfnrtv]|x[0-9a-f]{2}|u[0-9a-f]{4}))")
_PLACEHOLDER = re.compile("[-_](?:your|YOUR)")  # xoxb-your-bot-token

_KNOWN_FORMATS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("API key (sk- style)", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("Stripe key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}")),
    ("Google API key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}")),
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    (
        "JSON Web Token",
        # The lookbehind (rather than \b) tries a run of "eyJ...-eyJ...-" once, not from each
        # dash, which would take quadratic time.
        re.compile(r"(?<![\w-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"),
    ),
)


_FILLER_DISTINCT_CHARS = 3
"""A matched token with this many distinct characters or fewer is filler (sk-xxxx)."""


def _is_filler(kind: str, text: str) -> bool:
    if _PLACEHOLDER.search(text):
        return True
    if kind.startswith("API key"):
        text = text.split("-", 1)[-1]
        if not re.search("[A-Z0-9]", text):
            return True  # a name such as sk-learn-experiments-dashboard
    return len(set(text)) <= _FILLER_DISTINCT_CHARS  # sk-xxxxxxxx


def known_format(value: str) -> tuple[str, str] | None:
    """``(kind, matched text)`` if ``value`` contains a known credential format."""
    for kind, pattern in _KNOWN_FORMATS:
        for match in pattern.finditer(value):
            if kind == "private key block" or not _is_filler(kind, match.group(0)):
                return kind, match.group(0)
    return None


def redact_known(text: str) -> str:
    """``text`` with every credential in a known format replaced by its redacted form.

    A token can be pasted where no rule looks for one (a server name, an env key), and
    findings quote those names.
    """
    if "\\" not in text:
        return _redact_piece(text)
    # Messages quote names with repr, which writes a tab as \\t. To the patterns that "t" would be
    # part of the word, so the token after it would not start one.
    return "".join(_redact_piece(piece) for piece in _ESCAPE.split(text))


def _redact_piece(text: str) -> str:
    for _kind, pattern in _KNOWN_FORMATS:
        text = pattern.sub(lambda match: redact(match.group(0)), text)
    return text
