"""AS0xx rules: hardcoded credentials in server definitions.

Only literal values are examined. Environment references (``${VAR}``, ``${env:VAR}``,
``${input:x}``, ``$VAR``, ``%VAR%``), empty values and obvious placeholders are never
flagged. Findings carry the redacted form from ``redact()``, never the value itself; the same
redacted form feeds the fingerprint.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from agentshield.credentials import known_format
from agentshield.findings import Confidence, Finding, Severity, redact
from agentshield.model import ServerConfig
from agentshield.rules.base import Rule, RuleContext, register
from agentshield.rules.execution import parse_docker_run

ENTROPY_THRESHOLD = 3.5
"""Minimum Shannon entropy (bits per character) for AS002. About 4% of random 16-character
base62 secrets score lower, and 0.1% of 20-character ones. A documented heuristic."""

HEX_ENTROPY_THRESHOLD = 2.5
"""The same for hex digits, which cannot score above 4: at 3.5, 90% of random 16-character and
18% of 32-character hex keys would be missed. At 2.5 it is 0.1% of 16-character ones."""

MIN_SECRET_LENGTH = 16
"""Minimum length of a literal for AS002."""

MIN_URL_SECRET_LENGTH = 8
"""Minimum length of a credential in a URL query (AS003)."""


@dataclass(frozen=True, slots=True)
class ValueRef:
    """A string value in a server definition that may hold a credential."""

    pointer: str
    kind: str
    """``env``, ``header``, ``arg``, ``command`` or ``url``."""
    name: str | None
    """Variable / header name / flag name providing context, if any."""
    value: str


def _docker_env(server: ServerConfig) -> dict[int, tuple[str, str]]:
    """``NAME=value`` settings of docker/podman run, keyed by the index of their argument."""
    run = parse_docker_run(server)
    settings: dict[int, tuple[str, str]] = {}
    for option in run.options if run else ():
        if option.name in {"-e", "--env"} and option.value and "=" in option.value:
            name, _, value = option.value.partition("=")
            # A token pasted as the name is left to the whole-argument check, which redacts it.
            if known_format(name) is None:
                settings[option.index] = (name, value)
    return settings


_HEADER_TEXT = re.compile(r"\s*([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(\S.*)", re.DOTALL)
_SETTING = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.+)", re.DOTALL)  # env API_KEY=value node
_FLAG_NAME = re.compile(r"--[A-Za-z][A-Za-z0-9_.-]*|-[A-Za-z][A-Za-z_-]*")
_FLAG_AND_VALUE = re.compile(r"(--?[A-Za-z][A-Za-z_-]*)\s+(\S.*)", re.DOTALL)


def _flag_name(flag: str) -> str | None:
    """``flag`` if it can be quoted as a name. ``-pSecret`` is an option with its value."""
    if _FLAG_NAME.fullmatch(flag) is None:
        return None
    attached = (
        not flag.startswith("--") and len(flag) > len("-p") and not credential_like_name(flag)
    )
    return None if attached else flag


def header_argument(arg: str) -> tuple[str, str] | None:
    """``(name, value)`` of ``Name: value``, ``--header=Name: value`` or ``-HName: value``."""
    for prefix in ("--header=", "-H"):
        if arg.startswith(prefix):
            arg = arg.removeprefix(prefix)
            break
    match = _HEADER_TEXT.fullmatch(arg)
    return (match.group(1), match.group(2).strip()) if match else None


def iter_values(server: ServerConfig) -> Iterator[ValueRef]:
    """Every credential-bearing string of ``server`` with its source pointer."""
    if server.url is not None:
        yield ValueRef(server.field_pointer("url"), "url", None, server.url)
    if server.command is not None:
        yield ValueRef(server.field_pointer("command"), "command", None, server.command)
    for key, value in server.env.items():
        yield ValueRef(server.field_pointer("env", key), "env", key, value)
    for key, value in server.headers.items():
        yield ValueRef(server.header_pointer(key), "header", key, value)
    docker_env = _docker_env(server)
    previous: str | None = None
    for index, arg in enumerate(server.args):
        pointer = server.field_pointer("args", index)
        if index in docker_env:
            yield ValueRef(pointer, "env", *docker_env[index])
            previous = None
            continue
        header = header_argument(arg)
        if header is not None and credential_like_name(header[0]):
            yield ValueRef(pointer, "header", *header)
            previous = None
            continue
        setting = _SETTING.fullmatch(arg)
        if (
            setting is not None
            and credential_like_name(setting.group(1))
            and known_format(arg) is None  # AS001 reports it, and the name may be the token
        ):
            yield ValueRef(pointer, "arg", setting.group(1), setting.group(2))
            previous = None
            continue
        name: str | None = None
        value = arg
        together = _FLAG_AND_VALUE.fullmatch(arg)  # "--api-key value" in one argument
        if together is not None:
            yield ValueRef(pointer, "arg", _flag_name(together.group(1)), together.group(2))
            previous = None
            continue
        if arg.startswith("-") and "=" in arg:
            flag, _, value = arg.partition("=")
            # Anything else before the "=" may itself be part of a secret, so it is not named.
            name = _flag_name(flag)
        elif previous is not None and not arg.startswith("-"):
            name = previous
        yield ValueRef(pointer, "arg", name, value)
        previous = _flag_name(arg)


# --- placeholders and references -------------------------------------------------------

_ENV_REF = re.compile(
    # Each form stops at the next opener, so a run of unclosed ones is not rescanned from each.
    r"\$\{(?:[^}$]|\$(?!\{))*\}|\$[A-Za-z_]\w*|%[A-Za-z_][\w()]*%|\{\{[^{}]*\}\}"
)
_PLACEHOLDER_WORDS = {
    "changeme",
    "change-me",
    "change_me",
    "replaceme",
    "replace-me",
    "todo",
    "tbd",
    "none",
    "null",
    "undefined",
    "secret",
    "password",
    "token",
    "apikey",
    "api-key",
    "api_key",
    "test",
    "dummy",
    "placeholder",
}
_YOUR = re.compile(r"^your[-_ ]|[-_]your")
_FILLER_ONLY = re.compile(r"^[xX*.\-_#\s0]+$")


def has_env_reference(value: str) -> bool:
    return _ENV_REF.search(value) is not None


def is_placeholder(value: str) -> bool:
    """Empty, env-referencing, ``<angle>``/``[bracket]`` or obviously fake filler value."""
    text = value.strip()
    if not text or has_env_reference(text):
        return True
    lowered = text.lower()
    if lowered in _PLACEHOLDER_WORDS or _FILLER_ONLY.match(text):
        return True
    if (text.startswith("<") and text.endswith(">")) or (
        text.startswith("[") and text.endswith("]")
    ):
        return True
    return lowered.startswith("my-") or _YOUR.search(lowered) is not None


# --- AS001: known formats ---------------------------------------------------------------


@register
class KnownCredentialRule(Rule):
    id = "AS001"
    title = "Hardcoded credential in a known format"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    description = (
        "A literal value in an env entry, command, argument, header or URL matches a well-known "
        "credential format (AWS access key ID, GitHub, GitLab, Slack, Hugging Face or npm "
        "token, Stripe, Google or sk- style API key, private key block or JSON Web Token). Anyone "
        "who can read the file can use "
        "the credential, and config files are often committed or shared."
    )
    rationale = (
        "High severity: a usable credential in plain text is exposed to everyone with "
        "read access to the file or its history. High confidence: the formats are "
        "specific and filler such as sk-xxxx is excluded. Whether the credential is "
        "still valid cannot be known statically."
    )
    recommendation = (
        "Revoke the credential, then reference it from the environment (for example "
        "${VAR}) or a secret store instead of writing it into the file."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for ref in iter_values(server):
                hit = known_format(ref.value)
                if hit is None:
                    continue
                kind, text = hit
                shown = redact(text)
                where = f"{ref.kind} {ref.name}" if ref.name else ref.kind
                yield self.make_finding(
                    ctx,
                    pointer=ref.pointer,
                    server=server,
                    message=f"Server {server.name!r} has a hardcoded {kind} in {where}: {shown}",
                    evidence=f"{kind}:{shown}",
                )


# --- AS002: credential-like name + high-entropy literal ------------------------------------

_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
_NAME_PARTS = (
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "authorization",
)
_NOT_A_VALUE_SUFFIX = {
    "id",
    "type",
    "policy",
    "file",
    "path",
    "dir",
    "url",
    "uri",
    "name",
    "env",
    "var",
    "endpoint",
    "arn",
    "model",
}
_KEY_SUFFIX = {"key", "pat"}
_PUBLIC_KEY_WORDS = {"public", "publishable", "project"}
_IDENTIFIER_KEYS = {
    "cachekey",
    "partitionkey",
    "sortkey",
    "primarykey",
    "foreignkey",
    "indexkey",
    "idempotencykey",
}
"""``CACHE_KEY`` and the like. With more words (``COSMOS_PRIMARY_KEY``) it is often a secret."""


def credential_like_name(name: str) -> bool:
    """True for names such as ``API_KEY``, ``githubToken`` or ``Authorization``."""
    segments = [s.lower() for s in _SPLIT.split(name) if s]
    if not segments:
        return False
    # A Vault SECRET_ID is the secret half of a login, unlike other IDs.
    if segments[-1] in _NOT_A_VALUE_SUFFIX and segments[-2:] != ["secret", "id"]:
        return False
    compact = "".join(segments).replace("tokenizer", "")
    if segments[-1] in _KEY_SUFFIX and not _PUBLIC_KEY_WORDS & set(segments):
        # OPENAI_KEY, GITLAB_PAT
        return compact not in _IDENTIFIER_KEYS
    return "pwd" in segments or any(part in compact for part in _NAME_PARTS)


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in Counter(value).values())


_HEX = re.compile(r"(?=.*[0-9])(?=.*[A-Fa-f])[0-9A-Fa-f-]+")
_AUTH_SCHEME = re.compile(r"^(?:bearer|basic|token)\s+", re.IGNORECASE)
_PATH = re.compile(
    r"(?:[/~]|\.{1,2}[/\\]|[A-Za-z]:[\\/]|id_(?:rsa|dsa|ecdsa|ed25519)).*"
    r"|[\w.-]+(?:[/\\][\w.-]+)+\.[A-Za-z]\w{0,4}",  # certs/server-key.pem
    re.DOTALL,
)


def literal_secret_candidate(value: str) -> str | None:
    """The part of ``value`` that would be the secret, or ``None`` if it is not a literal
    high-entropy string."""
    text = _AUTH_SCHEME.sub("", value.strip())
    if is_placeholder(text) or has_env_reference(text):
        return None
    if len(text) < MIN_SECRET_LENGTH or _PATH.fullmatch(text) or "://" in text:
        return None
    threshold = HEX_ENTROPY_THRESHOLD if _HEX.fullmatch(text) else ENTROPY_THRESHOLD
    if " " in text or shannon_entropy(text) < threshold:
        return None
    return text


@register
class HighEntropyCredentialRule(Rule):
    id = "AS002"
    title = "Credential-named setting holds a high-entropy literal"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "An env entry, header or flag has a credential-like name (token, secret, "
        "password, api key, authorization ...) and a literal value of at least "
        f"{MIN_SECRET_LENGTH} characters with Shannon entropy of at least "
        f"{ENTROPY_THRESHOLD} bits per character ({HEX_ENTROPY_THRESHOLD} for hex digits). "
        "It is probably a real credential, but the format is not one AgentShield recognises."
    )
    rationale = (
        "Medium severity: if the value is a credential it is exposed like an AS001 "
        "credential, but the match is heuristic. Medium confidence: name plus entropy "
        "is a good but imperfect signal (random identifiers can look the same). "
        "Env references, placeholders, paths, URLs, values shorter than "
        f"{MIN_SECRET_LENGTH} characters and values already reported by AS001 are skipped."
    )
    recommendation = (
        "If the value is a credential, rotate it and supply it through an environment "
        "reference or a secret store; if it is not, rename the setting."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for ref in iter_values(server):
                if ref.name is None or ref.kind == "url" or not credential_like_name(ref.name):
                    continue
                secret = literal_secret_candidate(ref.value)
                if secret is None or known_format(secret) is not None:
                    continue
                shown = redact(secret)
                yield self.make_finding(
                    ctx,
                    pointer=ref.pointer,
                    server=server,
                    message=(
                        f"Server {server.name!r}: {ref.kind} {ref.name!r} looks like a "
                        f"hardcoded credential (high-entropy literal {shown})"
                    ),
                    evidence=f"{ref.name}:{shown}",
                )


# --- AS003: credentials in URLs ----------------------------------------------------------

# The scheme length is bounded: unbounded, a long run of letters is rescanned from each one.
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s\"']+")
_QUERY_CREDENTIAL_NAMES = {
    "token",
    "access_token",
    "auth_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "auth",
}


def url_credentials(value: str) -> list[tuple[str, str]]:
    """``(description, secret)`` for each literal credential in URLs found in ``value``."""
    found: list[tuple[str, str]] = []
    for match in _URL_RE.finditer(value):
        try:
            parts = urlsplit(match.group(0))
            username, password = parts.username, parts.password
            query = parse_qsl(parts.query, keep_blank_values=False)
        except ValueError:
            continue
        if password and not is_placeholder(password):
            found.append(("password in URL userinfo", password))
        elif username and not password and literal_secret_candidate(username):
            found.append(("token as the URL user name", username))
        for key, secret in query:
            if (
                (key.lower() in _QUERY_CREDENTIAL_NAMES or credential_like_name(key))
                and len(secret) >= MIN_URL_SECRET_LENGTH
                and not is_placeholder(secret)
            ):
                found.append((f"query parameter {key!r}", secret))
    return found


@register
class UrlCredentialRule(Rule):
    id = "AS003"
    title = "Credential embedded in a URL"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    description = (
        "A URL contains a literal password in its userinfo (scheme://user:password@host), "
        "a token in place of the user name, or a credential-named query parameter (token, "
        "api_key, tavilyApiKey, sig ...). URLs "
        "are logged, cached and echoed far more often than headers or env values."
    )
    rationale = (
        "High severity: credentials in URLs leak through logs, proxies and process "
        "listings in addition to the file itself. Medium confidence: query parameters "
        "named key or sig are occasionally public identifiers. Env references, "
        f"placeholders and query values shorter than {MIN_URL_SECRET_LENGTH} characters "
        "are skipped, as are values AS001 already reports."
    )
    recommendation = (
        "Move the credential out of the URL into an environment reference or an "
        "Authorization header supplied from a secret store, and rotate it."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for ref in iter_values(server):
                for what, secret in url_credentials(ref.value):
                    if known_format(secret) is not None:
                        continue
                    shown = redact(secret)
                    where = f"{ref.kind} {ref.name}" if ref.name else ref.kind
                    yield self.make_finding(
                        ctx,
                        pointer=ref.pointer,
                        server=server,
                        message=f"Server {server.name!r} has a {what} in {where}: {shown}",
                        evidence=f"{what}:{shown}",
                    )
