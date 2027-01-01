"""AS3xx rules: remote endpoints and transport security.

Everything here is decided from the *declared* URL, header, flag or environment entry. No
DNS lookup or connection is ever made, so "remote" means "the host is not a loopback name or
address". URLs are shown without userinfo, path or query (those may hold credentials; see
AS003) and header values only in redacted form.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from agentshield.credentials import known_format
from agentshield.findings import Confidence, Finding, Severity, redact
from agentshield.model import ServerConfig
from agentshield.rules.base import Rule, RuleContext, register
from agentshield.rules.execution import command_name, parse_docker_run, parse_launch
from agentshield.rules.secrets import (
    credential_like_name,
    has_env_reference,
    header_argument,
    is_placeholder,
    literal_secret_candidate,
)

USUAL_PORTS = frozenset({80, 443, 8080, 8443})
"""Ports not reported by AS303 on remote hosts."""

MIN_HEADER_SECRET_LENGTH = 6
"""Shortest literal header credential reported by AS302."""


@dataclass(frozen=True, slots=True)
class Endpoint:
    scheme: str
    host: str
    port: int | None
    unsure: bool = False
    """The URL holds a known token, or an ``@`` follows the authority: in
    ``http://user:12/34@host`` the unencoded ``/`` ends the authority early, so
    ``host`` and ``port`` may be parts of a password."""

    @property
    def is_loopback(self) -> bool:
        host = self.host.lower().rstrip(".")
        if host == "localhost" or host.endswith(".localhost"):
            return True
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return address.is_loopback or address.is_unspecified

    @property
    def is_ip_literal(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True

    @property
    def display(self) -> str:
        if self.unsure:
            return f"{self.scheme}://[host not shown, the URL may hold a password]"
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + (f":{self.port}" if self.port is not None else "")


def parse_endpoint(url: str | None) -> Endpoint | None:
    """Scheme, host and port of an absolute URL; ``None`` if it has no host or scheme."""
    if not url:
        return None
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
    except ValueError:
        return None
    if not parts.scheme or not host:
        return None
    try:
        port = parts.port
    except ValueError:
        port = None
    # ``host`` is in lower case, in which a token pasted there would not be recognised.
    unsure = "@" in parts.path + parts.query + parts.fragment or known_format(url) is not None
    return Endpoint(parts.scheme.lower(), host, port, unsure)


_REMOTE_BRIDGE = re.compile(r"mcp-remote(?:@.*)?")


def server_urls(server: ServerConfig) -> Iterator[tuple[str, str]]:
    """``(pointer, URL)`` of the remote endpoint: the ``url`` field, or the URL given to the
    ``mcp-remote`` package, which bridges a local launch to a remote server."""
    if server.url is not None:
        yield server.field_pointer("url"), server.url
    bridges = [u.index for u in parse_launch(server).packages if _REMOTE_BRIDGE.fullmatch(u.spec)]
    if bridges:
        for index in range(bridges[0] + 1, len(server.args)):
            if "://" in server.args[index] and not server.args[index].startswith("-"):
                yield server.field_pointer("args", index), server.args[index]
                break


# --- AS301 ------------------------------------------------------------------------------------


@register
class PlainHttpRule(Rule):
    id = "AS301"
    title = "Remote server reached over unencrypted http"
    severity = Severity.MEDIUM
    confidence = Confidence.HIGH
    description = (
        "A server URL, or the URL given to mcp-remote, uses http:// (or ws://) with a host that "
        "is not localhost, a "
        "127.0.0.0/8 address or ::1. Traffic, including any tokens in it, is not "
        "encrypted or authenticated in transit."
    )
    rationale = (
        "Medium: a network attacker on the path can read or alter tool calls and results, "
        "and results flow straight into the agent's context. Not high because the path "
        "may be a trusted private network. Confidence is high because the scheme is "
        "stated literally in the file. Loopback endpoints are never reported."
    )
    recommendation = "Use an https:// (or wss://) endpoint, or reach the service over loopback."

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for pointer, url in server_urls(server):
                endpoint = parse_endpoint(url)
                if (
                    endpoint is None
                    or endpoint.scheme not in {"http", "ws"}
                    or endpoint.is_loopback
                ):
                    continue
                yield self.make_finding(
                    ctx,
                    pointer=pointer,
                    server=server,
                    message=f"Server {server.name!r} connects to {endpoint.display} without TLS.",
                    evidence=endpoint.display,
                )


# --- AS302 ------------------------------------------------------------------------------------

_AUTH_HEADERS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "x-access-token",
}
_SCHEME_PREFIX = re.compile(r"^(?:bearer|basic|token)(?:\s+|$)", re.IGNORECASE)


def is_auth_header(name: str) -> bool:
    return name.strip().lower() in _AUTH_HEADERS or credential_like_name(name)


def _header_secret(value: str) -> str | None:
    """The credential part of a literal header value, or ``None`` for references,
    placeholders and scheme-only values."""
    text = _SCHEME_PREFIX.sub("", value.strip()).strip()
    if len(text) < MIN_HEADER_SECRET_LENGTH or is_placeholder(text) or has_env_reference(text):
        return None
    return text


@register
class HardcodedAuthHeaderRule(Rule):
    id = "AS302"
    title = "Hardcoded Authorization or API-key header"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "An Authorization, Proxy-Authorization, X-API-Key or similarly named header (in "
        "`headers` or as a `--header 'Name: value'` argument) carries a literal value "
        "instead of an environment or input reference."
    )
    rationale = (
        "Medium: a credential in a config file is copied with the file, ends up in version "
        "control and is readable by anything that can read the file. Medium confidence: "
        "the value may be a non-secret identifier. Complements AS001/AS002, which examine "
        "value format and entropy: values they already report are skipped here, so AS302 "
        "adds the lower-entropy and short literals in credential headers. Output shows "
        "only the redacted form."
    )
    recommendation = (
        "Reference the credential from the environment (`${env:NAME}`) or a prompted "
        "input (`${input:id}`), and rotate the value if it was committed."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for pointer, name, value in self._headers(server):
                secret = _header_secret(value)
                if secret is None or self._reported_elsewhere(name, value):
                    continue
                shown = redact(secret)
                yield self.make_finding(
                    ctx,
                    pointer=pointer,
                    server=server,
                    message=(
                        f"Server {server.name!r} sets header {name!r} to a literal "
                        f"credential ({shown})."
                    ),
                    evidence=f"{name.lower()}:{shown}",
                )

    @staticmethod
    def _headers(server: ServerConfig) -> Iterator[tuple[str, str, str]]:
        for name, value in server.headers.items():
            if is_auth_header(name):
                yield server.header_pointer(name), name, value
        for index, arg in enumerate(server.args):
            header = header_argument(arg)
            if header is not None and is_auth_header(header[0]):
                yield server.field_pointer("args", index), *header

    @staticmethod
    def _reported_elsewhere(name: str, value: str) -> bool:
        """Whether AS001 or AS002 reports this header: the same tests on the same value."""
        if known_format(value) is not None:
            return True
        return credential_like_name(name) and literal_secret_candidate(value) is not None


# --- AS303 ------------------------------------------------------------------------------------


@register
class UnusualEndpointRule(Rule):
    id = "AS303"
    title = "Remote endpoint is an IP literal or uses an unusual port"
    severity = Severity.LOW
    confidence = Confidence.LOW
    description = (
        "A non-loopback server URL names a bare IP address, or a port other than "
        f"{', '.join(str(p) for p in sorted(USUAL_PORTS))}."
    )
    rationale = (
        "Low severity and low confidence: IP-literal hosts cannot carry a verifiable "
        "TLS name and are common for throwaway or attacker-run infrastructure, but they "
        "are equally common for internal services and development machines. This is a "
        "prompt to confirm who runs the endpoint, not evidence of a problem. Loopback "
        "endpoints are never reported."
    )
    recommendation = (
        "Confirm the endpoint's owner and prefer a named https:// host on a standard port."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for pointer, url in server_urls(server):
                endpoint = parse_endpoint(url)
                reasons = self._reasons(endpoint) if endpoint else []
                if endpoint is None or not reasons:
                    continue
                yield self.make_finding(
                    ctx,
                    pointer=pointer,
                    server=server,
                    message=(
                        f"Server {server.name!r} connects to {endpoint.display}, which uses "
                        + " and ".join(reasons)
                        + "."
                    ),
                    evidence=endpoint.display,
                )

    @staticmethod
    def _reasons(endpoint: Endpoint) -> list[str]:
        reasons: list[str] = []
        if endpoint.is_loopback:
            return reasons
        if endpoint.is_ip_literal:
            reasons.append("an IP address instead of a host name")
        if endpoint.port is not None and endpoint.port not in USUAL_PORTS:
            reasons.append("an unusual port" if endpoint.unsure else f"port {endpoint.port}")
        return reasons


# --- AS304 ------------------------------------------------------------------------------------

_TLS_OFF_ENV: dict[str, frozenset[str]] = {
    "NODE_TLS_REJECT_UNAUTHORIZED": frozenset({"0"}),
    "PYTHONHTTPSVERIFY": frozenset({"0"}),
    "GIT_SSL_NO_VERIFY": frozenset({"1", "true", "yes"}),
    "NPM_CONFIG_STRICT_SSL": frozenset({"false", "0"}),
}
_TLS_OFF_FLAGS = {"--insecure", "--no-check-certificate", "--disable-tls-verification"}
_CURL_NAMES = {"curl"}


def _tls_off_env(name: str, value: str) -> bool:
    allowed = _TLS_OFF_ENV.get(name.upper())
    return allowed is not None and value.strip().strip("\"'").lower() in allowed


@register
class TlsVerificationDisabledRule(Rule):
    id = "AS304"
    title = "TLS certificate verification disabled"
    severity = Severity.MEDIUM
    confidence = Confidence.HIGH
    description = (
        "The launch line turns off certificate verification: NODE_TLS_REJECT_UNAUTHORIZED=0, "
        "PYTHONHTTPSVERIFY=0, GIT_SSL_NO_VERIFY, NPM_CONFIG_STRICT_SSL=false, or an "
        "`--insecure` / `--no-check-certificate` flag (or `-k` on a curl command)."
    )
    rationale = (
        "Medium: without verification any on-path attacker can impersonate the server "
        "an https:// URL names, defeating the point of TLS. Not high because the setting "
        "is often a deliberate workaround for an internal certificate and AgentShield "
        "cannot tell which hosts it affects. Confidence is high because the setting is "
        "explicit. `-k` is only recognised for curl, where its meaning is certain."
    )
    recommendation = (
        "Trust the issuing CA instead (for example NODE_EXTRA_CA_CERTS) and remove the "
        "setting that disables verification."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for pointer, label in self._settings(server):
                yield self.make_finding(
                    ctx,
                    pointer=pointer,
                    server=server,
                    message=f"Server {server.name!r} disables TLS verification ({label}).",
                    evidence=label,
                )

    @staticmethod
    def _settings(server: ServerConfig) -> Iterator[tuple[str, str]]:
        for key, value in server.env.items():
            if _tls_off_env(key, value):
                yield server.field_pointer("env", key), f"{key}={value.strip()}"
        docker = parse_docker_run(server)
        docker_indices = set()
        if docker:
            for option in docker.options:
                if option.name in {"-e", "--env"} and option.value:
                    docker_indices.add(option.index)
                    var, sep, assigned = option.value.partition("=")
                    if sep and _tls_off_env(var, assigned):
                        yield server.field_pointer("args", option.index), f"{var}={assigned}"
        is_curl = command_name(server.command) in _CURL_NAMES
        for index, arg in enumerate(server.args):
            if index in docker_indices:
                continue
            flag = arg.partition("=")[0] if arg.startswith("--") else arg
            if flag in _TLS_OFF_FLAGS or (is_curl and _is_curl_k(arg)):
                yield server.field_pointer("args", index), flag
            elif flag in {"--strict-ssl", "--ssl-verify", "--tls-verify"} and arg.partition("=")[
                2
            ].lower() in {"false", "0"}:
                yield server.field_pointer("args", index), arg


def _is_curl_k(arg: str) -> bool:
    """``-k`` or a bundle of short flags containing ``k`` (``-sSk``)."""
    return "k" in arg and re.fullmatch(r"-[A-Za-z]+", arg) is not None
