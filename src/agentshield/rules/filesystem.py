"""AS2xx rules: filesystem scope and permission passthrough.

These rules look at paths and environment forwarding *declared* in a server launch line.
A broad path argument is a declared capability: AgentShield cannot know whether the server
honours or restricts it. Nothing is read from disk, expanded or resolved; paths are
normalized lexically only.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from agentshield.findings import Confidence, Finding, Severity
from agentshield.model import ServerConfig
from agentshield.rules.base import Rule, RuleContext, register
from agentshield.rules.execution import _mount_source, _volume_source, parse_docker_run

# --- path normalization -----------------------------------------------------------------------

_HOME_PREFIX = re.compile(
    r"^(?:~|\$HOME|\$\{HOME\}|\$\{env:HOME\}|\$USERPROFILE|\$env:USERPROFILE|"
    r"\$\{env:USERPROFILE\}|\$\{userHome\}|%USERPROFILE%|%HOME%|%HOMEPATH%)(?=/|$)",
    re.IGNORECASE,
)
_DRIVE = re.compile(r"^([A-Za-z]):(?:/|$)")
_WSL_DRIVE = re.compile(r"^/mnt/[A-Za-z]$")
_HOME_DEPTH = 2
"""``/home/<user>`` and ``C:/Users/<user>`` have at most this many segments."""


def _segments(path: str) -> list[str]:
    """Resolve ``.``/``..`` and empty segments lexically; excess ``..`` are dropped."""
    stack: list[str] = []
    for part in path.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if stack:
                stack.pop()
            continue
        stack.append(part)
    return stack


def _classify_absolute(parts: list[str], *, windows: bool) -> str | None:
    """Classify resolved path segments (without drive letter for Windows paths)."""
    if not parts:
        return "root"
    if windows:
        is_home = parts[0].lower() == "users" and len(parts) <= _HOME_DEPTH
    else:
        is_home = parts == ["root"] or (parts[0] in {"home", "Users"} and len(parts) <= _HOME_DEPTH)
    return "home" if is_home else None


def classify_broad_path(raw: str) -> str | None:
    """``"root"`` for a filesystem or drive root, ``"home"`` for a home directory (or the
    directory holding all homes), else ``None``. Project-relative paths are never broad."""
    text = raw.strip().strip("\"'").replace("\\", "/")
    home = _HOME_PREFIX.match(text)
    if home:
        return "home" if not _segments(text[home.end() :]) else None
    if _DRIVE.match(text):
        return _classify_absolute(_segments(text[2:]), windows=True)
    if not text.startswith("/"):
        return None
    parts = _segments(text)
    if _WSL_DRIVE.match("/" + "/".join(parts)):
        return "root"
    return _classify_absolute(parts, windows=False)


def _path_candidates(server: ServerConfig) -> Iterator[tuple[int, str]]:
    """``(args index, value)`` pairs that may hold a path: bare arguments and the value of
    ``--flag=value``. Docker run options are handled by their own parser."""
    docker = parse_docker_run(server)
    skip = {opt.index for opt in docker.options} if docker else set()
    for index, arg in enumerate(server.args):
        if index in skip:
            continue
        if arg.startswith("-"):
            _flag, sep, value = arg.partition("=")
            if sep and arg.startswith("--") and value:
                yield index, value
        else:
            yield index, arg
    if docker:
        for option in docker.options:
            source = ""
            if option.name in {"-v", "--volume"} and option.value:
                source = _volume_source(option.value)
            elif option.name == "--mount" and option.value:
                source = _mount_source(option.value)[1]
            # Root mounts are AS105's finding; only home mounts are new information here.
            if source and classify_broad_path(source) == "home":
                yield option.index, source


# --- AS201 ------------------------------------------------------------------------------------


@register
class BroadFilesystemRule(Rule):
    id = "AS201"
    title = "Filesystem access granted to a root or home directory"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    description = (
        "A server argument names the filesystem root, a drive root or a user's home "
        "directory (for example `/`, `~`, `$HOME`, `C:\\`, `%USERPROFILE%`). For servers "
        "that take an allowed-directory list this grants access to everything below it."
    )
    rationale = (
        "High for a filesystem or drive root, medium for a home directory: the home holds "
        "SSH keys, cloud credentials and browser data. Confidence is medium because the "
        "argument is not always an access grant (it may be a search start or a "
        "read-only option) and AgentShield does not know the server's semantics. It is a "
        "declared capability, not evidence of misuse."
    )
    recommendation = (
        "Grant only the project directory the agent needs, ideally read-only, instead of "
        "the root or home directory."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for index, value in _path_candidates(server):
                kind = classify_broad_path(value)
                if kind is None:
                    continue
                label = "a filesystem root" if kind == "root" else "a home directory"
                yield self.make_finding(
                    ctx,
                    pointer=server.field_pointer("args", index),
                    server=server,
                    message=f"Server {server.name!r} is given {label} ({value.strip()!r}).",
                    evidence=f"{kind}:{value.strip()}",
                    severity=Severity.HIGH if kind == "root" else Severity.MEDIUM,
                )


# --- AS202 ------------------------------------------------------------------------------------

_SENSITIVE_DIRS = {
    ".ssh": "SSH keys",
    ".aws": "AWS credentials",
    ".gnupg": "GPG keys",
    ".kube": "Kubernetes credentials",
    ".azure": "Azure credentials",
    ".config/gcloud": "Google Cloud credentials",
    ".docker": "Docker registry credentials",
    ".mozilla": "Firefox profile",
    ".config/google-chrome": "Chrome profile",
    ".config/chromium": "Chromium profile",
    "google/chrome/user data": "Chrome profile",
    "microsoft/edge/user data": "Edge profile",
    "bravesoftware": "Brave profile",
    "library/application support/google/chrome": "Chrome profile",
    "library/application support/firefox": "Firefox profile",
    "appdata/roaming/mozilla": "Firefox profile",
}
_SENSITIVE_FILES = {".netrc": "netrc credentials", ".npmrc": "npm credentials", ".pgpass": "pgpass"}
_ENV_FILE = re.compile(
    r"(?:^|/)\.env(?:\.(?!example$|sample$|template$|dist$|defaults?$)[\w.-]+)?$", re.IGNORECASE
)


def sensitive_path_kind(raw: str) -> str | None:
    """Short description of the credential store ``raw`` points into, or ``None``.

    Matching is by whole path segments, so ``my.ssh`` and URLs do not match."""
    if "://" in raw:
        return None
    text = raw.strip().strip("\"'").replace("\\", "/").lower()
    for part in re.split(r"[:,;=]", text):  # volume specs, --mount lists
        if len(part) == 1:  # drive letter in a volume spec
            continue
        padded = "/" + part.strip("/") + "/"
        for marker, label in _SENSITIVE_DIRS.items():
            if f"/{marker}/" in padded:
                return label
        basename = part.rstrip("/").rsplit("/", 1)[-1]
        if basename in _SENSITIVE_FILES:
            return _SENSITIVE_FILES[basename]
        if _ENV_FILE.search(part.rstrip("/")):
            return ".env file"
    return None


@register
class SensitivePathRule(Rule):
    id = "AS202"
    title = "Credential store or browser profile path in server arguments"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    description = (
        "A server argument or container mount points at a location that typically holds "
        "credentials: .ssh, .aws, .gnupg, .kube, browser profiles, .netrc or a .env file."
    )
    rationale = (
        "High: these locations commonly hold long-lived secrets, so exposing them to an "
        "agent-driven tool widens the blast radius of any prompt injection or malicious "
        "server. Medium confidence: the path may be a deliberate, read-only use (for "
        "example a kube MCP server that needs its kubeconfig) and AgentShield cannot see "
        "what the server does with it. Declared capability, not a demonstrated leak."
    )
    recommendation = (
        "Mount or pass only the specific file the server needs (read-only), or use a "
        "scoped, short-lived credential instead of the whole credential directory."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            docker = parse_docker_run(server)
            skip = {o.index for o in docker.options if o.name == "--env-file"} if docker else set()
            for index, arg in enumerate(server.args):
                if index in skip or (index > 0 and server.args[index - 1] == "--env-file"):
                    continue
                label = sensitive_path_kind(arg.partition("=")[2] if arg.startswith("--") else arg)
                if label is None:
                    continue
                yield self.make_finding(
                    ctx,
                    pointer=server.field_pointer("args", index),
                    server=server,
                    message=f"Server {server.name!r} references a sensitive location ({label}).",
                    evidence=f"{label}:{arg.strip()}",
                )


# --- AS203 ------------------------------------------------------------------------------------

_SENSITIVE_VAR = re.compile(
    r"^(?:AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|SSH_AUTH_SOCK|KUBECONFIG|"
    r"GOOGLE_APPLICATION_CREDENTIALS|AZURE_CLIENT_SECRET|.*PRIVATE_KEY|.*_SECRET_KEY)$",
    re.IGNORECASE,
)
_PURE_REFERENCE = re.compile(
    r"^(?:\$\{(?:env:)?([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)|%([A-Za-z_]\w*)%)$"
)
_PROC_ENVIRON = re.compile(r"/proc/[^/]+/environ", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class _Problem:
    pointer: str
    message: str
    evidence: str
    severity: Severity | None = None


def _reference_name(value: str) -> str | None:
    match = _PURE_REFERENCE.match(value.strip())
    if match is None:
        return None
    return next(group for group in match.groups() if group)


@register
class EnvPassthroughRule(Rule):
    id = "AS203"
    title = "Wholesale or sensitive environment passthrough"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    description = (
        "A server receives the host environment wholesale (a container --env-file of a "
        ".env file or /proc/*/environ) or is handed a variable that normally carries a "
        "broad cloud or SSH credential (AWS_SECRET_ACCESS_KEY, SSH_AUTH_SOCK, "
        "GOOGLE_APPLICATION_CREDENTIALS, *_PRIVATE_KEY and similar)."
    )
    rationale = (
        "Medium: forwarding ambient credentials lets the server act with the user's full "
        "cloud or SSH identity rather than a scoped token. Confidence is medium because "
        "the forwarding may be intended and AgentShield cannot see whether the server "
        "needs it. A `--env-file` of a project .env file is lowered to low severity. "
        "Passing a single, scoped API token by reference is *not* reported."
    )
    recommendation = (
        "Pass only the variables the server needs, preferably scoped, short-lived tokens, "
        "and avoid forwarding cloud, SSH or kubeconfig credentials."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for problem in self._problems(server):
                yield self.make_finding(
                    ctx,
                    pointer=problem.pointer,
                    server=server,
                    message=f"Server {server.name!r} {problem.message}",
                    evidence=problem.evidence,
                    severity=problem.severity,
                )

    @staticmethod
    def _problems(server: ServerConfig) -> Iterator[_Problem]:
        for key, value in server.env.items():
            name = _reference_name(value)
            if name is not None and _SENSITIVE_VAR.match(name):
                yield _Problem(
                    server.field_pointer("env", key),
                    f"forwards the host variable {name} to environment variable {key}.",
                    f"env:{key}={name}",
                )
        docker = parse_docker_run(server)
        if docker is None:
            return
        for option in docker.options:
            value = (option.value or "").strip()
            pointer = server.field_pointer("args", option.index)
            if option.name == "--env-file":
                if _PROC_ENVIRON.search(value):
                    yield _Problem(
                        pointer, "passes the process environment via --env-file.", "env-file:proc"
                    )
                elif _ENV_FILE.search(value.replace("\\", "/")):
                    yield _Problem(
                        pointer,
                        "loads a whole .env file into the container with --env-file.",
                        "env-file:dotenv",
                        Severity.LOW,
                    )
            elif option.name in {"-e", "--env"} and value:
                var, _, assigned = value.partition("=")
                forwarded = _reference_name(assigned) if assigned else var
                if forwarded and _SENSITIVE_VAR.match(forwarded):
                    yield _Problem(
                        pointer,
                        f"forwards the host variable {forwarded} into a container.",
                        f"docker-env:{var}={forwarded}",
                    )
