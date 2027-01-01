"""AS1xx rules: execution and supply chain.

These rules read how a server is *launched* (``command`` + ``args``). They never run the
command and never resolve a package. Every finding describes a declared capability or
risk, not a demonstrated vulnerability: an unpinned ``npx`` call is a launcher that can
fetch different code tomorrow, not proof of a malicious package.

Messages never quote script text (it can contain credentials); they name the launcher and
the argument position instead.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from agentshield.findings import Confidence, Finding, Severity
from agentshield.model import ServerConfig
from agentshield.rules.base import Rule, RuleContext, register

# --- command helpers -----------------------------------------------------------------------

_EXE_SUFFIXES = (".exe", ".cmd", ".bat", ".ps1")


def command_name(command: str | None) -> str:
    """Lower-case basename of a command without Windows executable suffix (``C:\\x\\NPX.CMD``
    -> ``npx``)."""
    if not command:
        return ""
    name = command.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in _EXE_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _is_variable(value: str) -> bool:
    return "${" in value or value.startswith("$") or value.count("%") > 1


# --- package runner parsing ----------------------------------------------------------------

_NPM_VALUE_FLAGS = {
    "-p",
    "--package",
    "-c",
    "--call",
    "--registry",
    "--cache",
    "--prefix",
    "--userconfig",
    "--workspace",
    "-w",
    "--shell-mode",
}
_UV_VALUE_FLAGS = {
    "--from",
    "--with",
    "--with-editable",
    "--with-requirements",
    "-w",
    "--python",
    "-p",
    "--index",
    "--default-index",
    "--index-url",
    "-i",
    "--extra-index-url",
    "--find-links",
    "-f",
    "--constraints",
    "-c",
    "--overrides",
    "--env-file",
    "--directory",
    "--project",
    "--config-file",
    "--cache-dir",
    "--refresh-package",
    "--reinstall-package",
    "--upgrade-package",
    "-P",
    "--index-strategy",
    "--keyring-provider",
    "--resolution",
    "--prerelease",
    "--exclude-newer",
    "--link-mode",
    "--color",
}
_PIPX_VALUE_FLAGS = {"--spec", "--python", "--pip-args", "--index-url", "--path"}
_RUNNER_SWITCHES = {
    "--", "-y", "--yes", "--no", "--no-install", "-q", "--quiet", "-s", "--silent", "--verbose",
    "-v", "--offline", "--prefer-offline", "--prefer-online", "--bun", "--isolated", "-n",
    "--no-cache", "--no-config", "--no-progress", "--no-index", "--no-build", "--no-binary",
    "--no-sources", "--no-env-file", "--no-python-downloads", "--managed-python",
    "--no-managed-python", "--refresh", "--reinstall", "-U", "--upgrade", "--compile-bytecode",
    "--system-site-packages",
}  # fmt: skip
"""Runner flags known to take no value. After any other flag the next argument may be that
flag's value, possibly a credential, so it is not quoted as the package name."""


_NAME_NOT_SHOWN = "[name not shown, it may be the value of the option before it]"
_NOT_A_NAME = "[argument not shown, it is not a package name]"
_NPM_NAME = re.compile(r"(?:@[\w.-]+/)?[A-Za-z0-9][\w.-]*(?:@[\w.+~^*<>=|-]*)?")
_PYTHON_VERSION = r"[\d.*]+(?:[.-]?(?:a|b|rc|post|dev)\d+)*"
_PYTHON_NAME = re.compile(
    r"[A-Za-z0-9][\w.-]*(?:\[[\w,.-]*\])?"
    rf"(?:@[\w.+-]*|(?:[=!~<>]=|[<>]){_PYTHON_VERSION}(?:,(?:[=!~<>]=|[<>]){_PYTHON_VERSION})*)?"
)
"""Name with optional extras and version. Other text may hold a secret (``API_KEY=...``), so a
version must look like one."""


@dataclass(frozen=True, slots=True)
class PackageUse:
    """A package a runner would fetch and execute."""

    runner: str
    spec: str
    index: int
    """Index into ``args`` of the argument holding the spec."""
    ecosystem: str
    """``npm`` or ``python``."""
    unsure: bool = False
    """The spec follows a flag this parser does not know, so it may be that flag's value."""

    @property
    def label(self) -> str:
        return self.evidence if self._hidden else repr(self.spec)

    @property
    def evidence(self) -> str:
        if self.unsure:
            return _NAME_NOT_SHOWN
        return _NOT_A_NAME if self._hidden else self.spec

    @property
    def _hidden(self) -> bool:
        pattern = _NPM_NAME if self.ecosystem == "npm" else _PYTHON_NAME
        return self.unsure or pattern.fullmatch(self.spec) is None


@dataclass(slots=True)
class Launch:
    """Result of parsing a server's launcher."""

    packages: list[PackageUse] = field(default_factory=list)
    auto_install_index: int | None = None
    auto_install_flag: str | None = None


def _split_flag(arg: str) -> tuple[str, str | None]:
    if arg.startswith("--") and "=" in arg:
        flag, _, value = arg.partition("=")
        return flag, value
    return arg, None


@dataclass(frozen=True, slots=True)
class _Runner:
    """A command that fetches a package and runs it."""

    name: str
    """Command and subcommand, e.g. ``pnpm dlx``."""
    ecosystem: str
    value_flags: frozenset[str]
    package_flags: frozenset[str]
    auto_flags: frozenset[str] = frozenset()


_NPM_PACKAGE_FLAGS = frozenset({"-p", "--package"})
_NPM_YES = frozenset({"-y", "--yes"})
_RUNNERS = (
    _Runner("npx", "npm", frozenset(_NPM_VALUE_FLAGS), _NPM_PACKAGE_FLAGS, _NPM_YES),
    _Runner("npm exec", "npm", frozenset(_NPM_VALUE_FLAGS), _NPM_PACKAGE_FLAGS, _NPM_YES),
    _Runner("npm x", "npm", frozenset(_NPM_VALUE_FLAGS), _NPM_PACKAGE_FLAGS, _NPM_YES),
    _Runner("bunx", "npm", _NPM_PACKAGE_FLAGS, _NPM_PACKAGE_FLAGS),
    _Runner("bun x", "npm", _NPM_PACKAGE_FLAGS, _NPM_PACKAGE_FLAGS),
    _Runner("pnpx", "npm", _NPM_PACKAGE_FLAGS, _NPM_PACKAGE_FLAGS),
    _Runner("pnpm dlx", "npm", _NPM_PACKAGE_FLAGS, _NPM_PACKAGE_FLAGS),
    _Runner("yarn dlx", "npm", _NPM_PACKAGE_FLAGS, _NPM_PACKAGE_FLAGS),
    _Runner("uvx", "python", frozenset(_UV_VALUE_FLAGS), frozenset({"--from"})),
    _Runner("uv tool run", "python", frozenset(_UV_VALUE_FLAGS), frozenset({"--from"})),
    _Runner("pipx run", "python", frozenset(_PIPX_VALUE_FLAGS), frozenset({"--spec"})),
)


def _parse_runner(runner: _Runner, args: tuple[str, ...], start: int) -> Launch:
    """Walk ``args[start:]`` the way npx / bunx / pnpm dlx / uvx / pipx run do: leading
    flags (some taking a value), then the package (or ``--package``/``--from`` specs)."""
    launch = Launch()
    explicit: list[PackageUse] = []
    index = start
    known = _RUNNER_SWITCHES | runner.package_flags | runner.value_flags
    unsure = False
    while index < len(args):
        arg = args[index]
        if not arg.startswith("-") or arg == "-":
            if arg and not explicit:
                launch.packages.append(
                    PackageUse(runner.name, arg, index, runner.ecosystem, unsure)
                )
            break
        flag, inline = _split_flag(arg)
        unsure = inline is None and flag not in known
        if arg in runner.auto_flags and launch.auto_install_index is None:
            launch.auto_install_index = index
            launch.auto_install_flag = arg
        if flag in runner.package_flags:
            if inline is not None:
                explicit.append(PackageUse(runner.name, inline, index, runner.ecosystem))
            elif index + 1 < len(args):
                explicit.append(
                    PackageUse(runner.name, args[index + 1], index + 1, runner.ecosystem)
                )
                index += 1
        elif flag in runner.value_flags and inline is None:
            index += 1
        index += 1
    launch.packages = explicit or launch.packages
    return launch


def parse_launch(server: ServerConfig) -> Launch:
    """Package-runner details for ``server`` (empty if it is not a known runner)."""
    name = command_name(server.command)
    args = server.args
    start = 0
    shell = inline_shell(server)
    # Windows configs commonly wrap the runner as ``cmd /c npx ...``.
    if shell and shell[0] == "cmd" and shell[1] + 1 < len(args):
        program = args[shell[1] + 1]
        # A whole command line in one argument can end like a runner path without being one.
        if " " not in program or program.lower().endswith((".cmd", ".exe")):
            name = command_name(program)
            start = shell[1] + 2
    for runner in _RUNNERS:
        command, *subcommand = runner.name.split()
        begin = start + len(subcommand)
        if name == command and args[start:begin] == tuple(subcommand):
            return _parse_runner(runner, args, begin)
    return Launch()


_EXACT_NPM_VERSION = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")
_PIN_PY_EQ = re.compile(r"===?\s*\d[^=,;*\s]*$")
_PIN_UVX_AT = re.compile(r"@\d[0-9A-Za-z.+!-]*$")


def _is_local_or_remote_spec(spec: str, ecosystem: str) -> bool:
    """Paths, URLs, VCS and GitHub shorthand specs: not registry packages, not judged here."""
    if _is_variable(spec) or spec.startswith((".", "~", "/")) or "\\" in spec or ":" in spec:
        return True
    if ecosystem == "python" and spec.lower().endswith((".py", ".whl", ".tar.gz", ".zip")):
        return True
    return "/" in spec and not spec.startswith("@")


def is_unpinned(use: PackageUse) -> bool:
    """True if the spec is a registry package without an exact version."""
    spec = use.spec.strip()
    if not spec or _is_local_or_remote_spec(spec, use.ecosystem):
        return False
    if use.ecosystem == "npm":
        at = spec.rfind("@")
        version = spec[at + 1 :] if at > 0 else None
        return version is None or _EXACT_NPM_VERSION.match(version) is None
    return not (_PIN_PY_EQ.search(spec) or _PIN_UVX_AT.search(spec))


# --- docker parsing ---------------------------------------------------------------------------

_DOCKER_VALUE_FLAGS = {
    "--add-host", "--annotation", "--attach", "--cap-add", "--cap-drop", "--cgroup-parent",
    "--cgroupns", "--cidfile", "--cpu-shares", "--cpus", "--cpuset-cpus", "--detach-keys",
    "--device", "--dns", "--dns-option", "--dns-search", "--entrypoint", "--env", "--env-file",
    "--expose", "--gpus", "--group-add", "--health-cmd", "--health-interval", "--hostname",
    "--ip", "--ip6", "--ipc", "--isolation", "--label", "--label-file", "--link", "--log-driver",
    "--log-opt", "--mac-address", "--memory", "--memory-swap", "--mount", "--name", "--net",
    "--network", "--network-alias", "--oom-score-adj", "--pid", "--pids-limit", "--platform",
    "--publish", "--pull", "--restart", "--runtime", "--security-opt", "--shm-size",
    "--stop-signal", "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "--ulimit",
    "--user", "--userns", "--uts", "--volume", "--volumes-from", "--workdir",
    "-a", "-c", "-e", "-h", "-l", "-m", "-p", "-u", "-v", "-w",
}  # fmt: skip

_DOCKER_VALUE_LETTER = re.compile("[acehlmpuvw]")
"""The one-letter flags of ``_DOCKER_VALUE_FLAGS``."""
_IMAGE_NAME = re.compile(r"[a-z0-9][a-z0-9._/:-]*(?::[\w.-]+)?(?:@[\w:.+-]+)?")
_DOCKER_SWITCHES = {
    "--detach", "--init", "--interactive", "--no-healthcheck", "--oom-kill-disable",
    "--privileged", "--publish-all", "--quiet", "--read-only", "--rm", "--sig-proxy", "--tty",
    "-P", "-d", "-i", "-q", "-t",
}  # fmt: skip
"""Docker run flags known to take no value; see ``_RUNNER_SWITCHES``."""


@dataclass(frozen=True, slots=True)
class DockerOption:
    name: str
    """Long or short flag name as written (``--network``, ``-v``)."""
    value: str | None
    index: int
    """Index into ``args`` of the argument holding the value (or the flag itself)."""


@dataclass(frozen=True, slots=True)
class DockerRun:
    options: tuple[DockerOption, ...]
    image: str | None
    image_index: int | None
    unsure: bool = False
    """The image follows an unknown flag or is not a valid image name, so it may be an
    option's value (``-e KEY secret`` typed for ``-e KEY=secret``)."""


def _docker_options(args: tuple[str, ...], index: int) -> tuple[list[DockerOption], int]:
    """Options written in ``args[index]`` and the index of the next unread argument."""
    arg = args[index]
    found: list[DockerOption] = []
    if arg.startswith("--"):
        flag, inline = _split_flag(arg)
    else:
        # ``-ie NAME=x`` is ``-i -e NAME=x``: the first letter that takes a value ends the run.
        flag, inline = arg, None
        takes_value = _DOCKER_VALUE_LETTER.search(arg, 1)
        last = takes_value.start() if takes_value else len(arg) - 1
        found.extend(DockerOption(f"-{c}", None, index) for c in dict.fromkeys(arg[1:last]))
        flag, rest = f"-{arg[last]}", arg[last + 1 :]
        inline = rest.removeprefix("=") if rest else None
    if inline is None and flag in _DOCKER_VALUE_FLAGS and index + 1 < len(args):
        return [*found, DockerOption(flag, args[index + 1], index + 1)], index + 2
    return [*found, DockerOption(flag, inline, index)], index + 1


def parse_docker_run(server: ServerConfig) -> DockerRun | None:
    """Options and image of ``docker|podman run ...``; ``None`` for any other command."""
    if command_name(server.command) not in {"docker", "podman"}:
        return None
    args = server.args
    start = 0
    if args[:1] == ("container",):
        start = 1
    if args[start : start + 1] != ("run",):
        return None
    options: list[DockerOption] = []
    index = start + 1
    unsure = False
    while index < len(args):
        arg = args[index]
        if arg == "--":
            index += 1
            unsure = False
            break
        if not arg.startswith("-") or arg == "-":
            break
        found, index = _docker_options(args, index)
        options.extend(found)
        unsure = any(o.value is None and o.name not in _DOCKER_SWITCHES for o in found)
    if index < len(args):
        image = args[index]
        return DockerRun(
            tuple(options), image, index, unsure or _IMAGE_NAME.fullmatch(image) is None
        )
    return DockerRun(tuple(options), None, None)


def docker_image_unpinned(image: str) -> bool:
    """No digest and either no tag or the ``latest`` tag."""
    if _is_variable(image) or "@sha256:" in image.lower() or "@" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return True
    return last.rsplit(":", 1)[1].lower() == "latest"


# --- AS101 ----------------------------------------------------------------------------------


@register
class UnpinnedRunnerRule(Rule):
    id = "AS101"
    title = "Package runner or container image without a pinned version"
    severity = Severity.MEDIUM
    confidence = Confidence.HIGH
    description = (
        "The server is launched through a package runner (npx, npm exec, bunx, pnpm dlx, "
        "yarn dlx, uvx, uv tool run, pipx run) with a package that has no exact version, or "
        "through docker/podman run with an image that has no tag or the latest tag, and no "
        "digest. The code that runs can change whenever the publisher releases or the "
        "registry is compromised."
    )
    rationale = (
        "Medium severity: an unpinned launcher is a supply-chain exposure (the code can "
        "change without any edit to this file) but not a vulnerability by itself. High "
        "confidence: the missing pin is directly visible. Exact versions (1.2.3, "
        "==1.2.3, @1.2.3), image digests, non-latest tags, local paths, URLs and "
        "environment references are not flagged."
    )
    recommendation = (
        "Pin an exact version (for example pkg@1.2.3, pkg==1.2.3) or an image digest "
        "(image@sha256:...), and update it deliberately."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            for use in parse_launch(server).packages:
                if is_unpinned(use):
                    yield self.make_finding(
                        ctx,
                        pointer=server.field_pointer("args", use.index),
                        server=server,
                        message=(
                            f"Server {server.name!r} launches {use.label} through "
                            f"{use.runner} without an exact version, so the code that runs "
                            "can change between launches"
                        ),
                        evidence=f"{use.runner}:{use.evidence}",
                    )
            run = parse_docker_run(server)
            if (
                run
                and run.image
                and run.image_index is not None
                and docker_image_unpinned(run.image)
            ):
                image = _NAME_NOT_SHOWN if run.unsure else repr(run.image)
                yield self.make_finding(
                    ctx,
                    pointer=server.field_pointer("args", run.image_index),
                    server=server,
                    message=(
                        f"Server {server.name!r} runs container image {image} "
                        "with no tag or the latest tag, and no digest, so the image "
                        "that runs can change between launches"
                    ),
                    evidence=f"docker:{_NAME_NOT_SHOWN if run.unsure else run.image}",
                )


# --- AS102 ----------------------------------------------------------------------------------


@register
class AutoInstallRule(Rule):
    id = "AS102"
    title = "Auto-confirmed install of an unpinned package"
    severity = Severity.MEDIUM
    confidence = Confidence.HIGH
    description = (
        "npx (or npm exec) is called with -y / --yes, which skips the install confirmation, for a "
        "package without an exact version. The host application starts the server "
        "unattended, so nobody ever sees or approves what gets downloaded."
    )
    rationale = (
        "Medium severity: combined with an unpinned package (AS101) the flag removes the "
        "last human checkpoint, but it is still a declared launch pattern, not a "
        "compromise; it is extremely common in MCP READMEs. High confidence: both "
        "conditions are visible in the arguments. A pinned package with -y is not "
        "flagged, since the downloaded code is then fixed."
    )
    recommendation = (
        "Pin the package to an exact version (pkg@1.2.3) or install it ahead of time and "
        "launch the installed binary."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            launch = parse_launch(server)
            if launch.auto_install_index is None:
                continue
            unpinned = [use for use in launch.packages if is_unpinned(use)]
            if not unpinned:
                continue
            yield self.make_finding(
                ctx,
                pointer=server.field_pointer("args", launch.auto_install_index),
                server=server,
                message=(
                    f"Server {server.name!r} runs {unpinned[0].runner} "
                    f"{launch.auto_install_flag} for unpinned package {unpinned[0].label}: "
                    "it is installed and executed without confirmation"
                ),
                evidence=f"{unpinned[0].runner}:{launch.auto_install_flag}:{unpinned[0].evidence}",
            )


# --- AS103 ----------------------------------------------------------------------------------

_POSIX_SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh"}
_SHORT_FLAGS = re.compile(r"-[A-Za-z]+")
_SHELL_VALUE_FLAG = re.compile(r"[-+][A-Za-z]*[oO]|--rcfile|--init-file")


def inline_shell(server: ServerConfig) -> tuple[str, int, bool] | None:
    """``(shell, args index of the flag, is_encoded)`` if the command is a shell given an
    inline script, else ``None``."""
    name = command_name(server.command)
    if name in _POSIX_SHELLS:
        return _posix_inline_shell(name, server.args)
    for index, arg in enumerate(server.args):
        lowered = arg.lower()
        if name == "cmd" and lowered in {"/c", "/k", "/r"}:
            return name, index, False
        if name in {"powershell", "pwsh"} and lowered.endswith(".ps1"):
            return None  # the rest are arguments of that script
        if name in {"powershell", "pwsh"} and lowered.startswith("-") and lowered[1:]:
            if lowered == "-ec" or "-encodedcommand".startswith(lowered):
                return name, index, True
            if "-command".startswith(lowered):
                return name, index, False
    return None


def _posix_inline_shell(name: str, args: tuple[str, ...]) -> tuple[str, int, bool] | None:
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--" or not arg.startswith(("-", "+")):
            return None  # a script; the rest are its arguments
        if "c" in arg and _SHORT_FLAGS.fullmatch(arg):
            return name, index, False
        if name == "fish" and arg.partition("=")[0] == "--command":
            return name, index, False
        takes_value = _SHELL_VALUE_FLAG.fullmatch(arg) or (name == "fish" and arg == "-C")
        index += 2 if takes_value else 1
    return None


@register
class InlineShellRule(Rule):
    id = "AS103"
    title = "Server started through an inline shell command"
    severity = Severity.MEDIUM
    confidence = Confidence.HIGH
    description = (
        "The command is a shell (sh, bash, zsh, cmd, powershell, pwsh ...) given a script "
        "inline (-c, /c, -Command, -EncodedCommand). The real program is hidden inside a "
        "string, which is harder to review and is exposed to quoting and expansion "
        "problems. -EncodedCommand is reported with high severity because it hides the "
        "script from a reader entirely."
    )
    rationale = (
        "Medium severity: an inline shell is a declared capability to run arbitrary "
        "commands, and legitimate wrappers (cd && run) exist, so it is not an exploit. "
        "High confidence: the launcher form is unambiguous. Base64 -EncodedCommand is "
        "raised to high severity: it has little legitimate use in a hand-written config."
    )
    recommendation = (
        "Launch the program directly with command and args; move multi-step setup into a "
        "reviewed script file."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            hit = inline_shell(server)
            if hit is None:
                continue
            shell, index, encoded = hit
            kind = "an encoded (base64) script" if encoded else "an inline script"
            yield self.make_finding(
                ctx,
                pointer=server.field_pointer("args", index),
                server=server,
                message=f"Server {server.name!r} starts {shell} with {kind}",
                evidence=f"{shell}:{'encoded' if encoded else 'inline'}",
                severity=Severity.HIGH if encoded else None,
            )


# --- AS104 ----------------------------------------------------------------------------------

# ``python -m json.tool`` only reads the download as data, unless its output is piped on.
_PY_FLAG = "[bBdEIOPqsSuv]"
_PY_JSON_TOOL = (
    rf"(?:[ \t]+-{_PY_FLAG}+)*[ \t]+-{_PY_FLAG}*m[ \t]*json\.tool(?![\w.])"
    # No pipe follows. The look ahead is bounded; a longer command is not taken for harmless.
    r"(?![^|;\n]{0,500}\|)(?![^|;\n]{501})"
)
_PYTHON = rf"python(?![0-9.]*(?:\.exe)?{_PY_JSON_TOOL})[0-9.]*"
_INTERPRETERS = rf"(?:(?:ba|z|da|k)?sh|{_PYTHON}|perl|ruby|node)"
_DOWNLOADER = re.compile(r"\b(?:curl|wget)\b", re.IGNORECASE)
_PS_DOWNLOADER = re.compile(
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b", re.IGNORECASE
)
# curl ... | sh, wget -qO- ... | sudo bash
_INTERPRETER_SINK = re.compile(
    rf"\s*(?:sudo\s+(?:-[^\s|]+\s+)*)?(?:env\s+)?(?:[A-Z_]\w*=[^\s|]*\s+)*(?:/[^\s|]*/)?"
    rf"{_INTERPRETERS}\b",
    re.IGNORECASE,
)
_IEX_SINK = re.compile(r"\s*(?:iex|invoke-expression)\b", re.IGNORECASE)
_DIRECT_EXEC: tuple[re.Pattern[str], ...] = (
    # bash <(curl ...), source <(curl ...), . <(curl ...)
    re.compile(
        rf"(?:\b(?:{_INTERPRETERS}|source)|(?:^|\s)\.)\s+<\(\s*(?:curl|wget)\b", re.IGNORECASE
    ),
    # eval "$(curl ...)"
    re.compile(r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b", re.IGNORECASE),
    # iex (iwr ...), iex ((New-Object Net.WebClient).DownloadString(...))
    re.compile(
        r"\b(?:iex|invoke-expression)\b[\s(\"'&{$]*"
        r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+(?:system\.)?net\.webclient)",
        re.IGNORECASE,
    ),
)
_SUBSTITUTED_DOWNLOAD = re.compile(r"\$\(\s*(?:curl|wget)\b", re.IGNORECASE)


def _piped(text: str, source: re.Pattern[str], sink: re.Pattern[str], ends: str) -> bool:
    """True if a command containing ``source`` is piped into ``sink``.

    Walks from pipe to pipe instead of using one regex from ``source`` to the pipe: that
    rescans the rest of the text from every ``curl`` and takes quadratic time.
    """
    start = 0
    for end in re.finditer(ends, text):
        if (
            end.group() == "|"
            and sink.match(text, end.end())
            and source.search(text, start, end.start())
        ):
            return True
        start = end.end()
    return False


def _ends_with_substituted_download(text: str) -> bool:
    """``sh -c "$(curl ...)"``: the last ``$( )`` closes the text and holds a download."""
    body = text.rstrip()
    if body.endswith(("'", '"')):
        body = body[:-1].rstrip()
    if not body.endswith(")"):
        return False
    return _SUBSTITUTED_DOWNLOAD.search(body, body.rfind(")", 0, -1) + 1) is not None


def download_and_execute(text: str) -> bool:
    return (
        _piped(text, _DOWNLOADER, _INTERPRETER_SINK, r"[|;&\n]")
        or _piped(text, _PS_DOWNLOADER, _IEX_SINK, r"[|;\n]")
        or _ends_with_substituted_download(text)
        or any(pattern.search(text) for pattern in _DIRECT_EXEC)
    )


@register
class DownloadExecuteRule(Rule):
    id = "AS104"
    title = "Command downloads remote content and executes it"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    description = (
        "An argument contains a download-and-execute pattern: curl or wget piped into a "
        'shell or interpreter, bash <(curl ...), eval "$(curl ...)", or PowerShell iwr/irm piped '
        "into iex. "
        "Whatever the remote host serves at launch time is run with the user's rights."
    )
    rationale = (
        "High severity: the server's behaviour is decided by a remote host at every "
        "launch, with no version, hash or review in between. This is a declared "
        "capability, not proof that the remote content is hostile. High confidence: the "
        "patterns are specific; plain downloads (curl -o file) and pipes into data tools "
        "(jq) are not matched."
    )
    recommendation = (
        "Download a pinned release, verify its checksum or signature, review it and run "
        "the local copy; do not pipe network content into an interpreter."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            candidates: list[tuple[str, str]] = []
            if server.command:
                candidates.append((server.field_pointer("command"), server.command))
            candidates.extend(
                (server.field_pointer("args", index), arg) for index, arg in enumerate(server.args)
            )
            for pointer, text in candidates:
                if download_and_execute(text):
                    yield self.make_finding(
                        ctx,
                        pointer=pointer,
                        server=server,
                        message=(
                            f"Server {server.name!r} downloads remote content and pipes it "
                            "into an interpreter at launch"
                        ),
                        evidence="download-and-execute",
                    )


# --- AS105 ----------------------------------------------------------------------------------

_DRIVE_ROOT = re.compile(r"^[A-Za-z]:[\\/]?$")
_ENGINE_SOCKETS = ("/docker.sock", "/podman.sock")
_BROAD_CAPABILITIES = {"ALL", "SYS_ADMIN", "CAP_SYS_ADMIN"}
_WIN_VOLUME = re.compile(r"^[A-Za-z]:[\\/]")


def _is_host_root(source: str) -> bool:
    return source.strip() in {"/", "//"} or _DRIVE_ROOT.match(source.strip()) is not None


def _volume_source(spec: str) -> str:
    if _WIN_VOLUME.match(spec):
        # ``C:\:/host``: the drive colon is part of the source.
        rest = spec[2:]
        head, sep, _tail = rest.partition(":")
        return spec[:2] + (head if sep else rest)
    return spec.split(":", 1)[0]


def _mount_source(spec: str) -> tuple[str, str]:
    """``(type, source)`` of a ``--mount`` value."""
    mount_type, source = "volume", ""
    for part in spec.split(","):
        key, _, value = part.partition("=")
        if key.strip().lower() == "type":
            mount_type = value.strip().lower()
        elif key.strip().lower() in {"source", "src"}:
            source = value.strip()
    return mount_type, source


@register
class DockerRiskRule(Rule):
    id = "AS105"
    title = "Container launched with host-level access"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    description = (
        "A docker/podman run command uses --privileged, bind-mounts the host root or a "
        "drive root, mounts the Docker or Podman socket, adds all capabilities or SYS_ADMIN, or "
        "shares the host network or process namespace (--network host, --pid host). Each of these "
        "removes "
        "an isolation boundary the container would otherwise provide."
    )
    rationale = (
        "High severity for --privileged, root mounts, the engine socket and broad capabilities: "
        "they give the container effectively full control of the host. --network host and --pid "
        "host are reported as medium: they expose host-local services and processes but not the "
        "filesystem. These are declared "
        "capabilities; AgentShield cannot tell whether the image abuses them. High "
        "confidence: the flags are explicit."
    )
    recommendation = (
        "Drop --privileged, added capabilities and the engine socket, mount only the project "
        "directory read-only, and use a "
        "published port instead of host networking."
    )

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for server in ctx.config.servers:
            run = parse_docker_run(server)
            if run is None:
                continue
            for message, option, severity in self._problems(run):
                yield self.make_finding(
                    ctx,
                    pointer=server.field_pointer("args", option.index),
                    server=server,
                    message=f"Server {server.name!r} {message}",
                    evidence=f"{option.name}:{option.value}",
                    severity=severity,
                )

    @staticmethod
    def _problems(run: DockerRun) -> Iterator[tuple[str, DockerOption, Severity | None]]:
        for option in run.options:
            value = (option.value or "").strip()
            if option.name == "--privileged" and value.lower() != "false":
                yield "runs a container with --privileged", option, None
            elif option.name in {"-v", "--volume", "--mount"}:
                mount_type, source = (
                    _mount_source(value)
                    if option.name == "--mount"
                    else ("bind", _volume_source(value))
                )
                if mount_type == "bind" and _is_host_root(source):
                    yield "bind-mounts the host root into a container", option, None
                elif mount_type == "bind" and source.endswith(_ENGINE_SOCKETS):
                    yield "gives a container control of the container engine", option, None
            elif option.name == "--cap-add" and value.upper() in _BROAD_CAPABILITIES:
                yield "gives a container capabilities that allow host access", option, None
            elif option.name == "--pid" and value.lower() == "host":
                yield "shares the host process namespace with a container", option, Severity.MEDIUM
            elif option.name in {"--network", "--net"} and value.lower() == "host":
                yield "shares the host network with a container", option, Severity.MEDIUM
