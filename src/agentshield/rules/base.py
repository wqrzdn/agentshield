"""Rule base class, per-file context and the rule registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from typing import ClassVar

from agentshield.credentials import redact_known
from agentshield.errors import AgentShieldError
from agentshield.findings import Confidence, Finding, Severity, compute_fingerprint
from agentshield.model import ConfigFile, ServerConfig
from agentshield.parsing import Span


@dataclass(frozen=True, slots=True)
class RuleContext:
    """What a rule sees: one loaded config file and the name to report it under."""

    config: ConfigFile
    display_path: str
    """Path shown in findings and used in fingerprints (posix style, relative to scan root)."""


class Rule(ABC):
    """A modular check. Subclasses set the class attributes and implement :meth:`check`."""

    id: ClassVar[str]
    title: ClassVar[str]
    severity: ClassVar[Severity]
    confidence: ClassVar[Confidence]
    description: ClassVar[str]
    rationale: ClassVar[str]
    """Why this severity and confidence were chosen."""
    recommendation: ClassVar[str]

    @abstractmethod
    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        """Yield findings for one config file. Must never execute scanned content."""

    def make_finding(
        self,
        ctx: RuleContext,
        *,
        pointer: str,
        message: str,
        evidence: str,
        server: ServerConfig | None = None,
        span: Span | None = None,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
    ) -> Finding:
        """Build a located finding. The location comes from ``span`` or from ``pointer``
        (preferring the key span, which is where a reader looks first). ``evidence`` must
        be non-secret (redacted); it feeds the fingerprint. Credentials in a known format are
        redacted wherever they appear in the finding."""
        if span is None:
            location = ctx.config.location(pointer)
            if location is not None:
                span = location.key or location.value
        line, column = (span.start.line, span.start.column) if span is not None else (1, 1)
        return Finding(
            rule_id=self.id,
            severity=severity or self.severity,
            confidence=confidence or self.confidence,
            message=redact_known(message),
            file=ctx.display_path,
            line=line,
            column=column,
            json_pointer=redact_known(pointer),
            server=redact_known(server.name) if server is not None else None,
            project=redact_known(server.project) if server and server.project else None,
            recommendation=self.recommendation,
            fingerprint=compute_fingerprint(self.id, ctx.display_path, pointer, evidence),
        )


class DuplicateRuleError(AgentShieldError):
    """Two rules tried to register the same ID."""


class RuleRegistry:
    """Holds rules by ID and refuses duplicates."""

    def __init__(self) -> None:
        self._rules: dict[str, Rule] = {}

    def register(self, rule: Rule) -> Rule:
        if rule.id in self._rules:
            raise DuplicateRuleError(
                f"rule ID {rule.id} is already registered by {type(self._rules[rule.id]).__name__}",
                hint="give each rule a unique ID",
            )
        self._rules[rule.id] = rule
        return rule

    def get(self, rule_id: str) -> Rule | None:
        return self._rules.get(rule_id)

    def all(self) -> list[Rule]:
        """All rules sorted by ID."""
        return [self._rules[key] for key in sorted(self._rules)]

    def __len__(self) -> int:
        return len(self._rules)


REGISTRY = RuleRegistry()


def register(cls: type[Rule]) -> type[Rule]:
    """Class decorator: instantiate ``cls`` and add it to the global registry."""
    REGISTRY.register(cls())
    return cls
