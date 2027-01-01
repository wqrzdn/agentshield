"""AS9xx rules: problems with the configuration file itself rather than its content."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable

from agentshield.findings import Confidence, Finding, Severity
from agentshield.model import AS902, ConfigFormat
from agentshield.rules.base import Rule, RuleContext, register

# ``~/.claude.json`` also holds private state. Only these places can hide a server, so a
# repeated key anywhere else in it must not reach a report.
_CLAUDE_JSON_SERVER_PLACES = re.compile(
    r"/mcpServers(/.*)?|/projects(/[^/]*(/mcpServers(/.*)?)?)?", re.DOTALL
)


@register
class DuplicateKeyRule(Rule):
    id = "AS901"
    title = "Duplicate JSON key"
    severity = Severity.LOW
    confidence = Confidence.HIGH
    description = (
        "An object contains the same key twice. JSON parsers disagree about which value "
        "wins (AgentShield keeps the last), so what the host application runs may differ "
        "from what a reviewer reads."
    )
    rationale = (
        "Low severity: duplicates are usually an editing mistake, but they can also hide a "
        "value from a reviewer, so this is more than informational. High confidence: the "
        "parser reports duplicates exactly."
    )
    recommendation = "Remove the duplicate key so the file has exactly one value."

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        seen: Counter[str] = Counter()
        private = ctx.config.format is ConfigFormat.CLAUDE_JSON
        for issue in ctx.config.document.issues:
            if issue.rule_id != self.id:
                continue
            if private and not _CLAUDE_JSON_SERVER_PLACES.fullmatch(issue.pointer):
                continue
            seen[issue.pointer] += 1
            yield self.make_finding(
                ctx,
                pointer=issue.pointer,
                message=issue.message,
                # Not the message: it holds line numbers, which change on reformatting.
                evidence=f"duplicate|{seen[issue.pointer]}",
                span=issue.span,
            )


@register
class UnrecognisedShapeRule(Rule):
    id = AS902
    title = "Unrecognised configuration shape"
    severity = Severity.INFO
    confidence = Confidence.HIGH
    description = (
        "A value in the file has a shape AgentShield does not understand (for example a "
        "server entry that is not an object, or an unknown transport type). It was "
        "skipped, so it was not audited."
    )
    rationale = (
        "Info severity: this is a coverage note, not a weakness. High confidence: the "
        "loader knows exactly which value it skipped."
    )
    recommendation = "Check the entry against the host application's documentation."

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for issue in ctx.config.issues:
            if issue.rule_id != self.id:
                continue
            yield self.make_finding(
                ctx,
                pointer=issue.pointer,
                message=issue.message,
                evidence=issue.message,
                span=issue.span,
            )
