"""Rule engine: base class, registry and the built-in rules.

Importing this package registers every built-in rule. New rule modules must be imported
below so they are registered exactly once.
"""

from __future__ import annotations

from agentshield.findings import Finding
from agentshield.rules import config_issues as _config_issues  # noqa: F401 - registers rules
from agentshield.rules import execution as _execution  # noqa: F401 - registers rules
from agentshield.rules import filesystem as _filesystem  # noqa: F401 - registers rules
from agentshield.rules import network as _network  # noqa: F401 - registers rules
from agentshield.rules import secrets as _secrets  # noqa: F401 - registers rules
from agentshield.rules import source as _source  # noqa: F401 - registers rules
from agentshield.rules.base import (
    REGISTRY,
    DuplicateRuleError,
    Rule,
    RuleContext,
    RuleRegistry,
    register,
)

MAX_FINDINGS = 50_000
MAX_FINDING_CHARS = 20_000_000


class FindingBudget:
    """Limits how much one scan may report.

    Findings multiply (servers times calls in the source they share) and repeat server names,
    so a small repository could otherwise produce gigabytes of report.
    """

    def __init__(self) -> None:
        self.findings = MAX_FINDINGS
        self.chars = MAX_FINDING_CHARS

    def spent(self) -> bool:
        return self.findings <= 0 or self.chars <= 0

    def add(self, finding: Finding) -> None:
        self.findings -= 1
        self.chars -= len(finding.message) + len(finding.json_pointer) + len(finding.server or "")


def run_rules(
    ctx: RuleContext, rules: list[Rule] | None = None, budget: FindingBudget | None = None
) -> list[Finding]:
    """Run ``rules`` (default: all registered) on one file; findings sorted deterministically.

    Stops early when ``budget`` is spent; the caller has to report that.
    """
    budget = budget or FindingBudget()
    findings: list[Finding] = []
    for rule in rules if rules is not None else REGISTRY.all():
        for finding in rule.check(ctx):
            findings.append(finding)
            budget.add(finding)
            if budget.spent():
                break
        if budget.spent():
            break
    findings.sort(key=lambda f: f.sort_key())
    return findings


__all__ = [
    "REGISTRY",
    "DuplicateRuleError",
    "FindingBudget",
    "Rule",
    "RuleContext",
    "RuleRegistry",
    "register",
    "run_rules",
]
