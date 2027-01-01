"""Command-line interface: the ``scan``, ``rules`` and ``explain`` commands."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Annotated

import typer

from agentshield import __version__
from agentshield.baseline import apply_baseline, load_baseline
from agentshield.errors import AgentShieldError
from agentshield.reporters import (
    EXIT_USAGE,
    FAIL_ON_CHOICES,
    exit_code,
    printable,
    render_json,
    render_sarif,
    render_text,
)
from agentshield.rule_examples import EXAMPLES, display_text
from agentshield.rules import REGISTRY
from agentshield.scan import scan_path
from agentshield.suppressions import find_config, load_suppressions

FORMATS = ("text", "json", "sarif")

app = typer.Typer(
    name="agentshield",
    help="Static security auditing for AI agent and MCP configurations.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"agentshield {__version__}")
        raise typer.Exit(code=0)


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Show the version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Static security auditing for AI agent and MCP configurations."""


@app.command("rules")
def rules_command(
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """List every registered rule with its severity and confidence."""
    rules = REGISTRY.all()
    if as_json:
        payload = [
            {
                "id": rule.id,
                "title": rule.title,
                "severity": rule.severity.value,
                "confidence": rule.confidence.value,
                "description": rule.description,
                "rationale": rule.rationale,
                "recommendation": rule.recommendation,
            }
            for rule in rules
        ]
        typer.echo(json.dumps(payload, indent=2))
        return
    for rule in rules:
        typer.echo(f"{rule.id}  {rule.severity.value:<8} {rule.confidence.value:<7} {rule.title}")


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {printable(message)}", err=True)
    return typer.Exit(code=EXIT_USAGE)


@app.command("scan")
def scan_command(
    target: Annotated[Path, typer.Argument(help="Config file or directory to audit.")],
    *,
    output_format: Annotated[
        str, typer.Option("--format", "-f", help="Output format: text, json or sarif.")
    ] = "text",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to FILE.")
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on", help="Exit 1 at or above this severity: critical|high|medium|low|never."
        ),
    ] = "high",
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            help="Suppression file (.agentshield.toml). Default: nearest one above the target.",
        ),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            help="Earlier JSON report; only findings not in it are reported (by fingerprint).",
        ),
    ] = None,
) -> None:
    """Audit MCP / agent configuration files. Nothing in the target is executed."""
    if output_format not in FORMATS:
        raise _fail(f"--format must be one of {', '.join(FORMATS)}; got {output_format!r}")
    if fail_on not in FAIL_ON_CHOICES:
        raise _fail(f"--fail-on must be one of {', '.join(FAIL_ON_CHOICES)}; got {fail_on!r}")
    try:
        config_path = config if config is not None else find_config(target)
        if config is not None and not os.path.isfile(config):
            raise _fail(f"suppression config not found: {config}")
        suppressions = load_suppressions(config_path) if config_path else []
        result = scan_path(
            target,
            suppressions=suppressions,
            suppression_base=config_path.parent if config_path else None,
        )
        if baseline is not None:
            result = apply_baseline(result, load_baseline(baseline))
    except AgentShieldError as exc:
        raise _fail(str(exc)) from exc
    if output_format == "json":
        text = render_json(result)
    elif output_format == "sarif":
        text = render_sarif(result)
    else:
        text = render_text(result, color=output is None and sys.stdout.isatty())
    if output is not None:
        try:
            output.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        except OSError as exc:
            raise _fail(f"cannot write {output}: {exc.strerror or exc}") from exc
    else:
        typer.echo(_for_stdout(text.rstrip("\n")))
    raise typer.Exit(code=exit_code(result, fail_on))


def _for_stdout(text: str) -> str:
    """``text`` with characters stdout cannot encode as ``\\uXXXX``, which JSON reads back.

    Windows uses a legacy code page when output is piped, and server names can be any text.
    """
    encoding = sys.stdout.encoding or "utf-8"
    try:
        text.encode(encoding)
    except UnicodeEncodeError:
        return "".join(c if c.isascii() else json.dumps(c)[1:-1] for c in text)
    return text


def _indent(text: str) -> str:
    return "\n".join("  " + line for line in text.splitlines())


def _examples_json(rule_id: str) -> dict[str, dict[str, str]] | None:
    examples = EXAMPLES.get(rule_id)
    if examples is None:
        return None
    return {"bad": examples.bad.files, "good": examples.good.files}


@app.command("explain")
def explain_command(
    rule_id: Annotated[str, typer.Argument(help="Rule ID, e.g. AS101.")],
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Show what a rule detects, why it has its severity, and how to fix it."""
    wanted = rule_id.strip().upper()
    rule = next((r for r in REGISTRY.all() if r.id == wanted), None)
    if rule is None:
        known = ", ".join(r.id for r in REGISTRY.all())
        raise _fail(f"unknown rule {rule_id!r}; run `agentshield rules` (known: {known})")
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "id": rule.id,
                    "title": rule.title,
                    "severity": rule.severity.value,
                    "confidence": rule.confidence.value,
                    "description": rule.description,
                    "rationale": rule.rationale,
                    "recommendation": rule.recommendation,
                    "examples": _examples_json(rule.id),
                },
                indent=2,
            )
        )
        return
    typer.echo(f"{rule.id}: {rule.title}")
    typer.echo(f"Severity: {rule.severity.value}   Confidence: {rule.confidence.value}\n")
    typer.echo(f"What it detects:\n  {rule.description}\n")
    typer.echo(f"Why this severity/confidence:\n  {rule.rationale}\n")
    typer.echo(f"What to do:\n  {rule.recommendation}")
    examples = EXAMPLES.get(rule.id)
    if examples is not None:
        typer.echo(f"\nBad (triggers {rule.id}):")
        typer.echo(_indent(display_text(examples.bad)))
        typer.echo(f"\nGood (does not trigger {rule.id}):")
        typer.echo(_indent(display_text(examples.good)))


def main() -> None:
    """Console-script entry point."""
    app()
