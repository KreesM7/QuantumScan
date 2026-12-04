"""QuantumScan command line."""

from __future__ import annotations

import json
import logging
import os
import sys
import traceback
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from itertools import groupby
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TaskID, TextColumn
from rich.table import Table
from rich.text import Text

from . import __version__
from .inventory import ScanStats, make_baseline, parse_kinds, read_baseline, scan_local
from .models import SEVERITIES, Finding, priority
from .report import migration, render
from .risk import RiskContext, assess
from .scanners.code_scanner import load_rules
from .scanners.tls_scanner import scan_tls
from .utils import write_utf8

app = typer.Typer(no_args_is_help=True, add_completion=False, pretty_exceptions_enable=False,
                  help="Inventory cryptography and prioritize post-quantum migration.")
rules_app = typer.Typer(no_args_is_help=True, help="Inspect or validate the detection rules.")
baseline_app = typer.Typer(no_args_is_help=True, help="Record findings for future comparisons.")
app.add_typer(rules_app, name="rules")
app.add_typer(baseline_app, name="baseline")


class Format(str, Enum):
    json = "json"
    csv = "csv"
    cbom = "cbom"
    sarif = "sarif"
    html = "html"


class Threshold(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


Quiet = Annotated[bool, typer.Option("--quiet", "-q", help="Suppress the console summary and progress.")]
Verbose = Annotated[bool, typer.Option("--verbose", "-v", help="Show diagnostics and tracebacks.")]
NoColor = Annotated[bool, typer.Option("--no-color", help="Disable terminal colors.")]
Level = Annotated[int | None, typer.Option(min=1, max=5)]
Lifetime = Annotated[int | None, typer.Option("--data-lifetime-years", min=0)]
Output = Annotated[Path | None, typer.Option("--output", "-o", help="Write the UTF-8 report here.")]
Excludes = Annotated[list[str] | None, typer.Option("--exclude", help="Repeat for additional ignore patterns.")]
Only = Annotated[str, typer.Option("--only", help="Comma-separated subset of code,certs,deps.")]
ReportFormat = Annotated[Format | None, typer.Option("--format", case_sensitive=False)]
FailOn = Annotated[Threshold | None, typer.Option("--fail-on", case_sensitive=False)]


@dataclass(frozen=True)
class Display:
    quiet: bool
    verbose: bool
    no_color: bool

    def console(self, stderr: bool = False) -> Console:
        return Console(stderr=stderr, no_color=self.no_color,
                       color_system=None if self.no_color else "auto", highlight=False)


@app.callback()
def global_options(ctx: typer.Context, quiet: Quiet = False, verbose: Verbose = False,
                   no_color: NoColor = False) -> None:
    ctx.obj = Display(quiet, verbose, no_color)


def display(ctx: typer.Context, quiet: bool, verbose: bool, no_color: bool) -> Display:
    inherited: Display = ctx.obj
    return Display(quiet or inherited.quiet, verbose or inherited.verbose, no_color or inherited.no_color)


@contextmanager
def guarded(options: Display) -> Iterator[None]:
    log = logging.getLogger("quantumscan")
    handler = logging.StreamHandler(sys.stderr)
    previous = log.level
    if options.verbose:
        log.addHandler(handler)
        log.setLevel(logging.DEBUG)
    try:
        yield
    except typer.Exit:
        raise
    except KeyboardInterrupt:
        typer.echo("Scan interrupted.", err=True)
        raise typer.Exit(130) from None
    except Exception as exc:
        if options.verbose:
            traceback.print_exc()
        else:
            message = " ".join(str(exc).splitlines()) or type(exc).__name__
            typer.echo(f"Error: {message}", err=True)
        raise typer.Exit(2) from None
    finally:
        if options.verbose:
            log.removeHandler(handler)
            log.setLevel(previous)
        handler.close()


def inventory(path: Path, only: str, exclude: list[str] | None, omitted: list[Path | None],
              context: dict[str, int | None], options: Display) -> tuple[list[Finding], int]:
    kinds = parse_kinds(only)
    console = options.console(stderr=True)
    progress = Progress(TextColumn("Scanning files"), BarColumn(), "{task.completed}/{task.total}",
                        console=console, transient=True, disable=options.quiet or not console.is_terminal)
    task: TaskID | None = None

    def update(complete: int, total: int) -> None:
        nonlocal task
        if total >= 100:
            if task is None:
                task = progress.add_task("scan", total=total)
            progress.update(task, completed=complete)

    stats = ScanStats()
    with progress:
        findings = scan_local(path, kinds, exclude or (), {p for p in omitted if p}, context, update, stats)
    if stats.files_scanned == 0 and path.is_dir():
        with os.scandir(path) as entries:
            if next(entries, None) is not None:
                typer.echo("Warning: no files were scanned in this non-empty directory.", err=True)
    return findings, stats.files_scanned


def show_console(findings: list[Finding], console: Console) -> None:
    counts = Counter(f.severity for f in findings)
    levels = [*reversed(SEVERITIES), "Info"]
    summary = "    ".join(f"{counts[level]} {level}" for level in levels)
    console.print(Panel(summary, title="QuantumScan", expand=False))
    if not findings:
        console.print("No findings.")
        return
    table = Table(title="Findings", show_lines=False)
    for heading in ("Severity", "File", "Line", "Rule", "Evidence"):
        table.add_column(heading, overflow="fold")
    ordered = sorted(findings, key=lambda f: (levels.index(f.severity), f.path, f.line, f.rule_id))
    for (level, path), group in groupby(ordered, key=lambda f: (f.severity, f.path)):
        for i, finding in enumerate(group):
            table.add_row(level if not i else "", Text(path) if not i else "", str(finding.line),
                          Text(finding.rule_id), Text(finding.snippet))
    console.print(table)
    seen: set[tuple[str, str]] = set()
    for f in findings:
        if f.asset_type not in {"certificate", "protocol", "library"} or not f.details:
            continue
        key = f.path, f.snippet
        if key in seen:
            continue
        seen.add(key)
        facts = Table(title=Text(f.path), show_header=False)
        facts.add_column()
        facts.add_column(overflow="fold")
        for k, v in f.details.items():
            if v is not None:
                facts.add_row(Text(k.replace("_", " ")), Text(v if isinstance(v, str) else
                                                              json.dumps(v, ensure_ascii=False)))
        console.print(facts)
    actions = migration(findings)[:10]
    if actions:
        console.print("Migration priorities", style="bold")
        for i, step in enumerate(actions, 1):
            console.print(Text(f"{i}. {step['action']} ({step['severity']}, {step['occurrences']} occurrences)"))


def publish(findings: list[Finding], fmt: Format | None, output: Path | None,
            fail_on: Threshold | None, options: Display, files_scanned: int | None = None) -> None:
    if fmt or output:
        body = render(findings, fmt.value if fmt else "json", files_scanned=files_scanned)
        if output:
            write_utf8(output, body)
        else:
            typer.echo(body.encode("utf-8"), nl=False)
    elif not options.quiet:
        show_console(findings, options.console())
    if fail_on:
        threshold = SEVERITIES.index(fail_on.value.title())
        if any(f.severity in SEVERITIES[threshold:] for f in findings):
            raise typer.Exit(1)


def risk_flags(sensitivity: int | None, exposure: int | None, lifetime: int | None) -> dict[str, int | None]:
    return {"sensitivity": sensitivity, "exposure": exposure, "data_lifetime_years": lifetime}


@app.command("scan", help="Scan code, certificates and dependency manifests under PATH.")
@app.command("certs", help="Inventory public certificates, dates, keys and signatures under PATH.")
def scan(ctx: typer.Context, path: Path, only: Only = "code,certs,deps", exclude: Excludes = None,
         sensitivity: Level = None, exposure: Level = None, data_lifetime_years: Lifetime = None,
         format: ReportFormat = None, output: Output = None, fail_on: FailOn = None,
         baseline: Path | None = None, quiet: Quiet = False, verbose: Verbose = False,
         no_color: NoColor = False) -> None:
    options = display(ctx, quiet, verbose, no_color)
    with guarded(options):
        if ctx.info_name == "certs":
            if only not in ("code,certs,deps", "certs"):
                raise ValueError("the certs command accepts only certificate inventory")
            only = "certs"
        if output and output.resolve() in {path.resolve(), baseline.resolve() if baseline else None}:
            raise ValueError("report destination must differ from the scan input and baseline")
        known = read_baseline(baseline) if baseline else set()
        found, scanned = inventory(path, only, exclude, [output, baseline],
                                   risk_flags(sensitivity, exposure, data_lifetime_years), options)
        publish([f for f in found if f.fingerprint not in known], format, output, fail_on, options, scanned)


@baseline_app.command("create")
def create_baseline(ctx: typer.Context, path: Path, output: Output = None,
                    only: Only = "code,certs,deps", exclude: Excludes = None,
                    quiet: Quiet = False, verbose: Verbose = False, no_color: NoColor = False) -> None:
    """Save the stable fingerprints of all findings in this scan."""
    options = display(ctx, quiet, verbose, no_color)
    destination = output or Path("baseline.json")
    with guarded(options):
        if destination.resolve() == path.resolve():
            raise ValueError("baseline destination must differ from the scan input")
        findings, _ = inventory(path, only, exclude, [destination], {}, options)
        write_utf8(destination, make_baseline(findings))
        if not options.quiet:
            typer.echo(f"Recorded {len({f.fingerprint for f in findings})} fingerprints in {destination}")


@app.command("tls")
def tls(ctx: typer.Context, endpoint: str, allow_private: bool = False,
        timeout: Annotated[float, typer.Option(min=0.01, max=60)] = 3.0,
        openssl: Annotated[bool, typer.Option("--openssl/--no-openssl")] = True,
        sensitivity: Level = None, exposure: Level = None, data_lifetime_years: Lifetime = None,
        format: ReportFormat = None, output: Output = None, fail_on: FailOn = None,
        baseline: Path | None = None, quiet: Quiet = False, verbose: Verbose = False,
        no_color: NoColor = False) -> None:
    """Observe TLS on one authorized HOST:PORT endpoint."""
    options = display(ctx, quiet, verbose, no_color)
    with guarded(options):
        if baseline and output and baseline.resolve() == output.resolve():
            raise ValueError("report destination must differ from the baseline")
        known = read_baseline(baseline) if baseline else set()
        context = RiskContext(sensitivity or 3, exposure or 3, data_lifetime_years or 0)
        findings = [assess(f, context) for f in scan_tls(endpoint, allow_private, timeout, enrich=openssl)
                    if f.fingerprint not in known]
        publish(sorted(findings, key=priority), format, output, fail_on, options)


@rules_app.command("list")
@rules_app.command("validate")
def rule_command(ctx: typer.Context, file: Path | None = None,
                 quiet: Quiet = False, verbose: Verbose = False, no_color: NoColor = False) -> None:
    """Read the packaged YAML catalogue or a file supplied with --file."""
    options = display(ctx, quiet, verbose, no_color)
    with guarded(options):
        rules = load_rules(file)
        if ctx.info_name == "validate":
            if not options.quiet:
                typer.echo(f"Validated {len(rules)} rules.")
        else:
            table = Table("Rule", "Algorithm", "Base severity", "Languages")
            for rule in rules:
                table.add_row(Text(rule.id), Text(rule.algorithm), rule.severity, ", ".join(rule.languages))
            options.console().print(table)


@app.command()
def version() -> None:
    """Show the installed QuantumScan version."""
    typer.echo(__version__)
