"""Typer CLI entrypoint for VigilLint (`scan`, `report`, `init-policy`)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.text import Text

from . import __version__
from .code_scanner import scan_codebase
from .parsers import discover_and_parse
from .registry_intel import PackageMetadata, RegistryIntelClient
from .reporter import (
    DEFAULT_ACCENT,
    export_html_report,
    export_json_inventory,
    export_markdown_summary,
    render_terminal_summary,
    sanitize_accent_color,
)
from .rules_engine import VALID_FAIL_ON, VigilPolicy, evaluate_scan, extract_exact_version

app = typer.Typer(
    name="vigillint",
    help="AI Slopsquatting, Supply-Chain Risk, and License Policy Screening CLI.",
    add_completion=False,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(Text(f"VigilLint v{__version__}"))
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show VigilLint version and exit.",
    ),
) -> None:
    """VigilLint — Zero-server-cost supply-chain and license policy screening CLI."""


@app.command()
def scan(
    target: Path = typer.Argument(
        Path("."),
        exists=True,
        help="Path to project directory or manifest/source file to scan.",
    ),
    policy_file: Optional[Path] = typer.Option(
        None,
        "--policy",
        "-p",
        help="Explicit path to a trusted `.vigillint.json` policy file.",
    ),
    no_target_policy: bool = typer.Option(
        False,
        "--no-target-policy",
        help="Do not auto-load `.vigillint.json` from the scanned target directory (recommended in CI).",
    ),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Skip live PyPI/npm network queries (records offline registry omission as a coverage gap).",
    ),
    no_cache: bool = typer.Option(
        False,
        "--no-cache",
        help="Skip all cache I/O and query fresh public registry metadata.",
    ),
    cache_dir: Optional[Path] = typer.Option(
        None,
        "--cache-dir",
        help="Override local cache directory (defaults to user cache outside checkout).",
    ),
    json_out: Optional[Path] = typer.Option(
        None,
        "--json-out",
        help="Write JSON direct-declaration inventory and findings to this file.",
    ),
    html_out: Optional[Path] = typer.Option(
        None,
        "--html-out",
        help="Write printable white-label HTML screening report to this file.",
    ),
    md_out: Optional[Path] = typer.Option(
        None,
        "--md-out",
        help="Write literal-escaped Markdown PR summary to this file.",
    ),
    fail_on: Optional[str] = typer.Option(
        None,
        "--fail-on",
        help="Override policy fail threshold: CRITICAL, HIGH, MEDIUM, LOW, or NONE.",
    ),
    fail_on_incomplete: bool = typer.Option(
        False,
        "--fail-on-incomplete",
        help="Fail closed (exit code 1) if scan coverage gaps occur.",
    ),
    org: str = typer.Option(
        "Engineering Security Review",
        "--org",
        help="Organization header for white-label HTML report.",
    ),
    accent: str = typer.Option(
        DEFAULT_ACCENT,
        "--accent",
        help="Hex accent color (#RRGGBB) for white-label HTML report.",
    ),
) -> None:
    """Scan a repository for supply-chain risks, license policy violations, and unsafe AI code patterns."""
    if policy_file is not None:
        resolved_policy_path: Path | None = policy_file
    elif no_target_policy:
        resolved_policy_path = None
    else:
        resolved_policy_path = (target if target.is_dir() else target.parent) / ".vigillint.json"

    try:
        policy = VigilPolicy.load(resolved_policy_path, explicit=(policy_file is not None))
    except (ValueError, TypeError) as exc:
        console.print(Text(f"Policy configuration error: {exc}", style="bold red"))
        raise typer.Exit(code=2)

    if fail_on:
        f_up = fail_on.upper()
        if f_up not in VALID_FAIL_ON:
            console.print(Text(f"Invalid --fail-on value '{fail_on}'.", style="bold red"))
            raise typer.Exit(code=2)
        policy.fail_on_severity = f_up
    if fail_on_incomplete:
        policy.fail_on_incomplete = True

    safe_accent = sanitize_accent_color(accent)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        t1 = progress.add_task("Parsing dependency manifests...", total=None)
        parse_res = discover_and_parse(target)
        progress.update(t1, completed=1)

        t2 = progress.add_task("Scanning source code (AST & secret/telemetry rules)...", total=None)
        code_res = scan_codebase(target)
        progress.update(t2, completed=1)

        registry_meta: dict[tuple[str, str, str | None], PackageMetadata] = {}
        public_deps = [d for d in parse_res.dependencies if d.is_public_registry_queryable]
        if public_deps and not offline:
            t3 = progress.add_task(
                f"Querying public PyPI/npm metadata for {len(public_deps)} dependencies...", total=None
            )
            client = RegistryIntelClient(cache_dir=cache_dir, use_cache=not no_cache)
            query_tuples = [
                (d.ecosystem, d.normalized_name, extract_exact_version(d))
                for d in public_deps
            ]
            registry_meta = asyncio.run(client.fetch_many(query_tuples))
            progress.update(t3, completed=1)

    all_gaps = list(parse_res.coverage_gaps) + list(code_res.coverage_gaps)
    report = evaluate_scan(
        project_name=target.name,
        dependencies=parse_res.dependencies,
        registry_metadata=registry_meta,
        code_findings=code_res.findings,
        files_scanned=code_res.files_scanned,
        policy=policy,
        coverage_gaps=all_gaps,
    )

    render_terminal_summary(report, console=console)

    if json_out:
        export_json_inventory(report, json_out)
        console.print(Text(f"JSON inventory written to {json_out}", style="dim"))

    if html_out:
        export_html_report(report.to_dict(), html_out, org_name=org, brand_accent=safe_accent)
        console.print(Text(f"HTML screening report written to {html_out}", style="dim"))

    if md_out:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(export_markdown_summary(report), encoding="utf-8")
        console.print(Text(f"Markdown summary written to {md_out}", style="dim"))

    if not report.gate_passed:
        raise typer.Exit(code=1)


@app.command()
def report(
    input_json: Path = typer.Argument(
        ...,
        exists=True,
        resolve_path=True,
        help="Path to a VigilLint JSON inventory file generated by `vigillint scan --json-out`.",
    ),
    html_out: Path = typer.Option(
        Path("vigillint_report.html"),
        "--html-out",
        "-o",
        help="Destination path for the white-label HTML screening report.",
    ),
    org: str = typer.Option(
        "Engineering Security Review",
        "--org",
        help="Organization name displayed on the white-label report.",
    ),
    accent: str = typer.Option(
        DEFAULT_ACCENT,
        "--accent",
        help="Primary brand hex accent color (#RRGGBB).",
    ),
) -> None:
    """Render a white-label, print-ready HTML screening report from a saved JSON inventory."""
    try:
        data = json.loads(input_json.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        console.print(Text(f"Failed to read JSON report: {exc}", style="bold red"))
        raise typer.Exit(code=2)

    export_html_report(data, html_out, org_name=org, brand_accent=sanitize_accent_color(accent))
    console.print(Text(f"White-label screening report generated: {html_out}", style="bold green"))


@app.command("init-policy")
def init_policy(
    output: Path = typer.Option(
        Path(".vigillint.json"),
        "--output",
        "-o",
        help="Path where the default policy file will be created.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite an existing policy file.",
    ),
) -> None:
    """Create a customizable `.vigillint.json` policy file in the current repository."""
    if output.exists() and not force:
        console.print(
            Text(f"Policy file already exists at {output}. Use --force to overwrite.", style="yellow")
        )
        raise typer.Exit(code=1)

    policy = VigilPolicy()
    output.write_text(policy.to_json() + "\n", encoding="utf-8")
    console.print(Text(f"Initialized VigilLint policy: {output}", style="bold green"))


@app.command("inventory")
def inventory_command(
    target: Path = typer.Argument(Path("."), exists=True, file_okay=False),
    json_out: Path = typer.Option(..., "--json-out", help="Write local package and module inventory."),
    graph: bool = typer.Option(False, "--graph", help="Resolve local lockfile edges and report uncertain references."),
    imports: bool = typer.Option(False, "--imports", help="Count JS/TS module references using the imports extra."),
    policy: Optional[Path] = typer.Option(None, "--policy", help="Explicit license policy for npm lock entries."),
    fail_on_blocked: bool = typer.Option(False, "--fail-on-blocked", help="Exit 1 for a blocked lockfile license."),
) -> None:
    """Inventory npm, uv and Poetry lock entries offline, including indirect packages."""
    from .inventory import inventory

    try:
        data = inventory(target, VigilPolicy.load(policy, explicit=policy is not None), imports, graph)
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except (ValueError, OSError) as exc:
        console.print(Text(f"Inventory error: {exc}", style="bold red"))
        raise typer.Exit(code=2)
    blocked = data["license_counts"].get("BLOCKED", 0)
    console.print(Text(
        f"{len(data['entries'])} lock entries, {blocked} blocked license labels, "
        f"{data['source_files_parsed']} source files, {len(data['coverage_gaps'])} coverage gaps."
    ))
    if data["coverage_gaps"] or (fail_on_blocked and blocked):
        raise typer.Exit(code=1)
