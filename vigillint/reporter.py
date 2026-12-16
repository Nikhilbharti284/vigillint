"""Safe terminal Rich summary, JSON inventory, literal-escaped Markdown PR summary, and validated HTML report."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .rules_engine import ScanReport

HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
DEFAULT_ACCENT = "#0F766E"
MAX_MARKDOWN_CHARS = 60000

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "cyan",
}

GRADE_COLORS: dict[str, str] = {
    "A": "bold green",
    "B": "bold cyan",
    "C": "bold yellow",
    "D": "bold orange1",
    "F": "bold red",
}


def sanitize_accent_color(accent: str) -> str:
    """Validate accent color strictly as #RRGGBB to prevent CSS injection."""
    cleaned = accent.strip() if isinstance(accent, str) else ""
    return cleaned if HEX_COLOR_RE.match(cleaned) else DEFAULT_ACCENT


def escape_markdown_literal(value: str) -> str:
    """Render untrusted text safely for GitHub Markdown: neutralize links, images, mentions, HTML, and table breaks."""
    s = str(value).replace("\r", " ").replace("\n", " ")
    # Neutralize GitHub @mentions (insert zero-width space after @)
    s = s.replace("@", "@\u200b")
    for ch in ("\\", "|", "`", "[", "]", "(", ")", "!", "*", "_", "~"):
        s = s.replace(ch, f"\\{ch}")
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    s = re.sub(r"(?i)\b(https?|ftp)://", r"\1\://", s)
    s = re.sub(r"(?i)\bmailto:", r"mailto\:", s)
    s = re.sub(r"(?i)\bwww\.", r"www\.", s)
    return s


def render_terminal_summary(report: ScanReport, console: Console | None = None) -> None:
    """Render an executive Rich terminal report using safe Text objects for all untrusted strings."""
    con = console or Console()
    counts = report.severity_counts()
    grade_style = GRADE_COLORS.get(report.grade, "bold white")

    header = Text()
    header.append("Project: ", style="bold")
    header.append(report.project_name + "\n")
    header.append("Gate: ")
    header.append("PASS" if report.gate_passed else "FAIL", style="bold green" if report.gate_passed else "bold red")
    if report.coverage_gaps:
        header.append("  |  INCOMPLETE — grade and score withheld\n", style="bold yellow")
    else:
        header.append("  |  Grade: ")
        header.append(f" {report.grade} ", style=grade_style)
        header.append(f"  |  Risk Score: {report.risk_score}/100\n")
    header.append(
        f"Scanned: {report.dependencies_scanned} direct declarations, {report.files_scanned} source files"
    )
    if report.coverage_gaps:
        header.append(f"  |  Coverage Gaps: {len(report.coverage_gaps)}", style="bold yellow")
    header.append(
        f"\nFindings: {counts['CRITICAL']} Critical, {counts['HIGH']} High, "
        f"{counts['MEDIUM']} Medium, {counts['LOW']} Low",
        style="dim",
    )

    con.print(
        Panel(
            header,
            title=Text(f"VigilLint v{__version__} — Supply-Chain & License Screening", style="bold cyan"),
            border_style="cyan",
            expand=False,
        )
    )

    if report.coverage_gaps:
        con.print(Text(f"Coverage gaps ({len(report.coverage_gaps)}):", style="bold yellow"))
        for g in report.coverage_gaps[:10]:
            con.print(Text(f"  - {g}", style="yellow"))

    if not report.findings:
        if report.gate_passed and report.coverage_gaps:
            con.print(Text("Policy permits incomplete coverage. Review the gaps above.", style="yellow"))
        elif report.gate_passed:
            con.print(Text("No policy violations detected.", style="bold green"))
        else:
            con.print(Text("Gate FAILED due to incomplete scan coverage.", style="bold red"))
        return

    table = Table(
        title="Detected Findings",
        show_header=True,
        header_style="bold white on grey23",
        show_lines=True,
    )
    table.add_column("Severity", width=10, justify="center")
    table.add_column("Rule", width=12)
    table.add_column("Category", width=14)
    table.add_column("Location / Target", max_width=28)
    table.add_column("Finding & Remediation", ratio=1)

    for f in report.findings:
        sev_style = SEVERITY_COLORS.get(f.severity, "white")
        detail = Text()
        detail.append(f.title + "\n", style="bold")
        detail.append(f.description + "\n")
        detail.append(f"Fix: {f.recommendation}", style="dim")
        table.add_row(
            Text(f.severity, style=sev_style),
            Text(f.rule_id),
            Text(f.category),
            Text(f"{f.source_file}:{f.line_number}"),
            detail,
        )

    con.print(table)


def export_json_inventory(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return output_path


def export_html_report(
    report_data: dict[str, Any],
    output_path: Path,
    org_name: str = "Engineering Security Review",
    brand_accent: str = DEFAULT_ACCENT,
) -> Path:
    safe_accent = sanitize_accent_color(brand_accent)
    templates_dir = Path(__file__).resolve().parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("audit_report.html")
    rendered = template.render(
        report=report_data,
        org_name=org_name,
        brand_accent=safe_accent,
        tool_version=__version__,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(rendered, encoding="utf-8")
    return output_path


def export_markdown_summary(report: ScanReport) -> str:
    """Generate a bounded, literal-escaped GitHub PR comment reflecting the exact shared policy gate."""
    counts = report.severity_counts()
    gate_label = "PASS" if report.gate_passed else "FAIL"
    proj = escape_markdown_literal(report.project_name)

    rating = (
        "**INCOMPLETE** — grade and score withheld"
        if report.coverage_gaps else f"**Grade:** {report.grade} | **Risk Score:** {report.risk_score}/100"
    )
    lines = [
        f"## VigilLint Supply-Chain & License Screening — {gate_label}",
        "",
        f"**Project:** {proj} | {rating}",
        f"**Scanned:** {report.dependencies_scanned} direct declarations, {report.files_scanned} source files | **Coverage Gaps:** {len(report.coverage_gaps)}",
        "",
        "| Critical | High | Medium | Low | Total |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {len(report.findings)} |",
        "",
    ]

    if report.coverage_gaps:
        lines.append("### Coverage Gaps")
        for g in report.coverage_gaps[:10]:
            lines.append(f"- {escape_markdown_literal(g)}")
        if len(report.coverage_gaps) > 10:
            lines.append(f"- *...and {len(report.coverage_gaps) - 10} more coverage gap(s).*")
        lines.append("")

    if not report.findings:
        if report.gate_passed and report.coverage_gaps:
            lines.append("Policy permits incomplete coverage. Review the gaps above.")
        elif report.gate_passed:
            lines.append("All scanned direct declarations and source files passed VigilLint policy checks.")
        else:
            lines.append("**Gate FAILED** due to incomplete coverage (`fail_on_incomplete=true`).")
    else:
        lines.extend(
            [
                "### Top Findings",
                "",
                "| Severity | Rule | Location | Summary |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings[:25]:
            loc = escape_markdown_literal(f"{f.source_file}:{f.line_number}")
            title = escape_markdown_literal(f.title)
            rule = escape_markdown_literal(f.rule_id)
            lines.append(f"| **{f.severity}** | {rule} | {loc} | {title} |")
        if len(report.findings) > 25:
            lines.append(f"\n*...and {len(report.findings) - 25} more finding(s) in the full HTML/JSON report.*")

    lines.append(f"\n<sub>Generated locally by VigilLint v{__version__} (direct manifest screening; zero telemetry).</sub>")
    out = "\n".join(lines)
    if len(out) > MAX_MARKDOWN_CHARS:
        out = out[: MAX_MARKDOWN_CHARS - 64] + "\n\n*(Output truncated to fit GitHub PR comment limits.)*"
    return out
