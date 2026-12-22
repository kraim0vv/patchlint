"""Reporting engines for PatchLint: Terminal (Rich), JSON, and standalone HTML."""

from __future__ import annotations

import html
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from patchlint.models import Finding, ScanReport, Severity
from patchlint.templates import HTML_REPORT_TEMPLATE


class BaseReporter:
    """Base interface for all report generators."""

    def render(self, report: ScanReport, destination: str | None = None) -> str:
        """Render report and optionally write to destination file.

        Returns string representation of report.
        """
        raise NotImplementedError


class ConsoleReporter(BaseReporter):
    """Terminal reporter using Rich for interactive terminal output."""

    def __init__(self, console: Console | None = None, show_remediation: bool = True) -> None:
        self.console = console or Console()
        self.show_remediation = show_remediation

    def render(self, report: ScanReport, destination: str | None = None) -> str:
        s = report.summary

        # 1. Summary Header Panel
        header_text = Text()
        header_text.append(" Target: ", style="bold cyan")
        header_text.append(f"{s.target_url}\n", style="bold white")
        header_text.append(" Duration: ", style="bold cyan")
        header_text.append(f"{s.duration_seconds:.2f}s | ", style="white")
        header_text.append("Requests: ", style="bold cyan")
        header_text.append(f"{s.total_requests} | ", style="white")
        header_text.append("Findings: ", style="bold cyan")
        header_text.append(f"{s.total_findings}\n", style="bold yellow")
        header_text.append(" Completed: ", style="bold cyan")
        header_text.append(f"{s.end_time.strftime('%Y-%m-%d %H:%M:%S UTC')}", style="dim")

        self.console.print(
            Panel(
                header_text,
                title="[bold green]PatchLint DAST Security Audit Summary[/bold green]",
                border_style="green",
                expand=False,
            )
        )

        # 2. Severity Breakdown Table
        table = Table(title="Severity Breakdown", show_header=True, header_style="bold magenta")
        table.add_column("Severity", style="bold", width=12)
        table.add_column("Count", justify="right", width=8)
        table.add_column("Share", justify="right", width=10)

        for sev in Severity:
            count = s.counts_by_severity.get(sev.value, 0)
            share = (count / s.total_findings * 100) if s.total_findings > 0 else 0.0
            table.add_row(
                Text(f" {sev.value} ", style=sev.rich_color),
                str(count),
                f"{share:.1f}%",
            )

        self.console.print(table)
        self.console.print()

        # 3. Findings Details
        if not report.findings:
            self.console.print(
                Panel(
                    "[bold green]✔ Clean bill of health! No security issues found.[/bold green]",
                    border_style="green",
                )
            )
            return ""

        self.console.print(
            Text(f"DETAILED FINDINGS ({len(report.findings)})", style="bold underline")
        )
        self.console.print()

        for idx, finding in enumerate(report.findings, start=1):
            self._render_finding_panel(idx, finding)

        return ""

    def _render_finding_panel(self, index: int, finding: Finding) -> None:
        title_text = Text()
        title_text.append(f"#{index} ", style="dim")
        title_text.append(f"[{finding.severity.value}] ", style=finding.severity.rich_color)
        title_text.append(finding.title, style="bold white")

        body_elements: list[Any] = []

        # Category and Location
        cat_url = Text()
        cat_url.append("Category: ", style="bold cyan")
        cat_url.append(f"{finding.category.value}  |  ", style="white")
        cat_url.append("URL: ", style="bold cyan")
        cat_url.append(finding.url, style="blue underline")
        if finding.response_status:
            cat_url.append(f" (HTTP {finding.response_status})", style="yellow")
        self.console.print(cat_url)

        # Description
        desc_text = Text(f"\n{finding.description}\n", style="dim white")
        self.console.print(desc_text)

        # Evidence
        ev_panel = Panel(
            Text(finding.evidence, style="red"),
            title="[bold red]Evidence[/bold red]",
            border_style="red",
            expand=False,
        )
        self.console.print(ev_panel)

        # Remediation
        if self.show_remediation and finding.remediation:
            rem = finding.remediation
            rem_text = Text()
            rem_text.append("\n💡 Guidance:\n", style="bold yellow")
            rem_text.append(f"{rem.guidance}\n", style="white")
            self.console.print(rem_text)

            for example in rem.examples:
                self.console.print(
                    Text(f"▸ {example.title} ({example.language}):", style="bold cyan")
                )
                syntax = Syntax(
                    example.snippet.strip(),
                    example.language,
                    theme="monokai",
                    line_numbers=False,
                    word_wrap=True,
                )
                self.console.print(syntax)
                self.console.print()

            if rem.references:
                ref_text = Text("References:\n", style="bold dim")
                for ref in rem.references:
                    ref_text.append(f"  • {ref}\n", style="blue")
                self.console.print(ref_text)

        self.console.print("─" * 70)
        self.console.print()


class JsonReporter(BaseReporter):
    """JSON reporter for CI/CD pipelines and automated analysis."""

    def render(self, report: ScanReport, destination: str | None = None) -> str:
        data = report.to_dict()
        content = json.dumps(data, indent=2, ensure_ascii=False)
        if destination:
            _atomic_write(Path(destination), content)
        return content


class SarifReporter(BaseReporter):
    """Export findings as SARIF 2.1.0 for code scanning platforms."""

    def render(self, report: ScanReport, destination: str | None = None) -> str:
        rules: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        level_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        for finding in report.findings:
            rules.setdefault(finding.rule_id, {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.remediation.guidance},
                "properties": {"tags": [finding.category.value, finding.severity.value]},
            })
            result: dict[str, Any] = {
                "ruleId": finding.rule_id,
                "level": level_map[finding.severity],
                "message": {"text": f"{finding.description}\nEvidence: {finding.evidence}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": finding.url}}}],
                "properties": {"severity": finding.severity.value, "category": finding.category.value},
            }
            results.append(result)
        data = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "PatchLint", "version": "1.2.0", "rules": list(rules.values())}}, "results": results}],
        }
        content = json.dumps(data, indent=2, ensure_ascii=False)
        if destination:
            _atomic_write(Path(destination), content)
        return content


class FixesReporter(BaseReporter):
    """Build one consolidated copy-paste block from remediation examples found in results."""

    TARGETS = ("nginx", "caddy", "apache", "fastapi", "express")

    def render(self, report: ScanReport, destination: str | None = None) -> str:
        blocks: dict[str, list[str]] = {target: [] for target in self.TARGETS}
        for finding in report.findings:
            for example in finding.remediation.examples:
                language = example.language.lower()
                title = example.title.lower()
                target = next((name for name in self.TARGETS if name in language or name in title), None)
                if target and example.snippet.strip() not in blocks[target]:
                    blocks[target].append(example.snippet.strip())
        sections = ["# PatchLint fixes for findings from " + report.summary.target_url]
        for target in self.TARGETS:
            if blocks[target]:
                sections.append(f"\n## {target}\n```{target}\n" + "\n\n".join(blocks[target]) + "\n```")
        content = "\n".join(sections) + "\n"
        if destination:
            _atomic_write(Path(destination), content)
        return content


class HtmlReporter(BaseReporter):
    """HTML reporter creating standalone, self-contained interactive reports."""

    def render(self, report: ScanReport, destination: str | None = None) -> str:
        html_content = self._render_template(report)
        if destination:
            _atomic_write(Path(destination), html_content)
        return html_content

    def _render_template(self, report: ScanReport) -> str:
        try:
            from jinja2 import Template

            template_str = HTML_REPORT_TEMPLATE.read_text(encoding="utf-8")
            template = Template(template_str)
            return template.render(
                summary=report.summary,
                findings=report.findings,
            )
        except ImportError:
            # Fallback zero-dependency HTML generator if jinja2 is not installed
            return self._fallback_render(report)


def _atomic_write(destination: Path, content: str) -> None:
    """Write reports atomically so interrupted scans never leave a fake report."""
    destination = destination.expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".tmp",
        dir=destination.parent,
        text=True,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, destination)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise

    def _fallback_render(self, report: ScanReport) -> str:
        """Lightweight HTML generator when Jinja2 is unavailable."""
        s = report.summary
        findings_html = []

        for f in report.findings:
            snippets = []
            for ex in f.remediation.examples:
                snippets.append(
                    f"<div style='margin-top:8px;'><strong>{html.escape(ex.title)} ({html.escape(ex.language)}):</strong>"
                    f"<pre style='background:#030712;color:#38bdf8;padding:10px;border-radius:6px;'>"
                    f"<code>{html.escape(ex.snippet)}</code></pre></div>"
                )

            refs = "".join(
                f"<a href='{html.escape(r)}' target='_blank' style='color:#60a5fa;margin-right:10px;'>{html.escape(r)}</a>"
                for r in f.remediation.references
            )

            card = f"""
            <div style="background:#111827;border-left:5px solid {f.severity.hex_color};padding:20px;margin-bottom:15px;border-radius:8px;">
                <div style="display:flex;gap:8px;margin-bottom:8px;">
                    <span style="background:{f.severity.hex_color};color:#fff;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;">{f.severity.value}</span>
                    <span style="background:#1e293b;color:#94a3b8;padding:2px 8px;border-radius:4px;font-size:11px;">{html.escape(f.category.value)}</span>
                </div>
                <h3 style="color:#fff;margin:0 0 6px 0;">{html.escape(f.title)}</h3>
                <div style="color:#60a5fa;font-family:monospace;font-size:13px;margin-bottom:10px;">{html.escape(f.url)}</div>
                <p style="color:#d1d5db;font-size:14px;">{html.escape(f.description)}</p>
                <div style="background:#030712;color:#ef4444;padding:10px;border-radius:6px;margin:10px 0;font-family:monospace;font-size:13px;">
                    <strong>Evidence:</strong> {html.escape(f.evidence)}
                </div>
                <div style="background:rgba(30,41,59,0.5);padding:14px;border-radius:6px;margin-top:10px;">
                    <strong style="color:#38bdf8;">💡 Remediation:</strong>
                    <p style="color:#cbd5e1;white-space:pre-line;margin:6px 0;">{html.escape(f.remediation.guidance)}</p>
                    {''.join(snippets)}
                    <div style="margin-top:10px;font-size:12px;">{refs}</div>
                </div>
            </div>
            """
            findings_html.append(card)

        return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>PatchLint Report - {html.escape(s.target_url)}</title>
    <style>
        body {{ background:#0b0f19; color:#f3f4f6; font-family:-apple-system,sans-serif; margin:0; padding:25px; }}
        .wrap {{ max-width:1100px; margin:0 auto; }}
        .header {{ background:#111827; border:1px solid #1f2937; padding:25px; border-radius:10px; margin-bottom:25px; }}
    </style>
</head>
<body>
    <div class="wrap">
        <div class="header">
            <h1 style="margin:0 0 10px 0;">PatchLint DAST Security Audit</h1>
            <p style="margin:4px 0;color:#9ca3af;">Target: <strong style="color:#fff;">{html.escape(s.target_url)}</strong></p>
            <p style="margin:4px 0;color:#9ca3af;">Duration: {s.duration_seconds:.2f}s | Findings: {s.total_findings} | Requests: {s.total_requests}</p>
        </div>
        <div>{''.join(findings_html) if findings_html else '<p style="color:#10b981;">Clean scan! No issues found.</p>'}</div>
    </div>
</body>
</html>"""


def get_reporter(report_format: str, console: Console | None = None) -> BaseReporter:
    """Factory function for acquiring appropriate reporter."""
    fmt = report_format.lower()
    if fmt == "json":
        return JsonReporter()
    if fmt == "sarif":
        return SarifReporter()
    if fmt in {"fixes", "fix"}:
        return FixesReporter()
    if fmt == "html":
        return HtmlReporter()
    if fmt == "terminal" or fmt == "console":
        return ConsoleReporter(console=console)
    raise ValueError(f"Unsupported report format '{report_format}'. Supported: terminal, json, sarif, html, fixes")
