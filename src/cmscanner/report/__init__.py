"""Report writers: console, JSON, Markdown, SARIF."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from cmscanner.models import ScanResult, Severity

_SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def render_console(result: ScanResult, *, verbose: bool = False) -> None:
    console = Console()
    console.print(f"[bold]Target[/bold]: {result.target.url}")
    cms_line = result.cms.value + (f" {result.cms_version}" if result.cms_version else "")
    console.print(f"[bold]CMS[/bold]: {cms_line}")
    console.print(
        f"[bold]Duration[/bold]: {result.duration_seconds:.1f}s  "
        f"[bold]Findings[/bold]: {len(result.findings)}"
    )
    console.print()

    table = Table(show_lines=False, header_style="bold")
    table.add_column("Sev", width=8)
    table.add_column("Title")
    table.add_column("Conf", width=8)
    table.add_column("Evidence", overflow="fold")

    for finding in result.sorted_findings():
        if finding.severity is Severity.INFO and not verbose:
            # Still show inventory/detection collapsed
            evidence = finding.evidence or ""
        else:
            evidence = finding.evidence or ""
        table.add_row(
            f"[{_SEV_STYLE[finding.severity]}]{finding.severity.value}[/{_SEV_STYLE[finding.severity]}]",
            finding.title,
            finding.confidence,
            evidence[:120],
        )
    console.print(table)

    max_sev = result.max_severity()
    if max_sev and max_sev.rank >= Severity.HIGH.rank:
        console.print(f"\n[bold red]Max severity: {max_sev.value}[/bold red]")
    else:
        console.print("\n[green]No high or critical findings.[/green]")


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def render_markdown(result: ScanResult) -> str:
    lines: list[str] = []
    lines.append(f"# CMScanner report — {result.target.url}")
    lines.append("")
    lines.append(f"- **CMS:** {result.cms.value} {result.cms_version or ''}".rstrip())
    lines.append(f"- **Started:** {result.started_at}")
    lines.append(f"- **Finished:** {result.finished_at}")
    lines.append(f"- **Duration:** {result.duration_seconds:.1f}s")
    lines.append(f"- **Scanner:** cmscanner {result.scanner_version}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    counts = result.to_dict()["summary"]["by_severity"]
    lines.append("| Severity | Count |")
    lines.append("|---|---:|")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {sev} | {counts[sev]} |")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    lines.append("| Severity | Title | Component | Confidence | Evidence |")
    lines.append("|---|---|---|---|---|")
    for f in result.sorted_findings():
        ev = (f.evidence or "").replace("|", "\\|").replace("\n", " ")
        component = (f.component or "—").replace("|", "\\|")
        title = f.title.replace("|", "\\|")
        lines.append(
            f"| {f.severity.value} | {title} | {component} | {f.confidence} | {ev[:160]} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_sarif(result: ScanResult) -> str:
    """Minimal SARIF 2.1.0 for GitHub code scanning style ingestion."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for idx, finding in enumerate(result.sorted_findings()):
        rule_id = finding.category.upper().replace("-", "_")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding.category,
                "shortDescription": {"text": f"CMScanner {finding.category} checks"},
            }
        level = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }[finding.severity]
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{finding.title}. {finding.evidence or ''}".strip()},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.url or result.target.url},
                        }
                    }
                ],
                "properties": {
                    "confidence": finding.confidence,
                    "cms": finding.cms.value,
                    "component": finding.component,
                    "cve": finding.cve,
                    "index": idx,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CMScanner",
                        "informationUri": "https://github.com/teal33t/CMScanner",
                        "version": result.scanner_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def write_report(
    result: ScanResult, fmt: str, path: str | None, *, verbose: bool = False
) -> str | None:
    if fmt == "console":
        render_console(result, verbose=verbose)
        return None
    payload = {
        "json": render_json,
        "markdown": render_markdown,
        "sarif": render_sarif,
    }[fmt](result)
    if path:
        Path(path).write_text(payload, encoding="utf-8")
        return path
    return payload
