"""Output formatters: table, JSON, Markdown (GitHub PR/summary), SARIF 2.1.0, GitHub annotations."""

from __future__ import annotations

import json
from typing import Any

from authlint import __version__
from authlint.models import ScanReport
from authlint.rules import RULE_CATALOG

_SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

_GITHUB_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "notice",
}


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def render_table(report: ScanReport) -> str:
    """Render a concise terminal-friendly findings table."""
    counts = report.summary_counts()
    lines = [
        f"Authlint v{__version__} | Mode: {report.mode} | Model: {report.model}",
        f"Target: {report.target} | Files: {report.files_scanned} | "
        f"Slices: {report.slices_analyzed} | Time: {report.duration_seconds:.2f}s",
        (
            f"Summary: {len(report.findings)} finding(s) "
            f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, "
            f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']})"
        ),
        "",
    ]
    if not report.findings:
        lines.append("PASS: No authorization or business-logic issues detected.")
        return "\n".join(lines)

    for idx, f in enumerate(report.findings, start=1):
        lines.append(
            f"{idx}. [{f.severity}] {f.rule_id} ({f.cwe}) — {f.title} [{f.source}/{f.confidence}]"
        )
        lines.append(f"   Location: {f.file_path}:{f.line} | Route: {f.route} ({f.handler})")
        lines.append(f"   Detail:   {f.detail}")
        if f.remediation:
            lines.append(f"   Fix:      {f.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip()


def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def render_markdown(report: ScanReport) -> str:
    counts = report.summary_counts()
    status = "FAIL" if report.findings else "PASS"
    lines = [
        "## Authlint Authorization Review",
        "",
        (
            f"**{status}** — `{len(report.findings)}` finding(s) across "
            f"`{report.slices_analyzed}` endpoint slice(s) "
            f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, "
            f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}) · "
            f"mode=`{report.mode}` · model=`{report.model}` · "
            f"`{report.duration_seconds:.2f}s`"
        ),
        "",
    ]
    if not report.findings:
        lines.append("No authorization or business-logic issues detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Rule | CWE | Severity | Location | Route | Source | Finding |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for f in report.findings:
        lines.append(
            f"| `{_escape_md(f.rule_id)}` | `{_escape_md(f.cwe)}` | `{f.severity}` | "
            f"`{_escape_md(f.file_path)}:{f.line}` | `{_escape_md(f.route)}` | "
            f"`{_escape_md(f.source)}` | {_escape_md(f.title)} |"
        )
    return "\n".join(lines)


def render_sarif(report: ScanReport) -> str:
    """Render SARIF 2.1.0 compatible with GitHub Code Scanning."""
    rules_list: list[dict[str, Any]] = []
    for rule_id, meta in sorted(RULE_CATALOG.items()):
        rules_list.append(
            {
                "id": rule_id,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["remediation"]},
                "defaultConfiguration": {
                    "level": _SARIF_LEVEL_MAP.get(meta["severity"], "warning")
                },
                "properties": {
                    "tags": ["security", "authorization", meta["cwe"]],
                    "cwe": meta["cwe"],
                },
            }
        )

    results: list[dict[str, Any]] = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"{f.title} ({f.route}): {f.detail}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "cwe": f.cwe,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "source": f.source,
                    "route": f.route,
                    "handler": f.handler,
                    "remediation": f.remediation,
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
                        "name": "Authlint",
                        "version": __version__,
                        "informationUri": "https://github.com/rajshah001/authlint",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def _escape_github_message(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_github_property(text: str) -> str:
    return _escape_github_message(text).replace(":", "%3A").replace(",", "%2C")


def render_github(report: ScanReport) -> str:
    """Render GitHub Actions workflow commands for inline annotations."""
    lines: list[str] = []
    for f in report.findings:
        level = _GITHUB_LEVEL_MAP.get(f.severity, "warning")
        path = _escape_github_property(f.file_path)
        title = _escape_github_property(f"{f.rule_id}: {f.title}")
        message = _escape_github_message(f"{f.route}: {f.detail}")
        lines.append(f"::{level} file={path},line={f.line},title={title}::{message}")
    return "\n".join(lines)
