"""Report renderers: text and JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import SEVERITIES, Rule, ScanResult
from .rules import RULES

FORMATS = ("text", "json")


def _url_count(count: int) -> str:
    return f"{count} URL" if count == 1 else f"{count} URLs"


def _finding_count(count: int) -> str:
    return f"{count} finding" if count == 1 else f"{count} findings"


def _evidence_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in evidence.items():
        if isinstance(value, str):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value)}")
    return "; ".join(parts)


def format_text(result: ScanResult) -> str:
    """Human readable report with a summary and one block per analyzed URL."""
    summary = result.summary()
    lines = [
        f"urlguard {__version__}: analyzed {_url_count(result.urls_analyzed)}, "
        f"{_finding_count(summary['total'])} "
        f"(critical {summary['critical']}, high {summary['high']}, "
        f"medium {summary['medium']}, low {summary['low']})"
    ]
    for url_result in result.results:
        lines.append("")
        lines.append(url_result.url)
        if not url_result.findings:
            lines.append("  risk: 0/100 (none) - no findings")
            continue
        lines.append(
            f"  risk: {url_result.risk_score}/100 ({url_result.risk_level}) - "
            f"{_finding_count(len(url_result.findings))}"
        )
        for finding in url_result.findings:
            lines.append("")
            lines.append(f"  [{finding.severity.upper()}] {finding.rule_id} {finding.title}")
            lines.append(f"    {finding.detail}")
            lines.append(f"    Evidence: {_evidence_text(finding.evidence)}")
            lines.append(f"    Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: ScanResult) -> dict[str, Any]:
    """Build the JSON report structure."""
    summary = result.summary()
    return {
        "tool": "urlguard",
        "version": __version__,
        "urls_analyzed": result.urls_analyzed,
        "summary": {
            "total": summary["total"],
            **{severity: summary[severity] for severity in SEVERITIES},
        },
        "results": [url_result.to_dict() for url_result in result.results],
    }


def format_json(result: ScanResult) -> str:
    return json.dumps(build_report(result), indent=2, ensure_ascii=False) + "\n"


def render(result: ScanResult, fmt: str) -> str:
    """Render a scan result in the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every rule with its fix."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
