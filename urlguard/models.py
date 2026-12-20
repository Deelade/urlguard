"""Data models shared by the urlguard modules."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 10, "low": 3}
RISK_LEVELS = ("none", "low", "medium", "high", "critical")
RISK_LEVEL_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

DEFANG_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
_SCHEME_RE = re.compile(r"(?i)^(https?|ftp)(://)")


class UrlError(Exception):
    """Raised when an input cannot be parsed or a file cannot be read."""


def defang_host(host: str) -> str:
    """Replace dots in a host name with ``[.]`` so it cannot be clicked."""
    return (host or "").replace(".", "[.]")


def defang_url(url: str) -> str:
    """Return a defanged copy of a URL (``hxxp`` scheme, ``[.]`` dots)."""
    text = (url or "").strip()
    match = _SCHEME_RE.match(text)
    if match:
        scheme = match.group(1).lower()
        replaced = DEFANG_SCHEMES.get(scheme, scheme)
        return replaced + "://" + text[match.end():].replace(".", "[.]")
    return text.replace(".", "[.]")


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class ParsedURL:
    """Normalized pieces of one input URL, parsed offline."""

    raw: str
    defanged: str
    scheme: str
    host: str
    host_defanged: str
    registered_domain: str
    labels: tuple[str, ...]
    port: int | None
    path: str
    query: str
    fragment: str
    userinfo: str
    has_scheme: bool
    is_ip: bool
    netloc: str
    at_count: int
    has_backslash: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "host": self.host_defanged,
            "registered_domain": defang_host(self.registered_domain),
            "labels": list(self.labels),
            "port": self.port,
            "path": self.path,
            "query": self.query,
            "fragment": self.fragment,
            "has_userinfo": bool(self.userinfo),
            "has_scheme": self.has_scheme,
            "is_ip": self.is_ip,
        }


@dataclass(frozen=True)
class Finding:
    """One rule hit on one URL."""

    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class UrlResult:
    """Analysis of one URL: parsed parts, findings, score and risk level."""

    url: str
    risk_score: int
    risk_level: str
    parsed: ParsedURL
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "parsed": self.parsed.to_dict(),
            "findings": [finding.to_dict() for finding in self.findings],
        }


@dataclass(frozen=True)
class ScanResult:
    """Result of analyzing a batch of URLs."""

    urls_analyzed: int
    results: tuple[UrlResult, ...] = field(default_factory=tuple)

    @property
    def findings(self) -> tuple[Finding, ...]:
        collected: list[Finding] = []
        for result in self.results:
            collected.extend(result.findings)
        return tuple(collected)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": 0}
        for severity in SEVERITIES:
            counts[severity] = 0
        for finding in self.findings:
            counts["total"] += 1
            counts[finding.severity] += 1
        return counts
