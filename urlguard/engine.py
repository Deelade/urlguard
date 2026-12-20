"""URL loading, analysis and batch scanning."""

from __future__ import annotations

from pathlib import Path

from .models import SEVERITY_RANK, ScanResult, UrlError, UrlResult
from .parser import parse_url
from .rules import evaluate, risk_level, risk_score


def analyze_url(raw: str) -> UrlResult:
    """Parse and evaluate one URL, with findings sorted by severity then rule ID."""
    parsed = parse_url(raw)
    findings = evaluate(parsed)
    findings.sort(key=lambda finding: (-SEVERITY_RANK[finding.severity], finding.rule_id))
    score = risk_score(findings)
    return UrlResult(
        url=parsed.defanged,
        risk_score=score,
        risk_level=risk_level(score, findings),
        parsed=parsed,
        findings=tuple(findings),
    )


def parse_url_lines(lines: list[str], label: str = "input") -> list[str]:
    """Collect URL lines, skipping blank lines and ``#`` comments."""
    urls: list[str] = []
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        urls.append(text)
    return urls


def scan_urls(urls: list[str] | tuple[str, ...]) -> ScanResult:
    """Analyze a batch of URL strings, removing exact duplicates."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in urls:
        text = (raw or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        cleaned.append(text)
    if not cleaned:
        raise UrlError("no URLs to analyze")

    results: list[UrlResult] = []
    for index, raw in enumerate(cleaned, 1):
        try:
            results.append(analyze_url(raw))
        except UrlError as exc:
            raise UrlError(f"URL {index}: {exc}") from exc
    return ScanResult(urls_analyzed=len(results), results=tuple(results))


def load_url_file(path: str | Path) -> list[str]:
    """Read a UTF-8 URL list file, one URL per line; ``#`` starts a comment."""
    root = Path(path)
    if not root.exists():
        raise UrlError(f"{root.as_posix()}: no such file")
    if root.is_dir():
        raise UrlError(f"{root.as_posix()}: is a directory, not a URL list file")
    try:
        text = root.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise UrlError(f"{root.as_posix()}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise UrlError(f"{root.as_posix()}: cannot read file: {exc.strerror or exc}") from exc
    return parse_url_lines(text.splitlines(), root.as_posix())
