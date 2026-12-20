"""Shared helpers for the urlguard test suite."""

from urlguard.engine import analyze_url
from urlguard.parser import parse_url


def parsed(url):
    """Parse one URL string."""
    return parse_url(url)


def analyze(url):
    """Analyze one URL and return its UrlResult."""
    return analyze_url(url)


def ids(url):
    """Return the sorted rule IDs for one URL."""
    return [finding.rule_id for finding in analyze_url(url).findings]


def findings(url):
    """Return the findings for one URL."""
    return list(analyze_url(url).findings)
