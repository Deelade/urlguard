"""Detection rules and risk scoring for urlguard."""

from __future__ import annotations

import re

from .models import (
    Finding,
    ParsedURL,
    RISK_LEVEL_RANK,
    Rule,
    SEVERITY_RANK,
    SEVERITY_WEIGHT,
    defang_host,
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "zip", "mov", "top", "xyz", "click", "link", "tk", "ml", "ga", "cf", "gq",
        "work", "buzz", "cam", "rest", "icu",
    }
)

SHORTENER_HOSTS: frozenset[str] = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
        "rb.gy", "shorturl.at",
    }
)

CREDENTIAL_WORDS: tuple[str, ...] = (
    "login", "signin", "sign-in", "verify", "account", "password", "secure",
    "update", "wallet", "billing",
)
CREDENTIAL_RE = re.compile(r"\b(" + "|".join(re.escape(word) for word in CREDENTIAL_WORDS) + r")\b")

DOCUMENT_EXTENSIONS: tuple[str, ...] = (
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg",
    "jpeg", "png", "gif", "csv",
)
EXECUTABLE_EXTENSIONS: tuple[str, ...] = (
    "exe", "scr", "bat", "cmd", "com", "pif", "js", "vbs", "jar", "msi", "ps1",
    "hta", "lnk", "apk", "dll", "cpl", "reg", "wsf",
)
ARCHIVE_EXTENSIONS: tuple[str, ...] = ("zip", "rar", "7z", "iso", "img", "cab", "gz", "tgz", "tar")
DOWNLOAD_EXTENSIONS: tuple[str, ...] = EXECUTABLE_EXTENSIONS + ARCHIVE_EXTENSIONS

REPEATED_ENCODING_RE = re.compile(r"%25(?:25)?[0-9a-f]{2}")
DIGIT_RUN_RE = re.compile(r"\d{6,}")

RULES: tuple[Rule, ...] = (
    Rule(
        id="URL-001",
        title="IP-literal host",
        severity="medium",
        description=(
            "Host is an IPv4 or IPv6 address, or a numeric-only host, instead of a "
            "domain name. Phishing links often use bare IPs to skip domain reputation."
        ),
        remediation=(
            "Use the domain name. If an IP is expected, verify the owner and prefer "
            "HTTPS with a named certificate."
        ),
        security_severity="5.0",
        tags=("security", "url", "phishing"),
    ),
    Rule(
        id="URL-002",
        title="Punycode or non-ASCII host label",
        severity="high",
        description=(
            "Host has a punycode (`xn--`) label or non-ASCII characters, which can "
            "disguise a lookalike domain such as `xn--pypal-4ve.com`."
        ),
        remediation=(
            "Decode the label and compare it with the real brand domain before you "
            "trust the link."
        ),
        security_severity="8.0",
        tags=("security", "url", "phishing", "idn"),
    ),
    Rule(
        id="URL-003",
        title="Userinfo before host",
        severity="high",
        description=(
            "URL has `userinfo@` before the host. Browsers show the text before the "
            "`@` and connect to the host after it, a common phishing trick."
        ),
        remediation="Remove the userinfo. Treat any link that uses it as hostile.",
        security_severity="8.0",
        tags=("security", "url", "phishing"),
    ),
    Rule(
        id="URL-004",
        title="Backslash or multiple @ in authority",
        severity="high",
        description=(
            "URL contains a backslash or more than one `@` before the host. URL "
            "parsers can disagree on which host is real."
        ),
        remediation=(
            "Reject the link and open the official site from a bookmark or search "
            "instead."
        ),
        security_severity="8.0",
        tags=("security", "url", "phishing", "parser-confusion"),
    ),
    Rule(
        id="URL-005",
        title="Excessive subdomains",
        severity="medium",
        description=(
            "Host has more than four DNS labels. Long chains of subdomains are used "
            "to bury a brand name or make a link look official."
        ),
        remediation=(
            "Check the registered domain at the end of the host, not the words at "
            "the front."
        ),
        security_severity="5.5",
        tags=("security", "url", "phishing"),
    ),
    Rule(
        id="URL-006",
        title="Very long URL or host",
        severity="low",
        description=(
            "URL is longer than 100 characters or the host is longer than 50 "
            "characters. Long links hide the real destination."
        ),
        remediation="Shorten or inspect the link before you open it.",
        security_severity="3.0",
        tags=("security", "url", "evasion"),
    ),
    Rule(
        id="URL-007",
        title="Hyphen-heavy domain",
        severity="medium",
        description=(
            "Host contains three or more hyphens, a common pattern in lookalike "
            "domains such as `secure-login-bank.com`."
        ),
        remediation=(
            "Compare the hyphenated host with the official domain character by "
            "character."
        ),
        security_severity="5.0",
        tags=("security", "url", "phishing"),
    ),
    Rule(
        id="URL-008",
        title="Suspicious top-level domain",
        severity="medium",
        description=(
            "Host uses a top-level domain common in phishing and low-cost abuse "
            "(`zip`, `top`, `xyz`, `click`, `tk`, `ml` and others)."
        ),
        remediation="Treat links on these TLDs as untrusted unless you know the site.",
        security_severity="5.0",
        tags=("security", "url", "phishing"),
    ),
    Rule(
        id="URL-009",
        title="URL shortener host",
        severity="medium",
        description=(
            "Host is a known URL shortener, so the real destination stays hidden "
            "until the redirect is followed."
        ),
        remediation=(
            "Expand the short link with a safe preview tool, or ask the sender for "
            "the full link."
        ),
        security_severity="5.0",
        tags=("security", "url", "phishing", "shortener"),
    ),
    Rule(
        id="URL-010",
        title="Plain HTTP with credential words",
        severity="high",
        description=(
            "URL uses plain HTTP and contains credential-related words. Any login "
            "or verification data would travel without encryption, and the page is "
            "a common phishing lure."
        ),
        remediation=(
            "Never enter credentials on an HTTP page. Open the official HTTPS site "
            "instead."
        ),
        security_severity="8.0",
        tags=("security", "url", "credential-theft"),
    ),
    Rule(
        id="URL-011",
        title="Credential keywords in path or query",
        severity="medium",
        description=(
            "Path or query contains credential-related words such as `login`, "
            "`verify`, `account`, `password` or `wallet`."
        ),
        remediation="Confirm the host is the real service before you follow the link.",
        security_severity="5.5",
        tags=("security", "url", "phishing"),
    ),
    Rule(
        id="URL-012",
        title="Non-standard port",
        severity="low",
        description=(
            "URL uses a port other than 80 or 443. Services on unusual ports are "
            "often temporary, test instances or malicious."
        ),
        remediation="Verify the service owner and the port before you connect.",
        security_severity="3.0",
        tags=("security", "url", "network"),
    ),
    Rule(
        id="URL-013",
        title="Percent-encoded host or repeated encoding",
        severity="high",
        description=(
            "Host contains percent-encoded characters, or the URL is double or "
            "triple percent-encoded, which hides the real characters from a quick "
            "look."
        ),
        remediation=(
            "Decode the URL with a URL decoder and read the real host before you "
            "trust it."
        ),
        security_severity="7.0",
        tags=("security", "url", "evasion"),
    ),
    Rule(
        id="URL-014",
        title="Double file extension",
        severity="high",
        description=(
            "Path ends in two extensions where the first looks like a document (for "
            "example `.pdf.exe`). The real file type is the last extension."
        ),
        remediation="Do not open the file. Report it to your security team.",
        security_severity="8.0",
        tags=("security", "url", "malware"),
    ),
    Rule(
        id="URL-015",
        title="Executable or archive download",
        severity="medium",
        description=(
            "Path ends in an executable or archive extension such as `.exe`, "
            "`.scr`, `.msi`, `.zip` or `.iso`."
        ),
        remediation=(
            "Only download such files from a verified source and scan them before "
            "opening."
        ),
        security_severity="6.0",
        tags=("security", "url", "malware"),
    ),
    Rule(
        id="URL-016",
        title="Long digit run in host",
        severity="medium",
        description=(
            "Host contains six or more consecutive digits. Numeric runs are used in "
            "lookalike and disposable domains."
        ),
        remediation="Check the registered domain carefully. Do not trust the digits.",
        security_severity="4.5",
        tags=("security", "url", "phishing"),
    ),
    Rule(
        id="URL-017",
        title="Random-looking host label",
        severity="medium",
        description=(
            "A domain label of ten or more characters mixes letters and digits, a "
            "pattern common in algorithmically generated domains."
        ),
        remediation="Confirm the domain against an official bookmark or vendor list.",
        security_severity="5.0",
        tags=("security", "url", "dga"),
    ),
    Rule(
        id="URL-018",
        title="Missing scheme",
        severity="low",
        description=(
            "URL has no scheme (`http://` or `https://`), so the browser or "
            "application must guess how to open it."
        ),
        remediation="Add the correct scheme and verify the host before opening the link.",
        security_severity="2.5",
        tags=("security", "url", "hygiene"),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def _finding(rule_id: str, detail: str, evidence: dict[str, object]) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


def _path_segments(path: str) -> list[str]:
    return [segment for segment in path.lower().split("/") if segment]


def evaluate(parsed: ParsedURL) -> list[Finding]:
    """Evaluate one parsed URL and return all rule hits, in rule catalog order."""
    findings: list[Finding] = []
    host = parsed.host
    host_lower = host.lower()
    labels = parsed.labels
    raw = parsed.raw
    lower_raw = raw.lower()

    if parsed.is_ip:
        findings.append(
            _finding(
                "URL-001",
                f"Host is an IP address or numeric host ({parsed.host_defanged}).",
                {"host": parsed.host_defanged},
            )
        )

    if not parsed.is_ip:
        unusual = [
            label
            for label in labels
            if label.startswith("xn--") or any(ord(ch) > 127 for ch in label)
        ]
        if unusual:
            findings.append(
                _finding(
                    "URL-002",
                    f"Host uses a punycode (xn--) or non-ASCII label ({parsed.host_defanged}).",
                    {"host": parsed.host_defanged, "labels": unusual},
                )
            )

    if parsed.at_count == 1 and parsed.userinfo:
        findings.append(
            _finding(
                "URL-003",
                "URL has userinfo before the host (`user@host`). Browsers connect "
                "to the host after the @, which is a common phishing trick.",
                {
                    "userinfo": defang_host(parsed.userinfo),
                    "host": parsed.host_defanged,
                },
            )
        )

    if parsed.at_count > 1 or parsed.has_backslash:
        reasons: list[str] = []
        if parsed.at_count > 1:
            reasons.append(f"{parsed.at_count} @ characters in the authority")
        if parsed.has_backslash:
            reasons.append("backslash in the URL")
        findings.append(
            _finding(
                "URL-004",
                "Authority confusion: " + " and ".join(reasons) + ".",
                {
                    "at_count": parsed.at_count,
                    "backslash": parsed.has_backslash,
                    "host": parsed.host_defanged,
                },
            )
        )

    if not parsed.is_ip and len(labels) > 4:
        findings.append(
            _finding(
                "URL-005",
                f"Host has {len(labels)} DNS labels (more than 4); long subdomain "
                "chains bury the real domain.",
                {
                    "label_count": len(labels),
                    "host": parsed.host_defanged,
                    "registered_domain": defang_host(parsed.registered_domain),
                },
            )
        )

    if len(raw) > 100 or len(host) > 50:
        findings.append(
            _finding(
                "URL-006",
                f"URL length {len(raw)} (limit 100) or host length {len(host)} "
                "(limit 50).",
                {"url_length": len(raw), "host_length": len(host)},
            )
        )

    if not parsed.is_ip and host_lower.count("-") >= 3:
        findings.append(
            _finding(
                "URL-007",
                f"Host contains {host_lower.count('-')} hyphens, a common "
                "lookalike-domain pattern.",
                {"hyphens": host_lower.count("-"), "host": parsed.host_defanged},
            )
        )

    tld = labels[-1] if (not parsed.is_ip and labels) else ""
    if tld in SUSPICIOUS_TLDS:
        findings.append(
            _finding(
                "URL-008",
                f"Top-level domain `.{tld}` is common in phishing and low-cost abuse.",
                {"tld": tld, "host": parsed.host_defanged},
            )
        )

    if not parsed.is_ip and any(
        host_lower == shortener or host_lower.endswith("." + shortener)
        for shortener in SHORTENER_HOSTS
    ):
        findings.append(
            _finding(
                "URL-009",
                f"Host `{parsed.host_defanged}` is a known URL shortener.",
                {"host": parsed.host_defanged},
            )
        )

    path_query = (parsed.path + "?" + parsed.query).lower()
    if parsed.scheme == "http" and CREDENTIAL_RE.search(lower_raw):
        findings.append(
            _finding(
                "URL-010",
                "URL uses plain HTTP and contains credential-related words; any "
                "login or verification data would travel unencrypted.",
                {
                    "scheme": parsed.scheme,
                    "keywords": sorted(set(CREDENTIAL_RE.findall(lower_raw))),
                },
            )
        )

    if CREDENTIAL_RE.search(path_query):
        findings.append(
            _finding(
                "URL-011",
                "Path or query contains credential-related words.",
                {
                    "keywords": sorted(set(CREDENTIAL_RE.findall(path_query))),
                    "path": parsed.path or "/",
                    "query_present": bool(parsed.query),
                },
            )
        )

    if parsed.port is not None and parsed.port not in (80, 443):
        findings.append(
            _finding(
                "URL-012",
                f"Uses non-standard port {parsed.port} (not 80 or 443).",
                {"port": parsed.port},
            )
        )

    percent_host = "%" in host
    repeated = bool(REPEATED_ENCODING_RE.search(lower_raw)) or "%2525" in lower_raw
    if percent_host or repeated:
        findings.append(
            _finding(
                "URL-013",
                "Host contains percent-encoded characters or the URL uses repeated "
                "percent-encoding, which hides the real characters.",
                {
                    "percent_encoded_host": percent_host,
                    "repeated_encoding": repeated,
                    "host": parsed.host_defanged,
                },
            )
        )

    segments = _path_segments(parsed.path)
    double_segment = ""
    for segment in segments:
        parts = segment.split(".")
        if len(parts) >= 3 and parts[-1] in EXECUTABLE_EXTENSIONS and parts[-2] in DOCUMENT_EXTENSIONS:
            double_segment = segment
            break
    if double_segment:
        findings.append(
            _finding(
                "URL-014",
                f"Path uses a double extension (`{double_segment}`); the real file "
                "type is the last extension.",
                {"segment": double_segment},
            )
        )

    last_segment = segments[-1] if segments else ""
    if last_segment and "." in last_segment:
        extension = last_segment.rsplit(".", 1)[-1]
        if extension in DOWNLOAD_EXTENSIONS:
            kind = "executable" if extension in EXECUTABLE_EXTENSIONS else "archive"
            findings.append(
                _finding(
                    "URL-015",
                    f"Path ends in a downloadable {kind} file (`.{extension}`).",
                    {"extension": extension, "kind": kind, "segment": last_segment},
                )
            )

    if not parsed.is_ip:
        digit_match = DIGIT_RUN_RE.search(host_lower)
        if digit_match:
            findings.append(
                _finding(
                    "URL-016",
                    f"Host contains a long digit run (`{digit_match.group(0)}`).",
                    {"digits": digit_match.group(0), "host": parsed.host_defanged},
                )
            )
        candidate_labels = labels[:-1] if len(labels) >= 2 else labels
        random_labels = [
            label
            for label in candidate_labels
            if len(label) >= 10
            and re.search(r"[a-z]", label) is not None
            and re.search(r"\d", label) is not None
        ]
        if random_labels:
            findings.append(
                _finding(
                    "URL-017",
                    f"Host label `{random_labels[0]}` mixes letters and digits and "
                    "is at least 10 characters long.",
                    {"labels": random_labels, "host": parsed.host_defanged},
                )
            )

    if not parsed.has_scheme:
        findings.append(
            _finding(
                "URL-018",
                "URL has no scheme (`http://` or `https://`), so the browser or "
                "application must guess how to open it.",
                {"scheme_present": False},
            )
        )

    return findings


def risk_score(findings: tuple[Finding, ...] | list[Finding]) -> int:
    """Sum severity weights (critical 40, high 25, medium 10, low 3), capped at 100."""
    return min(100, sum(SEVERITY_WEIGHT[finding.severity] for finding in findings))


def risk_level(score: int, findings: tuple[Finding, ...] | list[Finding]) -> str:
    """Higher of the score band (25/50/75) and the highest finding severity."""
    if not findings:
        return "none"
    if score >= 75:
        band = "critical"
    elif score >= 50:
        band = "high"
    elif score >= 25:
        band = "medium"
    else:
        band = "low"
    top = max(SEVERITY_RANK[finding.severity] for finding in findings)
    top_level = next(level for level, rank in RISK_LEVEL_RANK.items() if rank == top)
    if RISK_LEVEL_RANK[band] >= RISK_LEVEL_RANK[top_level]:
        return band
    return top_level
