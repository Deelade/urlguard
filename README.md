# URLGuard

[![CI](https://github.com/Deelade/urlguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/urlguard/actions/workflows/ci.yml)

Offline phishing and malicious URL analyzer for SOC triage. URLGuard reads one or more URLs, flags suspicious structure with 18 rules mapped to stable IDs and severities, scores each link from 0 to 100 and reports the results as text or JSON. It never visits the link. Written in Python 3.10+ with zero external dependencies.

## Why

Phishing links are built to look normal in a chat or an email preview. The real host hides behind `userinfo@`, punycode labels, backslashes, double extensions, long subdomain chains, shorteners and lookalike domains. URLGuard parses the URL the way a person cannot do at a glance, defangs it for safe sharing, and gives an analyst a short list of reasons and fixes.

## How it works

1. **Parse** each URL offline with `urllib.parse`: scheme, host, registered-looking domain, labels, port, path, query, fragment and userinfo. A URL without a scheme is parsed as if it had `http://`, so it can still be analyzed.
2. **Evaluate** 18 rules (URL-001 to URL-018) against the parsed parts. Every rule is independent; one URL can raise several findings. Findings are sorted by severity, then rule ID.
3. **Score** the URL: each finding adds its severity weight (critical 40, high 25, medium 10, low 3) and the total is capped at 100. The risk level is the higher of the score band (under 25 low, 25-49 medium, 50-74 high, 75 and above critical) and the highest finding severity. A URL with no findings scores 0 and level `none`.
4. **Report** in text or JSON. URLs and hosts are defanged in the output (`hxxp`, `hxxps`, `[.]`).

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m urlguard analyze [URL ...] [--file FILE] [--format text|json] [--min-severity critical|high|medium|low] [-o FILE]
python -m urlguard rules
python -m urlguard --version
```

- Pass URLs as arguments, read a list from `--file FILE` (one URL per line, `#` starts a comment), or use `-` (or `--file -`) to read lines from stdin.
- Exact duplicate URLs are removed; input order is kept.
- `--min-severity` sets the lowest finding severity that makes the exit code 1. The default is `medium`.

### Example: analyze the mixed sample list

```
$ python -m urlguard analyze --file examples/mixed.txt
urlguard 1.0.0: analyzed 5 URLs, 7 findings (critical 0, high 2, medium 4, low 1)

hxxps://github[.]com/Deelade/urlguard
  risk: 0/100 (none) - no findings

hxxps://bit[.]ly/3xYzAb
  risk: 10/100 (medium) - 1 finding

  [MEDIUM] URL-009 URL shortener host
    Host `bit[.]ly` is a known URL shortener.
    Evidence: host=bit[.]ly
    Fix: Expand the short link with a safe preview tool, or ask the sender for the full link.

hxxps://example[.]com:8080/status
  risk: 3/100 (low) - 1 finding

  [LOW] URL-012 Non-standard port
    Uses non-standard port 8080 (not 80 or 443).
    Evidence: port=8080
    Fix: Verify the service owner and the port before you connect.

hxxp://example[.]zip/update
  risk: 45/100 (high) - 3 findings

  [HIGH] URL-010 Plain HTTP with credential words
    URL uses plain HTTP and contains credential-related words; any login or verification data would travel unencrypted.
    Evidence: scheme=http; keywords=["update"]
    Fix: Never enter credentials on an HTTP page. Open the official HTTPS site instead.

  [MEDIUM] URL-008 Suspicious top-level domain
    Top-level domain `.zip` is common in phishing and low-cost abuse.
    Evidence: tld=zip; host=example[.]zip
    Fix: Treat links on these TLDs as untrusted unless you know the site.

  [MEDIUM] URL-011 Credential keywords in path or query
    Path or query contains credential-related words.
    Evidence: keywords=["update"]; path=/update; query_present=false
    Fix: Confirm the host is the real service before you follow the link.

hxxps://example[.]com/report[.]pdf[.]exe
  risk: 35/100 (high) - 2 findings

  [HIGH] URL-014 Double file extension
    Path uses a double extension (`report.pdf.exe`); the real file type is the last extension.
    Evidence: segment=report.pdf.exe
    Fix: Do not open the file. Report it to your security team.

  [MEDIUM] URL-015 Executable or archive download
    Path ends in a downloadable executable file (`.exe`).
    Evidence: extension=exe; kind=executable; segment=report.pdf.exe
    Fix: Only download such files from a verified source and scan them before opening.
```

That run exits with code `1` because findings at or above the default `medium` threshold exist.

### Bundled examples

| File | What it contains | URLs | Findings (default run) | Exit |
| --- | --- | --- | --- | --- |
| `examples/clean.txt` | four normal public links | 4 | 0 | 0 |
| `examples/mixed.txt` | one clean link next to a shortener, a custom port, a `.zip` TLD lure and a `.pdf.exe` link | 5 | 7 (2 high, 4 medium, 1 low) | 1 |
| `examples/suspicious.txt` | five phishing-style links | 5 | 18 (4 high, 13 medium, 1 low) | 1 |

Per-URL results for `examples/suspicious.txt` (scores and findings in output order):

| Defanged URL | Score | Level | Findings |
| --- | --- | --- | --- |
| `hxxp://paypal-secure-login[.]verify-account[.]top/signin?redirect=wallet` | 55 | high | URL-010, URL-007, URL-008, URL-011 |
| `hxxps://user@192[.]168[.]10[.]25:8080/download/invoice[.]pdf[.]exe` | 73 | high | URL-003, URL-014, URL-001, URL-015, URL-012 |
| `hxxps://xn--pypal-4ve[.]com/account/update` | 55 | high | URL-002, URL-007, URL-011, URL-017 |
| `hxxps://bit[.]ly/3AbCdEf` | 10 | medium | URL-009 |
| `hxxps://cdn-files[.]a1b2c3d4e5[.]xyz/update/installer[.]msi` | 40 | medium | URL-008, URL-011, URL-015, URL-017 |

### JSON output (trimmed)

```
$ python -m urlguard analyze "https://user@example.com/" --format json
{
  "tool": "urlguard",
  "version": "1.0.0",
  "urls_analyzed": 1,
  "summary": {
    "total": 1,
    "critical": 0,
    "high": 1,
    "medium": 0,
    "low": 0
  },
  "results": [
    {
      "url": "hxxps://user@example[.]com/",
      "risk_score": 25,
      "risk_level": "high",
      "parsed": {
        "scheme": "https",
        "host": "example[.]com",
        "registered_domain": "example[.]com",
        "labels": [
          "example",
          "com"
        ],
        "port": null,
        "path": "/",
        "query": "",
        "fragment": "",
        "has_userinfo": true,
        "has_scheme": true,
        "is_ip": false
      },
      "findings": [
        {
          "rule_id": "URL-003",
          "severity": "high",
          ...
        }
      ]
    }
  ]
}
```

Each result carries the defanged URL, score, level, parsed parts and the full list of findings (rule ID, severity, title, detail, remediation, evidence). Use `-o report.json` to write the report to a file instead of stdout.

### Rules command

```
$ python -m urlguard rules
URL-001  medium    IP-literal host
    Host is an IPv4 or IPv6 address, or a numeric-only host, instead of a domain name. Phishing links often use bare IPs to skip domain reputation.
    Fix: Use the domain name. If an IP is expected, verify the owner and prefer HTTPS with a named certificate.
...
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Analysis completed, no finding at or above `--min-severity` (default `medium`) |
| `1` | Analysis completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or parse error (no URLs, missing file, bad port, whitespace in URL) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| URL-001 | medium | IP-literal or numeric-only host (`http://192.168.1.10/`, `http://[::1]/`, `http://12345/`) |
| URL-002 | high | Punycode (`xn--`) or non-ASCII label in the host |
| URL-003 | high | Userinfo before the host (`https://user@example.com/`) |
| URL-004 | high | Backslash in the URL or more than one `@` before the host |
| URL-005 | medium | More than four DNS labels in the host |
| URL-006 | low | URL longer than 100 characters or host longer than 50 characters |
| URL-007 | medium | Three or more hyphens in the host |
| URL-008 | medium | Top-level domain in `zip, mov, top, xyz, click, link, tk, ml, ga, cf, gq, work, buzz, cam, rest, icu` |
| URL-009 | medium | Host is a known shortener (`bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly`, `is.gd`, `cutt.ly`, `rb.gy`, `shorturl.at`, plus `www.` forms) |
| URL-010 | high | Plain `http://` URL with a credential word (`login`, `signin`, `sign-in`, `verify`, `account`, `password`, `secure`, `update`, `wallet`, `billing`) |
| URL-011 | medium | Credential word in the path or query |
| URL-012 | low | Port other than 80 or 443 |
| URL-013 | high | Percent-encoded characters in the host, or repeated (double/triple) percent-encoding (`%25`, `%2525`) |
| URL-014 | high | Double extension with a document extension before an executable one (`report.pdf.exe`) |
| URL-015 | medium | Path ends in an executable or archive extension (`.exe`, `.scr`, `.msi`, `.ps1`, `.zip`, `.iso` and others) |
| URL-016 | medium | Six or more consecutive digits in the host |
| URL-017 | medium | Host label of 10+ characters that mixes letters and digits |
| URL-018 | low | Missing scheme (`example.com/path`, `//example.com/path`) |

Every finding carries the rule ID, severity, title, plain detail, evidence dictionary and a concrete fix. There is at most one finding per rule per URL. Domain rules (URL-005, URL-007, URL-008, URL-016, URL-017) are skipped for IP-literal hosts.

## Project layout

```
urlguard/
  __init__.py    version
  __main__.py    python -m urlguard entry point
  models.py      Rule, ParsedURL, Finding, UrlResult, ScanResult, defang helpers, UrlError
  parser.py      offline URL parser (urllib.parse) and input validation
  rules.py       rule catalog, URL-001..URL-018, risk score and risk level
  engine.py      analyze_url, URL list parsing, file loading, batch scan
  formats.py     text and JSON renderers, rules listing
  cli.py         argparse CLI and exit codes
tests/           unittest suite (296 tests)
examples/        three sample URL lists
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 296 tests. It covers parser edge cases (uppercase schemes and hosts, IDN and punycode, IPv4, IPv6 and numeric hosts, ports, userinfo and multiple `@`, backslashes, missing schemes, scheme-relative URLs, fragments), every rule with positive, negative and boundary cases, the score weights, level bands and cap, sorting, defanging, text and JSON output, rule metadata, URL list files, batch dedupe and error paths, and CLI exit codes, thresholds, file and stdin input, output files and error messages. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Heuristics only. URLGuard does not fetch the URL, follow redirects, resolve DNS, check certificates, query blocklists or open the page.
- No public suffix list. The "registered-looking domain" is the last two labels, so multi-part suffixes such as `co.uk` are treated as the registered label.
- Hosts are not percent-decoded or Unicode-normalized for analysis. Encoded and non-ASCII hosts are flagged, not resolved to the characters they hide.
- No homoglyph or brand-impersonation check beyond punycode and non-ASCII detection; there is no brand watchlist.
- TLD, shortener, credential-word and extension lists are curated and finite.
- Credential words are matched as whole words in the path and query only; fragments are not checked.
- The risk score and level are simple severity-weighted heuristics, not a probability that the URL is malicious.

## License

MIT. See [LICENSE](LICENSE).
