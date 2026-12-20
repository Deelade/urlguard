"""Command line interface for urlguard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import load_url_file, parse_url_lines, scan_urls
from .formats import FORMATS, format_rules_text, render
from .models import SEVERITIES, SEVERITY_RANK, UrlError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="urlguard",
        description="Offline phishing and malicious URL analyzer for SOC triage.",
    )
    parser.add_argument(
        "--version", action="version", version=f"urlguard {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser(
        "analyze", help="analyze URLs without visiting them"
    )
    analyze.add_argument(
        "urls", nargs="*", help="URLs to analyze; use - to read URL lines from stdin"
    )
    analyze.add_argument(
        "--file",
        metavar="FILE",
        help="read URLs from FILE, one per line (use - for stdin)",
    )
    analyze.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="report format (default: text)",
    )
    analyze.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="medium",
        help="lowest severity that makes the exit code 1 (default: medium)",
    )
    analyze.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of stdout",
    )

    subparsers.add_parser("rules", help="list all detection rules")
    return parser


def _read_stdin() -> list[str]:
    return parse_url_lines(sys.stdin.read().splitlines(), "stdin")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(format_rules_text())
        return 0

    if args.command == "analyze":
        try:
            urls: list[str] = []
            for value in args.urls:
                if value == "-":
                    urls.extend(_read_stdin())
                else:
                    urls.append(value)
            if args.file:
                if args.file == "-":
                    urls.extend(_read_stdin())
                else:
                    urls.extend(load_url_file(args.file))
            if not urls:
                raise UrlError("no URLs given (pass URLs, --file FILE, or - for stdin)")
            result = scan_urls(urls)
        except UrlError as exc:
            print(f"urlguard: error: {exc}", file=sys.stderr)
            return 2

        report = render(result, args.format)
        if args.output:
            try:
                Path(args.output).write_text(report, encoding="utf-8")
            except OSError as exc:
                print(
                    f"urlguard: error: cannot write {args.output}: "
                    f"{exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2
        else:
            sys.stdout.write(report)

        threshold = SEVERITY_RANK[args.min_severity]
        if any(SEVERITY_RANK[finding.severity] >= threshold for finding in result.findings):
            return 1
        return 0

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2
