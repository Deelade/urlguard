"""Tests for the text and JSON report renderers and the rule listing."""

import json
import unittest

from urlguard import __version__
from urlguard.engine import scan_urls
from urlguard.formats import (
    build_report,
    format_json,
    format_rules_text,
    format_text,
    render,
)
from urlguard.rules import RULES


class TextFormatTests(unittest.TestCase):
    def setUp(self):
        self.result = scan_urls(
            [
                "https://example.com/",
                "https://user@example.com/",
                "https://bit.ly/x",
            ]
        )

    def test_summary_line(self):
        text = format_text(self.result)
        self.assertIn(
            f"urlguard {__version__}: analyzed 3 URLs, 2 findings "
            "(critical 0, high 1, medium 1, low 0)",
            text,
        )

    def test_clean_url_line(self):
        text = format_text(self.result)
        self.assertIn("hxxps://example[.]com/", text)
        self.assertIn("risk: 0/100 (none) - no findings", text)

    def test_userinfo_block(self):
        text = format_text(self.result)
        self.assertIn("hxxps://user@example[.]com/", text)
        self.assertIn("risk: 25/100 (high) - 1 finding", text)
        self.assertIn("[HIGH] URL-003 Userinfo before host", text)
        self.assertIn("Evidence:", text)
        self.assertIn("Fix:", text)

    def test_shortener_block(self):
        text = format_text(self.result)
        self.assertIn("hxxps://bit[.]ly/x", text)
        self.assertIn("risk: 10/100 (medium) - 1 finding", text)
        self.assertIn("[MEDIUM] URL-009 URL shortener host", text)

    def test_raw_url_is_not_printed(self):
        text = format_text(self.result)
        self.assertNotIn("https://user@example.com/", text)
        self.assertNotIn("https://bit.ly/x", text)

    def test_ends_with_newline(self):
        self.assertTrue(format_text(self.result).endswith("\n"))

    def test_single_url_and_single_finding_wording(self):
        result = scan_urls(["https://user@example.com/"])
        text = format_text(result)
        self.assertIn("analyzed 1 URL, 1 finding ", text)
        self.assertIn("1 finding", text)

    def test_example_suspicious_counts(self):
        from pathlib import Path

        from urlguard.engine import load_url_file

        root = Path(__file__).resolve().parent.parent
        result = scan_urls(load_url_file(root / "examples" / "suspicious.txt"))
        text = format_text(result)
        self.assertIn(
            "analyzed 5 URLs, 18 findings (critical 0, high 4, medium 13, low 1)",
            text,
        )


class JsonFormatTests(unittest.TestCase):
    def setUp(self):
        self.result = scan_urls(["https://example.com/", "https://user@example.com/"])
        self.report = build_report(self.result)

    def test_top_level_keys(self):
        self.assertEqual(
            set(self.report),
            {"tool", "version", "urls_analyzed", "summary", "results"},
        )

    def test_tool_and_version(self):
        self.assertEqual(self.report["tool"], "urlguard")
        self.assertEqual(self.report["version"], __version__)

    def test_urls_analyzed(self):
        self.assertEqual(self.report["urls_analyzed"], 2)

    def test_summary_keys_and_values(self):
        self.assertEqual(
            self.report["summary"],
            {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
        )

    def test_results_length(self):
        self.assertEqual(len(self.report["results"]), 2)

    def test_result_keys(self):
        self.assertEqual(
            set(self.report["results"][0]),
            {"url", "risk_score", "risk_level", "parsed", "findings"},
        )

    def test_result_url_is_defanged(self):
        self.assertEqual(self.report["results"][1]["url"], "hxxps://user@example[.]com/")

    def test_parsed_keys(self):
        parsed = self.report["results"][1]["parsed"]
        self.assertEqual(
            set(parsed),
            {
                "scheme", "host", "registered_domain", "labels", "port", "path",
                "query", "fragment", "has_userinfo", "has_scheme", "is_ip",
            },
        )
        self.assertEqual(parsed["host"], "example[.]com")
        self.assertEqual(parsed["scheme"], "https")
        self.assertTrue(parsed["has_userinfo"])

    def test_finding_dict(self):
        finding = self.report["results"][1]["findings"][0]
        self.assertEqual(finding["rule_id"], "URL-003")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["evidence"]["host"], "example[.]com")

    def test_format_json_is_valid_json(self):
        data = json.loads(format_json(self.result))
        self.assertEqual(data, self.report)

    def test_format_json_ends_with_newline(self):
        self.assertTrue(format_json(self.result).endswith("\n"))

    def test_empty_findings_list_for_clean_url(self):
        self.assertEqual(self.report["results"][0]["findings"], [])

    def test_unicode_host_is_preserved_in_json(self):
        result = scan_urls(["https://exämple.com/"])
        report = build_report(result)
        self.assertEqual(report["results"][0]["url"], "hxxps://exämple[.]com/")


class RenderTests(unittest.TestCase):
    def test_render_text(self):
        result = scan_urls(["https://example.com/"])
        self.assertEqual(render(result, "text"), format_text(result))

    def test_render_json(self):
        result = scan_urls(["https://example.com/"])
        self.assertEqual(render(result, "json"), format_json(result))

    def test_render_unknown_format_raises(self):
        result = scan_urls(["https://example.com/"])
        with self.assertRaises(ValueError):
            render(result, "xml")


class RulesTextTests(unittest.TestCase):
    def setUp(self):
        self.text = format_rules_text()

    def test_every_rule_id_appears_once(self):
        for rule in RULES:
            self.assertEqual(self.text.count(rule.id), 1, rule.id)

    def test_every_title_appears(self):
        for rule in RULES:
            self.assertIn(rule.title, self.text)

    def test_every_rule_has_fix(self):
        self.assertEqual(self.text.count("Fix:"), 18)

    def test_ends_with_newline(self):
        self.assertTrue(self.text.endswith("\n"))


if __name__ == "__main__":
    unittest.main()
