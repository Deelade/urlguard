"""Tests for risk scoring, risk levels, scanning and file loading."""

import os
import tempfile
import unittest
from pathlib import Path

from support import analyze
from urlguard.engine import analyze_url, load_url_file, parse_url_lines, scan_urls
from urlguard.models import Finding, UrlError
from urlguard.rules import RULES_BY_ID, risk_level, risk_score

ROOT = Path(__file__).resolve().parent.parent


def fake_finding(severity):
    return Finding(
        rule_id="TEST-001",
        severity=severity,
        title="test",
        detail="test",
        remediation="test",
        evidence={},
    )


class WeightTests(unittest.TestCase):
    def test_critical_weight(self):
        self.assertEqual(risk_score([fake_finding("critical")]), 40)

    def test_high_weight(self):
        self.assertEqual(risk_score([fake_finding("high")]), 25)

    def test_medium_weight(self):
        self.assertEqual(risk_score([fake_finding("medium")]), 10)

    def test_low_weight(self):
        self.assertEqual(risk_score([fake_finding("low")]), 3)

    def test_sum_of_weights(self):
        items = [fake_finding("high"), fake_finding("medium"), fake_finding("low")]
        self.assertEqual(risk_score(items), 38)

    def test_cap_at_100(self):
        items = [fake_finding("critical"), fake_finding("high"), fake_finding("high")]
        self.assertEqual(risk_score(items), 90)
        items.append(fake_finding("high"))
        self.assertEqual(risk_score(items), 100)

    def test_empty_is_zero(self):
        self.assertEqual(risk_score([]), 0)

    def test_single_high_url_score(self):
        self.assertEqual(analyze("https://user@example.com/").risk_score, 25)

    def test_single_medium_url_score(self):
        self.assertEqual(analyze("https://bit.ly/x").risk_score, 10)

    def test_single_low_url_score(self):
        self.assertEqual(analyze("https://example.com:8080/").risk_score, 3)

    def test_combined_url_score(self):
        # URL-014 high (25) + URL-015 medium (10) = 35
        self.assertEqual(analyze("https://example.com/report.pdf.exe").risk_score, 35)

    def test_two_medium_url_score(self):
        # URL-008 medium (10) + URL-017 medium (10) = 20
        result = analyze("https://a1b2c3d4e5.xyz/")
        self.assertEqual(result.risk_score, 20)

    def test_heavy_url_capped_at_100(self):
        url = (
            "http://secure-login-verify.a1b2c3d4e5-abc-def.xyz@192.168.123456.10:8080/"
            "account/verify/report.pdf.exe?update=1"
        )
        result = analyze(url)
        self.assertEqual(result.risk_score, 100)
        self.assertGreaterEqual(len(result.findings), 8)
        self.assertEqual(result.risk_level, "critical")


class LevelTests(unittest.TestCase):
    def test_no_findings_is_none(self):
        self.assertEqual(risk_level(0, []), "none")

    def test_low_only_is_low(self):
        items = [fake_finding("low")]
        self.assertEqual(risk_level(risk_score(items), items), "low")

    def test_medium_only_is_medium(self):
        items = [fake_finding("medium")]
        self.assertEqual(risk_level(risk_score(items), items), "medium")

    def test_high_only_is_high(self):
        items = [fake_finding("high")]
        self.assertEqual(risk_level(risk_score(items), items), "high")

    def test_critical_finding_is_critical(self):
        items = [fake_finding("critical")]
        self.assertEqual(risk_level(risk_score(items), items), "critical")

    def test_two_highs_score_50_is_high(self):
        items = [fake_finding("high"), fake_finding("high")]
        self.assertEqual(risk_score(items), 50)
        self.assertEqual(risk_level(50, items), "high")

    def test_three_highs_score_75_is_critical(self):
        items = [fake_finding("high"), fake_finding("high"), fake_finding("high")]
        self.assertEqual(risk_score(items), 75)
        self.assertEqual(risk_level(75, items), "critical")

    def test_medium_plus_low_keeps_medium(self):
        items = [fake_finding("medium"), fake_finding("low")]
        score = risk_score(items)
        self.assertEqual(score, 13)
        self.assertEqual(risk_level(score, items), "medium")

    def test_url_clean_level_none(self):
        self.assertEqual(analyze("https://example.com/").risk_level, "none")

    def test_url_medium_level_when_top_is_medium(self):
        self.assertEqual(analyze("https://a1b2c3d4e5.xyz/").risk_level, "medium")

    def test_url_high_level_with_high_plus_medium(self):
        # URL-014 high + URL-015 medium = 35, band medium but top finding is high
        self.assertEqual(analyze("https://example.com/report.pdf.exe").risk_level, "high")

    def test_url_high_level_with_medium_plus_high(self):
        self.assertEqual(analyze("http://example.zip/update").risk_level, "high")

    def test_url_critical_level_three_highs(self):
        result = analyze("http://login@example.com/report.pdf.exe")
        self.assertEqual(result.risk_score, 85)
        self.assertEqual(result.risk_level, "critical")


class ScanTests(unittest.TestCase):
    def test_scan_counts_urls_and_summary(self):
        result = scan_urls(
            [
                "https://example.com/",
                "https://user@example.com/",
                "https://bit.ly/x",
            ]
        )
        self.assertEqual(result.urls_analyzed, 3)
        self.assertEqual(len(result.results), 3)
        self.assertEqual(
            result.summary(),
            {"total": 2, "critical": 0, "high": 1, "medium": 1, "low": 0},
        )

    def test_scan_dedupes_exact_urls_and_strips(self):
        result = scan_urls(
            ["https://example.com/", " https://example.com/ ", "https://bit.ly/x"]
        )
        self.assertEqual(result.urls_analyzed, 2)
        self.assertEqual([r.url for r in result.results], ["hxxps://example[.]com/", "hxxps://bit[.]ly/x"])

    def test_scan_keeps_case_distinct_urls(self):
        result = scan_urls(["https://example.com/A", "https://example.com/a"])
        self.assertEqual(result.urls_analyzed, 2)

    def test_scan_preserves_input_order(self):
        result = scan_urls(["https://bit.ly/x", "https://example.com/"])
        self.assertEqual(result.results[0].url, "hxxps://bit[.]ly/x")
        self.assertEqual(result.results[1].url, "hxxps://example[.]com/")

    def test_scan_empty_raises(self):
        with self.assertRaises(UrlError) as ctx:
            scan_urls([])
        self.assertIn("no URLs", str(ctx.exception))

    def test_scan_blank_only_raises(self):
        with self.assertRaises(UrlError):
            scan_urls(["", "   "])

    def test_scan_reports_bad_url_position(self):
        with self.assertRaises(UrlError) as ctx:
            scan_urls(["https://example.com/", "http://example.com:abc/"])
        self.assertIn("URL 2", str(ctx.exception))

    def test_scan_first_url_error(self):
        with self.assertRaises(UrlError) as ctx:
            scan_urls(["http://example.com:99999/"])
        self.assertIn("URL 1", str(ctx.exception))

    def test_findings_property_flattens_results(self):
        result = scan_urls(["https://user@example.com/", "https://bit.ly/x"])
        self.assertEqual(len(result.findings), 2)
        self.assertEqual({f.rule_id for f in result.findings}, {"URL-003", "URL-009"})

    def test_analyze_url_uses_defanged_url(self):
        result = analyze_url("https://user@example.com/a.b")
        self.assertEqual(result.url, "hxxps://user@example[.]com/a[.]b")

    def test_analyze_url_result_to_dict(self):
        data = analyze_url("https://user@example.com/").to_dict()
        self.assertEqual(set(data), {"url", "risk_score", "risk_level", "parsed", "findings"})
        self.assertEqual(data["risk_level"], "high")
        self.assertEqual(data["findings"][0]["rule_id"], "URL-003")


class LineParsingTests(unittest.TestCase):
    def test_skips_blank_lines_and_comments(self):
        lines = ["# comment", "", "  https://example.com/  ", "   ", "# another", "https://bit.ly/x"]
        self.assertEqual(
            parse_url_lines(lines),
            ["https://example.com/", "https://bit.ly/x"],
        )

    def test_keeps_hash_inside_url(self):
        self.assertEqual(parse_url_lines(["https://example.com/#frag"]), ["https://example.com/#frag"])

    def test_empty_lines_list(self):
        self.assertEqual(parse_url_lines([]), [])


class FileLoadingTests(unittest.TestCase):
    def test_load_example_clean_file(self):
        urls = load_url_file(ROOT / "examples" / "clean.txt")
        self.assertEqual(len(urls), 4)
        self.assertTrue(all(url.startswith("https://") for url in urls))

    def test_load_example_suspicious_file(self):
        urls = load_url_file(ROOT / "examples" / "suspicious.txt")
        self.assertEqual(len(urls), 5)

    def test_load_example_mixed_file(self):
        urls = load_url_file(ROOT / "examples" / "mixed.txt")
        self.assertEqual(len(urls), 5)

    def test_load_file_with_comments_and_blanks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "urls.txt"
            path.write_text("# list\n\nhttps://example.com/\nhttps://bit.ly/x\n", encoding="utf-8")
            urls = load_url_file(path)
        self.assertEqual(urls, ["https://example.com/", "https://bit.ly/x"])

    def test_missing_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(UrlError) as ctx:
                load_url_file(Path(tmp) / "nope.txt")
        self.assertIn("no such file", str(ctx.exception))

    def test_directory_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(UrlError) as ctx:
                load_url_file(tmp)
        self.assertIn("is a directory", str(ctx.exception))

    def test_invalid_utf8_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.txt"
            path.write_bytes(b"\xff\xfe\x00https://example.com")
            with self.assertRaises(UrlError) as ctx:
                load_url_file(path)
        self.assertIn("UTF-8", str(ctx.exception))

    def test_unreadable_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "locked.txt"
            path.write_text("https://example.com/\n", encoding="utf-8")
            os.chmod(path, 0)
            try:
                if os.geteuid() == 0:
                    self.skipTest("root can read mode 000 files")
                with self.assertRaises(UrlError) as ctx:
                    load_url_file(path)
                self.assertIn("cannot read", str(ctx.exception))
            finally:
                os.chmod(path, 0o644)


class RuleMetadataConsistencyTests(unittest.TestCase):
    def test_all_rule_ids_reachable_in_score_module(self):
        self.assertEqual(len(RULES_BY_ID), 18)


if __name__ == "__main__":
    unittest.main()
