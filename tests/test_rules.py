"""Tests for every urlguard detection rule: positives, negatives and boundaries."""

import unittest

from support import analyze, findings, ids
from urlguard.models import SEVERITIES
from urlguard.rules import RULES, RULES_BY_ID


class RuleCatalogTests(unittest.TestCase):
    def test_eighteen_rules(self):
        self.assertEqual(len(RULES), 18)

    def test_rule_ids_are_sequential(self):
        self.assertEqual([rule.id for rule in RULES], [f"URL-{i:03d}" for i in range(1, 19)])

    def test_rule_ids_are_unique(self):
        self.assertEqual(len({rule.id for rule in RULES}), 18)

    def test_rules_by_id_matches_catalog(self):
        for rule in RULES:
            self.assertIs(RULES_BY_ID[rule.id], rule)

    def test_every_rule_has_valid_severity(self):
        for rule in RULES:
            self.assertIn(rule.severity, SEVERITIES, rule.id)

    def test_every_rule_has_text(self):
        for rule in RULES:
            self.assertTrue(rule.title.strip(), rule.id)
            self.assertTrue(rule.description.strip(), rule.id)
            self.assertTrue(rule.remediation.strip(), rule.id)
            self.assertTrue(rule.tags, rule.id)
            float(rule.security_severity)

    def test_rule_titles_are_unique(self):
        self.assertEqual(len({rule.title for rule in RULES}), 18)


class CleanUrlTests(unittest.TestCase):
    def test_clean_urls_have_no_findings(self):
        clean = [
            "https://example.com/",
            "https://www.example.com/about",
            "https://github.com/Deelade/leakguard",
            "https://www.bbc.co.uk/news/technology",
            "https://docs.python.org/3/library/urllib.parse.html",
            "http://example.com/",
            "https://example.com:443/",
            "https://example.com:80/",
            "https://sub.example.co.uk/path",
            "https://example.org/products/widget-2000",
        ]
        for url in clean:
            self.assertEqual(ids(url), [], url)

    def test_clean_url_has_zero_score_and_none_level(self):
        result = analyze("https://example.com/")
        self.assertEqual(result.risk_score, 0)
        self.assertEqual(result.risk_level, "none")
        self.assertEqual(result.findings, ())


class IpLiteralTests(unittest.TestCase):
    def test_ipv4_host_positive(self):
        self.assertIn("URL-001", ids("http://192.168.1.10/admin"))

    def test_public_ipv4_positive(self):
        self.assertIn("URL-001", ids("http://8.8.8.8/"))

    def test_ipv6_host_positive(self):
        self.assertIn("URL-001", ids("http://[::1]/"))

    def test_numeric_dotted_host_positive(self):
        self.assertIn("URL-001", ids("http://999.999.999.999/"))

    def test_single_numeric_label_positive(self):
        self.assertIn("URL-001", ids("http://12345/"))

    def test_domain_host_negative(self):
        self.assertNotIn("URL-001", ids("https://example.com/"))

    def test_numeric_subdomain_negative(self):
        self.assertNotIn("URL-001", ids("https://12345.example.com/"))

    def test_ip_evidence_has_defanged_host(self):
        finding = [f for f in findings("http://192.168.1.10/") if f.rule_id == "URL-001"][0]
        self.assertEqual(finding.evidence["host"], "192[.]168[.]1[.]10")

    def test_domain_only_rules_skip_ip_hosts(self):
        result_ids = ids("http://192.168.123456.10/")
        self.assertNotIn("URL-016", result_ids)
        self.assertNotIn("URL-017", result_ids)


class PunycodeTests(unittest.TestCase):
    def test_punycode_host_positive(self):
        self.assertIn("URL-002", ids("https://xn--pypal-4ve.com/"))

    def test_unicode_host_positive(self):
        self.assertIn("URL-002", ids("https://exämple.com/"))

    def test_punycode_subdomain_positive(self):
        self.assertIn("URL-002", ids("https://shop.xn--bcher-kva.example/"))

    def test_ascii_host_negative(self):
        self.assertNotIn("URL-002", ids("https://example.com/"))

    def test_evidence_lists_offending_labels(self):
        finding = [f for f in findings("https://xn--pypal-4ve.com/") if f.rule_id == "URL-002"][0]
        self.assertEqual(finding.evidence["labels"], ["xn--pypal-4ve"])


class UserinfoTests(unittest.TestCase):
    def test_single_at_positive(self):
        self.assertIn("URL-003", ids("https://user@example.com/"))

    def test_user_and_password_positive(self):
        self.assertIn("URL-003", ids("https://user:pass@example.com/"))

    def test_no_at_negative(self):
        self.assertNotIn("URL-003", ids("https://example.com/"))

    def test_multiple_at_does_not_use_single_at_rule(self):
        self.assertNotIn("URL-003", ids("https://a@b@example.com/"))

    def test_userinfo_is_defanged_in_evidence(self):
        finding = [f for f in findings("https://admin@example.com/") if f.rule_id == "URL-003"][0]
        self.assertEqual(finding.evidence["userinfo"], "admin")


class AuthorityConfusionTests(unittest.TestCase):
    def test_multiple_at_positive(self):
        result_ids = ids("https://a@b@example.com/")
        self.assertIn("URL-004", result_ids)
        self.assertNotIn("URL-003", result_ids)

    def test_backslash_before_at_positive(self):
        self.assertIn("URL-004", ids("https://example.com\\@evil.com/"))

    def test_backslash_in_path_positive(self):
        self.assertIn("URL-004", ids("https://example.com\\path"))

    def test_single_at_without_backslash_negative(self):
        self.assertNotIn("URL-004", ids("https://user@example.com/"))

    def test_clean_url_negative(self):
        self.assertNotIn("URL-004", ids("https://example.com/"))

    def test_evidence_counts_at_signs(self):
        finding = [f for f in findings("https://a@b@example.com/") if f.rule_id == "URL-004"][0]
        self.assertEqual(finding.evidence["at_count"], 2)
        self.assertFalse(finding.evidence["backslash"])


class SubdomainTests(unittest.TestCase):
    def test_five_labels_positive(self):
        self.assertIn("URL-005", ids("https://a.b.c.example.com/"))

    def test_six_labels_positive(self):
        self.assertIn("URL-005", ids("https://a.b.c.d.example.com/"))

    def test_four_labels_negative(self):
        self.assertNotIn("URL-005", ids("https://a.b.example.com/"))

    def test_three_labels_negative(self):
        self.assertNotIn("URL-005", ids("https://www.example.com/"))

    def test_evidence_label_count(self):
        finding = [f for f in findings("https://a.b.c.example.com/") if f.rule_id == "URL-005"][0]
        self.assertEqual(finding.evidence["label_count"], 5)
        self.assertEqual(finding.evidence["registered_domain"], "example[.]com")


class LengthTests(unittest.TestCase):
    def test_host_length_50_is_allowed(self):
        url = "https://" + "a" * 46 + ".com"
        self.assertEqual(len(url.split("//")[1]), 50)
        self.assertNotIn("URL-006", ids(url))

    def test_host_length_51_triggers(self):
        url = "https://" + "a" * 47 + ".com"
        self.assertIn("URL-006", ids(url))

    def test_url_length_100_is_allowed(self):
        url = "https://example.com/" + "a" * 80
        self.assertEqual(len(url), 100)
        self.assertNotIn("URL-006", ids(url))

    def test_url_length_101_triggers(self):
        url = "https://example.com/" + "a" * 81
        self.assertEqual(len(url), 101)
        result_ids = ids(url)
        self.assertIn("URL-006", result_ids)

    def test_evidence_has_lengths(self):
        url = "https://example.com/" + "a" * 81
        finding = [f for f in findings(url) if f.rule_id == "URL-006"][0]
        self.assertEqual(finding.evidence["url_length"], 101)
        self.assertEqual(finding.evidence["host_length"], 11)


class HyphenTests(unittest.TestCase):
    def test_three_hyphens_positive(self):
        self.assertIn("URL-007", ids("https://ab-cd-ef-gh.com/"))

    def test_many_hyphens_positive(self):
        self.assertIn("URL-007", ids("https://a-b-c-d-e-f.com/"))

    def test_two_hyphens_negative(self):
        self.assertNotIn("URL-007", ids("https://ab-cd-ef.com/"))

    def test_one_hyphen_negative(self):
        self.assertNotIn("URL-007", ids("https://my-site.com/"))

    def test_evidence_hyphen_count(self):
        finding = [f for f in findings("https://ab-cd-ef-gh.com/") if f.rule_id == "URL-007"][0]
        self.assertEqual(finding.evidence["hyphens"], 3)


class SuspiciousTldTests(unittest.TestCase):
    def test_suspicious_tlds_positive(self):
        for tld in ("zip", "top", "xyz", "click", "tk", "ml", "icu", "cam", "rest"):
            self.assertIn("URL-008", ids(f"https://example.{tld}/"), tld)

    def test_uppercase_suspicious_tld_positive(self):
        self.assertIn("URL-008", ids("https://EXAMPLE.ZIP/"))

    def test_common_tlds_negative(self):
        for tld in ("com", "org", "net", "dev", "io", "gov", "edu"):
            self.assertNotIn("URL-008", ids(f"https://example.{tld}/"), tld)

    def test_evidence_tld(self):
        finding = [f for f in findings("https://example.zip/") if f.rule_id == "URL-008"][0]
        self.assertEqual(finding.evidence["tld"], "zip")

    def test_subdomain_word_does_not_count_as_tld(self):
        self.assertNotIn("URL-008", ids("https://zip.example.com/"))


class ShortenerTests(unittest.TestCase):
    def test_shorteners_positive(self):
        for host in ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"):
            self.assertIn("URL-009", ids(f"https://{host}/abc"), host)

    def test_www_shortener_positive(self):
        self.assertIn("URL-009", ids("https://www.bit.ly/abc"))

    def test_lookalike_host_negative(self):
        self.assertNotIn("URL-009", ids("https://notbit.ly/abc"))

    def test_shortener_as_subdomain_negative(self):
        self.assertNotIn("URL-009", ids("https://bit.ly.example.com/abc"))

    def test_evidence_host_defanged(self):
        finding = [f for f in findings("https://bit.ly/abc") if f.rule_id == "URL-009"][0]
        self.assertEqual(finding.evidence["host"], "bit[.]ly")


class PlainHttpCredentialTests(unittest.TestCase):
    def test_http_with_login_positive(self):
        self.assertIn("URL-010", ids("http://example.com/login"))

    def test_http_with_query_keyword_positive(self):
        self.assertIn("URL-010", ids("http://example.com/?next=verify"))

    def test_http_with_billing_positive(self):
        self.assertIn("URL-010", ids("http://example.com/billing"))

    def test_https_with_login_negative(self):
        self.assertNotIn("URL-010", ids("https://example.com/login"))

    def test_http_without_keywords_negative(self):
        self.assertNotIn("URL-010", ids("http://example.com/about"))

    def test_missing_scheme_negative(self):
        self.assertNotIn("URL-010", ids("example.com/login"))

    def test_evidence_lists_keywords(self):
        finding = [f for f in findings("http://example.com/login") if f.rule_id == "URL-010"][0]
        self.assertIn("login", finding.evidence["keywords"])
        self.assertEqual(finding.evidence["scheme"], "http")


class CredentialPathTests(unittest.TestCase):
    def test_path_verify_account_positive(self):
        self.assertIn("URL-011", ids("https://example.com/verify-account"))

    def test_query_wallet_positive(self):
        self.assertIn("URL-011", ids("https://example.com/?next=wallet"))

    def test_sign_in_path_positive(self):
        self.assertIn("URL-011", ids("https://example.com/sign-in"))

    def test_password_path_positive(self):
        self.assertIn("URL-011", ids("https://example.com/password/reset"))

    def test_fragment_only_negative(self):
        self.assertEqual(ids("https://example.com/#password"), [])

    def test_longer_word_negative(self):
        self.assertEqual(ids("https://example.com/accountant"), [])

    def test_host_keyword_negative(self):
        self.assertEqual(ids("https://secure.example.com/"), [])

    def test_evidence_lists_keywords(self):
        finding = [f for f in findings("https://example.com/verify-account") if f.rule_id == "URL-011"][0]
        self.assertEqual(sorted(finding.evidence["keywords"]), ["account", "verify"])


class PortRuleTests(unittest.TestCase):
    def test_port_8080_positive(self):
        self.assertIn("URL-012", ids("http://example.com:8080/"))

    def test_port_8443_positive(self):
        self.assertIn("URL-012", ids("https://example.com:8443/"))

    def test_port_3000_positive(self):
        self.assertIn("URL-012", ids("http://example.com:3000/"))

    def test_port_80_negative(self):
        self.assertNotIn("URL-012", ids("http://example.com:80/"))

    def test_port_443_negative(self):
        self.assertNotIn("URL-012", ids("https://example.com:443/"))

    def test_no_port_negative(self):
        self.assertNotIn("URL-012", ids("https://example.com/"))

    def test_evidence_port(self):
        finding = [f for f in findings("http://example.com:8080/") if f.rule_id == "URL-012"][0]
        self.assertEqual(finding.evidence["port"], 8080)


class PercentEncodingTests(unittest.TestCase):
    def test_percent_in_host_positive(self):
        self.assertIn("URL-013", ids("https://exa%6dple.com/"))

    def test_double_encoded_path_positive(self):
        self.assertIn("URL-013", ids("https://example.com/%252e%252e/secret"))

    def test_triple_encoded_path_positive(self):
        self.assertIn("URL-013", ids("https://example.com/%25252e"))

    def test_single_encoded_path_negative(self):
        self.assertEqual(ids("https://example.com/%2e%2e/x"), [])

    def test_percent_space_path_negative(self):
        self.assertEqual(ids("https://example.com/a%20b"), [])

    def test_evidence_flags(self):
        finding = [f for f in findings("https://exa%6dple.com/") if f.rule_id == "URL-013"][0]
        self.assertTrue(finding.evidence["percent_encoded_host"])
        finding = [f for f in findings("https://example.com/%252e%252e/secret") if f.rule_id == "URL-013"][0]
        self.assertTrue(finding.evidence["repeated_encoding"])
        self.assertFalse(finding.evidence["percent_encoded_host"])


class DoubleExtensionTests(unittest.TestCase):
    def test_pdf_exe_positive(self):
        self.assertIn("URL-014", ids("https://example.com/report.pdf.exe"))

    def test_jpg_scr_positive(self):
        self.assertIn("URL-014", ids("https://example.com/files/photo.jpg.scr"))

    def test_docx_vbs_positive(self):
        self.assertIn("URL-014", ids("https://example.com/dir/doc.docx.vbs"))

    def test_plain_pdf_negative(self):
        self.assertEqual(ids("https://example.com/report.pdf"), [])

    def test_plain_exe_only_download_rule(self):
        result_ids = ids("https://example.com/file.exe")
        self.assertNotIn("URL-014", result_ids)
        self.assertIn("URL-015", result_ids)

    def test_archive_double_extension_not_double_rule(self):
        result_ids = ids("https://example.com/scan.tar.gz")
        self.assertNotIn("URL-014", result_ids)

    def test_evidence_segment(self):
        finding = [f for f in findings("https://example.com/report.pdf.exe") if f.rule_id == "URL-014"][0]
        self.assertEqual(finding.evidence["segment"], "report.pdf.exe")


class DownloadExtensionTests(unittest.TestCase):
    def test_executables_positive(self):
        for ext in ("exe", "scr", "msi", "ps1", "bat", "vbs", "jar", "hta", "lnk", "apk"):
            self.assertIn("URL-015", ids(f"https://example.com/files/file.{ext}"), ext)

    def test_archives_positive(self):
        for ext in ("zip", "rar", "7z", "iso", "tar"):
            self.assertIn("URL-015", ids(f"https://example.com/files/file.{ext}"), ext)

    def test_documents_negative(self):
        for ext in ("pdf", "jpg", "txt", "html", "png"):
            self.assertEqual(ids(f"https://example.com/files/file.{ext}"), [], ext)

    def test_evidence_kind_executable(self):
        finding = [f for f in findings("https://example.com/file.exe") if f.rule_id == "URL-015"][0]
        self.assertEqual(finding.evidence["kind"], "executable")

    def test_evidence_kind_archive(self):
        finding = [f for f in findings("https://example.com/file.zip") if f.rule_id == "URL-015"][0]
        self.assertEqual(finding.evidence["kind"], "archive")

    def test_uppercase_extension_positive(self):
        self.assertIn("URL-015", ids("https://example.com/FILE.EXE"))


class DigitRunTests(unittest.TestCase):
    def test_six_digits_positive(self):
        self.assertIn("URL-016", ids("https://s123456.example.com/"))

    def test_long_digit_run_positive(self):
        self.assertIn("URL-016", ids("https://host.12345678.com/"))

    def test_five_digits_negative(self):
        self.assertEqual(ids("https://s12345.example.com/"), [])

    def test_evidence_digits(self):
        finding = [f for f in findings("https://s123456.example.com/") if f.rule_id == "URL-016"][0]
        self.assertEqual(finding.evidence["digits"], "123456")


class RandomLabelTests(unittest.TestCase):
    def test_mixed_label_length_10_positive(self):
        self.assertEqual(ids("https://a1b2c3d4e5.com/"), ["URL-017"])

    def test_mixed_label_longer_positive(self):
        self.assertIn("URL-017", ids("https://shop.k3j4h5g6f7d8.com/"))

    def test_letters_only_label_negative(self):
        self.assertEqual(ids("https://abcdefghij.com/"), [])

    def test_digits_only_label_negative(self):
        self.assertEqual(ids("https://1234567890.com/"), ["URL-016"])

    def test_short_mixed_label_negative(self):
        self.assertEqual(ids("https://a1b2c3d4e.com/"), [])

    def test_tld_digits_do_not_count(self):
        self.assertNotIn("URL-017", ids("https://example.c0m/"))

    def test_evidence_labels(self):
        finding = [f for f in findings("https://a1b2c3d4e5.com/") if f.rule_id == "URL-017"][0]
        self.assertEqual(finding.evidence["labels"], ["a1b2c3d4e5"])


class MissingSchemeTests(unittest.TestCase):
    def test_no_scheme_positive(self):
        self.assertEqual(ids("example.com/path"), ["URL-018"])

    def test_scheme_relative_positive(self):
        self.assertEqual(ids("//example.com/path"), ["URL-018"])

    def test_bare_host_positive(self):
        self.assertEqual(ids("example.com"), ["URL-018"])

    def test_https_negative(self):
        self.assertNotIn("URL-018", ids("https://example.com/path"))

    def test_http_negative(self):
        self.assertNotIn("URL-018", ids("http://example.com/path"))


class FindingShapeTests(unittest.TestCase):
    def test_findings_sorted_by_severity_then_rule(self):
        result = analyze("http://login@example.com/report.pdf.exe")
        self.assertEqual([f.rule_id for f in result.findings], ["URL-003", "URL-010", "URL-014", "URL-015"])

    def test_findings_have_complete_fields(self):
        for url in (
            "https://xn--pypal-4ve.com/account/update",
            "https://user@example.com/",
            "https://a@b@example.com/",
            "https://a.b.c.example.com/",
            "https://a1b2c3d4e5.xyz/",
        ):
            for finding in findings(url):
                self.assertIn(finding.rule_id, RULES_BY_ID)
                self.assertTrue(finding.title)
                self.assertTrue(finding.detail)
                self.assertTrue(finding.remediation)
                self.assertIsInstance(finding.evidence, dict)
                self.assertTrue(finding.evidence, finding.rule_id)

    def test_rule_id_unique_per_url(self):
        result = analyze("http://paypal-secure-login.verify-account.top/signin?redirect=wallet")
        result_ids = [f.rule_id for f in result.findings]
        self.assertEqual(len(result_ids), len(set(result_ids)))

    def test_finding_to_dict_keys(self):
        finding = findings("https://user@example.com/")[0]
        self.assertEqual(
            set(finding.to_dict()),
            {"rule_id", "severity", "title", "detail", "remediation", "evidence"},
        )

    def test_payment_brand_example_triggers_multiple_rules(self):
        result_ids = ids("http://paypal-secure-login.verify-account.top/signin?redirect=wallet")
        for rule_id in ("URL-007", "URL-008", "URL-010", "URL-011"):
            self.assertIn(rule_id, result_ids)

    def test_suspicious_example_urls_all_have_findings(self):
        urls = [
            "http://paypal-secure-login.verify-account.top/signin?redirect=wallet",
            "https://user@192.168.10.25:8080/download/invoice.pdf.exe",
            "https://xn--pypal-4ve.com/account/update",
            "https://bit.ly/3AbCdEf",
            "https://cdn-files.a1b2c3d4e5.xyz/update/installer.msi",
        ]
        for url in urls:
            self.assertTrue(ids(url), url)

    def test_mixed_example_clean_url_has_no_findings(self):
        self.assertEqual(ids("https://github.com/Deelade/urlguard"), [])


if __name__ == "__main__":
    unittest.main()
