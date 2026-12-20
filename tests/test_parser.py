"""Tests for the offline URL parser and defang helpers."""

import unittest

import support
from urlguard.models import UrlError, defang_host, defang_url
from urlguard.parser import parse_url


class SchemeAndHostTests(unittest.TestCase):
    def test_https_scheme(self):
        self.assertEqual(parse_url("https://example.com/").scheme, "https")

    def test_http_scheme(self):
        self.assertEqual(parse_url("http://example.com/").scheme, "http")

    def test_uppercase_scheme_lowercased(self):
        self.assertEqual(parse_url("HTTPS://EXAMPLE.COM/Path").scheme, "https")

    def test_uppercase_host_lowercased(self):
        parsed = parse_url("HTTPS://EXAMPLE.COM/Path")
        self.assertEqual(parsed.host, "example.com")

    def test_path_keeps_case(self):
        self.assertEqual(parse_url("https://example.com/CaseSensitive/Path").path, "/CaseSensitive/Path")

    def test_ftp_scheme_kept(self):
        self.assertEqual(parse_url("ftp://files.example.com/pub/").scheme, "ftp")

    def test_missing_scheme_flagged(self):
        parsed = parse_url("example.com/path")
        self.assertFalse(parsed.has_scheme)
        self.assertEqual(parsed.scheme, "")
        self.assertEqual(parsed.host, "example.com")
        self.assertEqual(parsed.path, "/path")

    def test_scheme_relative_url_is_missing_scheme(self):
        parsed = parse_url("//example.com/x")
        self.assertFalse(parsed.has_scheme)
        self.assertEqual(parsed.host, "example.com")
        self.assertEqual(parsed.path, "/x")

    def test_host_keeps_unicode(self):
        self.assertEqual(parse_url("https://exämple.com/").host, "exämple.com")

    def test_punycode_labels(self):
        parsed = parse_url("https://xn--pypal-4ve.com/")
        self.assertIn("xn--pypal-4ve", parsed.labels)

    def test_trailing_dot_host(self):
        parsed = parse_url("https://example.com./")
        self.assertEqual(parsed.labels, ("example", "com"))


class PortTests(unittest.TestCase):
    def test_no_port_is_none(self):
        self.assertIsNone(parse_url("https://example.com/").port)

    def test_explicit_https_port(self):
        self.assertEqual(parse_url("https://example.com:8443/").port, 8443)

    def test_port_80(self):
        self.assertEqual(parse_url("http://example.com:80/").port, 80)

    def test_port_443(self):
        self.assertEqual(parse_url("https://example.com:443/").port, 443)

    def test_port_65535_allowed(self):
        self.assertEqual(parse_url("http://example.com:65535/").port, 65535)

    def test_trailing_colon_without_port(self):
        self.assertIsNone(parse_url("http://example.com:/x").port)

    def test_non_numeric_port_raises(self):
        with self.assertRaises(UrlError) as ctx:
            parse_url("http://example.com:abc/")
        self.assertIn("invalid port", str(ctx.exception))

    def test_port_too_large_raises(self):
        with self.assertRaises(UrlError) as ctx:
            parse_url("http://example.com:70000/")
        self.assertIn("out of range", str(ctx.exception))

    def test_port_zero_raises(self):
        with self.assertRaises(UrlError):
            parse_url("http://example.com:0/")


class AddressTests(unittest.TestCase):
    def test_ipv4_is_ip(self):
        parsed = parse_url("http://192.168.1.10/admin")
        self.assertTrue(parsed.is_ip)
        self.assertEqual(parsed.host, "192.168.1.10")

    def test_ipv4_registered_domain_is_host(self):
        self.assertEqual(parse_url("http://192.168.1.10/").registered_domain, "192.168.1.10")

    def test_ipv6_is_ip(self):
        parsed = parse_url("http://[::1]:8080/status")
        self.assertTrue(parsed.is_ip)
        self.assertEqual(parsed.host, "::1")
        self.assertEqual(parsed.port, 8080)

    def test_ipv6_without_port(self):
        parsed = parse_url("http://[2001:db8::1]/x")
        self.assertEqual(parsed.host, "2001:db8::1")
        self.assertTrue(parsed.is_ip)

    def test_numeric_dotted_host_counts_as_ip(self):
        self.assertTrue(parse_url("http://999.999.999.999/").is_ip)

    def test_domain_is_not_ip(self):
        self.assertFalse(parse_url("https://example.com/").is_ip)

    def test_unclosed_ipv6_bracket_raises(self):
        with self.assertRaises(UrlError) as ctx:
            parse_url("http://[::1/path")
        self.assertIn("IPv6", str(ctx.exception))


class UserinfoTests(unittest.TestCase):
    def test_single_userinfo(self):
        parsed = parse_url("https://user@example.com/")
        self.assertEqual(parsed.userinfo, "user")
        self.assertEqual(parsed.host, "example.com")
        self.assertEqual(parsed.at_count, 1)

    def test_user_and_password(self):
        parsed = parse_url("https://user:pass@example.com/")
        self.assertEqual(parsed.userinfo, "user:pass")
        self.assertEqual(parsed.host, "example.com")

    def test_multiple_at_signs(self):
        parsed = parse_url("https://a@b@example.com/")
        self.assertEqual(parsed.at_count, 2)
        self.assertEqual(parsed.host, "example.com")
        self.assertEqual(parsed.userinfo, "a@b")

    def test_no_userinfo(self):
        parsed = parse_url("https://example.com/")
        self.assertEqual(parsed.userinfo, "")
        self.assertEqual(parsed.at_count, 0)

    def test_backslash_detected(self):
        parsed = parse_url("https://example.com\\@evil.com/")
        self.assertTrue(parsed.has_backslash)
        self.assertEqual(parsed.host, "evil.com")

    def test_backslash_host_part_stops_at_backslash(self):
        parsed = parse_url("https://example.com\\path")
        self.assertTrue(parsed.has_backslash)
        self.assertEqual(parsed.host, "example.com")

    def test_no_backslash_by_default(self):
        self.assertFalse(parse_url("https://example.com/").has_backslash)


class ComponentTests(unittest.TestCase):
    def test_path_query_fragment(self):
        parsed = parse_url("https://example.com/a/b?x=1&y=2#top")
        self.assertEqual(parsed.path, "/a/b")
        self.assertEqual(parsed.query, "x=1&y=2")
        self.assertEqual(parsed.fragment, "top")

    def test_empty_path(self):
        self.assertEqual(parse_url("https://example.com").path, "")

    def test_empty_query_and_fragment(self):
        parsed = parse_url("https://example.com/x?")
        self.assertEqual(parsed.fragment, "")
        self.assertEqual(parse_url("https://example.com/x#").fragment, "")

    def test_registered_domain_last_two_labels(self):
        parsed = parse_url("https://login.accounts.example.com/")
        self.assertEqual(parsed.registered_domain, "example.com")

    def test_registered_domain_simple_heuristic_for_multi_part_suffix(self):
        # Documented simple heuristic: no public suffix list, so co.uk is the label.
        parsed = parse_url("https://www.bbc.co.uk/news")
        self.assertEqual(parsed.registered_domain, "co.uk")

    def test_labels_exclude_empty(self):
        self.assertEqual(parse_url("https://a..example.com/").labels, ("a", "example", "com"))

    def test_defanged_field(self):
        parsed = parse_url("https://user@example.com/a.b")
        self.assertEqual(parsed.defanged, "hxxps://user@example[.]com/a[.]b")
        self.assertEqual(parsed.host_defanged, "example[.]com")


class DefangTests(unittest.TestCase):
    def test_defang_https(self):
        self.assertEqual(defang_url("https://example.com/a.b"), "hxxps://example[.]com/a[.]b")

    def test_defang_http(self):
        self.assertEqual(defang_url("http://example.com/"), "hxxp://example[.]com/")

    def test_defang_uppercase_scheme(self):
        self.assertEqual(defang_url("HTTPS://EXAMPLE.COM/"), "hxxps://EXAMPLE[.]COM/")

    def test_defang_ftp(self):
        self.assertEqual(defang_url("ftp://files.example.com/"), "fxp://files[.]example[.]com/")

    def test_defang_without_scheme(self):
        self.assertEqual(defang_url("example.com/login"), "example[.]com/login")

    def test_defang_host(self):
        self.assertEqual(defang_host("a.b.c"), "a[.]b[.]c")

    def test_defang_empty_host(self):
        self.assertEqual(defang_host(""), "")

    def test_defang_strips_whitespace(self):
        self.assertEqual(defang_url("  https://example.com  "), "hxxps://example[.]com")

    def test_defang_keeps_query_and_fragment(self):
        self.assertEqual(
            defang_url("https://example.com/x?q=1#f"),
            "hxxps://example[.]com/x?q=1#f",
        )


class ErrorTests(unittest.TestCase):
    def test_empty_string_raises(self):
        with self.assertRaises(UrlError):
            parse_url("")

    def test_whitespace_only_raises(self):
        with self.assertRaises(UrlError):
            parse_url("   ")

    def test_inner_whitespace_raises(self):
        with self.assertRaises(UrlError) as ctx:
            parse_url("https://exa mple.com/")
        self.assertIn("whitespace", str(ctx.exception))

    def test_missing_host_raises(self):
        with self.assertRaises(UrlError) as ctx:
            parse_url("https:///path")
        self.assertIn("missing host", str(ctx.exception))

    def test_userinfo_only_host_missing_raises(self):
        with self.assertRaises(UrlError):
            parse_url("https://user@/path")

    def test_error_is_exception_subclass(self):
        self.assertTrue(issubclass(UrlError, Exception))

    def test_support_helper(self):
        self.assertEqual(support.parsed("https://example.com/").host, "example.com")


if __name__ == "__main__":
    unittest.main()
