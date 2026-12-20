"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [f"URL-{i:03d}" for i in range(1, 19)]


def run_cli(*args, stdin=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "urlguard", *args],
        cwd=ROOT,
        env=env,
        input=stdin,
        capture_output=True,
        text=True,
    )


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "urlguard 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_analyze_without_urls_exits_two(self):
        proc = run_cli("analyze")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no URLs given", proc.stderr)
        self.assertEqual(proc.stdout, "")


class ExampleExitCodeTests(unittest.TestCase):
    def test_clean_examples_exit_zero(self):
        proc = run_cli("analyze", "--file", "examples/clean.txt")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("analyzed 4 URLs, 0 findings", proc.stdout)
        self.assertIn("risk: 0/100 (none) - no findings", proc.stdout)

    def test_suspicious_examples_exit_one(self):
        proc = run_cli("analyze", "--file", "examples/suspicious.txt")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(
            "urlguard 1.0.0: analyzed 5 URLs, 18 findings "
            "(critical 0, high 4, medium 13, low 1)",
            proc.stdout,
        )
        self.assertIn("hxxp://paypal-secure-login[.]verify-account[.]top/signin", proc.stdout)

    def test_mixed_examples_exit_one(self):
        proc = run_cli("analyze", "--file", "examples/mixed.txt")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(
            "analyzed 5 URLs, 7 findings (critical 0, high 2, medium 4, low 1)",
            proc.stdout,
        )

    def test_single_clean_url_exits_zero(self):
        proc = run_cli("analyze", "https://example.com/")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("analyzed 1 URL, 0 findings", proc.stdout)

    def test_single_suspicious_url_exits_one(self):
        proc = run_cli("analyze", "https://user@example.com/")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("[HIGH] URL-003 Userinfo before host", proc.stdout)

    def test_multiple_positional_urls(self):
        proc = run_cli("analyze", "https://example.com/", "https://bit.ly/x")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("analyzed 2 URLs, 1 finding ", proc.stdout)

    def test_duplicate_positional_urls_deduped(self):
        proc = run_cli("analyze", "https://example.com/", "https://example.com/")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("analyzed 1 URL", proc.stdout)

    def test_output_is_defanged(self):
        proc = run_cli("analyze", "https://user@example.com/")
        self.assertIn("hxxps://user@example[.]com/", proc.stdout)
        self.assertNotIn("https://user@example.com/", proc.stdout)

    def test_options_before_and_after_urls(self):
        before = run_cli("analyze", "--format", "json", "https://example.com/")
        after = run_cli("analyze", "https://example.com/", "--format", "json")
        self.assertEqual(before.returncode, 0)
        self.assertEqual(after.returncode, 0)
        self.assertEqual(json.loads(before.stdout)["urls_analyzed"], 1)
        self.assertEqual(json.loads(after.stdout)["urls_analyzed"], 1)


class ThresholdTests(unittest.TestCase):
    def test_min_severity_critical_ignores_high_findings(self):
        proc = run_cli("analyze", "--file", "examples/mixed.txt", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("7 findings", proc.stdout)

    def test_min_severity_low_fails_on_low_only(self):
        proc = run_cli("analyze", "https://example.com:8080/", "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("[LOW] URL-012 Non-standard port", proc.stdout)

    def test_default_medium_ignores_low_only(self):
        proc = run_cli("analyze", "https://example.com:8080/")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("1 finding", proc.stdout)

    def test_min_severity_high_ignores_medium_only(self):
        proc = run_cli("analyze", "https://bit.ly/x", "--min-severity", "high")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("1 finding", proc.stdout)

    def test_min_severity_high_triggers_on_high(self):
        proc = run_cli("analyze", "https://user@example.com/", "--min-severity", "high")
        self.assertEqual(proc.returncode, 1)

    def test_invalid_min_severity_is_usage_error(self):
        proc = run_cli("analyze", "https://example.com/", "--min-severity", "urgent")
        self.assertEqual(proc.returncode, 2)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        proc = run_cli("analyze", "--file", "examples/mixed.txt", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "urlguard")
        self.assertEqual(report["urls_analyzed"], 5)
        self.assertEqual(report["summary"]["total"], 7)
        self.assertEqual(len(report["results"]), 5)

    def test_json_clean_file(self):
        proc = run_cli("analyze", "--file", "examples/clean.txt", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(
            report["summary"],
            {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
        )

    def test_json_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli(
                "analyze", "--file", "examples/mixed.txt", "--format", "json",
                "-o", str(out),
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 7)

    def test_text_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.txt"
            proc = run_cli("analyze", "https://bit.ly/x", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            text = out.read_text(encoding="utf-8")
        self.assertIn("hxxps://bit[.]ly/x", text)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("analyze", "https://example.com/", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("analyze", "https://example.com/", "--format", "xml")
        self.assertEqual(proc.returncode, 2)


class FileInputTests(unittest.TestCase):
    def test_missing_file_exits_two(self):
        proc = run_cli("analyze", "--file", "examples/does-not-exist.txt")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("urlguard: error:", proc.stderr)
        self.assertIn("no such file", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_directory_as_file_exits_two(self):
        proc = run_cli("analyze", "--file", "examples")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("is a directory", proc.stderr)

    def test_file_with_comments_and_blanks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "urls.txt"
            path.write_text(
                "# list\n\nhttps://example.com/\n\nhttps://bit.ly/x\n",
                encoding="utf-8",
            )
            proc = run_cli("analyze", "--file", str(path))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("analyzed 2 URLs", proc.stdout)

    def test_file_plus_positional_urls_combined(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "urls.txt"
            path.write_text("https://bit.ly/x\n", encoding="utf-8")
            proc = run_cli("analyze", "https://example.com/", "--file", str(path))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("analyzed 2 URLs", proc.stdout)

    def test_non_utf8_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.txt"
            path.write_bytes(b"\xff\xfehttps://example.com")
            proc = run_cli("analyze", "--file", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("UTF-8", proc.stderr)


class StdinTests(unittest.TestCase):
    def test_dash_positional_reads_stdin(self):
        proc = run_cli("analyze", "-", stdin="https://bit.ly/x\n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("analyzed 1 URL", proc.stdout)
        self.assertIn("hxxps://bit[.]ly/x", proc.stdout)

    def test_file_dash_reads_stdin(self):
        proc = run_cli("analyze", "--file", "-", stdin="https://example.com/\n")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("analyzed 1 URL, 0 findings", proc.stdout)

    def test_stdin_skips_comments_and_blanks(self):
        proc = run_cli(
            "analyze", "-",
            stdin="# comment\n\nhttps://example.com/\nhttps://bit.ly/x\n",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("analyzed 2 URLs", proc.stdout)

    def test_empty_stdin_exits_two(self):
        proc = run_cli("analyze", "-", stdin="\n# only comments\n")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no URLs", proc.stderr)


class ErrorHandlingTests(unittest.TestCase):
    def test_invalid_port_exits_two(self):
        proc = run_cli("analyze", "http://example.com:abc/")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid port", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_url_with_whitespace_exits_two(self):
        proc = run_cli("analyze", "https://exa mple.com/")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("whitespace", proc.stderr)

    def test_second_bad_url_reports_position(self):
        proc = run_cli("analyze", "https://example.com/", "http://example.com:99999/")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("URL 2", proc.stderr)

    def test_empty_positional_argument_exits_two(self):
        proc = run_cli("analyze", "")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no URLs", proc.stderr)


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("Userinfo before host", proc.stdout)
        self.assertIn("Fix:", proc.stdout)

    def test_rules_text_has_all_fixes(self):
        proc = run_cli("rules")
        self.assertEqual(proc.stdout.count("Fix:"), 18)


if __name__ == "__main__":
    unittest.main()
