"""Tests for --formats selective output and new CLI subcommands."""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest

from rhel_stig_probe.cli import ALL_FORMATS, build_parser, cmd_completions


class TestAllFormatsConstant(unittest.TestCase):
    def test_has_all_15(self):
        self.assertEqual(len(ALL_FORMATS), 15)
        for fmt in ("json", "csv", "ckl", "cklb", "ohdf", "oscal", "poam",
                     "sarif", "xccdf", "sh", "yml", "html", "jsonl", "cef", "syslog"):
            self.assertIn(fmt, ALL_FORMATS)


class TestFormatsArgParsing(unittest.TestCase):
    def test_formats_accepted(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "--formats", "json,csv"])
        self.assertEqual(args.formats, "json,csv")

    def test_formats_default_none(self):
        parser = build_parser()
        args = parser.parse_args(["scan"])
        self.assertIsNone(args.formats)


class TestCompletionsSubcommand(unittest.TestCase):
    def test_bash(self):
        parser = build_parser()
        args = parser.parse_args(["completions", "bash"])
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        try:
            rc = cmd_completions(args)
        finally:
            output = sys.stdout.getvalue()
            sys.stdout = old_stdout
        self.assertEqual(rc, 0)
        self.assertIn("_rhel_stig_probe", output)
        self.assertIn("complete -F", output)

    def test_zsh(self):
        parser = build_parser()
        args = parser.parse_args(["completions", "zsh"])
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        try:
            rc = cmd_completions(args)
        finally:
            output = sys.stdout.getvalue()
            sys.stdout = old_stdout
        self.assertEqual(rc, 0)
        self.assertIn("#compdef", output)
        self.assertIn("_rhel-stig-probe", output)


class TestShowSubcommandParser(unittest.TestCase):
    def test_show_args(self):
        parser = build_parser()
        args = parser.parse_args(["show", "report.json", "--cat", "I", "--no-color"])
        self.assertEqual(args.scan, "report.json")
        self.assertEqual(args.cat, "I")
        self.assertTrue(args.no_color)

    def test_show_status_filter(self):
        parser = build_parser()
        args = parser.parse_args(["show", "report.json", "--status", "open,drift"])
        self.assertEqual(args.status, "open,drift")


class TestSummarySubcommandParser(unittest.TestCase):
    def test_summary_args(self):
        parser = build_parser()
        args = parser.parse_args(["summary", "a.json", "b.json", "--json"])
        self.assertEqual(args.scans, ["a.json", "b.json"])
        self.assertTrue(args.json_out)

    def test_summary_no_json(self):
        parser = build_parser()
        args = parser.parse_args(["summary", "a.json"])
        self.assertFalse(args.json_out)


class TestParserSubcommands(unittest.TestCase):
    def test_all_subcommands_registered(self):
        parser = build_parser()
        expected = {"scan", "compare", "aggregate", "remote-scan",
                    "list-probes", "verify-bundle", "dump-config",
                    "show", "summary", "completions"}
        actions = parser._subparsers._actions
        for action in actions:
            if hasattr(action, "choices") and action.choices:
                registered = set(action.choices.keys())
                self.assertTrue(expected.issubset(registered),
                                f"Missing: {expected - registered}")
                break


if __name__ == "__main__":
    unittest.main()
