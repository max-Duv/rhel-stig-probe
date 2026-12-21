"""Tests for --dry-run, validate subcommand, and expired waiver warnings."""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest

from rhel_stig_probe.cli import build_parser, cmd_validate, cmd_completions


class TestDryRunFlag(unittest.TestCase):
    def test_dry_run_accepted(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "--dry-run"])
        self.assertTrue(args.dry_run)

    def test_dry_run_default_false(self):
        parser = build_parser()
        args = parser.parse_args(["scan"])
        self.assertFalse(args.dry_run)


class TestValidateSubcommand(unittest.TestCase):
    def test_validate_parser(self):
        parser = build_parser()
        args = parser.parse_args(["validate", "--config", "test.conf"])
        self.assertEqual(args.config, "test.conf")

    def test_validate_no_args(self):
        parser = build_parser()
        args = parser.parse_args(["validate"])
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        try:
            rc = cmd_validate(args)
        finally:
            sys.stdout = old_stdout
        self.assertEqual(rc, 2)

    def test_validate_missing_config(self):
        parser = build_parser()
        args = parser.parse_args(["validate", "--config", "/nonexistent/file.conf"])
        old_stderr = sys.stderr
        sys.stderr = io.StringIO()
        try:
            rc = cmd_validate(args)
        finally:
            err = sys.stderr.getvalue()
            sys.stderr = old_stderr
        self.assertEqual(rc, 1)
        self.assertIn("not found", err)

    def test_validate_valid_config(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".conf", delete=False) as f:
            f.write("[scan]\nverbose = true\nparallel = 4\n\n[output]\nformats = json,csv\n")
            f.flush()
            path = f.name
        try:
            parser = build_parser()
            args = parser.parse_args(["validate", "--config", path])
            old_stdout = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = cmd_validate(args)
            finally:
                output = sys.stdout.getvalue()
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            self.assertIn("OK", output)
        finally:
            os.unlink(path)

    def test_validate_config_bad_format(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".conf", delete=False) as f:
            f.write("[output]\nformats = json,bogus_format\n")
            f.flush()
            path = f.name
        try:
            parser = build_parser()
            args = parser.parse_args(["validate", "--config", path])
            old_stdout, old_stderr = sys.stdout, sys.stderr
            sys.stdout = io.StringIO()
            sys.stderr = io.StringIO()
            try:
                rc = cmd_validate(args)
            finally:
                err = sys.stderr.getvalue()
                sys.stdout, sys.stderr = old_stdout, old_stderr
            self.assertEqual(rc, 1)
            self.assertIn("bogus_format", err)
        finally:
            os.unlink(path)

    def test_validate_valid_exceptions(self):
        data = {"exceptions": [
            {"rule_id": "RHEL-09-100", "reason": "Test", "approver": "ISSM", "expires": "2099-12-31"},
            {"rule_id": "RHEL-09-200", "reason": "Old", "approver": "ISSM", "expires": "2020-01-01"},
        ]}
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(data, f)
            f.flush()
            path = f.name
        try:
            parser = build_parser()
            args = parser.parse_args(["validate", "--exceptions", path])
            old_stdout = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = cmd_validate(args)
            finally:
                output = sys.stdout.getvalue()
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            self.assertIn("2 entries", output)
            self.assertIn("Active: 1", output)
            self.assertIn("Expired: 1", output)
            self.assertIn("RHEL-09-200", output)
        finally:
            os.unlink(path)

    def test_validate_bad_exceptions(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write("not json at all")
            f.flush()
            path = f.name
        try:
            parser = build_parser()
            args = parser.parse_args(["validate", "--exceptions", path])
            old_stderr = sys.stderr
            sys.stderr = io.StringIO()
            try:
                rc = cmd_validate(args)
            finally:
                sys.stderr = old_stderr
            self.assertEqual(rc, 1)
        finally:
            os.unlink(path)


class TestConfigFormatsApplied(unittest.TestCase):
    def test_formats_from_config_applied(self):
        from rhel_stig_probe.config import load_config, apply_config_defaults
        import argparse
        with tempfile.NamedTemporaryFile(mode="w", suffix=".conf", delete=False) as f:
            f.write("[output]\nformats = json,sarif\n")
            f.flush()
            path = f.name
        try:
            from pathlib import Path
            config = load_config(Path(path))
            args = argparse.Namespace(formats=None, skip_domains=None, plugin_dir=None)
            for attr in ("out_dir", "stem", "xccdf_results", "benchmark", "profile",
                         "sign_key", "allow_intrusive", "skip_probes", "bundle",
                         "verbose", "parallel", "strict", "exceptions"):
                setattr(args, attr, None)
            args.out_dir = "./stig_out"
            args.stem = "stig_report"
            args.profile = "xccdf_org.ssgproject.content_profile_stig"
            args.parallel = 1
            apply_config_defaults(args, config)
            self.assertEqual(args.formats, "json,sarif")
        finally:
            os.unlink(path)


class TestAllSubcommandsRegistered(unittest.TestCase):
    def test_validate_registered(self):
        parser = build_parser()
        actions = parser._subparsers._actions
        for action in actions:
            if hasattr(action, "choices") and action.choices:
                self.assertIn("validate", action.choices)
                break


if __name__ == "__main__":
    unittest.main()
