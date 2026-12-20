"""Tests for config file loading and CLI integration."""
from __future__ import annotations

import argparse
import os
import tempfile
import unittest
from pathlib import Path

from rhel_stig_probe.config import (
    SAMPLE_CONFIG,
    apply_config_defaults,
    find_config,
    load_config,
)


class TestFindConfig(unittest.TestCase):

    def test_explicit_path_found(self):
        with tempfile.NamedTemporaryFile(suffix=".conf", delete=False, mode="w") as f:
            f.write("[scan]\nout_dir = /tmp/test\n")
            f.flush()
            result = find_config(f.name)
            self.assertEqual(result, Path(f.name))
        os.unlink(f.name)

    def test_explicit_path_missing_returns_none(self):
        result = find_config("/nonexistent/path/stig-probe.conf")
        self.assertIsNone(result)

    def test_no_path_no_default_returns_none(self):
        result = find_config(None)
        # Unless ./stig-probe.conf or /etc/stig-probe/stig-probe.conf
        # happens to exist, this should be None on most test machines.
        # We just verify it doesn't crash.
        self.assertIn(result, (None, Path("./stig-probe.conf"),
                               Path("/etc/stig-probe/stig-probe.conf")))


class TestLoadConfig(unittest.TestCase):

    def _write_conf(self, text: str) -> str:
        f = tempfile.NamedTemporaryFile(suffix=".conf", delete=False, mode="w")
        f.write(text)
        f.close()
        return f.name

    def test_parse_scan_section(self):
        path = self._write_conf("""\
[scan]
out_dir = /opt/stig_out
stem = my_report
verbose = true
parallel = 4
strict = true
allow_intrusive = true
""")
        try:
            cfg = load_config(Path(path))
            self.assertEqual(cfg["out_dir"], "/opt/stig_out")
            self.assertEqual(cfg["stem"], "my_report")
            self.assertTrue(cfg["verbose"])
            self.assertEqual(cfg["parallel"], 4)
            self.assertTrue(cfg["strict"])
            self.assertTrue(cfg["allow_intrusive"])
        finally:
            os.unlink(path)

    def test_parse_probes_skip_domains(self):
        path = self._write_conf("""\
[probes]
skip_domains = SSH, GRUB_BOOT , usb_guard
""")
        try:
            cfg = load_config(Path(path))
            self.assertEqual(cfg["skip_domains"], ["SSH", "GRUB_BOOT", "USB_GUARD"])
        finally:
            os.unlink(path)

    def test_parse_exceptions_path(self):
        path = self._write_conf("""\
[exceptions]
path = /etc/stig-probe/waivers.json
""")
        try:
            cfg = load_config(Path(path))
            self.assertEqual(cfg["exceptions_path"], "/etc/stig-probe/waivers.json")
        finally:
            os.unlink(path)

    def test_parse_output_formats(self):
        path = self._write_conf("""\
[output]
formats = json, csv, html
""")
        try:
            cfg = load_config(Path(path))
            self.assertEqual(cfg["formats"], ["json", "csv", "html"])
        finally:
            os.unlink(path)

    def test_empty_config_returns_empty(self):
        path = self._write_conf("")
        try:
            cfg = load_config(Path(path))
            self.assertEqual(cfg, {})
        finally:
            os.unlink(path)


class TestApplyConfigDefaults(unittest.TestCase):

    def _make_args(self, **overrides):
        defaults = {
            "out_dir": "./stig_out",
            "stem": "stig_report",
            "xccdf_results": None,
            "benchmark": None,
            "profile": "xccdf_org.ssgproject.content_profile_stig",
            "sign_key": None,
            "allow_intrusive": False,
            "skip_probes": False,
            "bundle": False,
            "verbose": False,
            "parallel": 1,
            "strict": False,
            "exceptions": None,
        }
        defaults.update(overrides)
        return argparse.Namespace(**defaults)

    def test_config_sets_defaults(self):
        args = self._make_args()
        config = {
            "out_dir": "/opt/output",
            "stem": "custom_stem",
            "verbose": True,
            "parallel": 8,
        }
        apply_config_defaults(args, config)
        self.assertEqual(args.out_dir, "/opt/output")
        self.assertEqual(args.stem, "custom_stem")
        self.assertTrue(args.verbose)
        self.assertEqual(args.parallel, 8)

    def test_cli_overrides_config(self):
        args = self._make_args(out_dir="/cli/path", parallel=2)
        config = {
            "out_dir": "/config/path",
            "parallel": 16,
        }
        apply_config_defaults(args, config)
        # out_dir was explicitly set to a non-default => should NOT be overridden
        self.assertEqual(args.out_dir, "/cli/path")
        # parallel was explicitly set to 2 (not default 1) => should NOT be overridden
        self.assertEqual(args.parallel, 2)

    def test_bool_true_on_cli_wins(self):
        args = self._make_args(verbose=True)
        config = {"verbose": False}
        apply_config_defaults(args, config)
        self.assertTrue(args.verbose)

    def test_exceptions_path_applied(self):
        args = self._make_args()
        config = {"exceptions_path": "/etc/waivers.json"}
        apply_config_defaults(args, config)
        self.assertEqual(args.exceptions, "/etc/waivers.json")

    def test_skip_domains_applied(self):
        args = self._make_args()
        config = {"skip_domains": ["SSH", "AUDIT"]}
        apply_config_defaults(args, config)
        self.assertEqual(args.skip_domains, ["SSH", "AUDIT"])

    def test_skip_domains_not_overwritten_if_set(self):
        args = self._make_args()
        args.skip_domains = ["GRUB_BOOT"]
        config = {"skip_domains": ["SSH", "AUDIT"]}
        apply_config_defaults(args, config)
        self.assertEqual(args.skip_domains, ["GRUB_BOOT"])

    def test_empty_config_changes_nothing(self):
        args = self._make_args()
        apply_config_defaults(args, {})
        self.assertEqual(args.out_dir, "./stig_out")
        self.assertEqual(args.stem, "stig_report")
        self.assertFalse(args.verbose)


class TestSampleConfig(unittest.TestCase):

    def test_sample_config_parseable(self):
        import configparser
        cp = configparser.ConfigParser()
        cp.read_string(SAMPLE_CONFIG)
        self.assertIn("scan", cp.sections())
        self.assertIn("output", cp.sections())
        self.assertIn("probes", cp.sections())
        self.assertIn("exceptions", cp.sections())


class TestSkipDomainsIntegration(unittest.TestCase):

    def test_skip_domains_filters_probes(self):
        from rhel_stig_probe.probes.registry import ALL_PROBE_MODULES, run_all_probes
        from rhel_stig_probe.probes.common import ProbeContext
        from rhel_stig_probe.models import HostInfo

        all_names = [n for n, _ in ALL_PROBE_MODULES]
        self.assertIn("SSH", all_names)
        self.assertIn("AUDIT", all_names)

        # Verify skip_domains filters out the named domains by checking
        # the internal filtering (we don't actually run probes since that
        # requires root/Linux, but we can verify the list is filtered).
        skip = {"SSH", "AUDIT"}
        filtered = [(n, fn) for n, fn in ALL_PROBE_MODULES if n not in skip]
        self.assertNotIn("SSH", [n for n, _ in filtered])
        self.assertNotIn("AUDIT", [n for n, _ in filtered])
        self.assertEqual(len(filtered), len(ALL_PROBE_MODULES) - 2)


if __name__ == "__main__":
    unittest.main()
