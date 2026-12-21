"""Tests for the plugin architecture."""
from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from rhel_stig_probe.models import HostInfo, ProbeResult
from rhel_stig_probe.plugins import discover_plugins, load_plugin, run_plugin_probes
from rhel_stig_probe.probes.common import ProbeContext


def _ctx():
    host = HostInfo(
        hostname="test-host", os_id="rhel", os_version="9.0",
        major_version=9, pretty_name="Red Hat Enterprise Linux 9.0",
        is_root=True, platform="linux",
    )
    return ProbeContext(host=host)


VALID_PLUGIN = textwrap.dedent("""\
    from rhel_stig_probe.models import ProbeResult

    PLUGIN_META = {
        "name": "test-plugin",
        "version": "0.1.0",
        "author": "Test",
        "description": "A test plugin",
    }

    def run_probes(ctx):
        return [
            ProbeResult(
                probe_id="PLG-TEST-001",
                domain="CUSTOM_TEST",
                title="Test check",
                severity="low",
                rule_refs=["RHEL-09-999999"],
                config_state="PASS",
                runtime_state="PASS",
                evidence="test evidence",
            )
        ]
""")

MISSING_META_PLUGIN = textwrap.dedent("""\
    def run_probes(ctx):
        return []
""")

INCOMPLETE_META_PLUGIN = textwrap.dedent("""\
    PLUGIN_META = {"name": "incomplete"}

    def run_probes(ctx):
        return []
""")

NO_RUN_PROBES_PLUGIN = textwrap.dedent("""\
    PLUGIN_META = {
        "name": "no-fn",
        "version": "1.0",
        "author": "Test",
        "description": "Missing run_probes",
    }
""")

CRASHING_PLUGIN = textwrap.dedent("""\
    PLUGIN_META = {
        "name": "crasher",
        "version": "1.0",
        "author": "Test",
        "description": "This plugin crashes",
    }

    def run_probes(ctx):
        raise RuntimeError("boom")
""")

BAD_RETURN_PLUGIN = textwrap.dedent("""\
    PLUGIN_META = {
        "name": "bad-return",
        "version": "1.0",
        "author": "Test",
        "description": "Returns wrong type",
    }

    def run_probes(ctx):
        return ["not a ProbeResult"]
""")

SYNTAX_ERROR_PLUGIN = "def run_probes(ctx)\n    return []\n"


class TestDiscoverPlugins(unittest.TestCase):

    def test_empty_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(discover_plugins(Path(d)), [])

    def test_finds_py_files_ignores_underscore(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "good.py").write_text("pass")
            (Path(d) / "_private.py").write_text("pass")
            (Path(d) / "data.txt").write_text("pass")
            found = discover_plugins(Path(d))
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0].name, "good.py")

    def test_nonexistent_dir(self):
        self.assertEqual(discover_plugins(Path("/no/such/dir")), [])


class TestLoadPlugin(unittest.TestCase):

    def test_valid_plugin(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "valid.py"
            p.write_text(VALID_PLUGIN)
            meta, mod, err = load_plugin(p)
            self.assertIsNone(err)
            self.assertEqual(meta["name"], "test-plugin")
            self.assertTrue(callable(getattr(mod, "run_probes")))

    def test_missing_meta(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "nometa.py"
            p.write_text(MISSING_META_PLUGIN)
            meta, mod, err = load_plugin(p)
            self.assertIsNotNone(err)
            self.assertIn("PLUGIN_META", err)

    def test_incomplete_meta(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "partial.py"
            p.write_text(INCOMPLETE_META_PLUGIN)
            _, _, err = load_plugin(p)
            self.assertIsNotNone(err)
            self.assertIn("missing keys", err)

    def test_no_run_probes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "nofn.py"
            p.write_text(NO_RUN_PROBES_PLUGIN)
            _, _, err = load_plugin(p)
            self.assertIsNotNone(err)
            self.assertIn("run_probes", err)

    def test_syntax_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "broken.py"
            p.write_text(SYNTAX_ERROR_PLUGIN)
            _, _, err = load_plugin(p)
            self.assertIsNotNone(err)
            self.assertIn("failed to load", err)


class TestRunPluginProbes(unittest.TestCase):

    def test_valid_plugin_returns_results(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "check.py").write_text(VALID_PLUGIN)
            results, errors = run_plugin_probes(Path(d), _ctx())
            self.assertEqual(len(results), 1)
            self.assertEqual(len(errors), 0)
            self.assertIsInstance(results[0], ProbeResult)
            self.assertEqual(results[0].probe_id, "PLG-TEST-001")
            self.assertEqual(results[0].domain, "CUSTOM_TEST")

    def test_crashing_plugin_does_not_propagate(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "crasher.py").write_text(CRASHING_PLUGIN)
            results, errors = run_plugin_probes(Path(d), _ctx())
            self.assertEqual(len(results), 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("RuntimeError", errors[0])

    def test_bad_return_type_filtered(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "bad.py").write_text(BAD_RETURN_PLUGIN)
            results, errors = run_plugin_probes(Path(d), _ctx())
            self.assertEqual(len(results), 0)
            self.assertTrue(len(errors) >= 1)
            self.assertIn("non-ProbeResult", errors[0])

    def test_mixed_valid_and_broken_plugins(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "aaa_good.py").write_text(VALID_PLUGIN)
            (Path(d) / "bbb_crash.py").write_text(CRASHING_PLUGIN)
            (Path(d) / "ccc_nometa.py").write_text(MISSING_META_PLUGIN)
            results, errors = run_plugin_probes(Path(d), _ctx())
            self.assertEqual(len(results), 1)
            self.assertEqual(len(errors), 2)

    def test_empty_dir_no_errors(self):
        with tempfile.TemporaryDirectory() as d:
            results, errors = run_plugin_probes(Path(d), _ctx())
            self.assertEqual(results, [])
            self.assertEqual(errors, [])

    def test_nonexistent_dir(self):
        results, errors = run_plugin_probes(Path("/no/such/dir"), _ctx())
        self.assertEqual(results, [])
        self.assertEqual(errors, [])


class TestConfigPluginDir(unittest.TestCase):

    def test_plugin_dir_from_config(self):
        from rhel_stig_probe.config import load_config
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "test.conf"
            cfg.write_text("[probes]\nplugin_dir = /opt/my-plugins\n")
            config = load_config(cfg)
            self.assertEqual(config["plugin_dir"], "/opt/my-plugins")


if __name__ == "__main__":
    unittest.main()
