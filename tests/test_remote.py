"""Tests for remote SSH scanning support."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from unittest.mock import patch, MagicMock

from rhel_stig_probe.remote import (
    RemoteHost,
    generate_remote_collector,
    remote_scan,
    remote_scan_multi,
)


class TestRemoteHostFromSpec(unittest.TestCase):

    def test_user_at_host(self):
        h = RemoteHost.from_spec("admin@server1")
        self.assertEqual(h.user, "admin")
        self.assertEqual(h.hostname, "server1")
        self.assertEqual(h.port, 22)

    def test_user_at_host_with_port(self):
        h = RemoteHost.from_spec("root@db.example.com:2222")
        self.assertEqual(h.user, "root")
        self.assertEqual(h.hostname, "db.example.com")
        self.assertEqual(h.port, 2222)

    def test_bare_hostname_defaults_to_root(self):
        h = RemoteHost.from_spec("webserver")
        self.assertEqual(h.user, "root")
        self.assertEqual(h.hostname, "webserver")

    def test_host_with_port_no_user(self):
        h = RemoteHost.from_spec("node1:8022")
        self.assertEqual(h.user, "root")
        self.assertEqual(h.hostname, "node1")
        self.assertEqual(h.port, 8022)

    def test_ssh_key_passthrough(self):
        h = RemoteHost.from_spec("admin@host", ssh_key="/home/user/.ssh/id_ed25519")
        self.assertEqual(h.ssh_key, "/home/user/.ssh/id_ed25519")

    def test_ssh_opts_passthrough(self):
        h = RemoteHost.from_spec("admin@host", ssh_opts=["-o", "ConnectTimeout=5"])
        self.assertEqual(h.ssh_opts, ["-o", "ConnectTimeout=5"])

    def test_invalid_port_uses_default(self):
        h = RemoteHost.from_spec("admin@host:notaport", port=22)
        self.assertEqual(h.port, 22)

    def test_display(self):
        h = RemoteHost.from_spec("deploy@prod.internal:2222")
        self.assertEqual(h.display, "deploy@prod.internal:2222")


class TestRemoteHostSshCmd(unittest.TestCase):

    def test_basic_cmd(self):
        h = RemoteHost(hostname="server", user="root", port=22)
        cmd = h.ssh_cmd()
        self.assertEqual(cmd[0], "ssh")
        self.assertIn("-p", cmd)
        self.assertIn("22", cmd)
        self.assertEqual(cmd[-1], "root@server")
        self.assertIn("BatchMode=yes", " ".join(cmd))

    def test_with_key(self):
        h = RemoteHost(hostname="server", user="admin", port=22,
                       ssh_key="/path/to/key")
        cmd = h.ssh_cmd()
        self.assertIn("-i", cmd)
        idx = cmd.index("-i")
        self.assertEqual(cmd[idx + 1], "/path/to/key")

    def test_custom_port(self):
        h = RemoteHost(hostname="server", user="root", port=2222)
        cmd = h.ssh_cmd()
        idx = cmd.index("-p")
        self.assertEqual(cmd[idx + 1], "2222")


class TestGenerateRemoteCollector(unittest.TestCase):

    def test_produces_valid_python(self):
        script = generate_remote_collector()
        self.assertIsInstance(script, str)
        self.assertTrue(len(script) > 100)
        compile(script, "<remote_collector>", "exec")

    def test_contains_key_checks(self):
        script = generate_remote_collector()
        self.assertIn("sshd_config", script)
        self.assertIn("fips_enabled", script)
        self.assertIn("getenforce", script)
        self.assertIn("firewall-cmd", script)
        self.assertIn("auditctl", script)
        self.assertIn("/etc/shadow", script)
        self.assertIn("GRUB2_PASSWORD", script)

    def test_outputs_json(self):
        script = generate_remote_collector()
        self.assertIn("json.dumps(doc)", script)


class TestRemoteScanMock(unittest.TestCase):

    @patch("rhel_stig_probe.remote.subprocess.run")
    def test_successful_scan(self, mock_run):
        fake_output = json.dumps({
            "collector": "rhel-stig-probe-remote-collector",
            "host": {"hostname": "test-host"},
            "probe_results": [{"probe_id": "PRB-SSH-001", "domain": "SSH"}],
        })
        mock_run.return_value = MagicMock(
            returncode=0, stdout=fake_output, stderr="",
        )
        host = RemoteHost(hostname="test-host", user="root", port=22)
        result = remote_scan(host)
        self.assertNotIn("error", result)
        self.assertEqual(result["host"]["hostname"], "test-host")
        self.assertEqual(len(result["probe_results"]), 1)

    @patch("rhel_stig_probe.remote.subprocess.run")
    def test_ssh_timeout(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="ssh", timeout=300)
        host = RemoteHost(hostname="slow-host", user="root", port=22)
        result = remote_scan(host, timeout=300)
        self.assertIn("error", result)
        self.assertIn("timeout", result["error"].lower())

    @patch("rhel_stig_probe.remote.subprocess.run")
    def test_ssh_connection_failure(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=255, stdout="", stderr="Connection refused",
        )
        host = RemoteHost(hostname="dead-host", user="root", port=22)
        result = remote_scan(host)
        self.assertIn("error", result)
        self.assertIn("Connection refused", result["error"])

    @patch("rhel_stig_probe.remote.subprocess.run")
    def test_invalid_json_response(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0, stdout="not json at all\n", stderr="",
        )
        host = RemoteHost(hostname="broken-host", user="root", port=22)
        result = remote_scan(host)
        self.assertIn("error", result)
        self.assertIn("Invalid JSON", result["error"])

    @patch("rhel_stig_probe.remote.subprocess.run")
    def test_os_error(self, mock_run):
        mock_run.side_effect = OSError("ssh not found")
        host = RemoteHost(hostname="host", user="root", port=22)
        result = remote_scan(host)
        self.assertIn("error", result)
        self.assertIn("ssh not found", result["error"])


class TestRemoteScanMulti(unittest.TestCase):

    @patch("rhel_stig_probe.remote.subprocess.run")
    def test_multi_sequential(self, mock_run):
        fake = json.dumps({"collector": "test", "host": {}, "probe_results": []})
        mock_run.return_value = MagicMock(returncode=0, stdout=fake, stderr="")
        hosts = [
            RemoteHost(hostname="h1", user="root", port=22),
            RemoteHost(hostname="h2", user="root", port=22),
        ]
        results = remote_scan_multi(hosts, workers=1)
        self.assertEqual(len(results), 2)
        self.assertNotIn("error", results[0])
        self.assertNotIn("error", results[1])

    @patch("rhel_stig_probe.remote.subprocess.run")
    def test_multi_parallel(self, mock_run):
        fake = json.dumps({"collector": "test", "host": {}, "probe_results": []})
        mock_run.return_value = MagicMock(returncode=0, stdout=fake, stderr="")
        hosts = [
            RemoteHost(hostname=f"h{i}", user="root", port=22)
            for i in range(4)
        ]
        results = remote_scan_multi(hosts, workers=4)
        self.assertEqual(len(results), 4)


if __name__ == "__main__":
    unittest.main()
