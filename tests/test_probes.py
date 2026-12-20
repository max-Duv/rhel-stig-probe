"""Mock-based unit tests for probe modules."""
from __future__ import annotations

import unittest
from unittest.mock import patch, MagicMock

from rhel_stig_probe.models import HostInfo, ProbeResult
from rhel_stig_probe.probes.common import ProbeContext


def _ctx(rhel_ver=9, is_root=True, allow_intrusive=False, linux=True):
    host = HostInfo(
        hostname="test-host",
        os_id="rhel",
        os_version=f"{rhel_ver}.0",
        major_version=rhel_ver,
        pretty_name=f"Red Hat Enterprise Linux {rhel_ver}.0",
        is_root=is_root,
        platform="linux" if linux else "win32",
    )
    ctx = ProbeContext(host=host, allow_intrusive=allow_intrusive)
    return ctx


SSH = "rhel_stig_probe.probes.ssh"
SYSCTL = "rhel_stig_probe.probes.sysctl_kernel"
AUDITD = "rhel_stig_probe.probes.auditd"
MOUNTS = "rhel_stig_probe.probes.mounts"
CRYPTO = "rhel_stig_probe.probes.crypto_fips"
AUTH = "rhel_stig_probe.probes.auth_pam"
TIME = "rhel_stig_probe.probes.time_sync"
PKGS = "rhel_stig_probe.probes.software_pkgs"
KMOD = "rhel_stig_probe.probes.kernel_modules"
SELINUX = "rhel_stig_probe.probes.selinux_fw"


class TestSSHProbes(unittest.TestCase):

    @patch(f"{SSH}.run_cmd")
    @patch(f"{SSH}.read_text")
    @patch(f"{SSH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_permit_root_login_pass(self, _, mock_read, mock_run):
        mock_read.return_value = "PermitRootLogin no\nPermitEmptyPasswords no\nClientAliveInterval 300\nBanner /etc/issue\nX11Forwarding no\nMaxAuthTries 4\nLoginGraceTime 60\nHostbasedAuthentication no\n"
        mock_run.return_value = (0, "permitrootlogin no\npermitemptypasswords no\nclientaliveinterval 300\nbanner /etc/issue\nx11forwarding no\nmaxauthtries 4\nlogingracetime 60\nhostbasedauthentication no\n", "")
        from rhel_stig_probe.probes.ssh import run_ssh_probes
        results = run_ssh_probes(_ctx())
        root = [r for r in results if r.probe_id == "PRB-SSH-001"][0]
        self.assertEqual(root.config_state, "PASS")
        self.assertEqual(root.runtime_state, "PASS")

    @patch(f"{SSH}.run_cmd")
    @patch(f"{SSH}.read_text")
    @patch(f"{SSH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_permit_root_login_fail(self, _, mock_read, mock_run):
        mock_read.return_value = "PermitRootLogin yes\n"
        mock_run.return_value = (0, "permitrootlogin yes\n", "")
        from rhel_stig_probe.probes.ssh import run_ssh_probes
        results = run_ssh_probes(_ctx())
        root = [r for r in results if r.probe_id == "PRB-SSH-001"][0]
        self.assertEqual(root.config_state, "FAIL")
        self.assertEqual(root.runtime_state, "FAIL")

    @patch(f"{SSH}.run_cmd")
    @patch(f"{SSH}.read_text")
    @patch(f"{SSH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_sshd_not_found(self, _, mock_read, mock_run):
        mock_read.return_value = "PermitRootLogin no\n"
        mock_run.return_value = (127, "", "sshd: command not found")
        from rhel_stig_probe.probes.ssh import run_ssh_probes
        results = run_ssh_probes(_ctx())
        root = [r for r in results if r.probe_id == "PRB-SSH-001"][0]
        self.assertEqual(root.config_state, "PASS")
        self.assertEqual(root.runtime_state, "NOT_CHECKED")

    @patch(f"{SSH}.run_cmd")
    @patch(f"{SSH}.read_text")
    @patch(f"{SSH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_client_alive_interval_boundary(self, _, mock_read, mock_run):
        mock_read.return_value = "ClientAliveInterval 600\n"
        mock_run.return_value = (0, "clientaliveinterval 600\n", "")
        from rhel_stig_probe.probes.ssh import run_ssh_probes
        results = run_ssh_probes(_ctx())
        cai = [r for r in results if r.probe_id == "PRB-SSH-003"][0]
        self.assertEqual(cai.runtime_state, "PASS")

    @patch(f"{SSH}.run_cmd")
    @patch(f"{SSH}.read_text")
    @patch(f"{SSH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_client_alive_interval_zero_fails(self, _, mock_read, mock_run):
        mock_read.return_value = "ClientAliveInterval 0\n"
        mock_run.return_value = (0, "clientaliveinterval 0\n", "")
        from rhel_stig_probe.probes.ssh import run_ssh_probes
        results = run_ssh_probes(_ctx())
        cai = [r for r in results if r.probe_id == "PRB-SSH-003"][0]
        self.assertEqual(cai.runtime_state, "FAIL")

    def test_non_linux_returns_not_applicable(self):
        from rhel_stig_probe.probes.ssh import run_ssh_probes
        ctx = _ctx(linux=False)
        with patch(f"{SSH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: False)):
            results = run_ssh_probes(ctx)
        for r in results:
            self.assertEqual(r.config_state, "NOT_APPLICABLE")


class TestSysctlProbes(unittest.TestCase):

    @patch(f"{SYSCTL}.run_cmd")
    @patch(f"{SYSCTL}.read_text")
    @patch(f"{SYSCTL}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_sysctl_pass(self, _, mock_read, mock_run):
        mock_read.return_value = "net.ipv4.conf.default.accept_source_route = 0\n"
        mock_run.return_value = (0, "0", "")
        from rhel_stig_probe.probes.sysctl_kernel import run_sysctl_probes
        results = run_sysctl_probes(_ctx())
        self.assertTrue(len(results) > 0)

    @patch(f"{SYSCTL}.run_cmd")
    @patch(f"{SYSCTL}.read_text")
    @patch(f"{SYSCTL}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_sysctl_missing_key_runtime(self, _, mock_read, mock_run):
        mock_read.return_value = ""
        mock_run.return_value = (1, "", "sysctl: cannot stat: No such file or directory")
        from rhel_stig_probe.probes.sysctl_kernel import run_sysctl_probes
        results = run_sysctl_probes(_ctx())
        for r in results:
            self.assertIn(r.runtime_state, ("NOT_CHECKED", "FAIL", "PASS"))


class TestAuditdProbes(unittest.TestCase):

    @patch(f"{AUDITD}.run_cmd")
    @patch(f"{AUDITD}.read_text")
    @patch(f"{AUDITD}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_auditd_enabled_immutable(self, _, mock_read, mock_run):
        def side_effect(args, **kw):
            cmd = args[0] if args else ""
            if cmd == "auditctl":
                return (0, "enabled 2\nfailure 1\npid 1234\nflags 0x1\nbacklog_limit 8192\nlost 0\nbacklog 0\nbacklog_wait_time 60000", "")
            if cmd == "systemctl":
                return (0, "active\nenabled", "")
            return (0, "", "")
        mock_run.side_effect = side_effect
        mock_read.return_value = "-e 2\n-w /etc/shadow -p wa -k shadow_changes\n"
        from rhel_stig_probe.probes.auditd import run_auditd_probes
        results = run_auditd_probes(_ctx())
        self.assertTrue(len(results) >= 2)


class TestTimeSyncProbes(unittest.TestCase):

    @patch(f"{TIME}.run_cmd")
    @patch(f"{TIME}.read_text")
    @patch(f"{TIME}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_chrony_pass(self, _, mock_read, mock_run):
        mock_read.return_value = "server time.example.com iburst maxpoll 10\n"
        def side_effect(args, **kw):
            if "chronyc" in str(args):
                return (0, "Reference ID    : 0A010101\nStratum         : 3\nLeap status     : Normal\n", "")
            if "systemctl" in str(args):
                return (0, "active\n", "")
            return (0, "", "")
        mock_run.side_effect = side_effect
        from rhel_stig_probe.probes.time_sync import run_time_sync_probes
        results = run_time_sync_probes(_ctx())
        self.assertTrue(len(results) > 0)


class TestClassifyStates(unittest.TestCase):

    def test_all_state_combinations(self):
        from rhel_stig_probe.classify import _classify_states
        cases = [
            ("PASS", "PASS", "VERIFIED_PASS"),
            ("PASS", "FAIL", "CONFIG_PASS_RUNTIME_FAIL"),
            ("FAIL", "PASS", "RUNTIME_PASS_CONFIG_FAIL"),
            ("FAIL", "FAIL", "CONFIRMED_FAIL"),
            ("PASS", "NOT_CHECKED", "VERIFIED_PASS"),
            ("NOT_CHECKED", "PASS", "VERIFIED_PASS"),
            ("NOT_CHECKED", "NOT_CHECKED", "MANUAL_REVIEW"),
            ("NOT_CHECKED", "FAIL", "CONFIRMED_FAIL"),
            ("FAIL", "NOT_CHECKED", "CONFIRMED_FAIL"),
            ("NOT_APPLICABLE", "NOT_CHECKED", "NOT_APPLICABLE"),
            ("NOT_APPLICABLE", "NOT_APPLICABLE", "NOT_APPLICABLE"),
            ("NEEDS_PRIVILEGE", "PASS", "NEEDS_PRIVILEGE"),
            ("NEEDS_PRIVILEGE", "FAIL", "CONFIRMED_FAIL"),
            ("FAIL", "NEEDS_PRIVILEGE", "CONFIRMED_FAIL"),
            ("PASS", "NEEDS_PRIVILEGE", "NEEDS_PRIVILEGE"),
            ("NEEDS_PRIVILEGE", "NEEDS_PRIVILEGE", "NEEDS_PRIVILEGE"),
            ("NEEDS_PRIVILEGE", "NOT_CHECKED", "NEEDS_PRIVILEGE"),
            ("NOT_APPLICABLE", "NEEDS_PRIVILEGE", "NOT_APPLICABLE"),
        ]
        for cfg, rt, expected in cases:
            with self.subTest(cfg=cfg, rt=rt):
                result = _classify_states(cfg, rt)
                self.assertEqual(result, expected, f"_classify_states({cfg!r}, {rt!r}) = {result!r}, expected {expected!r}")

    def test_none_input_treated_as_not_checked(self):
        from rhel_stig_probe.classify import _classify_states
        self.assertEqual(_classify_states(None, None), "MANUAL_REVIEW")
        self.assertEqual(_classify_states("PASS", None), "VERIFIED_PASS")
        self.assertEqual(_classify_states(None, "FAIL"), "CONFIRMED_FAIL")


if __name__ == "__main__":
    unittest.main()
