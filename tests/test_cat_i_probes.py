"""Tests for new CAT I probe additions: PKI, blank passwords, faillock, OpenSSL FIPS."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from rhel_stig_probe.models import HostInfo, ProbeResult
from rhel_stig_probe.probes.common import ProbeContext


def _ctx(rhel_ver=9, is_root=True):
    host = HostInfo(
        hostname="test-host", os_id="rhel", os_version=f"{rhel_ver}.0",
        major_version=rhel_ver, pretty_name=f"RHEL {rhel_ver}.0",
        is_root=is_root, platform="linux",
    )
    return ProbeContext(host=host)


PKI = "rhel_stig_probe.probes.pki_certs"
AUTH = "rhel_stig_probe.probes.auth_pam"
CRYPTO = "rhel_stig_probe.probes.crypto_fips"


class TestPKICertProbes(unittest.TestCase):

    @patch(f"{PKI}.run_cmd")
    @patch(f"{PKI}.read_text")
    @patch(f"{PKI}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_dod_certs_found_in_trust(self, _, mock_read, mock_run):
        mock_read.return_value = None  # no anchor files
        def side_effect(args, **kw):
            if "trust" in str(args):
                return (0, "label: DoD Root CA 3\ntrust: anchor\n", "")
            if "update-crypto-policies" in str(args):
                return (0, "FIPS", "")
            return (0, "", "")
        mock_run.side_effect = side_effect
        from rhel_stig_probe.probes.pki_certs import run_pki_cert_probes
        results = run_pki_cert_probes(_ctx())
        pki = [r for r in results if r.probe_id == "PRB-PKI-001"][0]
        self.assertEqual(pki.runtime_state, "PASS")

    @patch(f"{PKI}.run_cmd")
    @patch(f"{PKI}.read_text")
    @patch(f"{PKI}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_no_dod_certs(self, _, mock_read, mock_run):
        mock_read.return_value = None
        def side_effect(args, **kw):
            if "trust" in str(args):
                return (0, "label: Let's Encrypt R3\ntrust: anchor\n", "")
            if "update-crypto-policies" in str(args):
                return (0, "FIPS", "")
            return (0, "", "")
        mock_run.side_effect = side_effect
        from rhel_stig_probe.probes.pki_certs import run_pki_cert_probes
        results = run_pki_cert_probes(_ctx())
        pki = [r for r in results if r.probe_id == "PRB-PKI-001"][0]
        self.assertEqual(pki.runtime_state, "FAIL")

    @patch(f"{PKI}.run_cmd")
    @patch(f"{PKI}.read_text")
    @patch(f"{PKI}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_tls12_fips_policy_pass(self, _, mock_read, mock_run):
        mock_read.return_value = None
        def side_effect(args, **kw):
            if "trust" in str(args):
                return (0, "", "")
            if "update-crypto-policies" in str(args):
                return (0, "FIPS", "")
            return (0, "", "")
        mock_run.side_effect = side_effect
        from rhel_stig_probe.probes.pki_certs import run_pki_cert_probes
        results = run_pki_cert_probes(_ctx())
        tls = [r for r in results if r.probe_id == "PRB-PKI-002"][0]
        self.assertEqual(tls.config_state, "PASS")

    @patch(f"{PKI}.run_cmd")
    @patch(f"{PKI}.read_text")
    @patch(f"{PKI}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_tls_legacy_policy_fail(self, _, mock_read, mock_run):
        mock_read.return_value = None
        def side_effect(args, **kw):
            if "trust" in str(args):
                return (0, "", "")
            if "update-crypto-policies" in str(args):
                return (0, "LEGACY", "")
            return (0, "", "")
        mock_run.side_effect = side_effect
        from rhel_stig_probe.probes.pki_certs import run_pki_cert_probes
        results = run_pki_cert_probes(_ctx())
        tls = [r for r in results if r.probe_id == "PRB-PKI-002"][0]
        self.assertEqual(tls.config_state, "FAIL")

    def test_non_linux_returns_not_applicable(self):
        host = HostInfo("test", "win", "10", None, "Windows", False, "win32")
        ctx = ProbeContext(host=host)
        with patch(f"{PKI}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: False)):
            from rhel_stig_probe.probes.pki_certs import run_pki_cert_probes
            results = run_pki_cert_probes(ctx)
        for r in results:
            self.assertEqual(r.config_state, "NOT_APPLICABLE")


class TestBlankPasswordProbe(unittest.TestCase):

    @patch(f"{AUTH}.read_text")
    @patch(f"{AUTH}.os.stat")
    @patch(f"{AUTH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_no_blank_passwords(self, _, mock_stat, mock_read):
        mock_stat.return_value = type("S", (), {"st_mode": 0, "st_uid": 0, "st_gid": 0})()
        def read_side(path):
            if path == "/etc/shadow":
                return "root:$6$hash:19000:0:99999:7:::\nnobody:*:19000:0:99999:7:::\n"
            if "pwquality" in path:
                return "minlen = 15\n"
            if path == "/etc/login.defs":
                return "PASS_MAX_DAYS 60\n"
            if "faillock" in path:
                return "deny = 3\n"
            return None
        mock_read.side_effect = read_side
        from rhel_stig_probe.probes.auth_pam import run_auth_pam_probes
        results = run_auth_pam_probes(_ctx())
        blank = [r for r in results if r.probe_id == "PRB-AUTH-004"][0]
        self.assertEqual(blank.config_state, "PASS")

    @patch(f"{AUTH}.read_text")
    @patch(f"{AUTH}.os.stat")
    @patch(f"{AUTH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_blank_password_detected(self, _, mock_stat, mock_read):
        mock_stat.return_value = type("S", (), {"st_mode": 0, "st_uid": 0, "st_gid": 0})()
        def read_side(path):
            if path == "/etc/shadow":
                return "root:$6$hash:19000:0:99999:7:::\nbaduser::19000:0:99999:7:::\n"
            if "pwquality" in path:
                return "minlen = 15\n"
            if path == "/etc/login.defs":
                return "PASS_MAX_DAYS 60\n"
            if "faillock" in path:
                return "deny = 3\n"
            return None
        mock_read.side_effect = read_side
        from rhel_stig_probe.probes.auth_pam import run_auth_pam_probes
        results = run_auth_pam_probes(_ctx())
        blank = [r for r in results if r.probe_id == "PRB-AUTH-004"][0]
        self.assertEqual(blank.config_state, "FAIL")
        self.assertIn("baduser", blank.evidence)

    @patch(f"{AUTH}.read_text")
    @patch(f"{AUTH}.os.stat")
    @patch(f"{AUTH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_shadow_unreadable(self, _, mock_stat, mock_read):
        mock_stat.return_value = type("S", (), {"st_mode": 0, "st_uid": 0, "st_gid": 0})()
        def read_side(path):
            if path == "/etc/shadow":
                return "__PERMISSION_DENIED__"
            if "pwquality" in path:
                return "minlen = 15\n"
            if path == "/etc/login.defs":
                return "PASS_MAX_DAYS 60\n"
            if "faillock" in path:
                return "deny = 3\n"
            return None
        mock_read.side_effect = read_side
        from rhel_stig_probe.probes.auth_pam import run_auth_pam_probes
        results = run_auth_pam_probes(_ctx())
        blank = [r for r in results if r.probe_id == "PRB-AUTH-004"][0]
        self.assertEqual(blank.config_state, "NEEDS_PRIVILEGE")


class TestFaillockProbe(unittest.TestCase):

    @patch(f"{AUTH}.read_text")
    @patch(f"{AUTH}.os.stat")
    @patch(f"{AUTH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_faillock_deny_3_pass(self, _, mock_stat, mock_read):
        mock_stat.return_value = type("S", (), {"st_mode": 0, "st_uid": 0, "st_gid": 0})()
        def read_side(path):
            if path == "/etc/shadow":
                return "root:$6$hash:19000:0:99999:7:::\n"
            if "pwquality" in path:
                return "minlen = 15\n"
            if path == "/etc/login.defs":
                return "PASS_MAX_DAYS 60\n"
            if "faillock" in path:
                return "deny = 3\n"
            return None
        mock_read.side_effect = read_side
        from rhel_stig_probe.probes.auth_pam import run_auth_pam_probes
        results = run_auth_pam_probes(_ctx())
        fl = [r for r in results if r.probe_id == "PRB-AUTH-005"][0]
        self.assertEqual(fl.config_state, "PASS")

    @patch(f"{AUTH}.read_text")
    @patch(f"{AUTH}.os.stat")
    @patch(f"{AUTH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_faillock_deny_too_high(self, _, mock_stat, mock_read):
        mock_stat.return_value = type("S", (), {"st_mode": 0, "st_uid": 0, "st_gid": 0})()
        def read_side(path):
            if path == "/etc/shadow":
                return "root:$6$hash:19000:0:99999:7:::\n"
            if "pwquality" in path:
                return "minlen = 15\n"
            if path == "/etc/login.defs":
                return "PASS_MAX_DAYS 60\n"
            if "faillock" in path:
                return "deny = 10\n"
            return None
        mock_read.side_effect = read_side
        from rhel_stig_probe.probes.auth_pam import run_auth_pam_probes
        results = run_auth_pam_probes(_ctx())
        fl = [r for r in results if r.probe_id == "PRB-AUTH-005"][0]
        self.assertEqual(fl.config_state, "FAIL")

    @patch(f"{AUTH}.read_text")
    @patch(f"{AUTH}.os.stat")
    @patch(f"{AUTH}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_faillock_from_pam_config(self, _, mock_stat, mock_read):
        mock_stat.return_value = type("S", (), {"st_mode": 0, "st_uid": 0, "st_gid": 0})()
        def read_side(path):
            if path == "/etc/shadow":
                return "root:$6$hash:19000:0:99999:7:::\n"
            if "pwquality" in path:
                return "minlen = 15\n"
            if path == "/etc/login.defs":
                return "PASS_MAX_DAYS 60\n"
            if path == "/etc/security/faillock.conf":
                return ""  # empty faillock.conf
            if path == "/etc/pam.d/system-auth":
                return "auth required pam_faillock.so preauth deny=3 unlock_time=900\n"
            return None
        mock_read.side_effect = read_side
        from rhel_stig_probe.probes.auth_pam import run_auth_pam_probes
        results = run_auth_pam_probes(_ctx())
        fl = [r for r in results if r.probe_id == "PRB-AUTH-005"][0]
        self.assertEqual(fl.config_state, "PASS")


class TestOpenSSLFIPSProbe(unittest.TestCase):

    @patch(f"{CRYPTO}.run_cmd")
    @patch(f"{CRYPTO}.read_text")
    @patch(f"{CRYPTO}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_openssl_fips_loaded(self, _, mock_read, mock_run):
        def side_effect(args, **kw):
            if "fips-mode-setup" in str(args):
                return (0, "FIPS mode is enabled.", "")
            if "update-crypto-policies" in str(args):
                return (0, "FIPS", "")
            if "openssl" in str(args):
                return (0, "  fips\n    name: OpenSSL FIPS Provider\n    status: active\n", "")
            return (0, "", "")
        mock_run.side_effect = side_effect
        mock_read.return_value = "1"
        from rhel_stig_probe.probes.crypto_fips import run_crypto_probes
        results = run_crypto_probes(_ctx())
        ossl = [r for r in results if r.probe_id == "PRB-CRP-003"][0]
        self.assertEqual(ossl.config_state, "PASS")

    @patch(f"{CRYPTO}.run_cmd")
    @patch(f"{CRYPTO}.read_text")
    @patch(f"{CRYPTO}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_openssl_no_fips(self, _, mock_read, mock_run):
        def side_effect(args, **kw):
            if "fips-mode-setup" in str(args):
                return (0, "FIPS mode is enabled.", "")
            if "update-crypto-policies" in str(args):
                return (0, "FIPS", "")
            if "openssl" in str(args):
                return (0, "  default\n    name: OpenSSL Default Provider\n    status: active\n", "")
            return (0, "", "")
        mock_run.side_effect = side_effect
        mock_read.return_value = "1"
        from rhel_stig_probe.probes.crypto_fips import run_crypto_probes
        results = run_crypto_probes(_ctx())
        ossl = [r for r in results if r.probe_id == "PRB-CRP-003"][0]
        self.assertEqual(ossl.config_state, "FAIL")

    @patch(f"{CRYPTO}.run_cmd")
    @patch(f"{CRYPTO}.read_text")
    @patch(f"{CRYPTO}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_openssl_not_found_fallback(self, _, mock_read, mock_run):
        def side_effect(args, **kw):
            if "fips-mode-setup" in str(args):
                return (0, "FIPS mode is enabled.", "")
            if "update-crypto-policies" in str(args):
                return (0, "FIPS", "")
            if "openssl" in str(args):
                return (127, "", "openssl not found")
            return (0, "", "")
        mock_run.side_effect = side_effect
        def read_side(path):
            if "fips_enabled" in path:
                return "1"
            if "crypto-policies/config" in path:
                return "FIPS"
            if "openssl.cnf" in path:
                return "[crypto_policy]\n.include /etc/crypto-policies/back-ends/opensslcnf.config\nfips = fips_sect\n"
            return None
        mock_read.side_effect = read_side
        from rhel_stig_probe.probes.crypto_fips import run_crypto_probes
        results = run_crypto_probes(_ctx())
        ossl = [r for r in results if r.probe_id == "PRB-CRP-003"][0]
        self.assertEqual(ossl.config_state, "PASS")


if __name__ == "__main__":
    unittest.main()
