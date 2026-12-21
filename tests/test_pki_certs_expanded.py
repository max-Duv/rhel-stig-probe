"""Tests for expanded PKI certificate probe checks."""
from __future__ import annotations

import unittest
from unittest.mock import patch, MagicMock

from rhel_stig_probe.models import HostInfo, ProbeResult
from rhel_stig_probe.probes.common import ProbeContext
from rhel_stig_probe.probes.pki_certs import (
    _parse_openssl_text,
    _check_chain_depth,
    _check_cert_expiration,
    _check_key_sizes,
    _check_selfsigned_anchors,
    run_pki_cert_probes,
)


PKI = "rhel_stig_probe.probes.pki_certs"


def _ctx(rhel_ver=9, is_root=True, linux=True):
    host = HostInfo(
        hostname="test-host",
        os_id="rhel",
        os_version=f"{rhel_ver}.0",
        major_version=rhel_ver,
        pretty_name=f"Red Hat Enterprise Linux {rhel_ver}.0",
        is_root=is_root,
        platform="linux" if linux else "win32",
    )
    return ProbeContext(host=host, allow_intrusive=False)


OPENSSL_RSA_2048 = """
Certificate:
    Data:
        Issuer: CN = Test CA
        Subject: CN = Test Server
        Validity
            Not Before: Jan  1 00:00:00 2025 GMT
            Not After : Dec 31 23:59:59 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
"""

OPENSSL_RSA_1024 = """
Certificate:
    Data:
        Issuer: CN = Test CA
        Subject: CN = Weak Server
        Validity
            Not Before: Jan  1 00:00:00 2025 GMT
            Not After : Dec 31 23:59:59 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (1024 bit)
"""

OPENSSL_EC_384 = """
Certificate:
    Data:
        Issuer: CN = Test CA
        Subject: CN = EC Server
        Validity
            Not Before: Jan  1 00:00:00 2025 GMT
            Not After : Dec 31 23:59:59 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
"""

OPENSSL_EC_128 = """
Certificate:
    Data:
        Issuer: CN = Test CA
        Subject: CN = Weak EC
        Validity
            Not Before: Jan  1 00:00:00 2025 GMT
            Not After : Dec 31 23:59:59 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (128 bit)
"""

OPENSSL_CA_DEPTH_6 = """
Certificate:
    Data:
        Issuer: CN = Root CA
        Subject: CN = Sub CA
        Validity
            Not Before: Jan  1 00:00:00 2025 GMT
            Not After : Dec 31 23:59:59 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (4096 bit)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:6
"""

OPENSSL_CA_DEPTH_2 = """
Certificate:
    Data:
        Issuer: CN = Root CA
        Subject: CN = Sub CA OK
        Validity
            Not Before: Jan  1 00:00:00 2025 GMT
            Not After : Dec 31 23:59:59 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (4096 bit)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:2
"""

OPENSSL_SELFSIGNED = """
Certificate:
    Data:
        Issuer: CN = My Self Signed CA
        Subject: CN = My Self Signed CA
        Validity
            Not Before: Jan  1 00:00:00 2025 GMT
            Not After : Dec 31 23:59:59 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
"""

OPENSSL_SELFSIGNED_DOD = """
Certificate:
    Data:
        Issuer: CN = DoD Root CA 3
        Subject: CN = DoD Root CA 3
        Validity
            Not Before: Jan  1 00:00:00 2025 GMT
            Not After : Dec 31 23:59:59 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (4096 bit)
"""

OPENSSL_EXPIRING_SOON = """
Certificate:
    Data:
        Issuer: CN = Test CA
        Subject: CN = Expiring Server
        Validity
            Not Before: Jan  1 00:00:00 2025 GMT
            Not After : Jan 10 00:00:00 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
"""

OPENSSL_EXPIRED = """
Certificate:
    Data:
        Issuer: CN = Test CA
        Subject: CN = Expired Server
        Validity
            Not Before: Jan  1 00:00:00 2020 GMT
            Not After : Jan  1 00:00:00 2021 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
"""


class TestParseOpensslText(unittest.TestCase):
    def test_rsa_2048(self):
        info = _parse_openssl_text(OPENSSL_RSA_2048)
        self.assertEqual(info["key_bits"], 2048)
        self.assertIn("rsaEncryption", info["key_algo"])
        self.assertIn("Test CA", info["issuer"])
        self.assertIn("Test Server", info["subject"])
        self.assertIn("2027", info["not_after"])

    def test_ca_with_pathlen(self):
        info = _parse_openssl_text(OPENSSL_CA_DEPTH_6)
        self.assertTrue(info.get("is_ca"))
        self.assertEqual(info["pathlen"], 6)

    def test_ca_ok_pathlen(self):
        info = _parse_openssl_text(OPENSSL_CA_DEPTH_2)
        self.assertTrue(info.get("is_ca"))
        self.assertEqual(info["pathlen"], 2)

    def test_ec_key(self):
        info = _parse_openssl_text(OPENSSL_EC_384)
        self.assertEqual(info["key_bits"], 384)
        self.assertIn("ecPublicKey", info["key_algo"])

    def test_selfsigned(self):
        info = _parse_openssl_text(OPENSSL_SELFSIGNED)
        self.assertEqual(info["issuer"], info["subject"])


class TestCheckChainDepth(unittest.TestCase):
    def test_pass_ok_depth(self):
        certs = [
            ("sub_ca.pem", _parse_openssl_text(OPENSSL_CA_DEPTH_2)),
        ]
        state, ev = _check_chain_depth(certs)
        self.assertEqual(state, "PASS")

    def test_fail_deep_chain(self):
        certs = [
            ("deep_ca.pem", _parse_openssl_text(OPENSSL_CA_DEPTH_6)),
        ]
        state, ev = _check_chain_depth(certs)
        self.assertEqual(state, "FAIL")
        self.assertIn("pathlen=6", ev)

    def test_no_certs(self):
        state, ev = _check_chain_depth([])
        self.assertEqual(state, "NOT_CHECKED")

    def test_non_ca_ignored(self):
        certs = [
            ("server.pem", _parse_openssl_text(OPENSSL_RSA_2048)),
        ]
        state, ev = _check_chain_depth(certs)
        self.assertEqual(state, "PASS")


class TestCheckCertExpiration(unittest.TestCase):
    def test_pass_valid_cert(self):
        certs = [
            ("server.pem", _parse_openssl_text(OPENSSL_RSA_2048)),
        ]
        state, ev = _check_cert_expiration(certs)
        self.assertEqual(state, "PASS")

    def test_fail_expired(self):
        certs = [
            ("expired.pem", _parse_openssl_text(OPENSSL_EXPIRED)),
        ]
        state, ev = _check_cert_expiration(certs)
        self.assertEqual(state, "FAIL")
        self.assertIn("EXPIRED", ev)

    def test_no_certs(self):
        state, ev = _check_cert_expiration([])
        self.assertEqual(state, "NOT_CHECKED")


class TestCheckKeySizes(unittest.TestCase):
    def test_pass_rsa_2048(self):
        certs = [("good.pem", _parse_openssl_text(OPENSSL_RSA_2048))]
        state, ev = _check_key_sizes(certs)
        self.assertEqual(state, "PASS")

    def test_fail_rsa_1024(self):
        certs = [("weak.pem", _parse_openssl_text(OPENSSL_RSA_1024))]
        state, ev = _check_key_sizes(certs)
        self.assertEqual(state, "FAIL")
        self.assertIn("RSA 1024", ev)

    def test_pass_ec_384(self):
        certs = [("ec.pem", _parse_openssl_text(OPENSSL_EC_384))]
        state, ev = _check_key_sizes(certs)
        self.assertEqual(state, "PASS")

    def test_fail_ec_128(self):
        certs = [("weakec.pem", _parse_openssl_text(OPENSSL_EC_128))]
        state, ev = _check_key_sizes(certs)
        self.assertEqual(state, "FAIL")
        self.assertIn("EC 128", ev)

    def test_no_certs(self):
        state, ev = _check_key_sizes([])
        self.assertEqual(state, "NOT_CHECKED")

    def test_mixed_pass(self):
        certs = [
            ("rsa.pem", _parse_openssl_text(OPENSSL_RSA_2048)),
            ("ec.pem", _parse_openssl_text(OPENSSL_EC_384)),
        ]
        state, ev = _check_key_sizes(certs)
        self.assertEqual(state, "PASS")
        self.assertIn("2 certificates", ev)


class TestCheckSelfsignedAnchors(unittest.TestCase):
    @patch(f"{PKI}.run_cmd")
    @patch(f"{PKI}.read_text")
    @patch(f"{PKI}.Path")
    def test_pass_dod_selfsigned(self, mock_path_cls, mock_read, mock_run):
        mock_dir = MagicMock()
        mock_dir.is_dir.return_value = True
        mock_cert = MagicMock()
        mock_cert.name = "dod_root.pem"
        mock_dir.glob.side_effect = lambda pat: [mock_cert] if pat == "*.pem" else []
        mock_path_cls.side_effect = lambda p: mock_dir if p == "/etc/pki/ca-trust/source/anchors" else MagicMock()
        mock_read.return_value = "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----"
        mock_run.return_value = (0, OPENSSL_SELFSIGNED_DOD, "")

        state, ev = _check_selfsigned_anchors()
        self.assertEqual(state, "PASS")

    @patch(f"{PKI}.run_cmd")
    @patch(f"{PKI}.read_text")
    @patch(f"{PKI}.Path")
    def test_fail_unknown_selfsigned(self, mock_path_cls, mock_read, mock_run):
        mock_dir = MagicMock()
        mock_dir.is_dir.return_value = True
        mock_cert = MagicMock()
        mock_cert.name = "rogue_ca.pem"
        mock_dir.glob.side_effect = lambda pat: [mock_cert] if pat == "*.pem" else []
        mock_path_cls.side_effect = lambda p: mock_dir if p == "/etc/pki/ca-trust/source/anchors" else MagicMock()
        mock_read.return_value = "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----"
        mock_run.return_value = (0, OPENSSL_SELFSIGNED, "")

        state, ev = _check_selfsigned_anchors()
        self.assertEqual(state, "FAIL")
        self.assertIn("rogue_ca.pem", ev)

    @patch(f"{PKI}.Path")
    def test_no_anchor_dir(self, mock_path_cls):
        mock_dir = MagicMock()
        mock_dir.is_dir.return_value = False
        mock_path_cls.return_value = mock_dir

        state, ev = _check_selfsigned_anchors()
        self.assertEqual(state, "NOT_CHECKED")


class TestRunPkiCertProbesNonLinux(unittest.TestCase):
    @patch(f"{PKI}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: False))
    def test_non_linux_returns_all_6_probes(self, _):
        results = run_pki_cert_probes(_ctx(linux=False))
        self.assertEqual(len(results), 6)
        ids = [r.probe_id for r in results]
        for i in range(1, 7):
            self.assertIn(f"PRB-PKI-00{i}", ids)
        for r in results:
            self.assertEqual(r.config_state, "NOT_APPLICABLE")


class TestRunPkiCertProbesLinux(unittest.TestCase):
    @patch(f"{PKI}._check_key_sizes", return_value=("PASS", "2 certs OK"))
    @patch(f"{PKI}._check_selfsigned_anchors", return_value=("PASS", "No self-signed"))
    @patch(f"{PKI}._check_cert_expiration", return_value=("PASS", "None expiring"))
    @patch(f"{PKI}._check_chain_depth", return_value=("PASS", "All OK"))
    @patch(f"{PKI}._scan_cert_files", return_value=[])
    @patch(f"{PKI}._check_tls_min_version", return_value=("PASS", "FIPS", "FIPS OK"))
    @patch(f"{PKI}._check_anchor_dir", return_value=("PASS", ["dod.pem"]))
    @patch(f"{PKI}._check_trust_store", return_value=("PASS", "DoD Root CA", "1 DoD CAs"))
    @patch(f"{PKI}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_linux_returns_6_probes(self, _, _ts, _ad, _tls, _scan, _cd, _ce, _ss, _ks):
        results = run_pki_cert_probes(_ctx())
        self.assertEqual(len(results), 6)
        ids = [r.probe_id for r in results]
        for i in range(1, 7):
            self.assertIn(f"PRB-PKI-00{i}", ids)

    @patch(f"{PKI}._check_key_sizes", return_value=("FAIL", "RSA 1024"))
    @patch(f"{PKI}._check_selfsigned_anchors", return_value=("PASS", "No self-signed"))
    @patch(f"{PKI}._check_cert_expiration", return_value=("PASS", "None expiring"))
    @patch(f"{PKI}._check_chain_depth", return_value=("FAIL", "pathlen=6"))
    @patch(f"{PKI}._scan_cert_files", return_value=[])
    @patch(f"{PKI}._check_tls_min_version", return_value=("PASS", "FIPS", "FIPS OK"))
    @patch(f"{PKI}._check_anchor_dir", return_value=("PASS", ["dod.pem"]))
    @patch(f"{PKI}._check_trust_store", return_value=("PASS", "DoD Root CA", "1 DoD CAs"))
    @patch(f"{PKI}.ProbeContext.is_linux", new_callable=lambda: property(lambda s: True))
    def test_linux_failures_propagated(self, _, _ts, _ad, _tls, _scan, _cd, _ce, _ss, _ks):
        results = run_pki_cert_probes(_ctx())
        chain = [r for r in results if r.probe_id == "PRB-PKI-003"][0]
        self.assertEqual(chain.config_state, "FAIL")
        keys = [r for r in results if r.probe_id == "PRB-PKI-006"][0]
        self.assertEqual(keys.config_state, "FAIL")


if __name__ == "__main__":
    unittest.main()
