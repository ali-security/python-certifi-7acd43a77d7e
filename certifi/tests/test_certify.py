import hashlib
import os
import ssl
import unittest

import certifi

# Root certificates from e-Tugra were removed following an investigation
# prompted by reported security issues in e-Tugra's systems; certificates
# chaining to them must not be trusted (CVE-2023-37920).
# See https://github.com/certifi/python-certifi/security/advisories/GHSA-xqr8-7jwr-rhp7
E_TUGRA_ROOTS = {
    "E-Tugra Certification Authority":
        "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c",
    "E-Tugra Global Root CA RSA v3":
        "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2",
    "E-Tugra Global Root CA ECC v3":
        "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13",
}

# The GLOBALTRUST root certificate was removed following the discovery of
# long-running and unresolved compliance issues; certificates chaining to it
# must not be trusted (CVE-2024-39689).
# See https://github.com/certifi/python-certifi/security/advisories/GHSA-248v-346w-9cwc
GLOBALTRUST_ROOTS = {
    "GLOBALTRUST 2020":
        "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
}

# The "emSign ECC Root CA - G3" root certificate was removed; certificates
# chaining to it must not be trusted (CVE-2026-144304). The other emSign
# roots (G1, C1 and C3) are unaffected and remain trusted.
EMSIGN_REMOVED_ROOTS = {
    "emSign ECC Root CA - G3":
        "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
}
EMSIGN_RETAINED_ROOTS = {
    "emSign Root CA - G1":
        "40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367",
    "emSign Root CA - C1":
        "125609aa301da0a249b97a8239cb6a34216f44dcac9f3954b14292f2e8c8608f",
    "emSign ECC Root CA - C3":
        "bc4d809b15189d78db3e1d8cf4f9726a795da1643ca5f1358e1ddb0edc0d7eb3",
}


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_e_tugra_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        for label in E_TUGRA_ROOTS:
            assert '# Label: "%s"' % label not in content

    def test_e_tugra_roots_not_trusted(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        fingerprints = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        common_names = {
            value
            for cert in context.get_ca_certs()
            for rdn in cert["subject"]
            for key, value in rdn
            if key == "commonName"
        }
        # The bundle loaded, so the absence checks below are meaningful.
        assert len(fingerprints) > 100
        for common_name, fingerprint in E_TUGRA_ROOTS.items():
            assert common_name not in common_names
            assert fingerprint not in fingerprints

    def test_globaltrust_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        assert "GLOBALTRUST" not in content
        for label in GLOBALTRUST_ROOTS:
            assert '# Label: "%s"' % label not in content

    def test_globaltrust_roots_not_trusted(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        fingerprints = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        common_names = {
            value
            for cert in context.get_ca_certs()
            for rdn in cert["subject"]
            for key, value in rdn
            if key == "commonName"
        }
        organizations = {
            value
            for cert in context.get_ca_certs()
            for rdn in cert["subject"]
            for key, value in rdn
            if key == "organizationName"
        }
        # The bundle loaded, so the absence checks below are meaningful.
        assert len(fingerprints) > 100
        for common_name, fingerprint in GLOBALTRUST_ROOTS.items():
            assert fingerprint not in fingerprints
            assert common_name not in common_names
        assert "e-commerce monitoring GmbH" not in organizations

    def test_emsign_ecc_g3_root_not_in_bundle(self) -> None:
        content = certifi.contents()
        for label in EMSIGN_REMOVED_ROOTS:
            assert label not in content
            assert '# Label: "%s"' % label not in content

    def test_emsign_ecc_g3_root_not_trusted(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        fingerprints = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        common_names = {
            value
            for cert in context.get_ca_certs()
            for rdn in cert["subject"]
            for key, value in rdn
            if key == "commonName"
        }
        # The bundle loaded, so the absence checks below are meaningful.
        assert len(fingerprints) > 100
        for common_name, fingerprint in EMSIGN_REMOVED_ROOTS.items():
            assert fingerprint not in fingerprints
            assert common_name not in common_names

    def test_unaffected_emsign_roots_still_trusted(self) -> None:
        content = certifi.contents()
        context = ssl.create_default_context(cafile=certifi.where())
        fingerprints = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        for label, fingerprint in EMSIGN_RETAINED_ROOTS.items():
            assert '# Label: "%s"' % label in content
            assert fingerprint in fingerprints
