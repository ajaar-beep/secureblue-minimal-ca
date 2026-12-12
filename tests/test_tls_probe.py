from unittest.mock import Mock

from minimal_ca.tls_probe import probe_tls


def test_probe_records_presented_chain_without_claiming_root(monkeypatch):
    pem = b"-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----"
    cert = {
        "position_in_server_list": 0,
        "subject": "CN=example.com",
        "issuer": "CN=Example Issuing CA",
        "serial_number_hex": "01",
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2027-01-01T00:00:00+00:00",
        "sha256_fingerprint": "ab" * 32,
        "is_self_issued": False,
        "dns_subject_alt_names": ["example.com"],
        "pem": pem.decode(),
    }
    monkeypatch.setattr("minimal_ca.tls_probe.shutil.which", lambda _: "/usr/bin/openssl")
    monkeypatch.setattr("minimal_ca.tls_probe._cert_summary", lambda p, i: cert)
    run = Mock()
    run.returncode = 0
    run.stdout = pem
    run.stderr = b""
    version = Mock()
    version.stdout = "OpenSSL test"
    monkeypatch.setattr("minimal_ca.tls_probe.subprocess.run", Mock(side_effect=[run, version]))

    result = probe_tls("example.com")

    assert result["server_sent_certificate_count"] == 1
    assert result["server_sent_certificates"][0]["issuer"] == "CN=Example Issuing CA"
    assert any("omits the root" in item for item in result["limitations"])



def test_anchor_verification_reports_failure_for_invalid_chain():
    from minimal_ca.tls_probe import _verify_and_identify_anchor

    result = _verify_and_identify_anchor([b"not a certificate"])

    assert result["verified"] is False
    assert "error" in result
