from unittest.mock import Mock, patch

import pytest

from minimal_ca.tls_probe import probe_tls, _verify_and_identify_anchor, collect_environment_metadata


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
    monkeypatch.setattr("minimal_ca.tls_probe.platform.system", lambda: "Linux")
    monkeypatch.setattr("minimal_ca.tls_probe.collect_environment_metadata", lambda: {})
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
    result = _verify_and_identify_anchor([b"not a certificate"])
    assert result["verified"] is False
    assert "error" in result


@patch("minimal_ca.tls_probe.platform.system", return_value="Linux")
@patch("minimal_ca.tls_probe.ssl.get_default_verify_paths")
@patch("minimal_ca.tls_probe.crypto.X509StoreContext")
@patch("minimal_ca.tls_probe.crypto.X509Store")
@patch("minimal_ca.tls_probe.crypto.load_certificate")
def test_anchor_verification_loads_python_default_paths(
    mock_load, mock_store_class, mock_context_class, mock_defaults, _mock_system
):
    mock_defaults.return_value = Mock(cafile="/etc/ssl/certs/ca-certificates.crt", capath="/etc/ssl/certs")
    store = Mock()
    mock_store_class.return_value = store
    leaf = Mock()
    mock_load.return_value = leaf
    anchor_cert = Mock()
    anchor_cert.to_cryptography.return_value = Mock()
    anchor = anchor_cert.to_cryptography.return_value
    anchor.subject.rfc4514_string.return_value = "CN=Root"
    anchor.issuer.rfc4514_string.return_value = "CN=Root"
    anchor.serial_number = 1
    anchor.fingerprint.return_value = b"f" * 32
    context = Mock()
    context.get_verified_chain.return_value = [anchor_cert]
    mock_context_class.return_value = context

    result = _verify_and_identify_anchor([b"leaf pem"])

    assert result["verified"] is True
    assert result["selected_trust_anchor"]["subject"] == "CN=Root"
    store.load_locations.assert_called_once_with(
        "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs"
    )



def test_environment_metadata_labels_self_hosted_runner(monkeypatch):
    monkeypatch.setenv("RUNNER_OS", "Linux")
    monkeypatch.setenv("RUNNER_ARCH", "X64")
    monkeypatch.setenv("RUNNER_ENVIRONMENT", "self-hosted")
    monkeypatch.setenv("MINIMAL_CA_VANTAGE_LABEL", "eu-central-lab")
    monkeypatch.setenv("MINIMAL_CA_VANTAGE_LOCATION", "eu-central-1")
    monkeypatch.setenv("MINIMAL_CA_VANTAGE_LOCATION_VERIFIED", "true")

    result = collect_environment_metadata()

    assert result["vantage_label"] == "eu-central-lab"
    assert result["geographic_location"] == "eu-central-1"
    assert result["geographic_location_verified"] is True
    assert result["github_runner_environment"] == "self-hosted"


def test_empty_trust_store_does_not_load_native_roots(monkeypatch):
    from unittest.mock import Mock
    monkeypatch.setattr("minimal_ca.tls_probe.crypto.load_certificate", lambda *_: Mock())
    monkeypatch.setattr("minimal_ca.tls_probe.crypto.X509Store", Mock(return_value=Mock()))
    monkeypatch.setattr("minimal_ca.tls_probe.crypto.X509StoreContext", Mock(side_effect=RuntimeError("untrusted")))
    native = Mock(side_effect=AssertionError("native trust store must not be loaded"))
    monkeypatch.setattr("minimal_ca.tls_probe._load_native_trust_store", native)

    result = _verify_and_identify_anchor([b"leaf"], empty_trust_store=True)

    assert result["verified"] is False
    native.assert_not_called()
