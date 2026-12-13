import json
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from minimal_ca.root_sources import verify_root_sources


def test_verifies_publisher_certificate_fingerprint(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Root")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, algorithm=hashes.SHA256())
    )
    pem = cert.public_bytes(Encoding.PEM)
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    manifest = tmp_path / "sources.json"
    manifest.write_text(json.dumps({"sources": [{
        "id": "test", "name": "Example Root", "url": "https://example.test/root.pem",
        "format": "pem_bundle", "expected_sha256": fingerprint
    }]}))

    response = Mock(content=pem)
    response.raise_for_status = Mock()
    with patch("minimal_ca.root_sources.requests.get", return_value=response):
        result = verify_root_sources(manifest)

    assert result["results"][0]["status"] == "verified"
    assert result["all_sources_verified"] is True
    assert result["policy"]["approved"] is False


def test_records_unavailable_source_without_approval(tmp_path):
    manifest = tmp_path / "sources.json"
    manifest.write_text(json.dumps({"sources": [{
        "id": "test", "name": "Example Root", "url": "https://example.test/root.pem",
        "expected_sha256": "00" * 32
    }]}))
    with patch("minimal_ca.root_sources.requests.get", side_effect=requests.Timeout("timeout")):
        result = verify_root_sources(manifest)
    assert result["results"][0]["status"] == "unavailable"
    assert result["policy"]["approved"] is False
