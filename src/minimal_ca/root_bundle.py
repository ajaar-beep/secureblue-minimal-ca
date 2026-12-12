"""Download and fingerprint certificates from an authoritative root bundle."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes

GOOGLE_ROOT_BUNDLE_URL = "https://pki.goog/roots.pem"


def fetch_google_roots(timeout: int = 30) -> dict[str, Any]:
    """Fetch Google's published bundle and fingerprint each included certificate."""
    response = requests.get(
        GOOGLE_ROOT_BUNDLE_URL,
        headers={"User-Agent": "secureblue-minimal-ca/0.1 research"},
        timeout=timeout,
    )
    response.raise_for_status()
    pem_bundle = response.content
    certs = x509.load_pem_x509_certificates(pem_bundle)
    if not certs:
        raise ValueError("Google root bundle contained no certificates")

    roots = []
    for cert in certs:
        roots.append({
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial_number_hex": format(cert.serial_number, "x"),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
            "is_self_issued": cert.subject == cert.issuer,
        })
    return {
        "schema_version": 1,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "source": GOOGLE_ROOT_BUNDLE_URL,
        "source_owner": "Google Trust Services",
        "source_type": "publisher-maintained root bundle",
        "certificate_count": len(roots),
        "certificates": roots,
        "limitations": [
            "Bundle membership is not proof that every listed root is needed by every Google hostname.",
            "This bundle describes Google's published CA set; it is not a general-purpose OS trust store.",
            "Do not automatically copy these certificates into an operating-system trust store.",
        ],
    }
