"""Capture the certificate chain presented by a public TLS endpoint.

This records a single runner/network vantage point. It does not claim global
coverage and does not infer a root trust anchor from the server-sent chain.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL
)


def _cert_summary(pem: bytes, position: int) -> dict[str, Any]:
    cert = x509.load_pem_x509_certificate(pem)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns_names = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        dns_names = []
    return {
        "position_in_server_list": position,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number_hex": format(cert.serial_number, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "is_self_issued": cert.subject == cert.issuer,
        "dns_subject_alt_names": dns_names,
        "pem": pem.decode("ascii"),
    }


def probe_tls(hostname: str, port: int = 443, timeout: int = 30) -> dict[str, Any]:
    """Run OpenSSL s_client and preserve every certificate it says it received."""
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("OpenSSL executable is required for TLS probing")
    command = [
        openssl, "s_client", "-connect", f"{hostname}:{port}",
        "-servername", hostname, "-showcerts", "-verify", "10",
        "-verify_return_error", "-verify_hostname", hostname,
    ]
    completed = subprocess.run(
        command, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=False,
    )
    combined = completed.stdout + b"\n" + completed.stderr
    cert_pems = PEM_CERT_RE.findall(combined)
    certificates = [
        _cert_summary(pem, index) for index, pem in enumerate(cert_pems)
    ]
    return {
        "schema_version": 1,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "hostname": hostname,
        "port": port,
        "vantage": "the machine running this command; record runner metadata separately",
        "tool": "OpenSSL s_client",
        "openssl_version": subprocess.run(
            [openssl, "version"], capture_output=True, text=True, check=True
        ).stdout.strip(),
        "exit_code": completed.returncode,
        "verification_context": (
            "OpenSSL verification against the trust store configured on this runner; "
            "not a universal or cross-platform trust result."
        ),
        "server_sent_certificate_count": len(certificates),
        "server_sent_certificates": certificates,
        "stderr": completed.stderr.decode("utf-8", errors="replace")[-12000:],
        "limitations": [
            "This is one network vantage point and one observation time.",
            "The server-sent list normally omits the root trust anchor.",
            "A self-issued certificate in the sent list is not automatically trusted.",
            "This command captures certificates; it does not establish a globally required root set.",
        ],
    }
