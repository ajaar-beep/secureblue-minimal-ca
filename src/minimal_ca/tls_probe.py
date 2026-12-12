"""Capture and validate a server-presented TLS chain from one vantage point.

The selected trust anchor is the one OpenSSL builds to using this runner's
configured default trust store. It is not a globally exhaustive root requirement.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any

from OpenSSL import crypto
from cryptography import x509
from cryptography.hazmat.primitives import hashes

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


def _verify_and_identify_anchor(cert_pems: list[bytes]) -> dict[str, Any]:
    """Build a verified path using OpenSSL's default trust store."""
    if not cert_pems:
        return {"verified": False, "error": "No server certificates were captured"}
    try:
        leaf = crypto.load_certificate(crypto.FILETYPE_PEM, cert_pems[0])
        intermediates = [
            crypto.load_certificate(crypto.FILETYPE_PEM, pem)
            for pem in cert_pems[1:]
        ]
        store = crypto.X509Store()
        store.set_default_paths()
        context = crypto.X509StoreContext(store, leaf, intermediates)
        context.verify_certificate()
        chain = context.get_verified_chain()
        anchor = chain[-1].to_cryptography()
        return {
            "verified": True,
            "trust_store": "OpenSSL default paths on this runner",
            "verified_chain_subjects": [
                cert.to_cryptography().subject.rfc4514_string() for cert in chain
            ],
            "selected_trust_anchor": {
                "subject": anchor.subject.rfc4514_string(),
                "issuer": anchor.issuer.rfc4514_string(),
                "serial_number_hex": format(anchor.serial_number, "x"),
                "sha256_fingerprint": anchor.fingerprint(hashes.SHA256()).hex(),
                "is_self_issued": anchor.subject == anchor.issuer,
            },
        }
    except Exception as exc:  # verification failure is useful research evidence
        return {
            "verified": False,
            "trust_store": "OpenSSL default paths on this runner",
            "error": f"{type(exc).__name__}: {exc}",
        }


def probe_tls(hostname: str, port: int = 443, timeout: int = 30) -> dict[str, Any]:
    """Run OpenSSL s_client and preserve the presented chain and selected anchor."""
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
        "tool": "OpenSSL s_client + pyOpenSSL path validation",
        "openssl_version": subprocess.run(
            [openssl, "version"], capture_output=True, text=True, check=True
        ).stdout.strip(),
        "openssl_hostname_and_chain_verification_exit_code": completed.returncode,
        "server_sent_certificate_count": len(certificates),
        "server_sent_certificates": certificates,
        "path_validation": _verify_and_identify_anchor(cert_pems),
        "stderr": completed.stderr.decode("utf-8", errors="replace")[-12000:],
        "limitations": [
            "This is one network vantage point and one observation time.",
            "The selected anchor depends on OpenSSL default trust paths on this runner.",
            "Alternate valid paths and other client trust stores may select different anchors.",
            "Servers commonly omit the root certificate from the presented chain; its absence here does not identify the trust anchor.",
            "This observation does not establish a globally required root set.",
        ],
    }
