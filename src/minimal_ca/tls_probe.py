"""Capture and validate a server-presented TLS chain from one vantage point."""
from __future__ import annotations

import os
import platform
import re
import shutil
import ssl
import subprocess
from datetime import datetime, timezone
from typing import Any

from OpenSSL import crypto
from cryptography import x509
from cryptography.hazmat.primitives import hashes

PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL
)


def collect_environment_metadata() -> dict[str, Any]:
    runner_os = os.environ.get("RUNNER_OS")
    runner_arch = os.environ.get("RUNNER_ARCH")
    supplied_label = os.environ.get("MINIMAL_CA_VANTAGE_LABEL")
    runner_environment = os.environ.get("RUNNER_ENVIRONMENT")
    default_label = (
        f"{runner_environment}-{runner_os}-{runner_arch}"
        if runner_os and runner_environment
        else "operator-runner-unlabelled"
    )
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "platform": f"{platform.system()}-{platform.release()}-{platform.machine()}",
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "openssl_version": ssl.OPENSSL_VERSION,
        "github_runner_os": runner_os,
        "github_runner_arch": runner_arch,
        "github_runner_environment": runner_environment,
        "vantage_label": supplied_label or default_label,
        "geographic_location": os.environ.get("MINIMAL_CA_VANTAGE_LOCATION", "unknown"),
        "geographic_location_verified": os.environ.get(
            "MINIMAL_CA_VANTAGE_LOCATION_VERIFIED", "false"
        ).lower() == "true",
    }


def _add_pem_certificates(store: crypto.X509Store, pem_data: bytes, seen: set[str]) -> int:
    added = 0
    for pem in PEM_CERT_RE.findall(pem_data):
        cert = crypto.load_certificate(crypto.FILETYPE_PEM, pem)
        fingerprint = cert.to_cryptography().fingerprint(hashes.SHA256()).hex()
        if fingerprint not in seen:
            store.add_cert(cert)
            seen.add(fingerprint)
            added += 1
    return added


def _load_native_trust_store(store: crypto.X509Store) -> dict[str, Any]:
    system = platform.system()
    if system == "Windows":
        if not hasattr(ssl, "enum_certificates"):
            raise RuntimeError("Python cannot enumerate the Windows certificate store")
        seen: set[str] = set()
        added = 0
        # Import only ROOT, not CA: the CA store commonly contains intermediates.
        for cert_bytes, encoding, _trust in ssl.enum_certificates("ROOT"):
            if encoding != "x509_asn":
                continue
            cert = crypto.load_certificate(crypto.FILETYPE_ASN1, cert_bytes)
            fingerprint = cert.to_cryptography().fingerprint(hashes.SHA256()).hex()
            if fingerprint not in seen:
                store.add_cert(cert)
                seen.add(fingerprint)
                added += 1
        if not added:
            raise RuntimeError("No certificates could be imported from the Windows ROOT store")
        return {"source": "Windows ROOT certificate store", "certificates_loaded": added}

    if system == "Darwin":
        keychain = "/System/Library/Keychains/SystemRootCertificates.keychain"
        if not os.path.exists(keychain):
            raise RuntimeError(f"macOS system root keychain not found: {keychain}")
        result = subprocess.run(
            ["security", "find-certificate", "-a", "-p", keychain],
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                "Could not enumerate macOS system root certificates: "
                + result.stderr.decode("utf-8", errors="replace")
            )
        added = _add_pem_certificates(store, result.stdout, set())
        if not added:
            raise RuntimeError("No certificates imported from macOS system root keychain")
        return {
            "source": "macOS SystemRootCertificates keychain",
            "keychain": keychain,
            "certificates_loaded": added,
        }

    defaults = ssl.get_default_verify_paths()
    if not defaults.cafile and not defaults.capath:
        raise RuntimeError("Python reports no default CA file or CA directory")
    store.load_locations(defaults.cafile, defaults.capath)
    return {
        "source": "OpenSSL default verify paths",
        "cafile": defaults.cafile,
        "capath": defaults.capath,
    }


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


def _verify_and_identify_anchor(cert_pems: list[bytes], trust_bundle: str | None = None, empty_trust_store: bool = False) -> dict[str, Any]:
    """Build a verified path using this platform's native root trust store."""
    if not cert_pems:
        return {"verified": False, "error": "No server certificates were captured"}
    try:
        leaf = crypto.load_certificate(crypto.FILETYPE_PEM, cert_pems[0])
        intermediates = [
            crypto.load_certificate(crypto.FILETYPE_PEM, pem) for pem in cert_pems[1:]
        ]
        store = crypto.X509Store()
        if trust_bundle:
            store.load_locations(trust_bundle)
            trust_store = {"source": "explicit candidate bundle", "bundle": trust_bundle}
        elif empty_trust_store:
            trust_store = {"source": "explicitly empty trust store", "certificates_loaded": 0}
        else:
            trust_store = _load_native_trust_store(store)
        context = crypto.X509StoreContext(store, leaf, intermediates)
        context.verify_certificate()
        chain = context.get_verified_chain()
        anchor = chain[-1].to_cryptography()
        return {
            "verified": True,
            "trust_store": trust_store,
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
    except Exception as exc:
        if trust_bundle:
            trust_store_info = {"source": "explicit candidate bundle", "bundle": trust_bundle}
        elif empty_trust_store:
            trust_store_info = {"source": "explicitly empty trust store", "certificates_loaded": 0}
        else:
            trust_store_info = {"source": f"{platform.system()} native trust store"}
        return {
            "verified": False,
            "trust_store": trust_store_info,
            "error": f"{type(exc).__name__}: {exc}",
        }


def probe_tls(hostname: str, port: int = 443, timeout: int = 30, trust_bundle: str | None = None, empty_trust_store: bool = False) -> dict[str, Any]:
    """Run OpenSSL s_client and preserve the presented chain and selected anchor."""
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("OpenSSL executable is required for TLS probing")
    command = [
        openssl, "s_client", "-connect", f"{hostname}:{port}",
        "-servername", hostname, "-showcerts", "-verify", "10",
        "-verify_return_error", "-verify_hostname", hostname,
    ]
    if empty_trust_store or trust_bundle:
        command.extend(["-no-CAfile", "-no-CApath", "-no-CAstore"])
        if trust_bundle:
            command.extend(["-CAfile", trust_bundle])
    completed = subprocess.run(
        command, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=False,
    )
    combined = completed.stdout + b"\n" + completed.stderr
    cert_pems = PEM_CERT_RE.findall(combined)
    certificates = [_cert_summary(pem, index) for index, pem in enumerate(cert_pems)]
    return {
        "schema_version": 1,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "hostname": hostname,
        "port": port,
        "vantage": collect_environment_metadata(),
        "tool": "OpenSSL s_client + pyOpenSSL controlled trust-store path validation",
        "openssl_command_version": subprocess.run(
            [openssl, "version"], capture_output=True, text=True, check=True
        ).stdout.strip(),
        "openssl_hostname_and_chain_verification_exit_code": completed.returncode,
        "server_sent_certificate_count": len(certificates),
        "server_sent_certificates": certificates,
        "path_validation": _verify_and_identify_anchor(cert_pems, trust_bundle, empty_trust_store),
        "stderr": completed.stderr.decode("utf-8", errors="replace")[-12000:],
        "limitations": [
            "This is one network vantage point and one observation time.",
            "The selected anchor depends on this platform's native trust store.",
            "Alternate valid paths and other client trust stores may select different anchors.",
            "The server-presented chain commonly omits the root; its absence does not identify the trust anchor.",
            "This observation does not establish a globally required root set.",
            "GitHub-hosted runner geography is not guaranteed by this report.",
        ],
    }
