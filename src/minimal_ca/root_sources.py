"""Verify observed candidate roots against publisher-hosted certificate sources."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from cryptography.hazmat.primitives import serialization

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes


def _parse_certificates(payload: bytes, source_format: str) -> list[x509.Certificate]:
    if source_format == "pem_bundle":
        return x509.load_pem_x509_certificates(payload)
    if payload.lstrip().startswith(b"-----BEGIN CERTIFICATE-----"):
        return x509.load_pem_x509_certificates(payload)
    return [x509.load_der_x509_certificate(payload)]


def verify_root_sources(manifest_path: Path, timeout: int = 30, bundle_path: Path | None = None) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    results = []
    bundle_certificates: list[bytes] = []
    for source in manifest.get("sources", []):
        expected = source["expected_sha256"].lower().replace(":", "")
        result: dict[str, Any] = {
            "id": source["id"],
            "name": source["name"],
            "publisher": source.get("publisher"),
            "url": source["url"],
            "reference_url": source.get("reference_url"),
            "expected_sha256": expected,
        }
        try:
            response = requests.get(
                source["url"],
                headers={"User-Agent": "secureblue-minimal-ca/0.2 research"},
                timeout=timeout,
            )
            response.raise_for_status()
            certs = _parse_certificates(response.content, source.get("format", "pem_or_der_certificate"))
            matches = [
                cert for cert in certs
                if cert.fingerprint(hashes.SHA256()).hex().lower() == expected
            ]
            result.update({
                "status": "verified" if matches else "fingerprint_mismatch",
                "downloaded_certificate_count": len(certs),
                "matched_certificate": None,
            })
            if matches:
                cert = matches[0]
                bundle_certificates.append(cert.public_bytes(serialization.Encoding.PEM))
                result["matched_certificate"] = {
                    "subject": cert.subject.rfc4514_string(),
                    "issuer": cert.issuer.rfc4514_string(),
                    "serial_number_hex": format(cert.serial_number, "x"),
                    "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
                    "not_before": cert.not_valid_before_utc.isoformat(),
                    "not_after": cert.not_valid_after_utc.isoformat(),
                    "is_self_issued": cert.subject == cert.issuer,
                }
        except requests.RequestException as exc:
            result.update({"status": "unavailable", "error": f"{type(exc).__name__}: {exc}"})
        except (ValueError, TypeError) as exc:
            result.update({"status": "invalid_source_data", "error": f"{type(exc).__name__}: {exc}"})
        results.append(result)

    if bundle_path is not None:
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        bundle_path.write_bytes(b"".join(bundle_certificates))

    return {
        "schema_version": 1,
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "source_manifest": str(manifest_path),
        "results": results,
        "all_sources_verified": bool(results) and all(x["status"] == "verified" for x in results),
        "candidate_bundle": str(bundle_path) if bundle_path is not None else None,
        "candidate_bundle_certificate_count": len(bundle_certificates),
        "policy": {
            "approved": False,
            "automatic_approval": False,
            "note": "Fingerprint matches verify certificate identity only; they do not approve trust or establish service necessity.",
        },
    }
