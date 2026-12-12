"""Consolidate selected trust-anchor observations without approving them."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def analyze_anchor_observations(
    tls_report_paths: list[Path], google_roots_path: Path | None = None
) -> dict[str, Any]:
    google_fingerprints: set[str] = set()
    if google_roots_path:
        bundle = json.loads(google_roots_path.read_text(encoding="utf-8"))
        google_fingerprints = {
            item["sha256_fingerprint"].lower()
            for item in bundle.get("certificates", [])
        }

    candidates: dict[str, dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []
    for path in tls_report_paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        validation = report.get("path_validation", {})
        anchor = validation.get("selected_trust_anchor")
        if not validation.get("verified") or not anchor:
            unresolved.append({
                "report": str(path),
                "hostname": report.get("hostname"),
                "observed_at": report.get("observed_at"),
                "reason": validation.get("error", "No verified trust anchor was recorded"),
            })
            continue

        fingerprint = anchor["sha256_fingerprint"].lower()
        if fingerprint not in candidates:
            candidates[fingerprint] = {
                "subject": anchor.get("subject"),
                "issuer": anchor.get("issuer"),
                "serial_number_hex": anchor.get("serial_number_hex"),
                "sha256_fingerprint": fingerprint,
                "is_self_issued": anchor.get("is_self_issued"),
                "classification": (
                    "self-issued root certificate"
                    if anchor.get("is_self_issued")
                    else "non-self-issued trust anchor; do not assume it is a root"
                ),
                "google_published_bundle_member": (
                    fingerprint in google_fingerprints if google_roots_path else None
                ),
                "observations": [],
            }
        candidates[fingerprint]["observations"].append({
            "report": str(path),
            "hostname": report.get("hostname"),
            "observed_at": report.get("observed_at"),
            "vantage": report.get("vantage"),
            "trust_store": validation.get("trust_store"),
            "verified_chain_subjects": validation.get("verified_chain_subjects", []),
        })

    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_reports": [str(path) for path in tls_report_paths],
        "candidate_trust_anchors": list(candidates.values()),
        "unresolved_observations": unresolved,
        "policy": {
            "approved": False,
            "automatic_approval": False,
            "note": "Observed trust anchors are evidence, not an approved or globally complete root allowlist.",
        },
        "limitations": [
            "Observations reflect only the vantage points and trust stores in the source reports.",
            "A trust anchor may be a non-self-issued certificate, not a root CA.",
            "A single successful path does not prove that other roots are unnecessary.",
            "Google-published bundle membership is only a comparison, not approval.",
        ],
    }
