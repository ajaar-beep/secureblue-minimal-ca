"""Collect Certificate Transparency observations from crt.sh.

CT results are certificate issuance records, not proof of required root trust anchors.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

CRT_SH_URL = "https://crt.sh/"


def query_crtsh(hostname: str, timeout: int = 30) -> list[dict[str, Any]]:
    """Return crt.sh JSON rows for a hostname query."""
    response = requests.get(
        CRT_SH_URL,
        params={"q": hostname, "output": "json"},
        headers={"User-Agent": "secureblue-minimal-ca/0.1 research"},
        timeout=timeout,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, list):
        raise ValueError(f"Unexpected crt.sh response for {hostname!r}")
    return payload


def collect_observations(hostnames: list[str]) -> dict[str, Any]:
    """Collect per-host CT rows without interpreting issuers as root CAs."""
    results = []
    for hostname in hostnames:
        rows = query_crtsh(hostname)
        results.append({
            "hostname": hostname,
            "source": CRT_SH_URL,
            "query": {"q": hostname, "output": "json"},
            "record_count": len(rows),
            "records": rows,
            "interpretation": (
                "CT issuance observations only; issuer_name is not assumed "
                "to identify a root trust anchor."
            ),
        })
    return {
        "schema_version": 1,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "source_type": "certificate-transparency",
        "results": results,
        "limitations": [
            "CT records do not establish which root a client needs to trust.",
            "CT records do not prove a certificate is currently served.",
            "Results may include expired, revoked, or unused certificates.",
        ],
    }
