"""Collect Certificate Transparency observations from crt.sh.

CT results are certificate issuance records, not proof of required root trust anchors.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

import requests

CRT_SH_URL = "https://crt.sh/"
RETRYABLE_ERRORS = (requests.Timeout, requests.ConnectionError)


def query_crtsh(
    hostname: str, timeout: int = 20, attempts: int = 3, backoff: float = 2.0
) -> list[dict[str, Any]]:
    """Return crt.sh JSON rows, retrying transient network failures."""
    last_error: requests.RequestException | None = None
    for attempt in range(attempts):
        try:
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
        except RETRYABLE_ERRORS as exc:
            last_error = exc
            if attempt + 1 < attempts:
                time.sleep(backoff * (2 ** attempt))
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status not in (429, 500, 502, 503, 504):
                raise
            last_error = exc
            if attempt + 1 < attempts:
                time.sleep(backoff * (2 ** attempt))

    assert last_error is not None
    raise last_error


def collect_observations(hostnames: list[str]) -> dict[str, Any]:
    """Collect per-host CT rows; preserve failures as explicit incomplete evidence."""
    results = []
    for hostname in hostnames:
        base = {
            "hostname": hostname,
            "source": CRT_SH_URL,
            "query": {"q": hostname, "output": "json"},
            "interpretation": (
                "CT issuance observations only; issuer_name is not assumed "
                "to identify a root trust anchor."
            ),
        }
        try:
            rows = query_crtsh(hostname)
            results.append({
                **base,
                "status": "success",
                "record_count": len(rows),
                "records": rows,
            })
        except requests.RequestException as exc:
            results.append({
                **base,
                "status": "unavailable",
                "record_count": None,
                "records": [],
                "error": f"{type(exc).__name__}: {exc}",
            })

    failed = sum(item["status"] != "success" for item in results)
    return {
        "schema_version": 1,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "source_type": "certificate-transparency",
        "collection_status": "partial" if failed else "complete",
        "successful_hosts": len(results) - failed,
        "failed_hosts": failed,
        "results": results,
        "limitations": [
            "CT records do not establish which root a client needs to trust.",
            "CT records do not prove a certificate is currently served.",
            "Results may include expired, revoked, or unused certificates.",
            "Unavailable hosts are recorded as incomplete; absence of records is not inferred.",
            "Transient network failures are retried up to three times per host.",
        ],
    }
