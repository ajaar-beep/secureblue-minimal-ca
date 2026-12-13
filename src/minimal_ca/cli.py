"""Command-line entry point for research-only CA analysis."""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .anchor_analysis import analyze_anchor_observations
from .ct import collect_observations
from .root_bundle import fetch_google_roots
from .root_sources import verify_root_sources
from .tls_probe import probe_tls, collect_environment_metadata


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_hostnames(target_file: Path) -> list[str]:
    data = yaml.safe_load(target_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
        raise ValueError("Target file must contain a 'targets' list")
    hostnames: list[str] = []
    for target in data["targets"]:
        if not isinstance(target, dict):
            raise ValueError("Each target must be a mapping")
        names = target.get("hostnames", [])
        if not isinstance(names, list) or not all(isinstance(x, str) for x in names):
            raise ValueError("Each target's hostnames must be a list of strings")
        hostnames.extend(names)
    if not hostnames:
        raise ValueError("No hostnames found in target file")
    return sorted(set(hostnames))


def main() -> None:
    parser = argparse.ArgumentParser(prog="minimal-ca")
    subparsers = parser.add_subparsers(dest="command", required=True)

    ct_parser = subparsers.add_parser("collect-ct", help="Collect CT observations")
    ct_parser.add_argument("--targets", type=Path, required=True)
    ct_parser.add_argument("--out", type=Path, required=True)

    tls_parser = subparsers.add_parser(
        "probe-tls", help="Capture and validate a TLS chain from this vantage point"
    )
    tls_parser.add_argument("--host", required=True)
    tls_parser.add_argument("--port", type=int, default=443)
    tls_parser.add_argument("--out", type=Path, required=True)

    targets_parser = subparsers.add_parser(
        "probe-targets", help="Probe every hostname in the service inventory"
    )
    targets_parser.add_argument("--targets", type=Path, required=True)
    targets_parser.add_argument("--out-dir", type=Path, required=True)
    trust_mode = targets_parser.add_mutually_exclusive_group()
    trust_mode.add_argument("--trust-bundle", type=Path)
    trust_mode.add_argument("--empty-trust-store", action="store_true")

    roots_parser = subparsers.add_parser(
        "fetch-google-roots", help="Fingerprint Google's published root bundle"
    )
    roots_parser.add_argument("--out", type=Path, required=True)

    source_parser = subparsers.add_parser(
        "verify-root-sources", help="Fetch authoritative root certificates and compare fingerprints"
    )
    source_parser.add_argument("--manifest", type=Path, required=True)
    source_parser.add_argument("--out", type=Path, required=True)
    source_parser.add_argument("--bundle-out", type=Path)

    analysis_parser = subparsers.add_parser(
        "analyze-anchors", help="Consolidate observed trust anchors; never approves them"
    )
    analysis_parser.add_argument("--tls-reports", type=Path, nargs="+", required=True)
    analysis_parser.add_argument("--google-roots", type=Path)
    analysis_parser.add_argument("--out", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "collect-ct":
        payload = collect_observations(load_hostnames(args.targets))
    elif args.command == "probe-tls":
        payload = probe_tls(args.host, args.port)
    elif args.command == "probe-targets":
        payload = {
            "schema_version": 1,
            "environment": collect_environment_metadata(),
            "results": [],
        }
        for hostname in load_hostnames(args.targets):
            try:
                report = probe_tls(
                    hostname,
                    trust_bundle=str(args.trust_bundle) if args.trust_bundle else None,
                    empty_trust_store=args.empty_trust_store,
                )
            except Exception as exc:
                report = {
                    "schema_version": 1,
                    "observed_at": datetime.now(timezone.utc).isoformat(),
                    "hostname": hostname,
                    "vantage": collect_environment_metadata(),
                    "server_sent_certificate_count": 0,
                    "server_sent_certificates": [],
                    "path_validation": {
                        "verified": False,
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                }
            output = args.out_dir / f"tls-{hostname.replace('.', '_')}.json"
            write_json(output, report)
            payload["results"].append({
                "hostname": hostname,
                "report": str(output),
                "path_verified": report.get("path_validation", {}).get("verified", False),
            })
        payload["successful_hosts"] = sum(x["path_verified"] for x in payload["results"])
        payload["failed_hosts"] = len(payload["results"]) - payload["successful_hosts"]
        args.out = args.out_dir.parent / "probe-summary.json"
    elif args.command == "fetch-google-roots":
        payload = fetch_google_roots()
    elif args.command == "verify-root-sources":
        payload = verify_root_sources(args.manifest, bundle_path=args.bundle_out)
    elif args.command == "analyze-anchors":
        payload = analyze_anchor_observations(args.tls_reports, args.google_roots)
    else:
        parser.error("Unknown command")
    write_json(args.out, payload)
    print(f"Wrote research output to {args.out}")


if __name__ == "__main__":
    main()
