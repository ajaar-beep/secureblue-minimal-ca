"""Command-line entry point for research-only CA analysis."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

from .ct import collect_observations
from .root_bundle import fetch_google_roots
from .tls_probe import probe_tls


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\\n", encoding="utf-8")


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

    ct_parser = subparsers.add_parser(
        "collect-ct", help="Collect CT observations; does not identify required roots"
    )
    ct_parser.add_argument("--targets", type=Path, required=True)
    ct_parser.add_argument("--out", type=Path, required=True)

    tls_parser = subparsers.add_parser(
        "probe-tls", help="Capture a server-presented TLS chain from this vantage point"
    )
    tls_parser.add_argument("--host", required=True)
    tls_parser.add_argument("--port", type=int, default=443)
    tls_parser.add_argument("--out", type=Path, required=True)

    roots_parser = subparsers.add_parser(
        "fetch-google-roots", help="Fingerprint Google's published root bundle"
    )
    roots_parser.add_argument("--out", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "collect-ct":
        write_json(args.out, collect_observations(load_hostnames(args.targets)))
    elif args.command == "probe-tls":
        write_json(args.out, probe_tls(args.host, args.port))
    elif args.command == "fetch-google-roots":
        write_json(args.out, fetch_google_roots())
    print(f"Wrote research output to {args.out}")


if __name__ == "__main__":
    main()
