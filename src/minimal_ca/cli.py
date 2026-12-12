"""Command-line entry point for research-only CA analysis."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

from .ct import collect_observations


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
    args = parser.parse_args()

    if args.command == "collect-ct":
        observations = collect_observations(load_hostnames(args.targets))
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(
            json.dumps(observations, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote CT observations to {args.out}")


if __name__ == "__main__":
    main()
