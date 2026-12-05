#!/usr/bin/env python3
"""Record/check the build-time cache mode of hash-bound CFG policy objects."""

import argparse
import hashlib
import json
from pathlib import Path


def manifest(obj, mode):
    return {"schema": 1, "policy_cache": mode,
            "sha256": hashlib.sha256(obj.read_bytes()).hexdigest(),
            "cached_policies": ["cfg_kallgraph", "cfg_typm"] if mode == "on" else []}


def check(obj, mode):
    sidecar = Path(str(obj) + ".cache.json")
    recorded = json.loads(sidecar.read_text())
    if recorded != manifest(obj, mode):
        raise ValueError(f"{obj}: cache mode/hash mismatch; rebuild policies for {mode}")
    return recorded


def record_results(root, mode, records):
    root.mkdir(parents=True, exist_ok=True)
    marker = root / "policy-cache.json"
    if marker.exists():
        if json.loads(marker.read_text()).get("policy_cache") != mode:
            raise ValueError("Policy cache changed; use a fresh results directory")
    elif any(root.iterdir()):
        raise ValueError("Unrecorded policy cache mode; use a fresh results directory")
    marker.write_text(json.dumps({"policy_cache": mode, "objects": records}, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("off", "on"), required=True)
    parser.add_argument("--write", action="store_true", help="Build recipe only")
    parser.add_argument("--results", type=Path, help="Record/validate legacy benchmark output mode")
    parser.add_argument("objects", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        records = {}
        for obj in args.objects:
            if args.write:
                Path(str(obj) + ".cache.json").write_text(
                    json.dumps(manifest(obj, args.mode), indent=2) + "\n")
            records[str(obj)] = check(obj, args.mode)
        if args.results:
            record_results(args.results, args.mode, records)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Policy cache verification failed: {error}\n")
    print(json.dumps(records, indent=2))


if __name__ == "__main__":
    main()
