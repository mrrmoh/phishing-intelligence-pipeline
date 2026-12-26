"""Command-line entry point for the threat intelligence pipeline."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from scraper import collect_records, CollectionError
from etl import process_records, enrich_records
from analyzer import render_outputs
from publication import publication
from publication_keys import unlock
from review import _load_registry

BASE_DIR = Path(__file__).resolve().parent


def run_pipeline(mode: str, output_dir: Path, *, signer=None) -> int:
    try:
        with publication(output_dir, mode, signer=signer) as files:
            raw = collect_records(mode=mode)
            cleaned, rejected = process_records(raw)
            enriched = enrich_records(cleaned)
            summary = render_outputs(
                enriched,
                files,
                data_origin=mode,
                rejected_records=rejected,
                reviewer_registry_path=BASE_DIR / "reviewers.json",
                review_log_path=BASE_DIR / "review_events.jsonl",
            )
        print(json.dumps({"mode": mode, **summary, "rejected_records": len(rejected)}, indent=2))
        return 0
    except (CollectionError, OSError, ValueError, EOFError) as exc:
        print(f"Pipeline failed: {exc}", file=sys.stderr)
        return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect, validate and analyse threat indicators.")
    parser.add_argument("--mode", choices=("sample", "live"), default="sample",
                        help="sample uses synthetic fixtures; live retrieves URLhaus data.")
    parser.add_argument("--output-dir", type=Path, default=BASE_DIR / "warehouse")
    parser.add_argument("--signing-key", type=Path, help="Encrypted Ed25519 private key")
    parser.add_argument("--trusted-key", type=Path, help="Independent public key for this publisher")
    args = parser.parse_args()

    def signer():
        key = unlock(args.signing_key, args.trusted_key, args.output_dir)
        reviewers = _load_registry(BASE_DIR / "reviewers.json")
        if any(entry["public_key"] == key.public_key() for entry in reviewers.values()):
            raise ValueError("Publisher and reviewer keys must be distinct")
        return key

    signed = args.mode == "live" or args.signing_key or args.trusted_key
    return run_pipeline(args.mode, args.output_dir, signer=signer if signed else None)


if __name__ == "__main__":
    raise SystemExit(main())
