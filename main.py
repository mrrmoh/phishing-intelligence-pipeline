"""Command-line entry point for the phishing intelligence pipeline."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from scraper import collect_records, CollectionError
from etl import process_records, enrich_records
from analyzer import render_outputs
from publication import publication

BASE_DIR = Path(__file__).resolve().parent


def run_pipeline(mode: str, output_dir: Path) -> int:
    try:
        with publication(output_dir, mode) as files:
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
    except (CollectionError, OSError, ValueError) as exc:
        print(f"Pipeline failed: {exc}", file=sys.stderr)
        return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect, validate and analyse phishing IOCs.")
    parser.add_argument("--mode", choices=("sample", "live"), default="sample",
                        help="sample uses synthetic fixtures; live retrieves URLhaus data.")
    parser.add_argument("--output-dir", type=Path, default=BASE_DIR / "warehouse")
    args = parser.parse_args()
    return run_pipeline(args.mode, args.output_dir)


if __name__ == "__main__":
    raise SystemExit(main())
