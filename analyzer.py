"""Produce IOC outputs using only cryptographically verified review decisions."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from review import ReviewError, ioc_fingerprint, verify_review_log


def _atomic_write_many(output_dir: Path, files: dict[str, str]) -> None:
    """Stage every artifact before atomically replacing each destination file.

    Replacements are atomic per file, not as a transaction across the whole set.
    """
    staged: dict[str, str] = {}
    try:
        for name, content in files.items():
            fd, temporary_path = tempfile.mkstemp(
                prefix=f".{name}.", suffix=".tmp", dir=output_dir
            )
            staged[name] = temporary_path
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())

        for name, temporary_path in staged.items():
            os.replace(temporary_path, output_dir / name)
    finally:
        for temporary_path in staged.values():
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass


def build_outputs(
    iocs: list[dict[str, Any]],
    output_dir: Path,
    data_origin: str,
    rejected_records: list[dict[str, str]] | None = None,
    reviewer_registry_path: Path | None = None,
    review_log_path: Path | None = None,
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rejected_records = rejected_records or []
    if (reviewer_registry_path is None) != (review_log_path is None):
        _atomic_write_many(output_dir, {"approved_blocklist.txt": ""})
        raise ReviewError("Reviewer registry and signed review log must be supplied together")

    latest_reviews: dict[str, dict[str, Any]] = {}
    if reviewer_registry_path is not None and review_log_path is not None:
        try:
            latest_reviews = verify_review_log(reviewer_registry_path, review_log_path)
        except ReviewError:
            # Do not leave a previously approved list looking current after audit failure.
            _atomic_write_many(output_dir, {"approved_blocklist.txt": ""})
            raise

    observed = {
        "schema_version": "1.0.0",
        "feed_metadata": {
            "feed_name": "Phishing Intelligence Pipeline",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "data_origin": data_origin,
            "record_count": len(iocs),
            "description": "Observed IOC records; review decisions are maintained in a signed audit log."
        },
        "iocs": iocs,
    }

    candidates: list[dict[str, Any]] = []
    approved: list[dict[str, Any]] = []
    rejected_review_count = 0
    revoked_count = 0
    for ioc in iocs:
        fingerprint = ioc_fingerprint(ioc)
        event = latest_reviews.get(fingerprint)
        if event is None:
            candidates.append(ioc)
            continue
        if event["decision"] == "approve" and event["verdict"] == "verified_malicious":
            # Sample fixtures and stale/non-live records can never enter a blocklist.
            if ioc.get("data_origin") == "live":
                approved.append(ioc)
        elif event["decision"] == "reject":
            rejected_review_count += 1
        elif event["decision"] == "revoke":
            revoked_count += 1
            candidates.append(ioc)

    summary = {
        "generated_at": observed["feed_metadata"]["generated_at"],
        "total_observed": len(iocs),
        "by_type": dict(Counter(ioc["type"] for ioc in iocs)),
        "by_origin": dict(Counter(ioc["data_origin"] for ioc in iocs)),
        "blocklist_candidates": len(candidates),
        "approved_blocklist_entries": len(approved),
        "signed_review_decisions": len(latest_reviews),
        "rejected_review_decisions": rejected_review_count,
        "revoked_review_decisions": revoked_count,
    }

    # Serialize everything before touching the currently published artifacts.
    files = {
        "ioc_feed.json": json.dumps(observed, indent=2) + "\n",
        "blocklist_candidates.json": json.dumps(candidates, indent=2) + "\n",
        "approved_blocklist.txt": "".join(f"{ioc['value']}\n" for ioc in approved),
        "threat_summary.json": json.dumps(summary, indent=2) + "\n",
        "rejected_records.json": json.dumps(rejected_records, indent=2) + "\n",
    }
    _atomic_write_many(output_dir, files)
    return summary
