"""Produce IOC outputs using only cryptographically verified review decisions."""
from __future__ import annotations

from collections import Counter
import lifecycle
import json
from pathlib import Path
from typing import Any

from publication import publication
from review import ReviewError, ioc_fingerprint, verify_review_log


def build_outputs(
    iocs: list[dict[str, Any]],
    output_dir: Path,
    data_origin: str,
    rejected_records: list[dict[str, str]] | None = None,
    reviewer_registry_path: Path | None = None,
    review_log_path: Path | None = None,
    *, signer=None,
) -> dict[str, Any]:
    with publication(output_dir, data_origin, signer=signer) as files:
        return render_outputs(iocs, files, data_origin, rejected_records,
                              reviewer_registry_path, review_log_path)


def render_outputs(iocs, files, data_origin, rejected_records,
                   reviewer_registry_path, review_log_path):
    if any(ioc.get("data_origin") != data_origin for ioc in iocs):
        raise ValueError("IOC origin does not match publication mode")
    rejected_records = rejected_records or []
    if (reviewer_registry_path is None) != (review_log_path is None):
        raise ReviewError("Reviewer registry and signed review log must be supplied together")

    latest_reviews: dict[str, dict[str, Any]] = {}
    if reviewer_registry_path is not None and review_log_path is not None:
        latest_reviews = verify_review_log(reviewer_registry_path, review_log_path)

    now = lifecycle.utc_now()
    observed = {
        "schema_version": "1.0.0",
        "feed_metadata": {
            "feed_name": "Phishing Intelligence Pipeline",
            "generated_at": now.isoformat(),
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
    ineligible = 0
    needs_review = 0
    deadlines = []
    for ioc in iocs:
        collected_until = lifecycle.collection_deadline(ioc, now)
        if data_origin == "live" and collected_until is None:
            ineligible += 1
            continue
        fingerprint = ioc_fingerprint(ioc)
        event = latest_reviews.get(fingerprint)
        if event is None:
            candidates.append(ioc)
            continue
        if event["decision"] == "approve" and event["verdict"] == "verified_malicious":
            # Sample fixtures and stale/non-live records can never enter a blocklist.
            if ioc.get("data_origin") == "live":
                approved_until = lifecycle.deadline(event["timestamp"], lifecycle.APPROVAL_TTL, now)
                if approved_until is None:
                    needs_review += 1
                    candidates.append(ioc)
                else:
                    approved.append(ioc)
                    deadlines.append(min(collected_until, approved_until))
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

    if data_origin == "live":
        summary["ineligible_collections"] = ineligible
        summary["approvals_needing_review"] = needs_review
        summary["blocklist_expires_at"] = min(deadlines).isoformat() if deadlines else None

    files.update({
        "ioc_feed.json": json.dumps(observed, indent=2) + "\n",
        "blocklist_candidates.json": json.dumps(candidates, indent=2) + "\n",
        "approved_blocklist.txt": "".join(f"{ioc['value']}\n" for ioc in approved),
        "threat_summary.json": json.dumps(summary, indent=2) + "\n",
        "rejected_records.json": json.dumps(rejected_records, indent=2) + "\n",
    })
    return summary
