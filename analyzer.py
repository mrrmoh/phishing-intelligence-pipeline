"""Produce analyst outputs without automatically approving blocklist entries."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import json
from typing import Any


def build_outputs(iocs: list[dict[str, Any]], output_dir: Path, data_origin: str) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    observed = {
        "schema_version": "1.0.0",
        "feed_metadata": {
            "feed_name": "Phishing Intelligence Pipeline",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "data_origin": data_origin,
            "record_count": len(iocs),
            "description": "Observed IOC records; unverified unless explicitly reviewed."
        },
        "iocs": iocs,
    }
    candidates = [ioc for ioc in iocs if ioc.get("analyst_status") == "candidate"]
    approved = [ioc for ioc in iocs if ioc.get("analyst_status") == "approved" and ioc.get("status") == "verified_malicious"]
    summary = {
        "generated_at": observed["feed_metadata"]["generated_at"],
        "total_observed": len(iocs),
        "by_type": dict(Counter(ioc["type"] for ioc in iocs)),
        "by_origin": dict(Counter(ioc["data_origin"] for ioc in iocs)),
        "blocklist_candidates": len(candidates),
        "approved_blocklist_entries": len(approved),
    }
    (output_dir / "ioc_feed.json").write_text(json.dumps(observed, indent=2) + "\n", encoding="utf-8")
    (output_dir / "blocklist_candidates.json").write_text(json.dumps(candidates, indent=2) + "\n", encoding="utf-8")
    (output_dir / "approved_blocklist.txt").write_text(
        "".join(f"{ioc['value']}\n" for ioc in approved), encoding="utf-8"
    )
    (output_dir / "threat_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary
