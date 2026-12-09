"""Produce analyst outputs without automatically approving blocklist entries."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
from typing import Any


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
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rejected_records = rejected_records or []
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
    approved = [
        ioc for ioc in iocs
        if ioc.get("analyst_status") == "approved"
        and ioc.get("status") == "verified_malicious"
    ]
    summary = {
        "generated_at": observed["feed_metadata"]["generated_at"],
        "total_observed": len(iocs),
        "by_type": dict(Counter(ioc["type"] for ioc in iocs)),
        "by_origin": dict(Counter(ioc["data_origin"] for ioc in iocs)),
        "blocklist_candidates": len(candidates),
        "approved_blocklist_entries": len(approved),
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
