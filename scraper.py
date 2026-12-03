"""Collect IOC records from URLhaus or a clearly labelled local sample dataset."""
from __future__ import annotations

import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

URLHAUS_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
SAMPLE_PATH = Path(__file__).parent / "data" / "sample" / "sample_iocs.json"


class CollectionError(RuntimeError):
    """Raised when a requested collection source cannot be used."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_sample_records(path: Path = SAMPLE_PATH) -> list[dict[str, Any]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("data_origin") != "sample" or not isinstance(payload.get("records"), list):
            raise CollectionError("Sample dataset must explicitly declare data_origin='sample' and contain records.")
        records = []
        for item in payload["records"]:
            records.append({
                **item,
                "data_origin": "sample",
                "source": item.get("source") or {"name": payload.get("dataset_name", "Sample dataset"), "url": None},
                "collected_at": _utc_now(),
            })
        return records
    except (OSError, json.JSONDecodeError) as exc:
        raise CollectionError(f"Unable to load sample dataset: {exc}") from exc


def parse_urlhaus_csv(content: str, limit: int = 200) -> list[dict[str, Any]]:
    """Parse URLhaus CSV: id,dateadded,url,url_status,threat,tags,urlhaus_link,reporter."""
    records: list[dict[str, Any]] = []
    for row in csv.reader(line for line in content.splitlines() if line and not line.startswith("#")):
        if len(row) < 7:
            continue
        date_added, url, threat = row[1].strip(), row[2].strip(), row[4].strip()
        if not url:
            continue
        records.append({
            "type": "url",
            "value": url,
            "threat": threat or None,
            "first_seen": date_added or None,
            "source": {"name": "URLhaus", "url": row[6].strip() or URLHAUS_CSV_URL},
            "data_origin": "live",
            "collected_at": _utc_now(),
        })
        if len(records) >= limit:
            break
    return records


def fetch_live_records(limit: int = 200, timeout: int = 20) -> list[dict[str, Any]]:
    headers = {"User-Agent": "PhishingIntelligencePipeline/1.0"}
    auth_key = os.getenv("URLHAUS_AUTH_KEY")
    if auth_key:
        headers["Auth-Key"] = auth_key
    try:
        response = requests.get(URLHAUS_CSV_URL, headers=headers, timeout=timeout)
        response.raise_for_status()
    except requests.RequestException as exc:
        raise CollectionError(f"URLhaus collection failed: {exc}") from exc
    records = parse_urlhaus_csv(response.text, limit=limit)
    if not records:
        raise CollectionError("URLhaus returned no parseable IOC records.")
    return records


def collect_records(mode: str = "sample", limit: int = 200) -> list[dict[str, Any]]:
    if mode == "sample":
        return load_sample_records()
    if mode == "live":
        return fetch_live_records(limit=limit)
    raise ValueError("mode must be either 'sample' or 'live'")
