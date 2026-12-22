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
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
DEFAULT_TIMEOUT = (5, 20)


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
        collected_at = _utc_now()
        for item in payload["records"]:
            records.append({
                **item,
                "data_origin": "sample",
                "source": item.get("source") or {"name": payload.get("dataset_name", "Sample dataset"), "url": None},
                "collected_at": collected_at,
            })
        return records
    except (OSError, json.JSONDecodeError) as exc:
        raise CollectionError(f"Unable to load sample dataset: {exc}") from exc


def parse_urlhaus_csv(content: str, limit: int = 200) -> list[dict[str, Any]]:
    """Parse URLhaus CSV: id,dateadded,url,url_status,threat,tags,urlhaus_link,reporter."""
    if limit < 1:
        raise ValueError("limit must be a positive integer")
    records: list[dict[str, Any]] = []
    collected_at = _utc_now()
    for row in csv.reader(line for line in content.splitlines() if line and not line.startswith("#")):
        if len(row) < 7:
            continue
        source_record_id = row[0].strip()
        date_added, url, threat = row[1].strip(), row[2].strip(), row[4].strip()
        if not url or row[3].strip().lower() != "online":
            continue
        records.append({
            "type": "url",
            "value": url,
            "threat": threat or None,
            "source_record_id": source_record_id or None,
            "first_seen": date_added or None,
            "source": {"name": "URLhaus", "url": row[6].strip() or URLHAUS_CSV_URL},
            "data_origin": "live",
            "collected_at": collected_at,
        })
        if len(records) >= limit:
            break
    return records


def fetch_live_records(
    limit: int = 200,
    timeout: tuple[int, int] = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> list[dict[str, Any]]:
    """Fetch a bounded URLhaus CSV response; never download an unbounded body."""
    if limit < 1:
        raise ValueError("limit must be a positive integer")
    if max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")

    headers = {
        "User-Agent": "PhishingIntelligencePipeline/1.0",
        "Accept": "text/csv",
    }
    auth_key = os.getenv("URLHAUS_AUTH_KEY")
    if auth_key:
        headers["Auth-Key"] = auth_key

    try:
        with requests.get(
            URLHAUS_CSV_URL,
            headers=headers,
            timeout=timeout,
            stream=True,
            allow_redirects=False,
        ) as response:
            if 300 <= response.status_code < 400:
                raise CollectionError("URLhaus returned a redirect; refusing to follow it.")
            response.raise_for_status()

            declared_size = response.headers.get("Content-Length")
            if declared_size:
                try:
                    if int(declared_size) > max_bytes:
                        raise CollectionError("URLhaus response exceeds the configured size limit.")
                except ValueError:
                    raise CollectionError("URLhaus returned an invalid Content-Length header.")

            chunks: list[bytes] = []
            total_bytes = 0
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise CollectionError("URLhaus response exceeds the configured size limit.")
                chunks.append(chunk)
            try:
                content = b"".join(chunks).decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise CollectionError("URLhaus response is not valid UTF-8 CSV.") from exc
    except requests.RequestException as exc:
        raise CollectionError(f"URLhaus collection failed: {exc}") from exc

    records = parse_urlhaus_csv(content, limit=limit)
    if not records:
        raise CollectionError("URLhaus returned no parseable online IOC records.")
    return records


def collect_records(mode: str = "sample", limit: int = 200) -> list[dict[str, Any]]:
    if mode == "sample":
        return load_sample_records()
    if mode == "live":
        return fetch_live_records(limit=limit)
    raise ValueError("mode must be either 'sample' or 'live'")
