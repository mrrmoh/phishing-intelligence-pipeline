"""Validate, normalise, deduplicate and enrich collected IOC records."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit
from typing import Any
from datetime import datetime, timezone


class ValidationError(ValueError):
    """Raised when an IOC record is structurally invalid."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalise_record(record: dict[str, Any]) -> dict[str, Any]:
    value = str(record.get("value", "")).strip()
    ioc_type = str(record.get("type", "")).lower()
    if not value:
        raise ValidationError("IOC value is empty")

    if ioc_type == "url":
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValidationError(f"Invalid HTTP(S) URL: {value!r}")
        if parsed.username or parsed.password:
            raise ValidationError("URLs containing embedded credentials are not accepted")
        try:
            host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
            _ = parsed.port
        except (UnicodeError, ValueError) as exc:
            raise ValidationError(f"Invalid URL host or port: {value!r}") from exc
        netloc = host
        if parsed.port:
            netloc = f"{host}:{parsed.port}"
        value = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
    elif ioc_type == "domain":
        host = value.lower().rstrip(".")
        if "/" in host or ":" in host or " " in host:
            raise ValidationError(f"Invalid domain: {value!r}")
        try:
            value = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValidationError(f"Invalid domain: {value!r}") from exc
        if "." not in value or len(value) > 253:
            raise ValidationError(f"Invalid domain: {value!r}")
    elif ioc_type == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValidationError(f"Invalid IP address: {value!r}") from exc
    else:
        raise ValidationError(f"Unsupported IOC type: {ioc_type!r}")

    source = record.get("source") or {}
    if not isinstance(source, dict) or not source.get("name"):
        raise ValidationError("Every IOC must include source.name")
    origin = record.get("data_origin")
    if origin not in {"sample", "live"}:
        raise ValidationError("data_origin must be 'sample' or 'live'")

    return {
        "type": ioc_type,
        "value": value,
        "threat": record.get("threat"),
        "first_seen": record.get("first_seen"),
        "source": {"name": str(source["name"]), "url": source.get("url")},
        "data_origin": origin,
        "collected_at": record.get("collected_at") or _now(),
    }


def process_records(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    clean: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for index, record in enumerate(records):
        try:
            item = _normalise_record(record)
            key = (item["type"], item["value"])
            if key in seen:
                continue
            seen.add(key)
            clean.append(item)
        except (ValidationError, TypeError, AttributeError) as exc:
            rejected.append({"record": str(index), "reason": str(exc)})
    return clean, rejected


def enrich_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    enriched = []
    for index, item in enumerate(records, start=1):
        # Heuristic risk factors are deliberately modest and are not proof of maliciousness.
        factors: list[str] = []
        value = item["value"]
        if item["type"] == "url":
            parsed = urlsplit(value)
            host = parsed.hostname or ""
            if parsed.scheme == "http":
                factors.append("uses_http")
            if "@" in parsed.netloc:
                factors.append("contains_at_symbol_in_authority")
            if len(value) > 100:
                factors.append("long_url")
            if re.search(r"(login|verify|secure|account|password)", parsed.path, re.I):
                factors.append("credential_or_account_related_path")
        else:
            host = value
        suspected_brand = None
        known_brands = ("facebook", "microsoft", "google", "paypal", "dhl", "gtbank", "apple")
        if any(brand in host.lower() for brand in known_brands):
            suspected_brand = next(brand for brand in known_brands if brand in host.lower())
            factors.append("brand_name_in_host_requires_manual_review")

        # No score is emitted until a calibrated scoring model is designed.
        enriched.append({
            "id": f"ioc-{index:06d}",
            "type": item["type"],
            "value": item["value"],
            "threat": item.get("threat"),
            "source": item["source"],
            "data_origin": item["data_origin"],
            "first_seen": item.get("first_seen"),
            "last_seen": None,
            "collected_at": item["collected_at"],
            "suspected_brand": suspected_brand,
            "risk_score": None,
            "confidence": None,
            "risk_factors": factors,
            "status": "unverified",
            "analyst_status": "pending_review",
        })
    return enriched
