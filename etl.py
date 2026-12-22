"""Validate, normalise, deduplicate and enrich collected IOC records."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit
from typing import Any
from datetime import datetime, timezone

from review import stable_ioc_id


class ValidationError(ValueError):
    """Raised when an IOC record is structurally invalid."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalise_timestamp(value: Any, field: str, *, require_timezone: bool = False) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a timestamp string or null")
    candidate = value.strip()
    if len(candidate) == 10:
        raise ValidationError(f"{field} must include a time component")
    try:
        try:
            parsed = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
        except ValueError:
            if field != "first_seen":
                raise
            # URLhaus dateadded values use YYYY-MM-DD HH:MM:SS and represent UTC.
            parsed = datetime.strptime(candidate, "%Y-%m-%d %H:%M:%S")
    except ValueError as exc:
        raise ValidationError(f"{field} is not a supported timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        if require_timezone:
            raise ValidationError(f"{field} must include a timezone")
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc).isoformat()
    except OverflowError as exc:
        raise ValidationError(f"{field} outside UTC range") from exc


def _normalise_domain(value: str) -> str:
    host = value.strip().rstrip(".")
    if not host or len(host) > 253 or any(ch in host for ch in "/:@\\\\"):
        raise ValidationError(f"Invalid domain: {value!r}")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValidationError(f"Invalid domain: {value!r}") from exc
    # A domain IOC must be a DNS name, not an IP literal or a single-label hostname.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValidationError(f"IP address supplied as a domain: {value!r}")
    labels = host.split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValidationError(f"Invalid domain: {value!r}")
    return host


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
            raw_host = parsed.hostname
            try:
                host = str(ipaddress.ip_address(raw_host))
            except ValueError:
                host = _normalise_domain(raw_host)
            port = parsed.port
        except (UnicodeError, ValueError) as exc:
            raise ValidationError(f"Invalid URL host or port: {value!r}") from exc
        if ":" in host:  # IPv6 literals must remain bracketed in a URL authority.
            host = f"[{host}]"
        netloc = f"{host}:{port}" if port is not None else host
        value = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
    elif ioc_type == "domain":
        value = _normalise_domain(value)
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

    first_seen = _normalise_timestamp(record.get("first_seen"), "first_seen")
    if origin == "live" and not record.get("collected_at"):
        raise ValidationError("Live records require collected_at")
    collected_at = _normalise_timestamp(
        record.get("collected_at") or _now(), "collected_at", require_timezone=True
    )
    source_record_id = record.get("source_record_id")
    if source_record_id is not None:
        source_record_id = str(source_record_id).strip() or None

    return {
        "type": ioc_type,
        "value": value,
        "threat": record.get("threat"),
        "source_record_id": source_record_id,
        "first_seen": first_seen,
        "source": {"name": str(source["name"]), "url": source.get("url")},
        "data_origin": origin,
        "collected_at": collected_at,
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
    for item in records:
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
            "id": stable_ioc_id(item),
            "type": item["type"],
            "value": item["value"],
            "threat": item.get("threat"),
            "source_record_id": item.get("source_record_id"),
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
