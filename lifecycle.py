"""Time limits for live review and blocklist delivery."""
from datetime import datetime, timedelta, timezone

COLLECTION_TTL = timedelta(hours=24)
APPROVAL_TTL = timedelta(days=7)


def utc_now():
    return datetime.now(timezone.utc)


def _parse(value):
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo is not None:
                return parsed.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            pass
    return None


def deadline(value, ttl, now):
    """Return an exclusive deadline, or None for unusable evidence."""
    stamp = _parse(value)
    if stamp is None or not timedelta(0) <= now - stamp < ttl:
        return None
    return stamp + ttl


def collection_deadline(ioc, now):
    return deadline(ioc.get("collected_at"), COLLECTION_TTL, now)


def check_delivery(summary, published):
    expiry = _parse(summary.get("blocklist_expires_at")) if isinstance(summary, dict) else None
    if expiry is None or not published < expiry <= published + COLLECTION_TTL or utc_now() >= expiry:
        raise ValueError("Live blocklist expired or missing a valid deadline. Republish.")
