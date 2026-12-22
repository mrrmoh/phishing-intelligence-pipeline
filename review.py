"""Cryptographically verifiable analyst decisions for IOC promotion.

Reviewer private keys must remain outside the repository. Public keys are
registered through the repository's normal trusted change-review process.
"""
from __future__ import annotations

import argparse
import lifecycle
from getpass import getpass
import base64
import hashlib
import json
import os
import re
from pathlib import Path
import sys
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from publication import inspect_feed
from publication_keys import load_trusted

GENESIS_HASH = "0" * 64
VALID_TYPES = {"url", "domain", "ip"}
VALID_DECISIONS = {"approve", "reject", "revoke"}
VALID_VERDICTS = {"verified_malicious", "benign", "unknown"}


class ReviewError(ValueError):
    """Raised when an analyst review cannot be trusted or applied."""


def _canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def ioc_fingerprint(ioc: dict[str, Any]) -> str:
    """Stable identity for the normalized IOC value, independent of feed row order."""
    ioc_type = ioc.get("type")
    value = ioc.get("value")
    if not isinstance(ioc_type, str) or ioc_type not in VALID_TYPES or not isinstance(value, str) or not value:
        raise ReviewError("IOC must have a supported type and non-empty normalized value")
    return hashlib.sha256(
        _canonical_json({"type": ioc_type, "value": value})
    ).hexdigest()


def stable_ioc_id(ioc: dict[str, Any]) -> str:
    return "ioc-" + ioc_fingerprint(ioc)


def _validate_binding(binding):
    if (not isinstance(binding, str) or not re.fullmatch("[0-9a-f]{64}", binding)):
        raise ReviewError("Invalid publication SHA-256")


def _key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def generate_reviewer_key(private_key_path: Path, passphrase: str) -> dict[str, str]:
    """Create an encrypted private key without overwriting an existing file."""
    if not isinstance(passphrase, str) or len(passphrase) < 12 or len(passphrase) > 1024:
        raise ReviewError("Private-key passphrase must be between 12 and 1024 characters")
    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    try:
        descriptor = os.open(
            private_key_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError as exc:
        raise ReviewError("Refusing to overwrite an existing private-key file") from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(private_bytes)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        try:
            private_key_path.unlink()
        except FileNotFoundError:
            pass
        raise

    public_key = private_key.public_key()
    raw_public = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "key_id": _key_id(public_key),
        "public_key": base64.b64encode(raw_public).decode("ascii"),
    }


def _load_registry(path: Path) -> dict[str, dict[str, Any]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        raise ReviewError(f"Cannot read reviewer registry: {exc}") from exc
    entries = payload.get("reviewers") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        raise ReviewError("Reviewer registry must contain a reviewers array")

    registry: dict[str, dict[str, Any]] = {}
    key_ids: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ReviewError("Reviewer registry entries must be objects")
        reviewer_id = entry.get("reviewer_id")
        key_id = entry.get("key_id")
        encoded = entry.get("public_key")
        active = entry.get("active")
        if (
            not isinstance(reviewer_id, str) or not reviewer_id.strip()
            or not isinstance(key_id, str) or not isinstance(encoded, str)
            or not isinstance(active, bool)
            or reviewer_id in registry or key_id in key_ids
        ):
            raise ReviewError("Reviewer registry contains invalid or duplicate entries")
        try:
            raw = base64.b64decode(encoded, validate=True)
            public_key = Ed25519PublicKey.from_public_bytes(raw)
        except (ValueError, TypeError) as exc:
            raise ReviewError(f"Invalid public key for reviewer {reviewer_id}") from exc
        if _key_id(public_key) != key_id:
            raise ReviewError(f"Public-key fingerprint mismatch for reviewer {reviewer_id}")
        registry[reviewer_id] = {
            "key_id": key_id, "public_key": public_key, "active": active
        }
        key_ids.add(key_id)
    return registry


def verify_review_log(
    registry_path: Path, log_path: Path
) -> dict[str, dict[str, Any]]:
    """Verify the complete signed hash chain and return each IOC's latest event."""
    latest, _, _ = _verify_chain(registry_path, log_path)
    return latest


def _verify_chain(
    registry_path: Path, log_path: Path, *, for_append: bool = False
) -> tuple[dict[str, dict[str, Any]], int, str]:
    """Read once so the event count and chain tip come from the verified bytes."""
    registry = _load_registry(registry_path)
    try:
        raw_log = log_path.read_bytes()
    except OSError as exc:
        raise ReviewError(f"Cannot read review log: {exc}") from exc

    latest: dict[str, dict[str, Any]] = {}
    previous_hash = GENESIS_HASH
    line_number = 0
    for line_number, line in enumerate(raw_log.splitlines(), start=1):
        if not line.strip():
            raise ReviewError(f"Blank audit-log entry at line {line_number}")
        try:
            event = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ReviewError(f"Invalid JSON in audit log at line {line_number}") from exc
        if not isinstance(event, dict):
            raise ReviewError(f"Invalid audit-log object at line {line_number}")

        signature_text = event.get("signature")
        event_hash = event.get("event_hash")
        payload = {key: value for key, value in event.items()
                   if key not in {"signature", "event_hash"}}
        if (
            type(payload.get("schema_version")) is not int
            or payload["schema_version"] not in (1, 2)
            or type(payload.get("sequence")) is not int
            or payload.get("sequence") != line_number
            or payload.get("previous_hash") != previous_hash
            or not isinstance(payload.get("decision"), str)
            or payload.get("decision") not in VALID_DECISIONS
            or (payload.get("verdict") is not None and not isinstance(payload.get("verdict"), str))
            or payload.get("verdict") not in (VALID_VERDICTS | {None})
        ):
            raise ReviewError(f"Invalid audit chain or event fields at line {line_number}")
        if payload["decision"] == "approve" and payload.get("verdict") != "verified_malicious":
            raise ReviewError(f"Approval without verified-malicious verdict at line {line_number}")
        if payload["decision"] == "reject" and payload.get("verdict") not in {"benign", "unknown"}:
            raise ReviewError(f"Rejection without a benign/unknown verdict at line {line_number}")
        if payload["decision"] == "revoke" and payload.get("verdict") is not None:
            raise ReviewError(f"Revocation must not carry a verdict at line {line_number}")

        fingerprint = payload.get("ioc_fingerprint")
        if not isinstance(fingerprint, str) or len(fingerprint) != 64:
            raise ReviewError(f"Invalid IOC fingerprint at line {line_number}")
        expected_fingerprint = ioc_fingerprint({
            "type": payload.get("ioc_type"), "value": payload.get("ioc_value")
        })
        if fingerprint != expected_fingerprint:
            raise ReviewError(f"IOC fingerprint mismatch at line {line_number}")
        if payload["schema_version"] == 2:
            _validate_binding(payload.get("publication_sha256"))
        elif "publication_sha256" in payload:
            raise ReviewError("Unexpected publication binding on legacy event")
        timestamp = payload.get("timestamp")
        try:
            parsed_timestamp = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
            if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
                raise ValueError("timezone missing")
        except ValueError as exc:
            raise ReviewError(f"Invalid timestamp at line {line_number}") from exc
        for field in ("reviewer_id", "key_id", "evidence", "rationale"):
            if not isinstance(payload.get(field), str) or not payload[field].strip():
                raise ReviewError(f"Missing {field} at line {line_number}")

        expected_hash = hashlib.sha256(_canonical_json(payload)).hexdigest()
        if event_hash != expected_hash:
            raise ReviewError(f"Audit event hash mismatch at line {line_number}")
        reviewer = registry.get(payload["reviewer_id"])
        if reviewer is None or reviewer["key_id"] != payload["key_id"]:
            raise ReviewError(f"Unregistered reviewer/key at line {line_number}")
        try:
            signature = base64.b64decode(signature_text, validate=True)
            reviewer["public_key"].verify(signature, _canonical_json(payload))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise ReviewError(f"Invalid reviewer signature at line {line_number}") from exc

        previous_hash = event_hash
        latest[fingerprint] = {**payload, "event_hash": event_hash}
    # Read-only verification still accepts a complete, signed final record.
    if for_append and raw_log and not raw_log.endswith(b"\n"):
        raise ReviewError("Cannot append to audit log: missing final newline")
    return latest, line_number, previous_hash


def append_review_event(
    ioc: dict[str, Any],
    *,
    decision: str,
    verdict: str | None,
    reviewer_id: str,
    private_key_path: Path,
    private_key_password: str,
    registry_path: Path,
    log_path: Path,
    evidence: str,
    rationale: str,
    publication_sha256: str | None = None,
) -> str:
    """Append a signed decision; a lock file prevents concurrent writers."""
    if publication_sha256 is not None:
        _validate_binding(publication_sha256)
        if ioc.get("id") != stable_ioc_id(ioc):
            raise ReviewError("IOC identity mismatch")
    if decision not in VALID_DECISIONS:
        raise ReviewError("Unsupported review decision")
    if decision == "approve" and verdict != "verified_malicious":
        raise ReviewError("Approval requires verdict=verified_malicious")
    if decision == "reject" and verdict not in {"benign", "unknown"}:
        raise ReviewError("Rejection requires verdict=benign or unknown")
    if decision == "revoke" and verdict is not None:
        raise ReviewError("Revocation must not include a verdict")
    if ioc.get("data_origin") != "live":
        raise ReviewError("Only live-source IOCs can receive signed review decisions")
    if not isinstance(evidence, str) or not evidence.strip() or len(evidence) > 2048:
        raise ReviewError("A concise evidence reference (max 2048 characters) is required")
    if not isinstance(rationale, str) or len(rationale.strip()) < 20 or len(rationale) > 2000:
        raise ReviewError("Rationale must be between 20 and 2000 characters")

    if not isinstance(private_key_password, str) or len(private_key_password) < 12:
        raise ReviewError("Private-key passphrase must be at least 12 characters")
    registry = _load_registry(registry_path)
    reviewer = registry.get(reviewer_id)
    if reviewer is None or not reviewer["active"]:
        raise ReviewError("Reviewer is not registered as active")
    try:
        private_key = serialization.load_pem_private_key(
            private_key_path.read_bytes(), password=private_key_password.encode("utf-8")
        )
    except (OSError, ValueError, TypeError) as exc:
        raise ReviewError(f"Cannot load reviewer private key: {exc}") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ReviewError("Reviewer private key must be Ed25519")
    public_key = private_key.public_key()
    if _key_id(public_key) != reviewer["key_id"]:
        raise ReviewError("Private key does not match the registered reviewer key")

    log_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = Path(str(log_path) + ".lock")
    try:
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise ReviewError("Review log is locked by another writer; do not bypass the lock") from exc

    try:
        os.close(lock_fd)
        if not log_path.exists():
            log_path.touch(mode=0o600)
        _, event_count, previous_hash = _verify_chain(
            registry_path, log_path, for_append=True
        )
        fingerprint = ioc_fingerprint(ioc)
        sequence = event_count + 1
        now = lifecycle.utc_now()
        if decision == "approve" and lifecycle.collection_deadline(ioc, now) is None:
            raise ReviewError("Approval requires a fresh live collection")

        payload = {
            "schema_version": 1,
            "sequence": sequence,
            "previous_hash": previous_hash,
            "timestamp": now.isoformat(),
            "reviewer_id": reviewer_id,
            "key_id": reviewer["key_id"],
            "ioc_fingerprint": fingerprint,
            "ioc_type": ioc["type"],
            "ioc_value": ioc["value"],
            "source_name": str((ioc.get("source") or {}).get("name") or ""),
            "source_record_id": ioc.get("source_record_id"),
            "decision": decision,
            "verdict": verdict,
            "evidence": evidence.strip(),
            "rationale": rationale.strip(),
        }
        if publication_sha256 is not None:
            payload.update(schema_version=2, publication_sha256=publication_sha256)
        canonical = _canonical_json(payload)
        event_hash = hashlib.sha256(canonical).hexdigest()
        signature = base64.b64encode(private_key.sign(canonical)).decode("ascii")
        event = {**payload, "event_hash": event_hash, "signature": signature}
        with log_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return event_hash
    finally:
        try:
            lock_path.unlink()
        except FileNotFoundError:
            pass


def _selection(args, pinned):
    feed, digest = inspect_feed(
        args.feed.parent, "live", args.max_age_seconds, trusted_key=pinned, state=args.state
    )
    if args.command == "review" and digest != args.publication_sha256:
        raise ReviewError("Publication changed. Inspect the signed feed again.")
    payload = json.loads(feed)
    rows = payload.get("iocs")
    if not isinstance(rows, list):
        raise ReviewError("Invalid IOC feed")
    selected = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("data_origin") != "live":
            raise ReviewError("Invalid live indicator")
        identity = stable_ioc_id(row)
        if row.get("id") != identity:
            raise ReviewError("Unstable or mismatched IOC ID. Regenerate the feed.")
        if identity in selected:
            raise ReviewError("Duplicate IOC identity")
        selected[identity] = row
    return selected, digest


def main() -> int:
    parser = argparse.ArgumentParser(description="Create signed, auditable IOC review decisions.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    keygen = subparsers.add_parser("keygen", help="Generate a reviewer Ed25519 key pair")
    keygen.add_argument("--private-key", type=Path, required=True)
    review = subparsers.add_parser("review", help="Sign an approve, reject, or revoke decision")
    inspect = subparsers.add_parser("inspect", help="List verified live indicators and manifest digest")
    for cmd in (inspect, review):
        cmd.add_argument("--feed", type=Path, default=Path("warehouse/ioc_feed.json"))
        cmd.add_argument("--trusted-key", type=Path, required=True, help="Pinned publisher public key")
        cmd.add_argument("--state", type=Path, required=True, help="Private publication replay directory")
        cmd.add_argument("--max-age-seconds", type=int, required=True)
        cmd.add_argument("--registry", type=Path, default=Path("reviewers.json"))
    review.add_argument("--ioc-id", required=True)
    review.add_argument("--publication-sha256", required=True, help="Exact digest from inspect")
    review.add_argument("--decision", choices=sorted(VALID_DECISIONS), required=True)
    review.add_argument("--verdict", choices=sorted(VALID_VERDICTS))
    review.add_argument("--reviewer-id", required=True)
    review.add_argument("--private-key", type=Path, required=True)
    review.add_argument("--log", type=Path, default=Path("review_events.jsonl"))
    review.add_argument("--evidence", required=True)
    review.add_argument("--rationale", required=True)
    verify = subparsers.add_parser("verify", help="Verify the complete signed review audit log")
    verify.add_argument("--registry", type=Path, default=Path("reviewers.json"))
    verify.add_argument("--log", type=Path, default=Path("review_events.jsonl"))
    args = parser.parse_args()

    try:
        if args.command == "verify":
            latest, count, chain_tip = _verify_chain(args.registry, args.log)
            decisions = [event["decision"] for event in latest.values()]
            print(json.dumps({
                "verified": True,
                "events_verified": count,
                "iocs_with_review_history": len(latest),
                "currently_approved": decisions.count("approve"),
                "rejected": decisions.count("reject"),
                "revoked": decisions.count("revoke"),
                "chain_tip": chain_tip,
            }, indent=2))
            return 0
        if args.command == "keygen":
            passphrase = getpass("Create private-key passphrase (12+ characters): ")
            confirmation = getpass("Confirm private-key passphrase: ")
            if passphrase != confirmation:
                raise ReviewError("Passphrases do not match")
            print(json.dumps(generate_reviewer_key(args.private_key, passphrase), indent=2))
            return 0
        if args.feed.name != "ioc_feed.json":
            raise ReviewError("Select ioc_feed.json from a signed publication")
        pinned = load_trusted(args.trusted_key, args.feed.parent)
        if any(entry["public_key"] == pinned for entry in _load_registry(args.registry).values()):
            raise ReviewError("Publisher and reviewer keys must be distinct")
        selected, digest = _selection(args, pinned)
        if args.command == "inspect":
            print(json.dumps({
                "publication_sha256": digest,
                "iocs": [{k: row[k] for k in ("id", "type", "value")}
                         for row in selected.values()],
            }, indent=2, ensure_ascii=True))
            return 0
        if args.ioc_id not in selected:
            raise ReviewError("Expected stable IOC ID missing from inspected publication")
        if (args.decision == "approve"
                and lifecycle.collection_deadline(selected[args.ioc_id], lifecycle.utc_now()) is None):
            raise ReviewError("Approval requires a fresh live collection")
        passphrase = getpass("Reviewer private-key passphrase: ")
        # Recheck after the interactive delay. Sign only the verified in-memory row.
        selected, digest = _selection(args, pinned)
        event_hash = append_review_event(
            selected[args.ioc_id], publication_sha256=digest,
            decision=args.decision, verdict=args.verdict,
            reviewer_id=args.reviewer_id, private_key_path=args.private_key,
            private_key_password=passphrase,
            registry_path=args.registry, log_path=args.log,
            evidence=args.evidence, rationale=args.rationale,
        )
        print(json.dumps({"event_hash": event_hash, "decision": args.decision,
                          "ioc_id": args.ioc_id, "publication_sha256": digest}))
        return 0
    except (ReviewError, ValueError, OSError, KeyError) as exc:
        print(f"Review failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
