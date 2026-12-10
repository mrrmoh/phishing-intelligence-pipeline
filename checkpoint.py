"""Signed, independently verifiable checkpoints for the reviewer audit log.

Keep the checkpoint signing key and the trusted public key outside the repository.
Store signed checkpoint files in separately controlled, append-only storage.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from getpass import getpass
from typing import Any, Iterator

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from review import GENESIS_HASH, ReviewError, verify_review_log

REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")


class CheckpointError(ValueError):
    """Raised when a checkpoint cannot be created or trusted."""


@contextmanager
def _audit_log_lock(log_path: Path) -> Iterator[None]:
    """Coordinate checkpoint reads with the review writer's exclusive lock."""
    lock_path = Path(str(log_path) + ".lock")
    try:
        descriptor = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise CheckpointError(
            "Review log is locked by another process; do not bypass the lock"
        ) from exc

    try:
        os.close(descriptor)
        yield
    finally:
        try:
            lock_path.unlink()
        except FileNotFoundError:
            pass


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _public_key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def generate_checkpoint_key(private_path: Path, public_path: Path, passphrase: str) -> str:
    """Generate a separately managed encrypted checkpoint signing key pair."""
    if len(passphrase) < 12 or len(passphrase) > 1024:
        raise CheckpointError("Passphrase must be between 12 and 1024 characters")
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    if private_path.exists() or public_path.exists():
        raise CheckpointError("Refusing to overwrite an existing checkpoint key file")

    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    created: list[Path] = []
    try:
        for path, content in ((private_path, private_bytes), (public_path, public_bytes)):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if path == private_path else 0o644)
            created.append(path)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
    except Exception:
        for path in created:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        raise
    return _public_key_id(private_key.public_key())


def _load_public_key(path: Path) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise CheckpointError(f"Cannot load trusted checkpoint public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise CheckpointError("Trusted checkpoint key must be Ed25519")
    return key


def create_checkpoint(
    *,
    registry_path: Path,
    log_path: Path,
    private_key_path: Path,
    passphrase: str,
    repository: str,
    commit_sha: str,
    output_path: Path,
) -> dict[str, Any]:
    """Verify and sign the current audit-log chain tip."""
    if not REPOSITORY_PATTERN.fullmatch(repository):
        raise CheckpointError("Repository must use owner/name format")
    if not COMMIT_PATTERN.fullmatch(commit_sha):
        raise CheckpointError("Commit SHA must be a full 40-character lowercase hex SHA")
    try:
        with _audit_log_lock(log_path):
            verify_review_log(registry_path, log_path)
            lines = log_path.read_bytes().splitlines()
    except (OSError, ReviewError) as exc:
        raise CheckpointError(f"Cannot checkpoint an unverified audit log: {exc}") from exc

    event_count = len(lines)
    chain_tip = GENESIS_HASH
    if event_count:
        try:
            last_event = json.loads(lines[-1])
            chain_tip = last_event["event_hash"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise CheckpointError("Verified audit log has an invalid final event") from exc

    try:
        private_key = serialization.load_pem_private_key(
            private_key_path.read_bytes(), password=passphrase.encode("utf-8")
        )
    except (OSError, ValueError, TypeError) as exc:
        raise CheckpointError(f"Cannot load checkpoint signing key: {exc}") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise CheckpointError("Checkpoint signing key must be Ed25519")

    payload = {
        "schema_version": 1,
        "repository": repository,
        "commit_sha": commit_sha,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "events_verified": event_count,
        "chain_tip": chain_tip,
        "checkpoint_key_id": _public_key_id(private_key.public_key()),
    }
    signature = base64.b64encode(private_key.sign(_canonical(payload))).decode("ascii")
    checkpoint = {**payload, "signature": signature}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        raise CheckpointError("Refusing to overwrite an existing checkpoint; use a new checkpoint filename")
    try:
        descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(checkpoint, sort_keys=True, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError as exc:
        raise CheckpointError("Refusing to overwrite an existing checkpoint") from exc
    return checkpoint


def verify_checkpoint(
    *,
    checkpoint_path: Path,
    trusted_public_key_path: Path,
    registry_path: Path,
    log_path: Path,
    expected_repository: str,
) -> dict[str, Any]:
    """Verify checkpoint signature and prove its chain tip remains in current log."""
    try:
        checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        raise CheckpointError(f"Cannot read checkpoint: {exc}") from exc
    if not isinstance(checkpoint, dict):
        raise CheckpointError("Checkpoint must be a JSON object")

    signature_text = checkpoint.get("signature")
    payload = {key: value for key, value in checkpoint.items() if key != "signature"}
    required = {
        "schema_version", "repository", "commit_sha", "created_at",
        "events_verified", "chain_tip", "checkpoint_key_id",
    }
    if set(payload) != required or payload.get("schema_version") != 1:
        raise CheckpointError("Checkpoint fields or schema version are invalid")
    if not isinstance(payload.get("repository"), str) or not REPOSITORY_PATTERN.fullmatch(payload["repository"]):
        raise CheckpointError("Checkpoint repository is invalid")
    if not REPOSITORY_PATTERN.fullmatch(expected_repository) or payload["repository"] != expected_repository:
        raise CheckpointError("Checkpoint repository does not match the expected repository")
    if not isinstance(payload.get("commit_sha"), str) or not COMMIT_PATTERN.fullmatch(payload["commit_sha"]):
        raise CheckpointError("Checkpoint commit SHA is invalid")
    if type(payload.get("events_verified")) is not int or payload["events_verified"] < 0:
        raise CheckpointError("Checkpoint event count is invalid")
    if payload["events_verified"] == 0 and payload["chain_tip"] != GENESIS_HASH:
        raise CheckpointError("An empty checkpoint must use the genesis chain tip")
    if not isinstance(payload.get("chain_tip"), str) or not re.fullmatch(r"[0-9a-f]{64}", payload["chain_tip"]):
        raise CheckpointError("Checkpoint chain tip is invalid")
    try:
        timestamp = datetime.fromisoformat(str(payload["created_at"]).replace("Z", "+00:00"))
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("timezone missing")
    except ValueError as exc:
        raise CheckpointError("Checkpoint timestamp must include a timezone") from exc

    public_key = _load_public_key(trusted_public_key_path)
    if _public_key_id(public_key) != payload["checkpoint_key_id"]:
        raise CheckpointError("Checkpoint was not signed by the configured trusted key")
    try:
        signature = base64.b64decode(signature_text, validate=True)
        public_key.verify(signature, _canonical(payload))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise CheckpointError("Checkpoint signature is invalid") from exc

    try:
        with _audit_log_lock(log_path):
            verify_review_log(registry_path, log_path)
            lines = log_path.read_bytes().splitlines()
    except (OSError, ReviewError) as exc:
        raise CheckpointError(f"Current review log does not verify: {exc}") from exc

    checkpoint_count = payload["events_verified"]
    if len(lines) < checkpoint_count:
        raise CheckpointError("Audit log is shorter than the trusted checkpoint; possible tail truncation")
    if checkpoint_count == 0:
        observed_tip = GENESIS_HASH
    else:
        try:
            observed_tip = json.loads(lines[checkpoint_count - 1])["event_hash"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise CheckpointError("Cannot locate checkpoint chain tip in current audit log") from exc
    if observed_tip != payload["chain_tip"]:
        raise CheckpointError("Trusted checkpoint chain tip does not match the audit log at its recorded sequence")

    return {
        "verified": True,
        "repository": payload["repository"],
        "checkpoint_commit_sha": payload["commit_sha"],
        "checkpoint_events": checkpoint_count,
        "current_events": len(lines),
        "checkpoint_chain_tip": payload["chain_tip"],
        "additional_events_since_checkpoint": len(lines) - checkpoint_count,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Create and verify signed external audit checkpoints.")
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="Generate a separate checkpoint signing key pair")
    keygen.add_argument("--private-key", type=Path, required=True)
    keygen.add_argument("--public-key", type=Path, required=True)

    create = commands.add_parser("create", help="Sign a checkpoint of the current verified review log")
    create.add_argument("--registry", type=Path, default=Path("reviewers.json"))
    create.add_argument("--log", type=Path, default=Path("review_events.jsonl"))
    create.add_argument("--private-key", type=Path, required=True)
    create.add_argument("--repository", required=True)
    create.add_argument("--commit-sha", required=True)
    create.add_argument("--output", type=Path, required=True)

    verify = commands.add_parser("verify", help="Verify a trusted checkpoint against the current review log")
    verify.add_argument("--checkpoint", type=Path, required=True)
    verify.add_argument("--repository", required=True, help="Expected owner/name repository identity")
    verify.add_argument("--trusted-public-key", type=Path, required=True)
    verify.add_argument("--registry", type=Path, default=Path("reviewers.json"))
    verify.add_argument("--log", type=Path, default=Path("review_events.jsonl"))

    args = parser.parse_args()
    try:
        if args.command == "keygen":
            password = getpass("Create checkpoint-key passphrase (12+ characters): ")
            if password != getpass("Confirm checkpoint-key passphrase: "):
                raise CheckpointError("Passphrases do not match")
            print(json.dumps({"checkpoint_key_id": generate_checkpoint_key(args.private_key, args.public_key, password)}, indent=2))
        elif args.command == "create":
            password = getpass("Checkpoint signing-key passphrase: ")
            result = create_checkpoint(
                registry_path=args.registry, log_path=args.log,
                private_key_path=args.private_key, passphrase=password,
                repository=args.repository, commit_sha=args.commit_sha,
                output_path=args.output,
            )
            print(json.dumps({"created": True, "events_verified": result["events_verified"], "chain_tip": result["chain_tip"]}, indent=2))
        else:
            print(json.dumps(verify_checkpoint(
                checkpoint_path=args.checkpoint,
                trusted_public_key_path=args.trusted_public_key,
                registry_path=args.registry, log_path=args.log,
                expected_repository=args.repository,
            ), indent=2))
        return 0
    except (CheckpointError, OSError, ReviewError) as exc:
        print(f"Checkpoint failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
