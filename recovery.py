"""Prepare a separate newline-recovery candidate. Never replace the live log.

Use an existing, private output parent outside the checkout. Supply the latest
independently trusted checkpoint, its public key and the expected repository.
Inspect the source hash first. Repeat with --prepare-for-sha256 HASH to opt in.
A hash confirms the selected bytes, not operator identity. Only a completed
command and an independently verified candidate should be considered for use.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from checkpoint import _audit_log_lock, verify_checkpoint
from review import verify_review_log


def _save(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    if path.read_bytes() != data:
        raise OSError("Recovery output failed read-back verification")


def prepare(*, log: Path, registry: Path, checkpoint: Path, public_key: Path,
            repository: str, output: Path, expected_hash: str | None = None) -> dict:
    """Inspect by default. A new output directory is required for each export."""
    if log.is_symlink() or not log.is_file():
        raise ValueError("Expected a regular log file")
    with _audit_log_lock(log):
        source = log.read_bytes()
        if not source or source.endswith(b"\n"):
            raise ValueError("No missing final newline")
        verify_review_log(registry, log)
        digest = hashlib.sha256(source).hexdigest()
        if expected_hash is None:
            return {"source_sha256": digest, "status": "inspection only, checkpoint pending"}
        if expected_hash != digest:
            raise ValueError("Source hash mismatch")
        if output.resolve().is_relative_to(Path(__file__).resolve().parent):
            raise ValueError("Use an output directory outside the checkout")
        output.mkdir(mode=0o700)
        backup = output / "original.bin"
        _save(backup, source)
        # Verify the saved snapshot under its own lock, never re-lock the source.
        result = verify_checkpoint(
            checkpoint_path=checkpoint, trusted_public_key_path=public_key,
            registry_path=registry, log_path=backup, expected_repository=repository,
        )
        if result["current_events"] != result["checkpoint_events"]:
            raise ValueError("Checkpoint must cover the entire log")
        if log.read_bytes() != source or backup.read_bytes() != source:
            raise ValueError("Source or backup changed during verification")
        candidate = source + b"\n"
        path = output / "candidate.jsonl"
        _save(path, candidate)
        verify_checkpoint(
            checkpoint_path=checkpoint, trusted_public_key_path=public_key,
            registry_path=registry, log_path=path, expected_repository=repository,
        )
        receipt = {
            "operation": "append_one_lf_to_copy",
            "source_sha256": digest,
            "candidate_sha256": hashlib.sha256(candidate).hexdigest(),
            "checkpoint": result,
        }
        _save(output / "receipt.json", json.dumps(receipt, indent=2).encode() + b"\n")
        return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("log", "registry", "checkpoint", "public-key", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--prepare-for-sha256", dest="expected_hash")
    try:
        print(json.dumps(prepare(**vars(parser.parse_args())), indent=2))
    except (OSError, ValueError) as exc:
        print(f"Recovery refused. Disregard any partial export. {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
