"""Publish one verified set of pipeline files. Readers must use read_snapshot."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from publication_keys import fingerprint, load_trusted
import publication_state
import lifecycle

DOMAIN = b"phishing-intelligence-pipeline/publication/v2\x00"
BLOCKLIST = "approved_blocklist.txt"
FILES = ("ioc_feed.json", "blocklist_candidates.json", "threat_summary.json",
         "rejected_records.json", BLOCKLIST)
MANIFEST = "publication.json"
LOCK = ".publication.lock"


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _sync(folder):
    if os.name == "posix":
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(fd)


def _read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing or unsafe publication file: {path.name}")
    return path.read_bytes()


def _encode(record):
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _seal(record, key):
    if key is None:
        if record["mode"] != "sample":
            raise ValueError("Live publications require a signing key")
        return _encode(record)
    payload = dict(record, version=2, key_id=fingerprint(key.public_key()))
    signature = key.sign(DOMAIN + _encode(payload))
    return _encode({"payload": payload, "signature": signature.hex()})


def _authenticate(raw, mode, trusted_key):
    envelope = json.loads(raw)
    if not isinstance(envelope, dict) or _encode(envelope) != raw:
        raise ValueError("Noncanonical publication manifest")
    if trusted_key is None:
        if mode != "sample" or "signature" in envelope or "payload" in envelope:
            raise ValueError("An independently trusted publication key is required")
        return envelope
    if not isinstance(trusted_key, Ed25519PublicKey):
        raise ValueError("Expected trusted Ed25519 public key")
    if (set(envelope) != {"payload", "signature"}
            or not isinstance(envelope["payload"], dict)
            or not isinstance(envelope["signature"], str)
            or not re.fullmatch("[0-9a-f]{128}", envelope["signature"])):
        raise ValueError("Expected a signed publication manifest")
    payload = envelope["payload"]
    try:
        trusted_key.verify(bytes.fromhex(envelope["signature"]), DOMAIN + _encode(payload))
    except InvalidSignature as exc:
        raise ValueError("Invalid publication signature") from exc
    if payload.get("key_id") != fingerprint(trusted_key):
        raise ValueError("Publication key identity mismatch")
    return {k: v for k, v in payload.items() if k != "key_id"}


def _commit(folder, stage, files, mode, key):
    if set(files) != set(FILES):
        raise ValueError("Incomplete output set")
    hashes = {}
    for name in FILES:
        data = files[name].encode("utf-8")
        _write(stage / name, data)
        hashes[name] = _hash(data)
    record = dict(version=1, run_id=secrets.token_hex(16), mode=mode,
                  generated_at=datetime.now(timezone.utc).isoformat(), sha256=hashes)
    if mode == "live" and files[BLOCKLIST]:
        lifecycle.check_delivery(json.loads(files["threat_summary.json"]),
                                 datetime.fromisoformat(record["generated_at"]))
    encoded = _seal(record, key)
    _write(stage / MANIFEST, encoded)
    if _read(stage / MANIFEST) != encoded:
        raise ValueError("Manifest read-back failed")
    for name in FILES:
        os.replace(stage / name, folder / name)
        if _hash(_read(folder / name)) != hashes[name]:
            raise ValueError(f"Publication read-back failed: {name}")
    _sync(folder)
    os.replace(stage / MANIFEST, folder / MANIFEST)
    _sync(folder)


@contextmanager
def publication(folder: Path, mode: str, *, signer=None):
    """Acquire before collection. An absent manifest means no usable publication."""
    if mode not in ("sample", "live"):
        raise ValueError("Invalid mode")
    folder.mkdir(parents=True, exist_ok=True)
    lock = folder / LOCK
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise ValueError("Publication locked. Investigate before retrying.") from exc
    os.close(fd)
    marker, approved = folder / MANIFEST, folder / BLOCKLIST
    try:
        marker.unlink(missing_ok=True)
        _sync(folder)
        with TemporaryDirectory(dir=folder, prefix=".publish-") as temp:
            stage = Path(temp)
            if approved.exists() or approved.is_symlink():
                _write(stage / "empty", b"")
                os.replace(stage / "empty", approved)
            # Unlock inside the transaction so a failed unlock invalidates stale data.
            key = signer() if signer is not None else None
            if (mode == "live" or signer is not None) and not isinstance(key, Ed25519PrivateKey):
                raise ValueError("Publication requires an Ed25519 signing key")
            files = {}
            yield files
            _commit(folder, stage, files, mode, key)
    except BaseException:
        # Leave the lock in place if invalidation itself fails.
        marker.unlink(missing_ok=True)
        if approved.is_symlink() or (approved.exists() and approved.stat().st_size):
            approved.unlink()
        _sync(folder)
        lock.unlink()
        raise
    lock.unlink()


def _idle(folder):
    try:
        (folder / LOCK).lstat()
    except FileNotFoundError:
        return
    raise ValueError("Publication locked")


def read_snapshot(folder: Path, mode: str, max_age_seconds: int, *,
                  trusted_key: Ed25519PublicKey | None = None, state: Path | None = None
                  ) -> dict[str, bytes]:
    """Reserve this publication once for delivery before returning checked bytes."""
    return _verified(folder, mode, max_age_seconds, trusted_key, state, consume=True)[0]


def read_snapshot_with_digest(folder: Path, mode: str, max_age_seconds: int, *,
                              trusted_key: Ed25519PublicKey | None = None,
                              state: Path | None = None) -> tuple[dict[str, bytes], str]:
    """Reserve delivery once and include the exact verified manifest digest."""
    return _verified(folder, mode, max_age_seconds, trusted_key, state, consume=True)


def inspect_feed(folder: Path, mode: str, max_age_seconds: int, *,
                 trusted_key: Ed25519PublicKey | None = None,
                 state: Path | None = None) -> tuple[bytes, str]:
    """Repeatable inspection of the current feed only. Never release blocklist bytes."""
    files, digest = _verified(folder, mode, max_age_seconds, trusted_key, state, consume=False)
    return files["ioc_feed.json"], digest


def initialise_state(folder, mode, max_age_seconds, *, trusted_key, state, expected_sha256):
    """Provision against an independently confirmed, current signed manifest."""
    if not expected_sha256:
        raise ValueError("An independent initial digest is required")
    _verified(folder, mode, max_age_seconds, trusted_key, state, consume=False,
              bootstrap=expected_sha256)


def _verified(folder, mode, max_age_seconds, trusted_key, state, *, consume, bootstrap=None):
    if mode not in ("sample", "live") or type(max_age_seconds) is not int or max_age_seconds < 1:
        raise ValueError("Specify an expected mode and positive maximum age")
    _idle(folder)
    raw = _read(folder / MANIFEST)
    record = _authenticate(raw, mode, trusted_key)
    expected_version = 2 if trusted_key is not None else 1
    if (set(record) != {"version", "run_id", "mode", "generated_at", "sha256"}
            or type(record["version"]) is not int or record["version"] != expected_version
            or record["mode"] != mode or not isinstance(record["generated_at"], str)
            or not isinstance(record["run_id"], str) or len(record["run_id"]) != 32
            or not isinstance(record["sha256"], dict) or set(record["sha256"]) != set(FILES)):
        raise ValueError("Invalid publication manifest or unexpected mode")
    files = {name: _read(folder / name) for name in FILES}
    if any(_hash(data) != record["sha256"][name] for name, data in files.items()):
        raise ValueError("Output digest mismatch")
    feed = json.loads(files["ioc_feed.json"])
    if (not isinstance(feed, dict) or not isinstance(feed.get("feed_metadata"), dict)
            or feed["feed_metadata"].get("data_origin") != mode):
        raise ValueError("Feed origin mismatch")
    if mode == "sample" and files[BLOCKLIST]:
        raise ValueError("Sample blocklist must be empty")
    if _read(folder / MANIFEST) != raw:
        raise ValueError("Publication changed during read")
    _idle(folder)
    stamp = datetime.fromisoformat(record["generated_at"])
    if stamp.tzinfo is None or not 0 <= (datetime.now(timezone.utc) - stamp).total_seconds() < max_age_seconds:
        raise ValueError("Publication expired or timestamp invalid")
    digest = _hash(raw)
    if mode == "live" or state is not None or bootstrap is not None:
        if trusted_key is None:
            raise ValueError("Replay state requires a signed publication")

        def recheck():
            if consume and mode == "live" and files[BLOCKLIST]:
                lifecycle.check_delivery(json.loads(files["threat_summary.json"]), stamp)
            _idle(folder)
            if _read(folder / MANIFEST) != raw:
                raise ValueError("Publication changed while waiting for state")

        publication_state.accept(state, folder, fingerprint(trusted_key), mode, stamp,
                                 digest, max_age_seconds, consume=consume,
                                 bootstrap=bootstrap, recheck=recheck)
    return files, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--mode", choices=("sample", "live"), required=True)
    parser.add_argument("--max-age-seconds", type=int, required=True)
    parser.add_argument("--trusted-key", type=Path, help="Independent public key, mandatory for live")
    parser.add_argument("--state", type=Path, help="Private consumer directory, required for live")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--init-state", metavar="SHA256", help="Pin independently confirmed initial manifest")
    action.add_argument("--emit-blocklist", action="store_true")
    args = parser.parse_args()
    try:
        key = load_trusted(args.trusted_key, args.output_dir) if args.trusted_key else None
        options = dict(folder=args.output_dir, mode=args.mode, max_age_seconds=args.max_age_seconds,
                       trusted_key=key, state=args.state)
        if args.init_state is not None:
            initialise_state(**options, expected_sha256=args.init_state)
            print("Replay state initialised. No blocklist emitted.")
        elif args.emit_blocklist:
            files = read_snapshot(**options)
            sys.stdout.buffer.write(files[BLOCKLIST])
        else:
            inspect_feed(**options)
            kind = "signed" if key else "unsigned"
            print(f"Verified {len(FILES)} {kind} {args.mode} output files.")
        return 0
    except (ValueError, OSError) as exc:
        print(f"Publication unavailable: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
