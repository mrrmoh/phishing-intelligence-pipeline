"""Publish one verified set of pipeline files. Readers must use read_snapshot."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory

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


def _commit(folder, stage, files, mode):
    if set(files) != set(FILES):
        raise ValueError("Incomplete output set")
    hashes = {}
    for name in FILES:
        data = files[name].encode("utf-8")
        _write(stage / name, data)
        hashes[name] = _hash(data)
    record = dict(version=1, run_id=secrets.token_hex(16), mode=mode,
                  generated_at=datetime.now(timezone.utc).isoformat(), sha256=hashes)
    encoded = _encode(record)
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
def publication(folder: Path, mode: str):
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
            files = {}
            yield files
            _commit(folder, stage, files, mode)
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


def read_snapshot(folder: Path, mode: str, max_age_seconds: int) -> dict[str, bytes]:
    """Return the checked bytes themselves. Never reopen individual files afterward."""
    if mode not in ("sample", "live") or type(max_age_seconds) is not int or max_age_seconds < 1:
        raise ValueError("Specify an expected mode and positive maximum age")
    _idle(folder)
    raw = _read(folder / MANIFEST)
    record = json.loads(raw)
    if (not isinstance(record, dict) or _encode(record) != raw
            or set(record) != {"version", "run_id", "mode", "generated_at", "sha256"}
            or type(record["version"]) is not int or record["version"] != 1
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
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--mode", choices=("sample", "live"), required=True)
    parser.add_argument("--max-age-seconds", type=int, required=True)
    parser.add_argument("--emit-blocklist", action="store_true")
    args = parser.parse_args()
    try:
        files = read_snapshot(args.output_dir, args.mode, args.max_age_seconds)
        if args.emit_blocklist:
            sys.stdout.buffer.write(files[BLOCKLIST])
        else:
            print(f"Verified {len(files)} {args.mode} output files.")
        return 0
    except (ValueError, OSError) as exc:
        print(f"Publication unavailable: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
