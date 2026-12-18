"""Inspect, permit or install a single verified final newline on a local audit log."""

import argparse
import json
import os
import sqlite3
import sys
from contextlib import closing
from getpass import getpass
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import UnsupportedAlgorithm

import recovery_auth as auth
from checkpoint import _audit_log_lock
from recovery import _save
from review import verify_review_log

PURPOSE = "phishing-pipeline/restore-final-lf/v1"


def _source(log, expected):
    if log.is_symlink() or not log.is_file() or log.stat().st_nlink != 1:
        raise ValueError("Require a regular log without symbolic or hard links")
    raw = log.read_bytes()
    if auth.digest(raw) != expected:
        raise ValueError("Target differs from approved source")
    return raw


def _sync(directory):
    if os.name == "posix":
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _ledger_check(db, data, signed):
    if auth._identity(db) != data["ledger"]:
        raise ValueError("Wrong ledger")
    row = db.execute("SELECT receipt FROM used WHERE nonce=?", (data["nonce"],)).fetchone()
    if row != (signed,):
        raise ValueError("No matching acceptance in ledger")
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='restorations'").fetchone():
        if db.execute("SELECT 1 FROM restorations WHERE nonce=?", (data["nonce"],)).fetchone():
            raise ValueError("Restoration already attempted")
    now = auth._now()
    auth._window(data, now)
    if now < json.loads(signed)["payload"]["accepted"]:
        raise ValueError("Clock precedes acceptance")


def _install(log, source, manifest, backup, registry, db, data, signed, target):
    candidate = source + b"\n"
    if auth.digest(candidate) != manifest["candidate_sha256"]:
        raise ValueError("Candidate mismatch")
    auth.outside(backup).mkdir(mode=0o700)
    saved = backup / "original.bin"
    _save(saved, source)
    _sync(backup)
    _sync(backup.parent)
    with TemporaryDirectory(dir=log.parent) as folder:
        staged = Path(folder) / "candidate"
        _save(staged, candidate)
        verify_review_log(registry, staged)
        # A database commit and filesystem rename cannot be one transaction.
        # Burn the permit first. Even an interrupted attempt must not replay.
        db.execute("BEGIN IMMEDIATE")
        _ledger_check(db, data, signed)
        db.execute("CREATE TABLE IF NOT EXISTS restorations "
                   "(nonce TEXT PRIMARY KEY, target TEXT NOT NULL, backup TEXT NOT NULL)")
        db.execute("INSERT INTO restorations VALUES (?, ?, ?)",
                   (data["nonce"], target, str(backup.resolve())))
        db.commit()
        try:
            _source(log, manifest["source_sha256"])
            if (saved.read_bytes() != source or staged.read_bytes() != candidate
                    or auth.digest(registry.read_bytes()) != manifest["registry_sha256"]):
                raise ValueError("Recovery inputs changed")
            auth._window(data, auth._now())
            os.replace(staged, log)
            _sync(log.parent)
            if log.read_bytes() != candidate:
                raise ValueError("Installed bytes differ from signed evidence")
            verify_review_log(registry, log)
        except (ValueError, OSError) as exc:
            raise ValueError("Attempt consumed. Stop writers and inspect log and backup. "
                             "Do not retry automatically.") from exc


def restore(*, command, log, ledger, approval, receipt, permit=None, private=None,
            password=None, backup=None, confirm=None, **inputs):
    if command not in ("inspect", "permit", "apply"):
        raise ValueError("Unknown command")
    target = str(log.resolve(strict=True))
    if Path(target).is_relative_to(inputs["preview"].resolve()):
        raise ValueError("Never replace preview evidence")
    with _audit_log_lock(log), closing(auth._database(ledger)) as db:
        manifest, approver, signer = auth.evidence(**inputs)
        raw, signed = approval.read_bytes(), receipt.read_bytes()
        data = auth._approval(raw, manifest, approver)
        auth._verify_receipt(signed, raw, data, signer)
        _ledger_check(db, data, signed)
        source = _source(log, manifest["source_sha256"])
        payload = dict(purpose=PURPOSE, target=target, receipt_sha256=auth.digest(signed))
        result = dict(target=target, source_sha256=manifest["source_sha256"],
                      candidate_sha256=manifest["candidate_sha256"], expires=data["expires"])
        if command == "inspect":
            return dict(result, status="inspection only")
        if confirm != manifest["source_sha256"]:
            raise ValueError("Explicit source confirmation required")
        if command == "permit":
            record = auth._sign(payload, private, password, approver)
            auth._window(data, auth._now())
            _save(auth.outside(permit), record)
            return dict(result, status="permitted only")
        if auth._read(permit.read_bytes(), approver, PURPOSE) != payload:
            raise ValueError("Permit does not match target or receipt")
        _install(log, source, manifest, backup, inputs["registry"], db, data, signed, target)
        return dict(result, status="installed and verified", backup=str(backup.resolve()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("inspect", "permit", "apply"):
        cmd = commands.add_parser(name)
        paths = ["log", "ledger", "preview", "registry", "checkpoint", "checkpoint-key",
                 "approver-key", "receipt-key", "approval", "receipt"]
        if name != "inspect":
            paths.extend(["permit", "private" if name == "permit" else "backup"])
            cmd.add_argument("--confirm", required=True)
        for path in paths:
            cmd.add_argument("--" + path, type=Path, required=True)
        cmd.add_argument("--repository", required=True)
    args = vars(parser.parse_args())
    try:
        if args["command"] == "permit":
            args["password"] = getpass("Approver passphrase: ")
        print(json.dumps(restore(**args), indent=2))
        return 0
    except (ValueError, TypeError, OSError, sqlite3.Error, UnsupportedAlgorithm, EOFError) as exc:
        print(f"Restoration failed. Inspect target, backup and ledger before retry. {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
