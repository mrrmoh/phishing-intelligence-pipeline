"""Approve and countersign a verified recovery preview. No live-log writes."""

import argparse
import hashlib
import json
import re
import secrets
import sqlite3
import sys
import time
from contextlib import closing
from getpass import getpass
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from checkpoint import _load_public_key, generate_checkpoint_key, verify_checkpoint
from recovery import _save
from review import _load_registry

MAX_TTL = 3600
APPROVAL = "phishing-pipeline/approve-preview/v1"
RECEIPT = "phishing-pipeline/accepted-preview/v1"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def outside(path):
    if path.resolve().is_relative_to(Path(__file__).resolve().parent):
        raise ValueError("Keep recovery artifacts outside the checkout")
    return path


def init_ledger(ledger):
    """Provision once in an operator-controlled directory."""
    outside(ledger).mkdir(mode=0o700)
    with closing(_database(ledger, create=True)) as db:
        db.execute("CREATE TABLE identity (id TEXT PRIMARY KEY)")
        db.execute("INSERT INTO identity VALUES (?)", (secrets.token_hex(32),))
        db.execute("CREATE TABLE used (nonce TEXT PRIMARY KEY, receipt BLOB NOT NULL)")


def _database(path, create=False):
    # mode=rw prevents silently resetting missing replay state.
    url = (outside(path) / "ledger.db").resolve().as_uri()
    return sqlite3.connect(url + ("?mode=rwc" if create else "?mode=rw"),
                           uri=True, isolation_level=None)


def _identity(db):
    rows = db.execute("SELECT id FROM identity").fetchall()
    if len(rows) != 1 or not re.fullmatch("[0-9a-f]{64}", rows[0][0]):
        raise ValueError("Invalid ledger identity")
    return rows[0][0]


def _sign(payload, private, password, trusted):
    key = serialization.load_pem_private_key(outside(private).read_bytes(), password.encode())
    if not isinstance(key, Ed25519PrivateKey) or key.public_key() != trusted:
        raise ValueError("Unexpected signing key")
    return encode({"payload": payload, "signature": key.sign(encode(payload)).hex()})


def _read(raw, trusted, purpose):
    record = json.loads(raw)
    if (not isinstance(record, dict) or set(record) != {"payload", "signature"}
            or encode(record) != raw or not isinstance(record["payload"], dict)
            or not isinstance(record["signature"], str)
            or not re.fullmatch("[0-9a-f]{128}", record["signature"])):
        raise ValueError("Invalid signed record")
    payload = record["payload"]
    try:
        trusted.verify(bytes.fromhex(record["signature"]), encode(payload))
    except InvalidSignature as exc:
        raise ValueError("Signature verification failed") from exc
    if payload.get("purpose") != purpose:
        raise ValueError("Wrong signature purpose")
    return payload


def evidence(*, preview, registry, checkpoint, checkpoint_key, repository,
             approver_key, receipt_key):
    """Rebuild the preview manifest from snapshots. The preview is untrusted."""
    original = (preview / "original.bin").read_bytes()
    candidate = (preview / "candidate.jsonl").read_bytes()
    summary = (preview / "receipt.json").read_bytes()
    if not original or original.endswith(b"\n") or candidate != original + b"\n":
        raise ValueError("Only a single final LF may be added")
    registry_data = registry.read_bytes()
    checkpoint_data = checkpoint.read_bytes()
    approver = _load_public_key(approver_key)
    signer = _load_public_key(receipt_key)
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        for name, data in (("registry", registry_data), ("checkpoint", checkpoint_data),
                           ("public", checkpoint_key.read_bytes()), ("log", candidate)):
            _save(work / name, data)
        anchor = _load_public_key(work / "public")
        reviewers = _load_registry(work / "registry")
        roles = [anchor, approver, signer] + [v["public_key"] for v in reviewers.values()]
        if len({k.public_bytes_raw() for k in roles}) != len(roles):
            raise ValueError("Signing roles must use distinct keys")
        result = verify_checkpoint(
            checkpoint_path=work / "checkpoint", trusted_public_key_path=work / "public",
            registry_path=work / "registry", log_path=work / "log",
            expected_repository=repository,
        )
    if not result["current_events"] or result["additional_events_since_checkpoint"] != 0:
        raise ValueError("Require exact nonempty checkpoint coverage")
    expected = {"operation": "append_one_lf_to_copy", "source_sha256": digest(original),
                "candidate_sha256": digest(candidate), "checkpoint": result}
    if summary != json.dumps(expected, indent=2).encode() + b"\n":
        raise ValueError("Preview receipt mismatch")
    manifest = dict(expected, registry_sha256=digest(registry_data),
                    checkpoint_sha256=digest(checkpoint_data), preview_sha256=digest(summary),
                    checkpoint_key=digest(anchor.public_bytes_raw()),
                    approver=digest(approver.public_bytes_raw()),
                    receipt_signer=digest(signer.public_bytes_raw()))
    return manifest, approver, signer


def _now():
    return int(time.time())


def approve(*, ledger, approval, private, password, expected_source, ttl=900, **inputs):
    manifest, approver, _ = evidence(**inputs)
    if expected_source != manifest["source_sha256"]:
        raise ValueError("Unexpected source digest")
    if type(ttl) is not int or not 1 <= ttl <= MAX_TTL:
        raise ValueError("Lifetime must be 1 to 3600 seconds")
    with closing(_database(ledger)) as db:
        identity = _identity(db)
    now = _now()
    payload = dict(purpose=APPROVAL, manifest=manifest, ledger=identity,
                   nonce=secrets.token_hex(32), issued=now, expires=now + ttl)
    _save(outside(approval), _sign(payload, private, password, approver))


def _approval(raw, manifest, approver):
    data = _read(raw, approver, APPROVAL)
    if (set(data) != {"purpose", "manifest", "ledger", "nonce", "issued", "expires"}
            or encode(data["manifest"]) != encode(manifest)
            or any(not isinstance(data[k], str) or not re.fullmatch("[0-9a-f]{64}", data[k])
                   for k in ("ledger", "nonce"))
            or type(data["issued"]) is not int or type(data["expires"]) is not int
            or not 0 < data["expires"] - data["issued"] <= MAX_TTL):
        raise ValueError("Approval mismatch")
    return data


def _window(data, at):
    if type(at) is not int or not data["issued"] <= at < data["expires"]:
        raise ValueError("Approval expired or not yet valid")


def accept(*, ledger, approval, receipt, private, password, **inputs):
    """Commit the nonce and receipt together before exporting a copy."""
    manifest, approver, signer = evidence(**inputs)
    raw = approval.read_bytes()
    data = _approval(raw, manifest, approver)
    if outside(receipt).exists() or receipt.is_symlink() or not receipt.parent.is_dir():
        raise ValueError("Choose a new receipt path in an existing private directory")
    with closing(_database(ledger)) as db:
        db.execute("BEGIN IMMEDIATE")
        if _identity(db) != data["ledger"]:
            raise ValueError("Wrong ledger")
        now = _now()
        _window(data, now)
        payload = dict(purpose=RECEIPT, approval_sha256=digest(raw), accepted=now)
        signed = _sign(payload, private, password, signer)
        try:
            db.execute("INSERT INTO used VALUES (?, ?)", (data["nonce"], signed))
        except sqlite3.IntegrityError as exc:
            raise ValueError("Approval already consumed") from exc
        _window(data, _now())
        db.commit()
    try:
        _save(receipt, signed)
    except OSError as exc:
        raise ValueError("Approval consumed. Receipt export failed, use export.") from exc


def export(*, ledger, approval, receipt, **inputs):
    manifest, approver, signer = evidence(**inputs)
    raw = approval.read_bytes()
    data = _approval(raw, manifest, approver)
    with closing(_database(ledger)) as db:
        if data["ledger"] != _identity(db):
            raise ValueError("Wrong ledger")
        row = db.execute("SELECT receipt FROM used WHERE nonce=?", (data["nonce"],)).fetchone()
    if not row:
        raise ValueError("No acceptance recorded")
    _verify_receipt(row[0], raw, data, signer)
    _save(outside(receipt), row[0])


def _verify_receipt(signed, raw, data, signer):
    record = _read(signed, signer, RECEIPT)
    if (set(record) != {"purpose", "approval_sha256", "accepted"}
            or record["approval_sha256"] != digest(raw)):
        raise ValueError("Receipt mismatch")
    _window(data, record["accepted"])


def verify(*, approval, receipt, **inputs):
    """Historical verification checks the signed time, not current eligibility."""
    manifest, approver, signer = evidence(**inputs)
    raw = approval.read_bytes()
    data = _approval(raw, manifest, approver)
    _verify_receipt(receipt.read_bytes(), raw, data, signer)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    keys = commands.add_parser("keygen", help="Generate one fresh recovery role keypair")
    keys.add_argument("--private", type=Path, required=True)
    keys.add_argument("--public", type=Path, required=True)
    commands.add_parser("init").add_argument("--ledger", type=Path, required=True)
    for name in ("approve", "accept", "verify", "export"):
        cmd = commands.add_parser(name)
        paths = ["preview", "registry", "checkpoint", "checkpoint-key",
                 "approver-key", "receipt-key", "approval"]
        if name != "verify":
            paths.append("ledger")
        if name in ("approve", "accept"):
            paths.append("private")
        if name == "approve":
            cmd.add_argument("--ttl", type=int, default=900)
            cmd.add_argument("--expected-source", required=True)
        else:
            paths.append("receipt")
        for path in paths:
            cmd.add_argument("--" + path, type=Path, required=True)
        cmd.add_argument("--repository", required=True)
    args = vars(parser.parse_args())
    command = args.pop("command")
    try:
        if command == "keygen":
            password = getpass("New recovery key passphrase: ")
            if password != getpass("Confirm passphrase: "):
                raise ValueError("Passphrases differ")
            generate_checkpoint_key(outside(args["private"]), outside(args["public"]), password)
        else:
            if command in ("approve", "accept"):
                args["password"] = getpass("Recovery key passphrase: ")
            actions = {"init": init_ledger, "approve": approve, "accept": accept,
                       "verify": verify, "export": export}
            result = actions[command](**args)
            if result:
                print(json.dumps(result, indent=2))
        print(f"{command} succeeded. No live log was replaced.", file=sys.stderr)
        return 0
    except (ValueError, TypeError, OSError, sqlite3.Error, UnsupportedAlgorithm, EOFError) as exc:
        print(f"{command} failed. {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
