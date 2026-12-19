"""Consumer replay tests with synthetic signed outputs and private temporary state."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
from threading import Barrier

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import publication as pub
from analyzer import build_outputs


@pytest.fixture
def stream(tmp_path):
    key = Ed25519PrivateKey.generate()
    folder = tmp_path / "feed"
    options = dict(folder=folder, mode="live", trusted_key=key.public_key(),
                   state=tmp_path / "consumer", max_age_seconds=600)
    start = datetime.now(timezone.utc) - timedelta(seconds=120)

    def issue(offset, signer=key, mode="live"):
        build_outputs([], folder, mode, signer=lambda: signer)
        path = folder / pub.MANIFEST
        record = json.loads(path.read_bytes())["payload"]
        record["generated_at"] = (start + timedelta(seconds=offset)).isoformat()
        path.write_bytes(pub._seal(record, signer))
        return {name: (folder / name).read_bytes() for name in (*pub.FILES, pub.MANIFEST)}

    first = issue(0)
    digest = hashlib.sha256(first[pub.MANIFEST]).hexdigest()
    pub.initialise_state(**options, expected_sha256=digest)
    return options, issue, first, digest


def put(folder, snapshot):
    for name, data in snapshot.items():
        (folder / name).write_bytes(data)


def test_repeated_inspection_does_not_reset_delivery(stream):
    opts, _, _, digest = stream
    for _ in range(2):
        assert pub.inspect_feed(**opts)[1] == digest
    assert pub.read_snapshot(**opts)[pub.BLOCKLIST] == b""
    assert pub.inspect_feed(**opts)[1] == digest
    with pytest.raises(ValueError, match="already consumed"):
        pub.read_snapshot(**opts)


@pytest.mark.parametrize("read", [pub.read_snapshot, pub.inspect_feed])
def test_signed_rollback_inside_age_limit(stream, read):
    opts, issue, first, _ = stream
    newer = issue(1)
    pub.inspect_feed(**opts)
    put(opts["folder"], first)
    with pytest.raises(ValueError, match="rollback"):
        read(**opts)
    put(opts["folder"], newer)
    assert pub.read_snapshot(**opts)[pub.BLOCKLIST] == b""


def test_same_time_different_signed_bytes(stream):
    opts, issue, first, _ = stream
    issue(0)
    with pytest.raises(ValueError, match="Conflicting"):
        pub.read_snapshot(**opts)
    put(opts["folder"], first)
    pub.read_snapshot(**opts)


def test_next_run_after_delivery(stream):
    opts, issue, _, _ = stream
    pub.read_snapshot(**opts)
    issue(5)
    pub.read_snapshot(**opts)
    with pytest.raises(ValueError, match="already consumed"):
        pub.read_snapshot(**opts)


def test_concurrent_reservations(stream):
    opts, _, _, _ = stream
    gate = Barrier(2)

    def consume(_):
        gate.wait(timeout=10)
        try:
            pub.read_snapshot(**opts)
        except ValueError as exc:
            assert "already consumed" in str(exc)
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(consume, range(2))) == [False, True]


@pytest.mark.parametrize("damage", ["missing", "corrupt", "empty"])
def test_missing_or_damaged_state_stops_delivery(stream, damage):
    opts, _, _, _ = stream
    file = opts["state"] / "consumer.sqlite3"
    if damage == "missing":
        file.unlink()
    else:
        file.write_bytes(b"invalid" if damage == "corrupt" else b"")
    with pytest.raises(ValueError, match="replay|Replay"):
        pub.read_snapshot(**opts)
    if damage == "missing":
        assert not file.exists()


def test_no_implicit_state(stream):
    opts, _, _, _ = stream
    with pytest.raises(ValueError, match="state"):
        pub.read_snapshot(**dict(opts, state=None))


def test_wrong_initial_digest_and_recreation(stream, tmp_path):
    opts, _, _, digest = stream
    alt = tmp_path / "second"
    with pytest.raises(ValueError, match="independently"):
        pub.initialise_state(**dict(opts, state=alt), expected_sha256="0" * 64)
    assert not alt.exists()
    with pytest.raises(FileExistsError):
        pub.initialise_state(**opts, expected_sha256=digest)


def test_state_cannot_be_inside_feed(stream):
    opts, _, _, digest = stream
    with pytest.raises(ValueError, match="independent"):
        pub.initialise_state(**dict(opts, state=opts["folder"] / "state"), expected_sha256=digest)


def test_valid_new_signer_cannot_reuse_state(stream):
    opts, issue, _, _ = stream
    other = Ed25519PrivateKey.generate()
    issue(10, signer=other)
    with pytest.raises(ValueError, match="signing key"):
        pub.read_snapshot(**dict(opts, trusted_key=other.public_key()))


def test_wrong_mode_cannot_advance_state(stream):
    opts, issue, _, _ = stream
    issue(4, mode="sample")
    with pytest.raises(ValueError, match="mode"):
        pub.read_snapshot(**dict(opts, mode="sample"))


def test_tampered_newer_does_not_advance_state(stream):
    opts, issue, first, _ = stream
    issue(10)
    (opts["folder"] / pub.BLOCKLIST).write_bytes(b"unexpected.test\n")
    with pytest.raises(ValueError, match="digest"):
        pub.read_snapshot(**opts)
    put(opts["folder"], first)
    pub.read_snapshot(**opts)


def test_change_during_transaction_rolls_back(stream, monkeypatch):
    opts, issue, first, _ = stream
    issue(10)
    original = pub.publication_state._accept

    def change(*args):
        original(*args)
        put(opts["folder"], first)

    with monkeypatch.context() as patch:
        patch.setattr(pub.publication_state, "_accept", change)
        with pytest.raises(ValueError, match="changed"):
            pub.read_snapshot(**opts)
    pub.read_snapshot(**opts)


def test_cli_one_delivery_only(stream, monkeypatch, tmp_path, capsysbinary):
    opts, _, _, digest = stream
    pin = tmp_path / "publisher.pub"
    pin.write_bytes(opts["trusted_key"].public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    args = ["publication.py", "--mode", "live", "--output-dir", str(opts["folder"]),
            "--trusted-key", str(pin), "--state", str(tmp_path / "cli"), "--max-age-seconds", "600"]
    monkeypatch.setattr(sys, "argv", args + ["--init-state", digest])
    assert pub.main() == 0
    capsysbinary.readouterr()
    monkeypatch.setattr(sys, "argv", args + ["--emit-blocklist"])
    assert pub.main() == 0
    assert pub.main() == 1
    captured = capsysbinary.readouterr()
    assert not captured.out and b"already consumed" in captured.err

def test_snapshot_with_digest_also_consumes(stream):
    opts, _, _, expected = stream
    files, digest = pub.read_snapshot_with_digest(**opts)
    assert digest == expected and pub.BLOCKLIST in files
    assert pub.inspect_feed(**opts) == (files["ioc_feed.json"], expected)
    with pytest.raises(ValueError, match="already consumed"):
        pub.read_snapshot(**opts)
