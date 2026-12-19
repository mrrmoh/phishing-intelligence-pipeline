"""Synthetic publication checks. Never contact a live feed."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import main
import publication as pub
from analyzer import build_outputs
from test_review import add_decision, live_ioc, setup_reviewer


# Ephemeral test-only publisher, independent of the reviewer.
PUBLISHER = Ed25519PrivateKey.generate()


@pytest.fixture
def live(tmp_path):
    key, registry, log = setup_reviewer(tmp_path)
    ioc = live_ioc()
    add_decision(ioc, key, registry, log)
    folder = tmp_path / "out"
    build_outputs([ioc], folder, "live", reviewer_registry_path=registry, review_log_path=log,
                  signer=lambda: PUBLISHER)
    assert pub.read_snapshot(folder, "live", 300, trusted_key=PUBLISHER.public_key())[pub.BLOCKLIST] == b"malicious-example.test\n"
    return folder


def unavailable(folder):
    assert not (folder / pub.MANIFEST).exists()
    assert not (folder / pub.LOCK).exists()
    assert not list(folder.glob(".publish-*"))
    approved = folder / pub.BLOCKLIST
    assert not approved.exists() or approved.read_bytes() == b""
    with pytest.raises(ValueError):
        pub.read_snapshot(folder, "live", 300, trusted_key=PUBLISHER.public_key())


def test_collection_outage_invalidates_previous_approval(live, monkeypatch):
    def outage(mode):
        assert (live / pub.BLOCKLIST).read_bytes() == b""
        with pytest.raises(ValueError, match="locked"):
            pub.read_snapshot(live, "live", 300, trusted_key=PUBLISHER.public_key())
        raise main.CollectionError("synthetic outage")

    monkeypatch.setattr(main, "collect_records", outage)
    assert main.run_pipeline("live", live, signer=lambda: PUBLISHER) == 1
    unavailable(live)


@pytest.mark.parametrize("name", [*pub.FILES, pub.MANIFEST])
def test_interrupted_publication(live, name, monkeypatch):
    replace = os.replace

    def fail(src, dst):
        if dst.name == name and src.name != "empty":
            raise OSError("simulated replacement failure")
        replace(src, dst)

    with monkeypatch.context() as patch:
        patch.setattr(pub.os, "replace", fail)
        assert main.run_pipeline("sample", live) == 1
    unavailable(live)
    assert main.run_pipeline("sample", live) == 0
    assert pub.read_snapshot(live, "sample", 300)[pub.BLOCKLIST] == b""


@pytest.mark.parametrize("name", pub.FILES)
def test_corrupt_artifact(live, name):
    with (live / name).open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(ValueError, match="digest"):
        pub.read_snapshot(live, "live", 300, trusted_key=PUBLISHER.public_key())


@pytest.mark.parametrize("seconds", [-900, 900])
def test_future_and_expired(live, seconds):
    path = live / pub.MANIFEST
    record = json.loads(path.read_bytes())["payload"]
    record["generated_at"] = (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()
    path.write_bytes(pub._seal(record, PUBLISHER))
    with pytest.raises(ValueError, match="expired"):
        pub.read_snapshot(live, "live", 300, trusted_key=PUBLISHER.public_key())


def test_competing_writer_and_reader_refused(live):
    lock = live / pub.LOCK
    lock.write_bytes(b"busy")
    assert main.run_pipeline("sample", live) == 1
    with pytest.raises(ValueError, match="locked"):
        pub.read_snapshot(live, "live", 300, trusted_key=PUBLISHER.public_key())
    assert lock.read_bytes() == b"busy"


def test_concurrent_new_generation_detected(live, monkeypatch):
    read = pub._read

    def change(path):
        data = read(path)
        if path.name == pub.BLOCKLIST:
            monkeypatch.setattr(pub, "_read", read)
            build_outputs([], live, "live", signer=lambda: PUBLISHER)
        return data

    monkeypatch.setattr(pub, "_read", change)
    with pytest.raises(ValueError, match="changed"):
        pub.read_snapshot(live, "live", 300, trusted_key=PUBLISHER.public_key())


def test_wrong_mode_and_mixed_input(live):
    with pytest.raises(ValueError):
        pub.read_snapshot(live, "sample", 300)
    with pytest.raises(ValueError, match="origin"):
        build_outputs([live_ioc()], live, "sample")
    unavailable(live)


def test_missing_artifact(live):
    (live / "threat_summary.json").unlink()
    with pytest.raises(ValueError):
        pub.read_snapshot(live, "live", 300, trusted_key=PUBLISHER.public_key())


def test_malformed_manifest(live):
    (live / pub.MANIFEST).write_bytes(b'{"version":')
    with pytest.raises(ValueError):
        pub.read_snapshot(live, "live", 300, trusted_key=PUBLISHER.public_key())


def test_failed_staging(live, monkeypatch):
    write = pub._write

    def fail(path, data):
        if path.name == "ioc_feed.json":
            raise OSError("disk full")
        write(path, data)

    monkeypatch.setattr(pub, "_write", fail)
    assert main.run_pipeline("sample", live) == 1
    unavailable(live)


def test_checked_bytes_are_independent(live):
    snapshot = pub.read_snapshot(live, "live", 300, trusted_key=PUBLISHER.public_key())
    (live / pub.BLOCKLIST).write_bytes(b"changed.test\n")
    assert snapshot[pub.BLOCKLIST] == b"malicious-example.test\n"


def test_interrupted_collection(live, monkeypatch):
    def interrupt(mode):
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "collect_records", interrupt)
    with pytest.raises(KeyboardInterrupt):
        main.run_pipeline("live", live, signer=lambda: PUBLISHER)
    unavailable(live)


def checked(folder):
    return pub.read_snapshot(folder, "live", 300, trusted_key=PUBLISHER.public_key())


def test_rehashed_forgery_rejected(live):
    path = live / pub.MANIFEST
    record = json.loads(path.read_bytes())
    forged = b"unapproved.test\n"
    (live / pub.BLOCKLIST).write_bytes(forged)
    record["payload"]["sha256"][pub.BLOCKLIST] = pub._hash(forged)
    path.write_bytes(pub._encode(record))
    with pytest.raises(ValueError, match="signature"):
        checked(live)


@pytest.mark.parametrize("field", ["mode", "generated_at", "run_id", "key_id", "version"])
def test_signed_metadata_bound(live, field):
    path = live / pub.MANIFEST
    envelope = json.loads(path.read_bytes())
    envelope["payload"][field] = "altered"
    path.write_bytes(pub._encode(envelope))
    with pytest.raises(ValueError, match="signature"):
        checked(live)


def test_live_never_accepts_legacy_manifest(live):
    path = live / pub.MANIFEST
    record = json.loads(path.read_bytes())["payload"]
    record.pop("key_id")
    record["version"] = 1
    path.write_bytes(pub._encode(record))
    with pytest.raises(ValueError, match="signed publication"):
        checked(live)
    with pytest.raises(ValueError, match="trusted"):
        pub.read_snapshot(live, "live", 300)


def test_substituted_signer_rejected(live):
    path = live / pub.MANIFEST
    record = json.loads(path.read_bytes())["payload"]
    path.write_bytes(pub._seal(record, Ed25519PrivateKey.generate()))
    with pytest.raises(ValueError, match="signature"):
        checked(live)


def test_signature_purpose_is_bound(live):
    path = live / pub.MANIFEST
    envelope = json.loads(path.read_bytes())
    envelope["signature"] = PUBLISHER.sign(pub._encode(envelope["payload"])).hex()
    path.write_bytes(pub._encode(envelope))
    with pytest.raises(ValueError, match="signature"):
        checked(live)


def test_signed_sample_requires_pin(tmp_path):
    build_outputs([], tmp_path, "sample", signer=lambda: PUBLISHER)
    with pytest.raises(ValueError, match="trusted"):
        pub.read_snapshot(tmp_path, "sample", 300)
    assert pub.read_snapshot(tmp_path, "sample", 300, trusted_key=PUBLISHER.public_key())[pub.BLOCKLIST] == b""
    build_outputs([], tmp_path, "sample")
    with pytest.raises(ValueError, match="signed publication"):
        pub.read_snapshot(tmp_path, "sample", 300, trusted_key=PUBLISHER.public_key())


def test_missing_signer_invalidates_live_output(live):
    with pytest.raises(ValueError, match="signing key"):
        build_outputs([], live, "live")
    unavailable(live)


def test_failed_unlock_invalidates_before_network(live, monkeypatch):
    def fail():
        raise ValueError("unlock failed")

    monkeypatch.setattr(main, "collect_records", lambda **kw: pytest.fail("unexpected network"))
    assert main.run_pipeline("live", live, signer=fail) == 1
    unavailable(live)


def test_deny_keys_from_output_or_checkout(live):
    import publication_keys as keys

    for path in (live / "publisher.pub", ROOT / "publisher.pub"):
        with pytest.raises(ValueError, match="outside"):
            keys.load_trusted(path, live)


def test_keygen_and_signed_cli(tmp_path, monkeypatch, capsys):
    import publication_keys as keys

    folder = tmp_path / "sample"
    keydir = tmp_path / "keys"
    private, public = keydir / "publisher.pem", keydir / "publisher.pub"
    monkeypatch.setattr(keys, "getpass", lambda prompt: "synthetic-passphrase-only")
    monkeypatch.setattr(sys, "argv", ["publication_keys.py", "--key-dir", str(keydir)])
    assert keys.main() == 0
    assert private.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert keys.main() == 1
    args = ["--mode", "sample", "--output-dir", str(folder), "--trusted-key", str(public)]
    monkeypatch.setattr(sys, "argv", ["main.py", *args, "--signing-key", str(private)])
    assert main.main() == 0
    monkeypatch.setattr(sys, "argv", ["publication.py", *args, "--max-age-seconds", "300"])
    assert pub.main() == 0
    assert "5 signed sample" in capsys.readouterr().out
    monkeypatch.setattr(keys, "getpass", lambda prompt: "wrong-passphrase")
    with pytest.raises(ValueError, match="unlock"):
        keys.unlock(private, public, folder)


def test_cli_does_not_emit_on_invalid_signature(live, tmp_path, monkeypatch, capsysbinary):
    from cryptography.hazmat.primitives import serialization

    pin = tmp_path / "trusted.pub"
    pin.write_bytes(PUBLISHER.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    args = ["publication.py", "--mode", "live", "--output-dir", str(live),
            "--trusted-key", str(pin), "--max-age-seconds", "300", "--emit-blocklist"]
    monkeypatch.setattr(sys, "argv", args)
    assert pub.main() == 0
    assert capsysbinary.readouterr().out == b"malicious-example.test\n"
    path = live / pub.MANIFEST
    record = json.loads(path.read_bytes())
    record["signature"] = "00" * 64
    path.write_bytes(pub._encode(record))
    assert pub.main() == 1
    assert capsysbinary.readouterr().out == b""


def test_publisher_cannot_use_reviewer_key(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from test_review import PASSPHRASE

    private, _, _ = setup_reviewer(tmp_path)
    key = serialization.load_pem_private_key(private.read_bytes(), PASSPHRASE.encode())
    monkeypatch.setattr(main, "BASE_DIR", tmp_path)
    monkeypatch.setattr(main, "unlock", lambda *args: key)
    monkeypatch.setattr(main, "collect_records", lambda **kw: pytest.fail("unexpected network"))
    monkeypatch.setattr(sys, "argv", ["main.py", "--mode", "live", "--output-dir", str(tmp_path / "out")])
    assert main.main() == 1
    unavailable(tmp_path / "out")


def test_pin_mismatch_before_collection(tmp_path, monkeypatch):
    import publication_keys as keys
    from checkpoint import generate_checkpoint_key

    password = "synthetic-passphrase-only"
    monkeypatch.setattr(keys, "getpass", lambda prompt: password)
    for name in ("one", "two"):
        generate_checkpoint_key(tmp_path / name, tmp_path / (name + ".pub"), password)
    with pytest.raises(ValueError, match="does not match"):
        keys.unlock(tmp_path / "one", tmp_path / "two.pub", tmp_path / "out")
