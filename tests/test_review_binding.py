"""Signed synthetic feeds only. No network or operational keys."""

import hashlib
import json
from pathlib import Path
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import review
import publication
from analyzer import build_outputs
from etl import enrich_records
from test_review import PASSPHRASE, add_decision, live_ioc, setup_reviewer


def rows(*names):
    return enrich_records([live_ioc(name + ".test") for name in names])


@pytest.fixture
def drill(tmp_path, monkeypatch, capsys):
    private, registry, log = setup_reviewer(tmp_path)
    publisher = Ed25519PrivateKey.generate()
    pin = tmp_path / "publisher.pub"
    pin.write_bytes(publisher.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    out = tmp_path / "out"

    def publish(items):
        build_outputs(items, out, "live", reviewer_registry_path=registry,
                      review_log_path=log, signer=lambda: publisher)

    def command(action, *extra, result=0):
        monkeypatch.setattr(sys, "argv", [
            "review.py", action, "--state", str(tmp_path / "consumer"), "--feed", str(out / "ioc_feed.json"),
            "--registry", str(registry), "--trusted-key", str(pin),
            "--max-age-seconds", "300", *extra,
        ])
        status = review.main()
        output = capsys.readouterr()
        assert status == result, output.err
        return output.err if result else json.loads(output.out)

    def decide(view, result=0):
        return command("review", "--log", str(log), "--private-key", str(private),
                       "--reviewer-id", "analyst-1", "--decision", "approve",
                       "--verdict", "verified_malicious", "--evidence", "CASE-123",
                       "--rationale", "Independent synthetic evidence for binding test.",
                       "--ioc-id", view["iocs"][0]["id"],
                       "--publication-sha256", view["publication_sha256"], result=result)

    publish(rows("first", "second"))
    publication.initialise_state(out, "live", 300, trusted_key=publisher.public_key(),
                                 state=tmp_path / "consumer", expected_sha256=hashlib.sha256(
                                     (out / "publication.json").read_bytes()).hexdigest())
    view = command("inspect")
    monkeypatch.setattr(review, "getpass", lambda _: PASSPHRASE)
    return private, registry, log, out, publish, command, view, decide


def test_id_stable_across_order_and_metadata_change():
    first = rows("first", "second")[0]
    changed = rows("second", "first")[1]
    changed["source_record_id"] = "updated"
    assert first["id"] == changed["id"] == review.stable_ioc_id(changed)
    assert first["id"] != review.stable_ioc_id(dict(first, type="url"))


@pytest.mark.parametrize("names", [("second", "first"), ("first", "second"), ("other",)])
def test_old_selection_rejected_on_republication(drill, names, monkeypatch):
    _, _, log, _, publish, _, view, decide = drill
    publish(rows(*names))
    monkeypatch.setattr(review, "getpass", lambda _: pytest.fail("unexpected prompt"))
    assert "Publication changed" in decide(view, result=1)
    assert log.read_bytes() == b""


def test_change_while_unlocking_refused(drill, monkeypatch):
    _, _, log, _, publish, _, view, decide = drill

    def replace_feed(_):
        publish(rows("second", "first"))
        return PASSPHRASE

    monkeypatch.setattr(review, "getpass", replace_feed)
    assert "Publication changed" in decide(view, result=1)
    assert log.read_bytes() == b""


def test_fresh_inspection_after_reorder_selects_correct_value(drill):
    _, registry, log, out, publish, command, view, decide = drill
    publish(rows("second", "first"))
    fresh = command("inspect")
    fresh["iocs"].reverse()
    assert fresh["iocs"][0] == view["iocs"][0]
    digest = hashlib.sha256((out / "publication.json").read_bytes()).hexdigest()
    assert fresh["publication_sha256"] == digest
    assert decide(fresh)["publication_sha256"] == digest
    event = next(iter(review.verify_review_log(registry, log).values()))
    assert event["ioc_value"] == "first.test"
    assert event["schema_version"] == 2 and event["publication_sha256"] == digest
    publish(rows("second", "first"))
    assert (out / "approved_blocklist.txt").read_bytes() == b"first.test\n"


@pytest.mark.parametrize("identity", ["ioc-000001", "ioc-" + "0" * 64])
def test_signed_but_inconsistent_id_refused(drill, identity):
    _, _, log, _, publish, command, _, _ = drill
    publish([dict(rows("first")[0], id=identity)])
    assert "mismatched" in command("inspect", result=1)
    assert log.read_bytes() == b""


def test_duplicate_identity_refused(drill):
    _, _, _, _, publish, command, _, _ = drill
    publish(rows("first", "first"))
    assert "Duplicate" in command("inspect", result=1)


def test_absent_id_refused(drill):
    _, _, log, _, _, _, view, decide = drill
    view["iocs"][0]["id"] = rows("other")[0]["id"]
    assert "missing" in decide(view, result=1)
    assert log.read_bytes() == b""


def test_mixed_audit_chain_and_binding_tamper(drill):
    private, registry, log, _, _, _, view, decide = drill
    add_decision(live_ioc("legacy.test"), private, registry, log)
    original = log.read_bytes()
    decide(view)
    assert log.read_bytes().startswith(original)
    assert len(review.verify_review_log(registry, log)) == 2
    event = json.loads(log.read_bytes().splitlines()[-1])
    event["publication_sha256"] = "0" * 64
    log.write_bytes(original + json.dumps(event).encode() + b"\n")
    with pytest.raises(review.ReviewError, match="hash mismatch"):
        review.verify_review_log(registry, log)


@pytest.mark.parametrize("digest", ["", "0" * 63, "x" * 64])
def test_malformed_binding_rejected_before_append(drill, digest):
    private, registry, log, _, _, _, _, _ = drill
    with pytest.raises(review.ReviewError, match="publication SHA-256"):
        review.append_review_event(
            rows("first")[0], decision="reject", verdict="unknown", reviewer_id="analyst-1",
            private_key_path=private, private_key_password=PASSPHRASE, registry_path=registry,
            log_path=log, evidence="CASE-123", rationale="Synthetic negative test for review binding.",
            publication_sha256=digest,
        )
    assert not log.read_bytes()


def test_replayed_inspected_publication_cannot_sign(drill):
    _, _, log, out, publish, command, view, decide = drill
    saved = {file: file.read_bytes() for file in out.iterdir() if file.is_file()}
    publish(rows("third"))
    command("inspect")
    for file, data in saved.items():
        file.write_bytes(data)
    assert "rollback" in decide(view, result=1)
    assert log.read_bytes() == b""
