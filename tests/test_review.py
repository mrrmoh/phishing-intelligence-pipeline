import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import review

from analyzer import build_outputs
from review import (
    ReviewError,
    append_review_event,
    generate_reviewer_key,
    verify_review_log,
)


PASSPHRASE = "test-review-passphrase-2026"


def setup_reviewer(tmp_path):
    private_key = tmp_path / "analyst-private.pem"
    public = generate_reviewer_key(private_key, PASSPHRASE)
    registry = tmp_path / "reviewers.json"
    registry.write_text(json.dumps({
        "reviewers": [{
            "reviewer_id": "analyst-1",
            **public,
            "active": True,
        }]
    }), encoding="utf-8")
    log = tmp_path / "review_events.jsonl"
    log.write_text("", encoding="utf-8")
    return private_key, registry, log


def live_ioc(value="malicious-example.test"):
    return {
        "id": "ioc-000001",
        "type": "domain",
        "value": value,
        "source": {"name": "URLhaus", "url": "https://urlhaus.abuse.ch/"},
        "source_record_id": "feed-123",
        "data_origin": "live",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "status": "unverified",
        "analyst_status": "pending_review",
    }


def add_decision(ioc, private_key, registry, log, decision="approve", verdict="verified_malicious"):
    return append_review_event(
        ioc,
        decision=decision,
        verdict=verdict,
        reviewer_id="analyst-1",
        private_key_path=private_key,
        private_key_password=PASSPHRASE,
        registry_path=registry,
        log_path=log,
        evidence="https://case-management.example/case/123",
        rationale="Correlated source evidence confirms this indicator is malicious.",
    )


def test_signed_approval_is_required_for_blocklist_promotion(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    ioc = live_ioc()
    add_decision(ioc, private_key, registry, log)

    summary = build_outputs(
        [ioc], tmp_path / "out", "live", signer=Ed25519PrivateKey.generate,
        reviewer_registry_path=registry, review_log_path=log,
    )

    assert (tmp_path / "out" / "approved_blocklist.txt").read_text() == "malicious-example.test\n"
    assert json.loads((tmp_path / "out" / "blocklist_candidates.json").read_text()) == []
    assert summary["approved_blocklist_entries"] == 1
    assert summary["signed_review_decisions"] == 1


def test_tampered_audit_event_fails_closed(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    add_decision(live_ioc(), private_key, registry, log)
    event = json.loads(log.read_text().strip())
    event["rationale"] = "Edited after the reviewer signed this record."
    log.write_text(json.dumps(event) + "\n", encoding="utf-8")

    with pytest.raises(ReviewError, match="hash mismatch|signature"):
        verify_review_log(registry, log)


def test_revocation_removes_approval_and_returns_ioc_to_review_queue(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    ioc = live_ioc()
    add_decision(ioc, private_key, registry, log)
    add_decision(ioc, private_key, registry, log, decision="revoke", verdict=None)

    summary = build_outputs(
        [ioc], tmp_path / "out", "live", signer=Ed25519PrivateKey.generate,
        reviewer_registry_path=registry, review_log_path=log,
    )

    assert (tmp_path / "out" / "approved_blocklist.txt").read_text() == ""
    assert len(json.loads((tmp_path / "out" / "blocklist_candidates.json").read_text())) == 1
    assert summary["revoked_review_decisions"] == 1


def test_rejection_does_not_enter_approved_blocklist(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    ioc = live_ioc()
    add_decision(ioc, private_key, registry, log, decision="reject", verdict="benign")

    build_outputs(
        [ioc], tmp_path / "out", "live", signer=Ed25519PrivateKey.generate,
        reviewer_registry_path=registry, review_log_path=log,
    )

    assert (tmp_path / "out" / "approved_blocklist.txt").read_text() == ""
    assert json.loads((tmp_path / "out" / "blocklist_candidates.json").read_text()) == []


def test_sample_ioc_cannot_be_approved(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    sample = {**live_ioc(), "data_origin": "sample"}

    with pytest.raises(ReviewError, match="Only live-source"):
        add_decision(sample, private_key, registry, log)


def test_wrong_private_key_cannot_sign_for_registered_reviewer(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    wrong_key = tmp_path / "wrong-private.pem"
    generate_reviewer_key(wrong_key, PASSPHRASE)

    with pytest.raises(ReviewError, match="does not match"):
        append_review_event(
            live_ioc(), decision="approve", verdict="verified_malicious",
            reviewer_id="analyst-1", private_key_path=wrong_key,
            private_key_password=PASSPHRASE, registry_path=registry, log_path=log,
            evidence="https://case.example/123",
            rationale="Independent evidence supports a malicious verdict.",
        )


def test_key_generation_refuses_to_overwrite_private_key(tmp_path):
    private_key = tmp_path / "analyst-private.pem"
    generate_reviewer_key(private_key, PASSPHRASE)
    original = private_key.read_bytes()

    with pytest.raises(ReviewError, match="overwrite"):
        generate_reviewer_key(private_key, PASSPHRASE)

    assert private_key.read_bytes() == original


def test_revoked_reviewer_cannot_create_new_decisions(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    payload = json.loads(registry.read_text(encoding="utf-8"))
    payload["reviewers"][0]["active"] = False
    registry.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ReviewError, match="not registered as active"):
        add_decision(live_ioc(), private_key, registry, log)


def test_invalid_review_log_clears_stale_approved_output(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    add_decision(live_ioc(), private_key, registry, log)
    event = json.loads(log.read_text(encoding="utf-8").strip())
    event["rationale"] = "Tampered evidence after signature."
    log.write_text(json.dumps(event) + "\\n", encoding="utf-8")
    output = tmp_path / "out"
    output.mkdir()
    (output / "approved_blocklist.txt").write_text("stale-indicator.test\\n", encoding="utf-8")

    with pytest.raises(ReviewError):
        build_outputs(
            [live_ioc()], output, "live", signer=Ed25519PrivateKey.generate,
            reviewer_registry_path=registry, review_log_path=log,
        )

    assert (output / "approved_blocklist.txt").read_text(encoding="utf-8") == ""


def test_encrypted_private_key_rejects_wrong_passphrase(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    assert b"ENCRYPTED PRIVATE KEY" in private_key.read_bytes()

    with pytest.raises(ReviewError, match="Cannot load reviewer private key"):
        append_review_event(
            live_ioc(), decision="approve", verdict="verified_malicious",
            reviewer_id="analyst-1", private_key_path=private_key,
            private_key_password="wrong-passphrase-value",
            registry_path=registry, log_path=log,
            evidence="CASE-124",
            rationale="Independent evidence supports a malicious verdict.",
        )


def test_review_cli_signs_the_selected_feed_record(tmp_path, monkeypatch, capsys):
    private_key, registry, log = setup_reviewer(tmp_path)
    from cryptography.hazmat.primitives import serialization

    publisher = Ed25519PrivateKey.generate()
    pin = tmp_path / "publisher.pub"
    pin.write_bytes(publisher.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    feed = tmp_path / "out" / "ioc_feed.json"
    item = live_ioc()
    item["id"] = review.stable_ioc_id(item)
    build_outputs([item], feed.parent, "live", signer=lambda: publisher)
    import hashlib
    import publication
    state = tmp_path / "consumer"
    publication.initialise_state(feed.parent, "live", 300, trusted_key=publisher.public_key(),
                                 state=state, expected_sha256=hashlib.sha256(
                                     (feed.parent / "publication.json").read_bytes()).hexdigest())
    monkeypatch.setattr("sys.argv", [
        "review.py", "inspect", "--state", str(state), "--feed", str(feed), "--registry", str(registry),
        "--trusted-key", str(pin), "--max-age-seconds", "300",
    ])
    assert review.main() == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["iocs"][0]["id"] == item["id"]
    monkeypatch.setattr(review, "getpass", lambda _prompt: PASSPHRASE)
    monkeypatch.setattr("sys.argv", [
        "review.py", "review", "--state", str(state),
        "--ioc-id", item["id"], "--publication-sha256", inspected["publication_sha256"],
        "--decision", "approve",
        "--verdict", "verified_malicious",
        "--reviewer-id", "analyst-1",
        "--private-key", str(private_key),
        "--registry", str(registry),
        "--log", str(log),
        "--feed", str(feed), "--trusted-key", str(pin), "--max-age-seconds", "300",
        "--evidence", "CASE-CLI-1",
        "--rationale", "Evidence from independent sources confirms malicious activity.",
    ])

    assert review.main() == 0
    assert "event_hash" in capsys.readouterr().out
    before = log.read_bytes()
    feed.write_bytes(feed.read_bytes() + b" ")
    assert review.main() == 1
    assert "digest mismatch" in capsys.readouterr().err
    assert log.read_bytes() == before
    latest = verify_review_log(registry, log)
    assert next(iter(latest.values()))["decision"] == "approve"


def test_verify_cli_reports_signed_audit_chain_summary(tmp_path, monkeypatch, capsys):
    private_key, registry, log = setup_reviewer(tmp_path)
    ioc = live_ioc()
    add_decision(ioc, private_key, registry, log)
    add_decision(ioc, private_key, registry, log, decision="revoke", verdict=None)
    monkeypatch.setattr("sys.argv", [
        "review.py", "verify",
        "--registry", str(registry),
        "--log", str(log),
    ])

    assert review.main() == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["verified"] is True
    assert summary["events_verified"] == 2
    assert summary["iocs_with_review_history"] == 1
    assert summary["currently_approved"] == 0
    assert summary["revoked"] == 1
    assert len(summary["chain_tip"]) == 64


def test_verify_cli_returns_failure_for_tampered_log(tmp_path, monkeypatch, capsys):
    private_key, registry, log = setup_reviewer(tmp_path)
    add_decision(live_ioc(), private_key, registry, log)
    log.write_text(log.read_text(encoding="utf-8").replace("Correlated", "Modified"), encoding="utf-8")
    monkeypatch.setattr("sys.argv", [
        "review.py", "verify",
        "--registry", str(registry),
        "--log", str(log),
    ])

    assert review.main() == 1
    assert "Review failed:" in capsys.readouterr().err


def test_interrupted_final_event_fails_audit_verification(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    add_decision(live_ioc(), private_key, registry, log)

    # Simulate a process interruption during the next JSONL event write.
    with log.open("ab") as handle:
        handle.write(b'{"schema_version": 1')

    with pytest.raises(ReviewError, match="Invalid JSON in audit log"):
        verify_review_log(registry, log)


def test_interrupted_event_blocks_future_appends_without_modifying_log(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    add_decision(live_ioc(), private_key, registry, log)

    # Simulate an incomplete event left by an interrupted write.
    with log.open("ab") as handle:
        handle.write(b'{"schema_version": 1')

    original_log = log.read_bytes()

    with pytest.raises(ReviewError, match="Invalid JSON in audit log"):
        add_decision(
            live_ioc("second-malicious-example.test"),
            private_key,
            registry,
            log,
        )

    assert log.read_bytes() == original_log
    assert not Path(str(log) + ".lock").exists()


@pytest.mark.parametrize("ending", [b"", b"\r"])
def test_append_requires_final_lf_without_modifying_signed_log(tmp_path, ending):
    private_key, registry, log = setup_reviewer(tmp_path)
    add_decision(live_ioc(), private_key, registry, log)
    original = log.read_bytes().removesuffix(b"\n") + ending
    log.write_bytes(original)

    # The signature is valid, but the record is unsafe to append to.
    assert len(verify_review_log(registry, log)) == 1
    with pytest.raises(ReviewError, match="missing final newline"):
        add_decision(live_ioc("second.test"), private_key, registry, log)

    assert log.read_bytes() == original
    assert not Path(str(log) + ".lock").exists()


def test_append_preserves_crlf_and_unicode_in_signed_event(tmp_path):
    private_key, registry, log = setup_reviewer(tmp_path)
    ioc = live_ioc()
    ioc["source"]["name"] = "First\u2028Second"
    add_decision(ioc, private_key, registry, log)
    original = log.read_bytes().replace(b"\n", b"\r\n")
    log.write_bytes(original)

    add_decision(live_ioc("second.test"), private_key, registry, log)

    assert log.read_bytes().startswith(original)
    assert len(verify_review_log(registry, log)) == 2
