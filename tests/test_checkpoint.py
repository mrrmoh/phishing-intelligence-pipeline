from datetime import datetime, timezone
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from checkpoint import CheckpointError, create_checkpoint, generate_checkpoint_key, verify_checkpoint
from recovery import prepare
from review import ReviewError, append_review_event, generate_reviewer_key


REVIEW_PASSWORD = "reviewer-test-passphrase-2026"
CHECKPOINT_PASSWORD = "checkpoint-test-passphrase-2026"
COMMIT = "a" * 40


def setup_logs(tmp_path, event_count=1):
    reviewer_private = tmp_path / "reviewer-private.pem"
    public = generate_reviewer_key(reviewer_private, REVIEW_PASSWORD)
    registry = tmp_path / "reviewers.json"
    registry.write_text(json.dumps({"reviewers": [{
        "reviewer_id": "reviewer-test", **public, "active": True
    }]}), encoding="utf-8")
    log = tmp_path / "review_events.jsonl"
    log.write_text("", encoding="utf-8")
    ioc = {
        "type": "domain", "value": "example-malware.test", "data_origin": "live",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "source": {"name": "test-feed"}, "source_record_id": "test-001",
    }
    for _ in range(event_count):
        append_review_event(
            ioc, decision="approve", verdict="verified_malicious",
            reviewer_id="reviewer-test", private_key_path=reviewer_private,
            private_key_password=REVIEW_PASSWORD, registry_path=registry,
            log_path=log, evidence="CASE-TEST-001",
            rationale="Independent corroborating evidence confirms malicious activity.",
        )
    return registry, log


def setup_checkpoint_key(tmp_path):
    private = tmp_path / "checkpoint-private.pem"
    public = tmp_path / "checkpoint-public.pem"
    key_id = generate_checkpoint_key(private, public, CHECKPOINT_PASSWORD)
    return private, public, key_id


def test_signed_checkpoint_verifies_current_log(tmp_path):
    registry, log = setup_logs(tmp_path, 2)
    private, public, _ = setup_checkpoint_key(tmp_path)
    checkpoint_file = tmp_path / "external" / "checkpoint-0002.json"

    created = create_checkpoint(
        registry_path=registry, log_path=log, private_key_path=private,
        passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
        commit_sha=COMMIT, output_path=checkpoint_file,
    )
    verified = verify_checkpoint(
        checkpoint_path=checkpoint_file, trusted_public_key_path=public,
        registry_path=registry, log_path=log, expected_repository="owner/repository",
    )

    assert created["events_verified"] == 2
    assert verified["verified"] is True
    assert verified["current_events"] == 2
    assert verified["additional_events_since_checkpoint"] == 0


def test_checkpoint_detects_tail_truncation(tmp_path):
    registry, log = setup_logs(tmp_path, 2)
    private, public, _ = setup_checkpoint_key(tmp_path)
    checkpoint_file = tmp_path / "checkpoint.json"
    create_checkpoint(
        registry_path=registry, log_path=log, private_key_path=private,
        passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
        commit_sha=COMMIT, output_path=checkpoint_file,
    )
    log.write_text(log.read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")

    with pytest.raises(CheckpointError, match="shorter than"):
        verify_checkpoint(
            checkpoint_path=checkpoint_file, trusted_public_key_path=public,
            registry_path=registry, log_path=log, expected_repository="owner/repository",
        )


def test_checkpoint_allows_valid_appends_after_checkpoint(tmp_path):
    registry, log = setup_logs(tmp_path, 1)
    private, public, _ = setup_checkpoint_key(tmp_path)
    checkpoint_file = tmp_path / "checkpoint.json"
    create_checkpoint(
        registry_path=registry, log_path=log, private_key_path=private,
        passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
        commit_sha=COMMIT, output_path=checkpoint_file,
    )
    reviewer_private = tmp_path / "reviewer-private.pem"
    ioc = {
        "type": "domain", "value": "second-malware.test", "data_origin": "live",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "source": {"name": "test-feed"}, "source_record_id": "test-002",
    }
    append_review_event(
        ioc, decision="approve", verdict="verified_malicious",
        reviewer_id="reviewer-test", private_key_path=reviewer_private,
        private_key_password=REVIEW_PASSWORD, registry_path=registry,
        log_path=log, evidence="CASE-TEST-002",
        rationale="Independent corroborating evidence confirms malicious activity.",
    )

    result = verify_checkpoint(
        checkpoint_path=checkpoint_file, trusted_public_key_path=public,
        registry_path=registry, log_path=log, expected_repository="owner/repository",
    )
    assert result["current_events"] == 2
    assert result["additional_events_since_checkpoint"] == 1


def test_checkpoint_rejects_tampered_signature(tmp_path):
    registry, log = setup_logs(tmp_path)
    private, public, _ = setup_checkpoint_key(tmp_path)
    checkpoint_file = tmp_path / "checkpoint.json"
    create_checkpoint(
        registry_path=registry, log_path=log, private_key_path=private,
        passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
        commit_sha=COMMIT, output_path=checkpoint_file,
    )
    payload = json.loads(checkpoint_file.read_text(encoding="utf-8"))
    payload["events_verified"] = 99
    checkpoint_file.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(CheckpointError, match="signature is invalid"):
        verify_checkpoint(
            checkpoint_path=checkpoint_file, trusted_public_key_path=public,
            registry_path=registry, log_path=log, expected_repository="owner/repository",
        )


def test_checkpoint_rejects_wrong_trusted_key(tmp_path):
    registry, log = setup_logs(tmp_path)
    private, public, _ = setup_checkpoint_key(tmp_path)
    _, wrong_public, _ = setup_checkpoint_key(tmp_path / "wrong")
    checkpoint_file = tmp_path / "checkpoint.json"
    create_checkpoint(
        registry_path=registry, log_path=log, private_key_path=private,
        passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
        commit_sha=COMMIT, output_path=checkpoint_file,
    )

    with pytest.raises(CheckpointError, match="trusted key"):
        verify_checkpoint(
            checkpoint_path=checkpoint_file, trusted_public_key_path=wrong_public,
            registry_path=registry, log_path=log, expected_repository="owner/repository",
        )


def test_checkpoint_refuses_overwrite(tmp_path):
    registry, log = setup_logs(tmp_path)
    private, _, _ = setup_checkpoint_key(tmp_path)
    checkpoint_file = tmp_path / "checkpoint.json"
    create_checkpoint(
        registry_path=registry, log_path=log, private_key_path=private,
        passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
        commit_sha=COMMIT, output_path=checkpoint_file,
    )
    with pytest.raises(CheckpointError, match="overwrite"):
        create_checkpoint(
            registry_path=registry, log_path=log, private_key_path=private,
            passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
            commit_sha=COMMIT, output_path=checkpoint_file,
        )


def test_checkpoint_creation_requires_verified_log(tmp_path):
    registry, log = setup_logs(tmp_path)
    private, _, _ = setup_checkpoint_key(tmp_path)
    log.write_text("tampered\n", encoding="utf-8")
    with pytest.raises(CheckpointError, match="unverified audit log"):
        create_checkpoint(
            registry_path=registry, log_path=log, private_key_path=private,
            passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
            commit_sha=COMMIT, output_path=tmp_path / "checkpoint.json",
        )


def test_checkpoint_rejects_different_repository_identity(tmp_path):
    registry, log = setup_logs(tmp_path)
    private, public, _ = setup_checkpoint_key(tmp_path)
    checkpoint_file = tmp_path / "checkpoint.json"
    create_checkpoint(
        registry_path=registry, log_path=log, private_key_path=private,
        passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
        commit_sha=COMMIT, output_path=checkpoint_file,
    )

    with pytest.raises(CheckpointError, match="does not match the expected repository"):
        verify_checkpoint(
            checkpoint_path=checkpoint_file, trusted_public_key_path=public,
            registry_path=registry, log_path=log, expected_repository="other/repository",
        )

def test_checkpoint_creation_refuses_existing_review_log_lock(tmp_path):
    registry, log = setup_logs(tmp_path)
    private, _, _ = setup_checkpoint_key(tmp_path)
    lock = Path(str(log) + ".lock")
    lock.write_text("another writer", encoding="utf-8")

    with pytest.raises(CheckpointError, match="locked by another process"):
        create_checkpoint(
            registry_path=registry, log_path=log, private_key_path=private,
            passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
            commit_sha=COMMIT, output_path=tmp_path / "checkpoint.json",
        )

    assert lock.read_text(encoding="utf-8") == "another writer"
    assert not (tmp_path / "checkpoint.json").exists()


def test_checkpoint_verification_refuses_existing_review_log_lock(tmp_path):
    registry, log = setup_logs(tmp_path)
    private, public, _ = setup_checkpoint_key(tmp_path)
    checkpoint_file = tmp_path / "checkpoint.json"
    create_checkpoint(
        registry_path=registry, log_path=log, private_key_path=private,
        passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
        commit_sha=COMMIT, output_path=checkpoint_file,
    )
    lock = Path(str(log) + ".lock")
    lock.write_text("another writer", encoding="utf-8")

    with pytest.raises(CheckpointError, match="locked by another process"):
        verify_checkpoint(
            checkpoint_path=checkpoint_file, trusted_public_key_path=public,
            registry_path=registry, log_path=log, expected_repository="owner/repository",
        )

    assert lock.read_text(encoding="utf-8") == "another writer"



@pytest.fixture
def recovery_case(tmp_path):
    registry, log = setup_logs(tmp_path, 2)
    private, public, _ = setup_checkpoint_key(tmp_path)
    checkpoint = tmp_path / "signed.json"
    create_checkpoint(
        registry_path=registry, log_path=log, private_key_path=private,
        passphrase=CHECKPOINT_PASSWORD, repository="owner/repository",
        commit_sha=COMMIT, output_path=checkpoint,
    )
    log.write_bytes(log.read_bytes().removesuffix(b"\n"))
    return dict(log=log, registry=registry, checkpoint=checkpoint, public_key=public,
                repository="owner/repository", output=tmp_path / "export")


@pytest.mark.parametrize("tail", [b"", b"\r"])
def test_recovery_preserves_original_and_requires_confirmation(recovery_case, tail):
    log, output = recovery_case["log"], recovery_case["output"]
    original = log.read_bytes() + tail
    log.write_bytes(original)
    digest = prepare(**recovery_case)["source_sha256"]
    assert not output.exists()
    assert digest == hashlib.sha256(original).hexdigest()
    result = prepare(**recovery_case, expected_hash=digest)
    assert log.read_bytes() == (output / "original.bin").read_bytes() == original
    assert (output / "candidate.jsonl").read_bytes() == original + b"\n"
    assert json.loads((output / "receipt.json").read_bytes()) == result
    assert result["checkpoint"]["current_events"] == 2
    assert not Path(str(log) + ".lock").exists()
    with pytest.raises(FileExistsError):
        prepare(**recovery_case, expected_hash=digest)


@pytest.mark.parametrize("case", ["wrong_hash", "truncated", "partial", "tampered",
                                  "healthy", "wrong_repository", "locked", "empty"])
def test_recovery_refuses_unsafe_inputs(recovery_case, case):
    log, output = recovery_case["log"], recovery_case["output"]
    original = log.read_bytes()
    lock = Path(str(log) + ".lock")
    if case == "truncated":
        original = original.splitlines()[0]
    elif case == "partial":
        original += b'\n{"schema_version":'
    elif case == "tampered":
        original = original.replace(b"CASE-TEST-001", b"CASE-TEST-999")
        assert original != log.read_bytes()
    elif case == "healthy":
        original += b"\n"
    elif case == "empty":
        original = b""
    elif case == "wrong_repository":
        recovery_case["repository"] = "other/repository"
    elif case == "locked":
        lock.write_bytes(b"busy")
    log.write_bytes(original)
    digest = "0" * 64 if case == "wrong_hash" else hashlib.sha256(original).hexdigest()
    with pytest.raises((ValueError, ReviewError, CheckpointError)):
        prepare(**recovery_case, expected_hash=digest)
    assert lock.exists() == (case == "locked")
    assert log.read_bytes() == original
    assert not (output / "candidate.jsonl").exists()
    assert not (output / "receipt.json").exists()


def test_recovery_requires_checkpoint_covering_last_event(recovery_case, tmp_path):
    log = recovery_case["log"]
    log.write_bytes(log.read_bytes() + b"\n")
    append_review_event(
        {"type": "domain", "value": "third.test", "data_origin": "live",
         "collected_at": datetime.now(timezone.utc).isoformat(),
         "source": {"name": "test-feed"}, "source_record_id": "test-003"},
        decision="approve", verdict="verified_malicious", reviewer_id="reviewer-test",
        private_key_path=tmp_path / "reviewer-private.pem",
        private_key_password=REVIEW_PASSWORD, registry_path=recovery_case["registry"],
        log_path=log, evidence="CASE-TEST-003",
        rationale="Independent corroborating evidence confirms malicious activity.",
    )
    original = log.read_bytes().removesuffix(b"\n")
    log.write_bytes(original)
    with pytest.raises(ValueError, match="entire log"):
        prepare(**recovery_case, expected_hash=hashlib.sha256(original).hexdigest())
    assert not (recovery_case["output"] / "candidate.jsonl").exists()
    assert log.read_bytes() == original


def test_recovery_stops_on_failed_backup(recovery_case, monkeypatch):
    def fail_backup(path, data):
        assert path.name == "original.bin"
        raise OSError("backup failed")

    log = recovery_case["log"]
    original = log.read_bytes()
    monkeypatch.setattr("recovery._save", fail_backup)
    with pytest.raises(OSError, match="backup failed"):
        prepare(**recovery_case, expected_hash=hashlib.sha256(original).hexdigest())
    assert log.read_bytes() == original
    assert not Path(str(log) + ".lock").exists()
    assert not (recovery_case["output"] / "candidate.jsonl").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_checkpoint_keys_are_owner_only(tmp_path):
    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    generate_checkpoint_key(private, public, CHECKPOINT_PASSWORD)
    for path in (private, public):
        assert path.stat().st_mode & 0o077 == 0
