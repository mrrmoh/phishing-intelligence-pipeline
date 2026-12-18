import hashlib
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

import recovery_auth as auth
from checkpoint import create_checkpoint, generate_checkpoint_key
from recovery import prepare
from test_checkpoint import CHECKPOINT_PASSWORD, COMMIT, setup_checkpoint_key, setup_logs


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "_now", lambda: 1000)
    registry, log = setup_logs(tmp_path, 2)
    key, public, _ = setup_checkpoint_key(tmp_path)
    checkpoint = tmp_path / "checkpoint.json"
    repo = "owner/repository"
    create_checkpoint(registry_path=registry, log_path=log, private_key_path=key,
                      passphrase=CHECKPOINT_PASSWORD, repository=repo,
                      commit_sha=COMMIT, output_path=checkpoint)
    log.write_bytes(log.read_bytes().removesuffix(b"\n"))
    expected = hashlib.sha256(log.read_bytes()).hexdigest()
    preview = tmp_path / "preview"
    prepare(log=log, registry=registry, checkpoint=checkpoint, public_key=public,
            repository=repo, output=preview, expected_hash=expected)
    for name in ("approve", "accept"):
        generate_checkpoint_key(tmp_path / name, tmp_path / (name + ".pub"), CHECKPOINT_PASSWORD)
    ledger = tmp_path / "state"
    auth.init_ledger(ledger)
    base = dict(preview=preview, registry=registry, checkpoint=checkpoint, checkpoint_key=public,
                repository=repo, approver_key=tmp_path / "approve.pub",
                receipt_key=tmp_path / "accept.pub", approval=tmp_path / "approval.json")
    issue = dict(base, ledger=ledger, private=tmp_path / "approve", password=CHECKPOINT_PASSWORD,
                 expected_source=expected)
    check = dict(base, receipt=tmp_path / "signed.json")
    accept = dict(check, ledger=ledger, private=tmp_path / "accept", password=CHECKPOINT_PASSWORD)
    return issue, accept, check


def test_receipt_verifies_offline_after_expiry(case, monkeypatch):
    issue, accept, check = case
    auth.approve(**issue)
    auth.accept(**accept)
    monkeypatch.setattr(auth, "_now", lambda: 5000)
    issue["ledger"].rename(issue["ledger"].with_name("offline"))
    assert auth.verify(**check)["source_sha256"] == issue["expected_source"]


@pytest.mark.parametrize("when", [999, 1900, 1901])
def test_time_window(case, monkeypatch, when):
    issue, accept, check = case
    auth.approve(**issue)
    monkeypatch.setattr(auth, "_now", lambda: when)
    with pytest.raises(ValueError, match="expired"):
        auth.accept(**accept)
    assert not check["receipt"].exists()


@pytest.mark.parametrize("name", ["original.bin", "candidate.jsonl", "receipt.json",
                                  "registry", "approval", "checkpoint", "receipt"])
def test_changed_evidence_fails(case, name):
    issue, accept, check = case
    auth.approve(**issue)
    auth.accept(**accept)
    path = check.get(name, check["preview"] / name)
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError):
        auth.verify(**check)


def test_two_concurrent_attempts_only_one_wins(case):
    issue, accept, check = case
    auth.approve(**issue)

    def submit(number):
        target = check["receipt"].with_suffix(f".{number}")
        try:
            auth.accept(**dict(accept, receipt=target))
        except ValueError as exc:
            assert "already consumed" in str(exc)
            return False
        auth.verify(**dict(check, receipt=target))
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(submit, range(2))) == 1


def test_export_failure_keeps_consumed_state(case, monkeypatch):
    issue, accept, check = case
    auth.approve(**issue)
    save = auth._save

    def fail(path, data):
        if path == check["receipt"]:
            raise OSError("disk unavailable")
        save(path, data)

    with monkeypatch.context() as m:
        m.setattr(auth, "_save", fail)
        with pytest.raises(ValueError, match="consumed"):
            auth.accept(**accept)
    with pytest.raises(ValueError, match="already consumed"):
        auth.accept(**accept)
    auth.export(**check, ledger=issue["ledger"])
    auth.verify(**check)


def test_wrong_ledger_or_signer(case, tmp_path):
    issue, accept, check = case
    auth.approve(**issue)
    other = tmp_path / "other"
    auth.init_ledger(other)
    with pytest.raises(ValueError, match="Wrong ledger"):
        auth.accept(**dict(accept, ledger=other))
    with pytest.raises(ValueError, match="signing key"):
        auth.accept(**dict(accept, private=issue["private"]))
    auth.accept(**accept)
    auth.verify(**check)


@pytest.mark.parametrize("field", ["receipt_key", "checkpoint_key"])
def test_duplicate_roles(case, field):
    issue, _, _ = case
    with pytest.raises(ValueError, match="distinct"):
        auth.approve(**dict(issue, approver_key=issue[field]))


@pytest.mark.parametrize("ttl", [0, -1, 3601])
def test_invalid_ttl(case, ttl):
    with pytest.raises(ValueError, match="Lifetime"):
        auth.approve(**case[0], ttl=ttl)


@pytest.mark.parametrize("field", ["expires", "issued", "nonce"])
def test_signed_fields_are_bound(case, field):
    issue, accept, _ = case
    auth.approve(**issue)
    path = issue["approval"]
    doc = json.loads(path.read_bytes())
    doc["payload"][field] = 1234
    path.write_bytes(auth.encode(doc))
    with pytest.raises(ValueError, match="Signature"):
        auth.accept(**accept)


def test_cli_round_trip(case, monkeypatch, tmp_path):
    issue, accept, check = case
    monkeypatch.setattr(auth, "getpass", lambda _: CHECKPOINT_PASSWORD)

    def run(action, **kwargs):
        argv = ["recovery_auth.py", action]
        for name, value in kwargs.items():
            if name != "password":
                argv.extend(["--" + name.replace("_", "-"), str(value)])
        monkeypatch.setattr("sys.argv", argv)
        return auth.main()

    assert run("init", ledger=tmp_path / "cli-ledger") == 0
    assert run("keygen", private=tmp_path / "secret.pem", public=tmp_path / "pub.pem") == 0
    assert run("approve", **issue) == 0
    assert run("accept", **accept) == 0
    assert run("verify", **check) == 0
    second = dict(check, receipt=tmp_path / "second.json")
    assert run("accept", **dict(accept, receipt=second["receipt"])) == 1
    assert run("export", **second, ledger=issue["ledger"]) == 0
    assert check["receipt"].read_bytes() == second["receipt"].read_bytes()


def test_wrong_source_rejected_before_signing(case):
    issue, _, _ = case
    with pytest.raises(ValueError, match="source digest"):
        auth.approve(**dict(issue, expected_source="0" * 64))
    assert not issue["approval"].exists()


def test_receipt_signature_tampering(case):
    issue, accept, check = case
    auth.approve(**issue)
    auth.accept(**accept)
    path = check["receipt"]
    record = json.loads(path.read_bytes())
    record["payload"]["accepted"] += 1
    path.write_bytes(auth.encode(record))
    with pytest.raises(ValueError, match="Signature"):
        auth.verify(**check)


def test_receipt_cannot_be_reassigned(case, tmp_path):
    issue, accept, check = case
    auth.approve(**issue)
    auth.accept(**accept)
    other = tmp_path / "second-approval.json"
    auth.approve(**dict(issue, approval=other))
    with pytest.raises(ValueError, match="Receipt mismatch"):
        auth.verify(**dict(check, approval=other))
