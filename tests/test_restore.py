import os
import sys
from pathlib import Path

import pytest

import recovery_auth as auth
import restore as tool
from test_recovery_auth import case  # noqa: F401


@pytest.fixture
def ready(case, tmp_path):
    issue, accept, check = case
    auth.approve(**issue)
    auth.accept(**accept)
    base = dict(check, ledger=issue["ledger"], log=tmp_path / "review_events.jsonl")
    permit = dict(base, permit=tmp_path / "permit", confirm=issue["expected_source"])
    tool.restore(command="permit", private=issue["private"], password=issue["password"], **permit)
    return dict(permit, command="apply", backup=tmp_path / "backup")


def test_restore_and_replay(ready):
    log = ready["log"]
    source = log.read_bytes()
    assert tool.restore(**dict(ready, command="inspect"))["status"] == "inspection only"
    assert log.read_bytes() == source and not ready["backup"].exists()
    assert tool.restore(**ready)["status"] == "installed and verified"
    assert log.read_bytes() == source + b"\n"
    assert (ready["backup"] / "original.bin").read_bytes() == source
    assert not Path(str(log) + ".lock").exists()
    if os.name == "posix":
        for f in (log, ready["backup"] / "original.bin"):
            assert f.stat().st_mode & 0o077 == 0
    log.write_bytes(source)
    with pytest.raises(ValueError, match="already attempted"):
        tool.restore(**dict(ready, backup=log.parent / "another"))


@pytest.mark.parametrize("field", ["permit", "receipt", "approval", "log", "registry",
                                   "checkpoint", "candidate.jsonl"])
def test_changed_input_refused(ready, field):
    path = ready.get(field, ready["preview"] / field)
    path.write_bytes(path.read_bytes() + b" ")
    before = ready["log"].read_bytes()
    with pytest.raises((ValueError, OSError)):
        tool.restore(**ready)
    assert ready["log"].read_bytes() == before
    assert not ready["backup"].exists()


@pytest.mark.parametrize("when", [999, 1900])
def test_invalid_clock(ready, monkeypatch, when):
    monkeypatch.setattr(auth, "_now", lambda: when)
    with pytest.raises(ValueError):
        tool.restore(**ready)
    assert not ready["backup"].exists()


def test_wrong_target(ready):
    other = ready["log"].with_suffix(".copy")
    other.write_bytes(ready["log"].read_bytes())
    with pytest.raises(ValueError, match="Permit"):
        tool.restore(**dict(ready, log=other))
    assert other.read_bytes() == ready["log"].read_bytes()


def test_lock_and_backup_collision(ready):
    log = ready["log"]
    before = log.read_bytes()
    lock = Path(str(log) + ".lock")
    lock.touch()
    with pytest.raises(ValueError, match="locked"):
        tool.restore(**ready)
    lock.unlink()
    ready["backup"].mkdir()
    with pytest.raises(FileExistsError):
        tool.restore(**ready)
    assert log.read_bytes() == before


def test_missing_acceptance(ready):
    db = auth._database(ready["ledger"])
    db.execute("DELETE FROM used")
    db.close()
    with pytest.raises(ValueError, match="matching acceptance"):
        tool.restore(**ready)


def test_failed_replace_burns_nonce(ready, monkeypatch):
    def fail(*args):
        raise OSError("simulated interruption")

    monkeypatch.setattr(tool.os, "replace", fail)
    with pytest.raises(ValueError, match="Attempt consumed"):
        tool.restore(**ready)
    assert ready["log"].read_bytes() == (ready["backup"] / "original.bin").read_bytes()
    with pytest.raises(ValueError, match="already attempted"):
        tool.restore(**ready)


def test_postcheck_failure_keeps_backup(ready, monkeypatch):
    before = ready["log"].read_bytes()
    verify = tool.verify_review_log

    def fail_after(registry, log):
        if log == ready["log"]:
            raise ValueError("simulated verification failure")
        return verify(registry, log)

    monkeypatch.setattr(tool, "verify_review_log", fail_after)
    with pytest.raises(ValueError, match="Attempt consumed"):
        tool.restore(**ready)
    assert ready["log"].read_bytes() == before + b"\n"
    assert (ready["backup"] / "original.bin").read_bytes() == before


def test_cli_apply(ready, monkeypatch):
    args = ["restore.py", "apply"]
    for key, value in ready.items():
        if key != "command":
            args.extend(["--" + key.replace("_", "-"), str(value)])
    monkeypatch.setattr(sys, "argv", args)
    assert tool.main() == 0
    assert tool.main() == 1


def test_backup_failure_does_not_consume_permit(ready, monkeypatch):
    before = ready["log"].read_bytes()

    def fail(*args):
        raise OSError("backup failed")

    with monkeypatch.context() as patch:
        patch.setattr(tool, "_save", fail)
        with pytest.raises(OSError, match="backup failed"):
            tool.restore(**ready)
    assert ready["log"].read_bytes() == before
    assert tool.restore(**dict(ready, command="inspect"))["status"] == "inspection only"


def test_concurrent_change_before_replace(ready, monkeypatch):
    original_save = tool._save
    log = ready["log"]
    changed = log.read_bytes() + b"changed"

    def change(path, data):
        original_save(path, data)
        if path.name == "candidate":
            log.write_bytes(changed)

    monkeypatch.setattr(tool, "_save", change)
    with pytest.raises(ValueError, match="Attempt consumed"):
        tool.restore(**ready)
    assert log.read_bytes() == changed


def test_no_permit_from_receipt_alone(ready):
    with pytest.raises(ValueError):
        tool.restore(**dict(ready, permit=ready["receipt"]))
    assert not ready["backup"].exists()


def test_wrong_confirmation(ready):
    with pytest.raises(ValueError, match="confirmation"):
        tool.restore(**dict(ready, confirm="0" * 64))
    assert not ready["backup"].exists()


def test_hard_link_refused(ready):
    os.link(ready["log"], ready["log"].with_suffix(".alias"))
    with pytest.raises(ValueError, match="hard links"):
        tool.restore(**ready)
    assert not ready["backup"].exists()
