"""Synthetic publication checks. Never contact a live feed."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import main
import publication as pub
from analyzer import build_outputs
from test_review import add_decision, live_ioc, setup_reviewer


@pytest.fixture
def live(tmp_path):
    key, registry, log = setup_reviewer(tmp_path)
    ioc = live_ioc()
    add_decision(ioc, key, registry, log)
    folder = tmp_path / "out"
    build_outputs([ioc], folder, "live", reviewer_registry_path=registry, review_log_path=log)
    assert pub.read_snapshot(folder, "live", 300)[pub.BLOCKLIST] == b"malicious-example.test\n"
    return folder


def unavailable(folder):
    assert not (folder / pub.MANIFEST).exists()
    assert not (folder / pub.LOCK).exists()
    assert not list(folder.glob(".publish-*"))
    approved = folder / pub.BLOCKLIST
    assert not approved.exists() or approved.read_bytes() == b""
    with pytest.raises(ValueError):
        pub.read_snapshot(folder, "live", 300)


def test_collection_outage_invalidates_previous_approval(live, monkeypatch):
    def outage(mode):
        assert (live / pub.BLOCKLIST).read_bytes() == b""
        with pytest.raises(ValueError, match="locked"):
            pub.read_snapshot(live, "live", 300)
        raise main.CollectionError("synthetic outage")

    monkeypatch.setattr(main, "collect_records", outage)
    assert main.run_pipeline("live", live) == 1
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
        pub.read_snapshot(live, "live", 300)


@pytest.mark.parametrize("seconds", [-900, 900])
def test_future_and_expired(live, seconds):
    path = live / pub.MANIFEST
    record = json.loads(path.read_bytes())
    record["generated_at"] = (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()
    path.write_bytes(pub._encode(record))
    with pytest.raises(ValueError, match="expired"):
        pub.read_snapshot(live, "live", 300)


def test_competing_writer_and_reader_refused(live):
    lock = live / pub.LOCK
    lock.write_bytes(b"busy")
    assert main.run_pipeline("sample", live) == 1
    with pytest.raises(ValueError, match="locked"):
        pub.read_snapshot(live, "live", 300)
    assert lock.read_bytes() == b"busy"


def test_concurrent_new_generation_detected(live, monkeypatch):
    read = pub._read

    def change(path):
        data = read(path)
        if path.name == pub.BLOCKLIST:
            monkeypatch.setattr(pub, "_read", read)
            build_outputs([], live, "live")
        return data

    monkeypatch.setattr(pub, "_read", change)
    with pytest.raises(ValueError, match="changed"):
        pub.read_snapshot(live, "live", 300)


def test_wrong_mode_and_mixed_input(live):
    with pytest.raises(ValueError):
        pub.read_snapshot(live, "sample", 300)
    with pytest.raises(ValueError, match="origin"):
        build_outputs([live_ioc()], live, "sample")
    unavailable(live)


def test_missing_artifact(live):
    (live / "threat_summary.json").unlink()
    with pytest.raises(ValueError):
        pub.read_snapshot(live, "live", 300)


def test_malformed_manifest(live):
    (live / pub.MANIFEST).write_bytes(b'{"version":')
    with pytest.raises(ValueError):
        pub.read_snapshot(live, "live", 300)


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
    snapshot = pub.read_snapshot(live, "live", 300)
    (live / pub.BLOCKLIST).write_bytes(b"changed.test\n")
    assert snapshot[pub.BLOCKLIST] == b"malicious-example.test\n"


def test_interrupted_collection(live, monkeypatch):
    def interrupt(mode):
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "collect_records", interrupt)
    with pytest.raises(KeyboardInterrupt):
        main.run_pipeline("live", live)
    unavailable(live)
