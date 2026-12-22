from datetime import datetime, timedelta, timezone
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import lifecycle
import publication as pub
from analyzer import build_outputs
from etl import process_records
from review import ReviewError, verify_review_log
from scraper import parse_urlhaus_csv
from test_review import add_decision, live_ioc, setup_reviewer


@pytest.mark.parametrize("ttl", [timedelta(hours=24), timedelta(days=7)])
def test_deadline_is_exclusive(ttl):
    now = datetime.now(timezone.utc)
    for bad in (None, 123, "", "bad", "0001-01-01T00:00:00+10:00",
                now.replace(tzinfo=None).isoformat(), (now + ttl).isoformat(),
                (now - ttl).isoformat()):
        assert lifecycle.deadline(bad, ttl, now) is None
    last = now - ttl + timedelta(microseconds=1)
    assert lifecycle.deadline(last.astimezone(timezone(timedelta(hours=1))).isoformat(),
                              ttl, now) == now + timedelta(microseconds=1)


@pytest.mark.parametrize("status", ["offline", "unknown", ""])
def test_only_online_rows_use_collection_limit(status):
    rows = parse_urlhaus_csv(
        f"1,2020-01-01,https://old.test,{status},test,tags,link\n"
        "2,2020-01-01,https://active.test,online,test,tags,link\n", limit=1)
    assert [row["value"] for row in rows] == ["https://active.test"]


def test_missing_live_collection_time_is_never_invented():
    row = live_ioc()
    del row["collected_at"]
    clean, errors = process_records([row])
    assert not clean and "collected_at" in errors[0]["reason"]


def test_stale_collection_blocks_approval_but_allows_revocation(tmp_path):
    private, registry, log = setup_reviewer(tmp_path)
    row = live_ioc()
    add_decision(row, private, registry, log)
    before = log.read_bytes()
    row["collected_at"] = (lifecycle.utc_now() - timedelta(days=1)).isoformat()
    with pytest.raises(ReviewError, match="fresh live collection"):
        add_decision(row, private, registry, log)
    assert log.read_bytes() == before
    summary = build_outputs([row], tmp_path / "out", "live", [], registry, log,
                            signer=Ed25519PrivateKey.generate)
    assert summary["ineligible_collections"] == 1
    assert summary["blocklist_candidates"] == summary["approved_blocklist_entries"] == 0
    add_decision(row, private, registry, log, "revoke", None)
    assert next(iter(verify_review_log(registry, log).values()))["decision"] == "revoke"


def test_recollection_cannot_renew_approval(tmp_path, monkeypatch):
    private, registry, log = setup_reviewer(tmp_path)
    row = live_ioc()
    now = lifecycle.utc_now()
    old = now - timedelta(days=7)
    monkeypatch.setattr(lifecycle, "utc_now", lambda: old)
    add_decision(dict(row, collected_at=old.isoformat()), private, registry, log)
    before = log.read_bytes()
    monkeypatch.setattr(lifecycle, "utc_now", lambda: now)
    summary = build_outputs([row], tmp_path / "out", "live", [], registry, log,
                            signer=Ed25519PrivateKey.generate)
    assert summary["approvals_needing_review"] == summary["blocklist_candidates"] == 1
    assert summary["approved_blocklist_entries"] == 0
    assert log.read_bytes() == before


@pytest.mark.parametrize("source", ["collection", "approval"])
def test_earliest_expiry_blocks_delivery_inside_manifest_age(tmp_path, monkeypatch, source):
    private, registry, log = setup_reviewer(tmp_path)
    key = Ed25519PrivateKey.generate()
    folder = tmp_path / "feed"
    now = lifecycle.utc_now()
    expiry = now + timedelta(seconds=60)
    row = live_ioc()
    row["collected_at"] = now.isoformat()
    if source == "approval":
        old = expiry - timedelta(days=7)
        monkeypatch.setattr(lifecycle, "utc_now", lambda: old)
        add_decision(dict(row, collected_at=old.isoformat()), private, registry, log)
        monkeypatch.setattr(lifecycle, "utc_now", lambda: now)
    else:
        row["collected_at"] = (expiry - timedelta(hours=24)).isoformat()
        add_decision(row, private, registry, log)
    other = live_ioc("second.test")
    other["collected_at"] = now.isoformat()
    add_decision(other, private, registry, log)
    summary = build_outputs([other, row], folder, "live", [], registry, log, signer=lambda: key)
    assert summary["approved_blocklist_entries"] == 2
    assert summary["blocklist_expires_at"] == expiry.isoformat()
    opts = dict(folder=folder, mode="live", trusted_key=key.public_key(),
                state=tmp_path / "state", max_age_seconds=300)
    digest = pub._hash((folder / pub.MANIFEST).read_bytes())
    pub.initialise_state(**opts, expected_sha256=digest)
    monkeypatch.setattr(lifecycle, "utc_now", lambda: expiry)
    with pytest.raises(ValueError, match="blocklist expired"):
        pub.read_snapshot(**opts)
    assert json.loads(pub.inspect_feed(**opts)[0])["iocs"] == [other, row]


@pytest.mark.parametrize("summary", [None, {}, {"blocklist_expires_at": "invalid"}])
def test_nonempty_list_requires_signed_deadline(summary):
    with pytest.raises(ValueError, match="deadline"):
        lifecycle.check_delivery(summary, lifecycle.utc_now())
