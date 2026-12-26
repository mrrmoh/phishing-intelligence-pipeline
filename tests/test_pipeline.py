import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Make repository-root modules importable when pytest is invoked from any working directory.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from jsonschema import Draft202012Validator, FormatChecker

from scraper import (
    CollectionError,
    URLHAUS_CSV_URL,
    fetch_live_records,
    parse_urlhaus_csv,
    load_sample_records,
)
from etl import process_records, enrich_records
from analyzer import build_outputs


class FakeResponse:
    def __init__(self, chunks, headers=None, status_code=200):
        self.chunks = chunks
        self.headers = headers or {}
        self.status_code = status_code

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size):
        yield from self.chunks


def test_urlhaus_csv_uses_threat_column_not_tags():
    csv_text = '# comment\n123,2026-01-01 00:00:00,https://bad.test/a,online,malware,tag-a,https://urlhaus.abuse.ch/url/123/,reporter\n'
    rows = parse_urlhaus_csv(csv_text)
    assert len(rows) == 1
    assert rows[0]["threat"] == "malware"
    assert rows[0]["data_origin"] == "live"


def test_sample_data_is_explicitly_sample():
    records = load_sample_records()
    assert records
    assert all(r["data_origin"] == "sample" for r in records)


def test_normalises_and_deduplicates_urls():
    records = [
        {"type":"url","value":"HTTPS://Example.TEST/path","source":{"name":"fixture"},"data_origin":"sample"},
        {"type":"url","value":"https://example.test/path","source":{"name":"fixture"},"data_origin":"sample"},
    ]
    clean, rejected = process_records(records)
    assert not rejected
    assert len(clean) == 1
    assert clean[0]["value"] == "https://example.test/path"


def test_rejects_credentials_and_invalid_urls():
    records = [
        {"type":"url","value":"https://user:pass@example.test/","source":{"name":"x"},"data_origin":"sample"},
        {"type":"url","value":"javascript:alert(1)","source":{"name":"x"},"data_origin":"sample"},
    ]
    clean, rejected = process_records(records)
    assert clean == []
    assert len(rejected) == 2


def test_invalid_ip_is_rejected():
    clean, rejected = process_records([{"type":"ip","value":"999.1.1.1","source":{"name":"x"},"data_origin":"sample"}])
    assert not clean and len(rejected) == 1


def test_analyzer_never_promotes_observed_to_approved(tmp_path):
    records = enrich_records([{
        "type":"domain","value":"demo.test","source":{"name":"sample","url":None},
        "data_origin":"sample","collected_at":"2026-01-01T00:00:00+00:00"
    }])
    build_outputs(records, tmp_path, "sample")
    assert (tmp_path / "approved_blocklist.txt").read_text() == ""
    candidates = json.loads((tmp_path / "blocklist_candidates.json").read_text())
    assert len(candidates) == 1
    assert candidates[0]["value"] == "demo.test"


def test_feed_metadata_and_count(tmp_path):
    records = enrich_records([{
        "type":"domain","value":"demo.test","source":{"name":"sample","url":None},
        "data_origin":"sample","collected_at":"2026-01-01T00:00:00+00:00"
    }])
    build_outputs(records, tmp_path, "sample")
    feed = json.loads((tmp_path / "ioc_feed.json").read_text())
    assert feed["schema_version"] == "1.0.0"
    assert feed["feed_metadata"]["feed_name"] == "Threat Intelligence Pipeline"
    assert feed["feed_metadata"]["record_count"] == 1
    assert len(feed["iocs"]) == 1


def test_mutable_status_fields_never_promote_iocs(tmp_path):
    records = [
        {"value":"pending.test","type":"domain","data_origin":"live","analyst_status":"approved","status":"unverified"},
        {"value":"not-approved.test","type":"domain","data_origin":"live","analyst_status":"pending_review","status":"verified_malicious"},
        {"value":"forged-approval.test","type":"domain","data_origin":"live","analyst_status":"approved","status":"verified_malicious"},
    ]
    from datetime import datetime, timezone
    for record in records:
        record["collected_at"] = datetime.now(timezone.utc).isoformat()
    build_outputs(records, tmp_path, "live", signer=Ed25519PrivateKey.generate)
    assert (tmp_path / "approved_blocklist.txt").read_text(encoding="utf-8") == ""
    assert len(json.loads((tmp_path / "blocklist_candidates.json").read_text(encoding="utf-8"))) == 3

def test_generated_feed_matches_json_schema(tmp_path):
    records = enrich_records([{
        "type":"domain","value":"schema-example.test",
        "source":{"name":"sample","url":None},
        "data_origin":"sample","collected_at":"2026-01-01T00:00:00+00:00"
    }])
    build_outputs(records, tmp_path, "sample")
    feed = json.loads((tmp_path / "ioc_feed.json").read_text(encoding="utf-8"))
    schema = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "ioc-feed.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(feed)


def test_enrichment_preserves_source_threat_label():
    clean, rejected = process_records([{
        "type": "url", "value": "https://example.test/path",
        "threat": "malware_download",
        "source": {"name": "URLhaus", "url": "https://urlhaus.abuse.ch/"},
        "data_origin": "live",
        "collected_at": "2026-01-01T00:00:00+00:00"
    }])
    assert not rejected
    enriched = enrich_records(clean)
    assert enriched[0]["threat"] == "malware_download"


def test_domain_validation_rejects_malformed_labels_and_ip_literals():
    records = [
        {"type": "domain", "value": "-bad.example", "source": {"name": "x"}, "data_origin": "sample"},
        {"type": "domain", "value": "bad..example", "source": {"name": "x"}, "data_origin": "sample"},
        {"type": "domain", "value": "192.0.2.1", "source": {"name": "x"}, "data_origin": "sample"},
        {"type": "domain", "value": "bad_name.example", "source": {"name": "x"}, "data_origin": "sample"},
    ]
    clean, rejected = process_records(records)
    assert clean == []
    assert len(rejected) == len(records)


def test_domain_validation_accepts_idna_and_normalises_case():
    records = [{"type": "domain", "value": "BÜCHER.Example.", "source": {"name": "x"}, "data_origin": "sample"}]
    clean, rejected = process_records(records)
    assert not rejected
    assert clean[0]["value"] == "xn--bcher-kva.example"


def test_ipv6_url_is_preserved_with_brackets():
    records = [{"type": "url", "value": "https://[2001:db8::1]:8443/path", "source": {"name": "x"}, "data_origin": "sample"}]
    clean, rejected = process_records(records)
    assert not rejected
    assert clean[0]["value"] == "https://[2001:db8::1]:8443/path"


def test_live_collection_streams_with_timeouts_and_disables_redirects():
    csv_body = b'1,2026-01-01,https://bad.test/,online,malware,tags,https://urlhaus.abuse.ch/url/1/,reporter\\n'
    response = FakeResponse([csv_body])
    with patch("scraper.requests.get", return_value=response) as get:
        records = fetch_live_records()
    assert len(records) == 1
    get.assert_called_once()
    assert get.call_args.kwargs["stream"] is True
    assert get.call_args.kwargs["allow_redirects"] is False
    assert get.call_args.kwargs["timeout"] == (5, 20)


def test_live_collection_rejects_declared_oversized_response():
    response = FakeResponse([], headers={"Content-Length": "101"})
    with patch("scraper.requests.get", return_value=response):
        with pytest.raises(CollectionError, match="size limit"):
            fetch_live_records(max_bytes=100)


def test_live_collection_rejects_streamed_oversized_response():
    response = FakeResponse([b"x" * 60, b"y" * 50])
    with patch("scraper.requests.get", return_value=response):
        with pytest.raises(CollectionError, match="size limit"):
            fetch_live_records(max_bytes=100)


def test_live_collection_refuses_redirects():
    response = FakeResponse([], status_code=302)
    with patch("scraper.requests.get", return_value=response):
        with pytest.raises(CollectionError, match="redirect"):
            fetch_live_records()


def test_urlhaus_parser_requires_positive_limit():
    with pytest.raises(ValueError, match="positive"):
        parse_urlhaus_csv("", limit=0)


def test_build_outputs_writes_rejected_records_with_other_artifacts(tmp_path):
    rejected = [{"record": "2", "reason": "invalid IOC"}]
    build_outputs([], tmp_path, "sample", rejected_records=rejected)
    assert json.loads((tmp_path / "rejected_records.json").read_text(encoding="utf-8")) == rejected


def test_serialization_failure_preserves_existing_outputs_and_creates_no_temps(tmp_path):
    from unittest.mock import patch
    import analyzer

    existing = tmp_path / "ioc_feed.json"
    existing.write_text("previous-good-output", encoding="utf-8")
    with patch("analyzer.json.dumps", side_effect=TypeError("cannot serialize")):
        with pytest.raises(TypeError, match="cannot serialize"):
            build_outputs([], tmp_path, "sample")
    assert existing.read_text(encoding="utf-8") == "previous-good-output"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["ioc_feed.json"]


def test_urlhaus_parser_preserves_source_record_id_and_normalizes_timestamp():
    rows = parse_urlhaus_csv(
        "123,2026-01-01 00:00:00,https://bad.test/,online,malware,tags,https://urlhaus.abuse.ch/url/123/,reporter\\n"
    )
    assert rows[0]["source_record_id"] == "123"
    clean, rejected = process_records(rows)
    assert not rejected
    assert clean[0]["first_seen"] == "2026-01-01T00:00:00+00:00"


@pytest.mark.parametrize("timestamp", ["not-a-date", "2026-13-01 00:00:00", "2026-01-01"])
def test_invalid_first_seen_timestamps_are_rejected(timestamp):
    records = [{
        "type": "domain", "value": "bad-date.test", "source": {"name": "test"},
        "data_origin": "sample", "first_seen": timestamp,
    }]
    clean, rejected = process_records(records)
    assert clean == []
    assert len(rejected) == 1
    assert "first_seen" in rejected[0]["reason"]


@pytest.mark.parametrize("timestamp", ["not-a-date", "2026-01-01T00:00:00", "2026-13-01T00:00:00Z"])
def test_invalid_or_timezone_naive_collection_timestamps_are_rejected(timestamp):
    records = [{
        "type": "domain", "value": "bad-collection-date.test", "source": {"name": "test"},
        "data_origin": "sample", "collected_at": timestamp,
    }]
    clean, rejected = process_records(records)
    assert clean == []
    assert len(rejected) == 1
    assert "collected_at" in rejected[0]["reason"]


def test_valid_timestamp_offsets_are_normalized_to_utc_and_provenance_survives():
    records = [{
        "type": "domain", "value": "timestamp.test", "source": {"name": "test"},
        "data_origin": "live", "source_record_id": "urlhaus-42",
        "first_seen": "2026-01-01T03:00:00+03:00",
        "collected_at": "2026-01-01T04:00:00+03:00",
    }]
    clean, rejected = process_records(records)
    assert not rejected
    enriched = enrich_records(clean)
    assert enriched[0]["source_record_id"] == "urlhaus-42"
    assert enriched[0]["first_seen"] == "2026-01-01T00:00:00+00:00"
    assert enriched[0]["collected_at"] == "2026-01-01T01:00:00+00:00"
