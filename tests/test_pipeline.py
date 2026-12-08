import json
import sys
from pathlib import Path

# Make repository-root modules importable when pytest is invoked from any working directory.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from jsonschema import Draft202012Validator, FormatChecker

from scraper import parse_urlhaus_csv, load_sample_records
from etl import process_records, enrich_records
from analyzer import build_outputs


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
    assert json.loads((tmp_path / "blocklist_candidates.json").read_text()) == []


def test_feed_metadata_and_count(tmp_path):
    records = enrich_records([{
        "type":"domain","value":"demo.test","source":{"name":"sample","url":None},
        "data_origin":"sample","collected_at":"2026-01-01T00:00:00+00:00"
    }])
    build_outputs(records, tmp_path, "sample")
    feed = json.loads((tmp_path / "ioc_feed.json").read_text())
    assert feed["schema_version"] == "1.0.0"
    assert feed["feed_metadata"]["record_count"] == 1
    assert len(feed["iocs"]) == 1


def test_blocklist_requires_both_analyst_approval_and_verification(tmp_path):
    records = [
        {"value":"pending.test","type":"domain","data_origin":"live","analyst_status":"approved","status":"unverified"},
        {"value":"not-approved.test","type":"domain","data_origin":"live","analyst_status":"pending_review","status":"verified_malicious"},
        {"value":"approved.test","type":"domain","data_origin":"live","analyst_status":"approved","status":"verified_malicious"},
    ]
    build_outputs(records, tmp_path, "live")
    assert (tmp_path / "approved_blocklist.txt").read_text(encoding="utf-8") == "approved.test\n"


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
