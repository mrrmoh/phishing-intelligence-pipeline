# Phishing Intelligence Pipeline

A Python project demonstrating collection, validation, normalisation and analyst-oriented processing of phishing indicators of compromise (IOCs).

> **Safety notice:** This project is for defensive research and education. Observed indicators are not automatically considered malicious. The pipeline never promotes an IOC into the approved blocklist without explicit analyst status and verification.

## Features

- Explicit `sample` and `live` collection modes.
- URLhaus CSV parsing with source attribution.
- URL, domain and IP validation.
- Normalisation and deduplication.
- IOC feed with schema version, normalized UTC timestamps and source-record provenance when supplied.
- Separate observed feed, blocklist candidates and approved blocklist.
- Automated tests and GitHub Actions workflow.

## Requirements

Python 3.10 or newer.

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

## Run

Sample mode is the safe default and uses synthetic reserved domains:

```bash
python main.py --mode sample
```

Live mode retrieves recent URLhaus CSV data. Network availability and source terms apply:

```bash
python main.py --mode live
```

Live collection failure returns a non-zero exit code. It does not silently fall back to sample data.

## Outputs

- `warehouse/ioc_feed.json`: observed, provenance-labelled IOC records.
- `warehouse/blocklist_candidates.json`: records explicitly marked for analyst review.
- `warehouse/approved_blocklist.txt`: only verified malicious records explicitly marked approved.
- `warehouse/threat_summary.json`: aggregate counts.
- `warehouse/rejected_records.json`: validation failures.

Risk scores and confidence are left unset until a calibrated, evidence-backed scoring method is implemented. Heuristic risk factors are informational and are not proof of maliciousness.

## Tests

```bash
pytest -q
```

## Data handling and responsible use

- Sample data uses reserved `.test` domains and documentation IP space.
- Treat live-source records as unverified observations until independently reviewed.
- Do not deploy generated blocklists directly to production without analyst approval.
- Respect source terms, rate limits and applicable laws.
- Do not visit or resolve suspicious URLs as part of routine processing.

## Project structure

```text
.
├── .github/workflows/python-app.yml
├── data/sample/sample_iocs.json
├── schemas/ioc-feed.schema.json
├── tests/test_pipeline.py
├── analyzer.py
├── etl.py
├── main.py
├── scraper.py
├── requirements.txt
└── warehouse/
```

## License

MIT. See `LICENSE`.
