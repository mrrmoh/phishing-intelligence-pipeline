# Phishing Intelligence Pipeline

A Python project demonstrating collection, validation, normalization, provenance tracking, and analyst-oriented processing of phishing indicators of compromise (IOCs).

> **Safety notice:** This project is for defensive research and education. Observed indicators are not automatically considered malicious. The pipeline does not promote an IOC into the approved blocklist unless the record carries both explicit analyst approval and verified-malicious status. The current repository does not provide an authenticated analyst approval workflow or deploy blocklists.

## Features

- Explicit `sample` and `live` collection modes; sample mode is the safe default.
- Bounded URLhaus CSV collection with timeouts, redirect rejection, and response-size limits.
- URL, domain, and IP validation, normalization, and deduplication.
- UTC-normalized source timestamps and source-record provenance when supplied.
- Separate observed IOC feed, blocklist candidates, and approved blocklist outputs.
- Rejected-record reporting and staged output-file writes.
- Automated tests, dependency auditing, Bandit checks, and CodeQL analysis.
- Dependabot monitoring for Python dependencies and GitHub Actions.

## Requirements

Python 3.10 or newer.

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

## Run

Sample mode uses synthetic reserved domains and is the default:

```bash
python main.py --mode sample
```

Live mode retrieves URLhaus CSV data:

```bash
python main.py --mode live
```

Live collection uses explicit timeouts and a 5 MiB response limit. Redirects are not followed. A collection failure returns a non-zero exit code; it does not silently fall back to sample data. External service availability, access requirements, and source terms apply.

## Outputs

The default output directory is `warehouse/`:

- `ioc_feed.json`: observed, provenance-labelled IOC records.
- `blocklist_candidates.json`: records explicitly marked for analyst review.
- `approved_blocklist.txt`: only records marked both `analyst_status=approved` and `status=verified_malicious`.
- `threat_summary.json`: aggregate counts.
- `rejected_records.json`: records rejected during validation.

The pipeline stages serialized output files before replacing destinations. Each individual replacement is atomic; the complete set of multiple output files is not a single transaction.

Risk scores and confidence remain unset until a calibrated, evidence-backed scoring method is implemented. Heuristic risk factors are informational and are not proof of maliciousness.

## Tests and security checks

Run the local test suite:

```bash
pytest -q
```

The GitHub Actions workflow also runs `pip-audit` against runtime dependencies, Bandit against selected Python files, the sample pipeline, and artifact upload. CodeQL performs scheduled and change-triggered static analysis. These checks reduce risk but do not prove the application is secure.

## Data handling and responsible use

- Treat live-source records as unverified observations until independently reviewed.
- Timestamp normalization checks syntax and timezone handling; it does not prove that source timestamps are truthful.
- Do not visit or resolve suspicious URLs as part of routine processing.
- Do not deploy generated blocklists directly to production.
- The repository does not yet provide authenticated reviewer identity, an auditable approval trail, or automated blocklist deployment.
- Respect source terms, rate limits, and applicable laws.

## Project structure

```text
.
├── .github/workflows/
├── data/sample/sample_iocs.json
├── schemas/ioc-feed.schema.json
├── tests/test_pipeline.py
├── analyzer.py
├── etl.py
├── main.py
├── scraper.py
├── requirements.txt
├── requirements-dev.txt
└── warehouse/
```

See [LOCAL_REVIEW.md](LOCAL_REVIEW.md) for implementation evidence, verification status, and known limitations.

## License

MIT. See `LICENSE`.
