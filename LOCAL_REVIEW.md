# Implementation and verification review

## Repository status
The current `main` branch includes the implementation and hardening changes merged through pull request #5. This document records verified capabilities and known gaps; it is not a certification of production readiness.

## Implemented
- Explicit `sample` and `live` collection modes. Live collection failures do not silently fall back to sample data.
- URLhaus CSV field mapping: date added=row[1], URL=row[2], threat=row[4], tags=row[5].
- URL, domain and IP IOC validation, normalisation and deduplication.
- Domain validation includes IDNA conversion, DNS label syntax/length checks, and rejection of IP literals supplied as domains.
- URL validation rejects non-HTTP(S) schemes and embedded credentials, validates ports and preserves bracketed IPv6 URL hosts.
- Provenance-labelled IOC feed and JSON Schema v1.0.0.
- Separate observed feed, analyst candidates and approved blocklist outputs.
- Approved blocklist output requires both `analyst_status=approved` and `status=verified_malicious`.
- GitHub Actions CI installs development dependencies, runs tests, audits runtime dependencies with `pip-audit`, runs Bandit, executes sample mode and uploads sample artifacts.
- GitHub Actions are pinned to immutable commit SHAs; checkout credentials are not persisted.
- Dependabot is configured for weekly pip and GitHub Actions update pull requests.
- Synthetic examples use reserved `.test` domains and documentation IP space.

## Verification evidence
- PR #1 merged the pipeline hardening baseline; main workflow run #24 passed.
- PR #2 strengthened IOC validation and added tests for malformed domains, IDNA normalisation and IPv6 URL handling; its CI passed.
- PR #3 pinned GitHub Actions to immutable commit SHAs; its main-branch CI passed.
- PR #4 added weekly Dependabot monitoring.
- PR #5 added dependency and static Python security audits. Its pull-request CI completed successfully, including tests, `pip-audit`, Bandit, sample execution and artifact upload.
- PR #5 was merged as commit `902d22fa7281d3c9ab14b39d5e32dfc8c1842ee6`; main-branch workflow run #40 passed all steps, including tests, dependency audit, Bandit, sample pipeline and artifact upload.
- The current test suite contains 13 tests.

- URLhaus source record IDs are retained, and source timestamps are validated and normalized to UTC. This checks timestamp syntax and timezone handling, not the truthfulness of the source data.\n\n## Known limitations
- CI validates sample mode only; it does not prove that live URLhaus collection works end to end.
- No calibrated risk score or confidence is emitted.
- Brand-name matching is a weak heuristic and is not evidence of maliciousness.
- Analyst approval fields are not backed by an authenticated review workflow or tamper-evident audit trail.
- The project has not undergone a full independent secret scan, penetration test or Windows validation.
- Dependency and static-analysis tools cover known dependency advisories and selected Python security patterns; they do not prove the application is secure.
- No automated blocklist deployment is configured or recommended.

## Safe-use guidance
Treat collected indicators as unverified observations until independently reviewed. Do not visit suspicious URLs as part of routine processing. Do not deploy generated blocklists directly to production. Confirm live-source availability, source terms, data quality and operational safeguards before any real-world use.

## Repository protection
The repository owner reports that branch protection has been configured for `main`. Verify the selected required status-check name against the current workflow if the workflow is renamed.
