# Implementation and verification review

## Repository status
- The hardening baseline was merged into `main` by pull request #1.
- The merged main-branch commit passed GitHub Actions run #24.
- This document describes the current implementation and its verified scope.

## Implemented
- Explicit sample/live collection modes; live failures do not silently fall back.
- URLhaus CSV mapping: dateadded=row[1], URL=row[2], threat=row[4], tags=row[5].
- URL, domain and IP processing, normalisation and deduplication.
- Provenance-labelled IOC feed and JSON Schema v1.0.0.
- Separate observed feed, analyst candidates and approved blocklist.
- Approved blocklist requires both analyst_status=approved and status=verified_malicious.
- CI installs development dependencies, runs pytest, executes sample mode and uploads artifacts.
- Synthetic examples use reserved .test domains and documentation IP space.

## Verification evidence
- GitHub Actions run #23 passed for feature commit f2ab672cd412baf35e9cadd63c19c301f56c0d47.
- GitHub Actions run #24 passed on main merge commit 4ce1d6329ca88e9bcc85ea6b262a0d4c18f117b7.
- Run #24 completed dependency installation, test execution, sample pipeline and artifact upload.
- The current CI suite contains 10 tests.

## Known limitations
- CI validates sample mode only; it does not prove that live URLhaus collection works.
- No calibrated risk score or confidence is emitted.
- Brand-name matching is a weak heuristic and is not evidence of maliciousness.
- Analyst approval fields are not backed by an authenticated review workflow or tamper-evident audit trail.
- Domain validation is basic and should be strengthened before relying on the feed in automated controls.
- GitHub Actions are version-tagged rather than pinned to immutable commit SHAs.
- Main branch protection is currently disabled.
- No complete independent secret scan, dependency audit, penetration test, or Windows validation has been completed.

## Safe-use guidance
Treat all collected indicators as unverified observations until independently reviewed. Do not deploy generated blocklists directly to production. Live-source availability, source terms, and data quality must be checked before operational use.
