# Implementation and verification review

## Repository status

This document records the implementation currently present on `main`, the verification evidence available from GitHub Actions, and the remaining limitations. It is not a certification of production readiness.

## Implemented capabilities

- Explicit `sample` and `live` collection modes. Sample mode is the default; live collection failures do not silently fall back to sample data.
- URLhaus CSV parsing with source attribution, source record IDs, and source timestamps.
- Bounded live HTTP collection: explicit connect/read timeouts, redirects disabled, a 5 MiB response ceiling, streamed byte checks, and UTF-8 validation.
- URL, domain, and IP IOC validation, normalization, and deduplication.
- Domain validation includes IDNA conversion, DNS label syntax/length checks, and rejection of IP literals supplied as domains.
- URL validation rejects non-HTTP(S) schemes and embedded credentials, validates ports, and preserves bracketed IPv6 URL hosts.
- Timestamp syntax and timezone validation. Accepted timestamps are normalized to UTC; URLhaus `dateadded` values are interpreted as UTC.
- Source record IDs are retained through normalization and enrichment when supplied.
- Provenance-labelled IOC feed and JSON Schema v1.0.0.
- Separate observed feed, blocklist-candidate output, approved blocklist output, threat summary, and rejected-record output.
- Blocklist promotion is driven by Ed25519-signed analyst decisions in a hash-linked audit log; mutable IOC status fields alone cannot promote records.
- Signed approvals bind a reviewer key, IOC fingerprint, verdict, evidence reference, rationale, timestamp, and previous audit-event hash. Latest decision wins; revocation removes an approval.
- Sample-origin IOCs cannot receive signed review decisions or enter the approved blocklist.
- Reviewer public keys are maintained in a trusted registry; Ed25519 private keys are generated locally, encrypted with a passphrase, and excluded from version control.
- The review CLI can independently verify the complete signed audit chain and report its current decision summary; CI runs this verification on every change.
- Output content is serialized and staged before destination files are replaced. Replacement is atomic per file, not transactional across the complete set of artifacts.
- GitHub Actions CI runs tests, `pip-audit` against runtime dependencies, Bandit against the selected Python files, the sample pipeline, and artifact upload.
- GitHub Actions are pinned to immutable commit SHAs; checkout credentials are not persisted.
- Dependabot is configured for weekly pip and GitHub Actions update pull requests.
- CodeQL static analysis is configured for Python, including pull requests, pushes to `main`, scheduled scans, and manual runs.
- Synthetic examples use reserved `.test` domains and documentation IP space.

## Verification evidence

- PR #1 established the pipeline hardening baseline and its main-branch CI passed.
- PR #2 strengthened IOC validation, including IDNA, DNS label, URL credential/port, and IPv6 handling.
- PR #3 pinned GitHub Actions to immutable commit SHAs.
- PR #4 added weekly Dependabot monitoring.
- PR #5 added dependency auditing with `pip-audit` and static Python checks with Bandit.
- PR #12 refreshed the initial implementation review documentation.
- PR #13 added CodeQL analysis; its pull-request and post-merge workflows passed.
- PR #14 bounded live URLhaus collection with timeouts, redirect rejection, response-size limits, and decoding checks.
- PR #15 staged output artifacts before replacing existing files and added failure-path tests.
- PR #16 validated source timestamps, normalized accepted values to UTC, retained URLhaus source record IDs, and added regression tests.
- On the PR #16 head commit, Python CI passed with 28 tests; `pip-audit`, Bandit, sample execution, and artifact upload completed successfully. CodeQL also passed on the PR head.
- After PR #16 was merged as `b587ddf6025c3ebca56ef0ff3c17c007c1dc7558`, both main-branch workflows passed: Python CI completed with 28 tests, dependency audit, Bandit, sample execution, and artifact upload; post-merge CodeQL analysis also succeeded.

## Known limitations and operational gaps

- CI exercises sample mode. It does not prove that live URLhaus collection works end to end against the current external service.
- Live-source availability, access requirements, terms, and data quality must be confirmed before operational use.
- Timestamp validation checks syntax and timezone handling; it does not establish that source timestamps are truthful.
- No calibrated risk score or confidence is emitted.
- Brand-name matching is a weak heuristic and is not evidence of maliciousness.
- The signed-review implementation establishes key-based attribution and integrity, but a registered reviewer ID is not independent proof of a person's real-world identity. Maintainers must verify identity and key ownership out of band.
- The hash chain detects edits and middle-entry deletion but cannot detect truncation of the final tail by itself. Preserve protected Git history and external checkpoints/backups.
- Independent human review is only enforced if `main` branch protection requires an approving review from a different trusted account; this setting must be verified in GitHub.
- A stale local audit-log lock after a crash requires manual investigation before removal.
- Output files are replaced atomically one at a time; an operating-system failure during a multi-file replacement can leave artifacts from different generations.
- The project has not undergone a full independent penetration test, comprehensive secret review, or Windows validation.
- Dependency and static-analysis tools cover known dependency advisories and selected Python security patterns; they do not prove the application is secure.
- No automated blocklist deployment is configured or recommended.

## Signed review verification status

PR #18 added signed analyst decisions and passed pull-request and post-merge Python CI and CodeQL checks. PR #19 added passphrase-encrypted reviewer keys and CLI signing coverage; its pull-request and post-merge checks passed. PR #20 added a standalone audit verification command and CI enforcement; its pull-request and post-merge Python CI and CodeQL checks passed. Python CI completed with 41 tests, a clean dependency audit, Bandit, signed-log verification, and sample-artifact generation.

## Safe-use guidance

Treat collected indicators as unverified observations until independently reviewed. Do not visit or resolve suspicious URLs as part of routine processing. Do not deploy generated blocklists directly to production. Require out-of-band reviewer identity validation, registered signing keys, signed decisions, and an independent GitHub pull-request approval before promoting indicators into operational controls. Respect source terms, rate limits, and applicable laws.

## Repository protection

The repository owner reports that branch protection has been configured for `main`. Verify the selected required status-check name against the current workflow if the workflow is renamed.
