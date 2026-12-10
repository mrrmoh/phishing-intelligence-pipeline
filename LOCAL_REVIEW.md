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
- The review CLI can independently verify the complete signed audit chain and report its current decision summary; CI runs this verification on every change.\n- The checkpoint CLI creates Ed25519-signed checkpoints containing the audit event count, chain tip, repository, commit SHA, and UTC creation time. Verification checks the signature against a separately provisioned public key and confirms the checkpoint chain tip remains at its original sequence in the current valid log.
- Output content is serialized and staged before destination files are replaced. Replacement is atomic per file, not transactional across the complete set of artifacts.
- GitHub Actions CI runs tests, `pip-audit` against runtime dependencies, Bandit against the selected Python files, the sample pipeline, and artifact upload. Checkpoint creation and verification behavior is covered by automated tests.
- GitHub Actions are pinned to immutable commit SHAs; checkout credentials are not persisted.
- Dependabot is configured for weekly pip and GitHub Actions update pull requests.
- CodeQL static analysis is configured for Python, including pull requests, pushes to `main`, scheduled scans, and manual runs.
- Synthetic examples use reserved `.test` domains and documentation IP space.

## Verification evidence

The following results are recorded from the repository's recent pull-request and main-branch GitHub Actions runs:

- PR #18 introduced signed analyst decisions, a trusted public-key registry, and the hash-linked review event log. Its Python CI and CodeQL checks passed on the pull request and after merge.
- PR #19 added passphrase-encrypted Ed25519 private keys and interactive passphrase handling. Its Python CI and CodeQL checks passed on the pull request and after merge. The dependency audit was clean after the cryptography dependency update.
- PR #20 added standalone signed audit-log verification and CI enforcement. Its Python CI and CodeQL checks passed on the pull request and after merge.
- PR #21 aligned the README and review guidance with the signed-review architecture. Its pull-request and post-merge Python and CodeQL checks passed; post-merge Python CI completed with 41 tests and a clean dependency audit.
- PR #22 documented external checkpoint preservation and corrected stale signed-review guidance. Its pull-request Python and CodeQL checks passed; post-merge Python and CodeQL checks also passed.
- PR #23 added `checkpoint.py`, a dedicated encrypted Ed25519 checkpoint key workflow, signed checkpoint creation, and verification against a separately provisioned trusted public key. Verification checks repository identity and proves the checkpoint chain tip remains at its recorded sequence in the current verified log. The pull-request and post-merge Python and CodeQL checks passed. Post-merge Python CI completed with **49 tests**, a clean `pip-audit` result, Bandit, signed-review verification, sample pipeline execution, and artifact upload.

These are point-in-time checks of the commits tested. They do not establish live-source reliability, reviewer identity, operational monitoring, configured immutable storage, or production suitability.

## Known limitations and operational gaps

- CI exercises sample mode. It does not prove that live URLhaus collection works end to end against the current external service.
- Live-source availability, access requirements, terms, and data quality must be confirmed before operational use.
- Timestamp validation checks syntax and timezone handling; it does not establish that source timestamps are truthful.
- No calibrated risk score or confidence is emitted.
- Brand-name matching is a weak heuristic and is not evidence of maliciousness.
- The signed-review implementation establishes key-based attribution and integrity, but a registered reviewer ID is not independent proof of a person's real-world identity. Maintainers must verify identity and key ownership out of band.
- A signed checkpoint can detect tail truncation only when the checkpoint file and trusted public key are retained independently of the repository and the verifier uses the independently provisioned key. The CLI does not configure remote storage, immutability, or retention controls. No checkpoint signing key has been provisioned and no external checkpoint has yet been created or archived for this repository.
- Independent human review is only enforced if `main` branch protection requires an approving review from a different trusted account; this setting must be verified in GitHub.
- A stale local audit-log lock after a crash requires manual investigation before removal.
- Output files are replaced atomically one at a time; an operating-system failure during a multi-file replacement can leave artifacts from different generations.
- The project has not undergone a full independent penetration test, comprehensive secret review, or Windows validation.
- Dependency and static-analysis tools cover known dependency advisories and selected Python security patterns; they do not prove the application is secure.
- No automated blocklist deployment is configured or recommended.
- No operational reviewer key has been provisioned in the repository; `reviewers.json` and `review_events.jsonl` remain unpopulated until a reviewer is independently validated and onboarded.

## Reviewer onboarding status

Do not generate or register an operational reviewer key until an actual reviewer has been identified and their identity and key ownership can be verified out of band. Generate the encrypted private key on that reviewer's trusted device. Keep the private key and passphrase outside the repository and outside chat. Register only the public key through a separately reviewed pull request. Require an independent GitHub approval for changes to the trusted reviewer registry and signed review log.

## Safe-use guidance

Treat collected indicators as unverified observations until independently reviewed. Do not visit or resolve suspicious URLs as part of routine processing. Do not deploy generated blocklists directly to production. Require out-of-band reviewer identity validation, registered signing keys, signed decisions, and an independent GitHub pull-request approval before promoting indicators into operational controls. Respect source terms, rate limits, and applicable laws.

## Repository protection

The repository owner reports that branch protection has been configured for `main`. The exact required review count, independence of approvers, stale-review dismissal, and required status-check names have not been independently verified through the available GitHub connection. Confirm these settings in the repository's branch protection or ruleset configuration.
