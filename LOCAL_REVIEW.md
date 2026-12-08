# Local implementation review

## Scope
This replacement project was prepared locally from the repository files inspected during this conversation. It is proposed on a feature branch for review and has not been merged into the default branch.

## Implemented
- Explicit sample/live modes with no silent fallback.
- URLhaus CSV field mapping: dateadded=row[1], URL=row[2], threat=row[4]; tags are not mislabelled as threat.
- URL/domain/IP validation, URL normalisation and deduplication.
- Provenance-preserving IOC schema v1.0.0.
- Separate observed feed, blocklist candidates and approved blocklist.
- Approved blocklist output requires both analyst_status=approved and status=verified_malicious.
- CI runs tests and the sample pipeline without swallowing failures.
- Synthetic sample records use reserved .test domains and documentation IP space.

## Deliberate limitations
- Live collection was not executed; it requires network access and should be validated against the current upstream URLhaus feed before release.
- No risk score or confidence is assigned. A defensible scoring model needs documented evidence and calibration.
- Brand detection is a weak host-string heuristic and only sets suspected_brand; it is not verification.
- Analyst approval is represented in record fields; a production review workflow would need authenticated audit trails.
- JSON Schema date-time format validation is performed in tests using a format checker.

## Verification
- Automated tests: 9 passed in the local review environment.
- Sample pipeline: completed successfully and produced three synthetic IOCs.
- Live URLhaus collection, Windows execution and GitHub Actions have not yet been verified.
- A targeted text scan found no obvious hard-coded GitHub tokens, private keys or populated URLhaus credentials; this is not a complete secret or security audit.
