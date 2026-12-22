# Threat Intelligence Pipeline

This Python pipeline collects and validates indicators of compromise (IOCs), tracks their sources and publishes signed live feeds. Analysts review indicators before they can enter the approved blocklist. The live collector uses URLhaus malware URLs. Sample data also includes domains and IP addresses.

> **Safety notice:** This project is for defensive research and education. Observed indicators are not automatically considered malicious. Blocklist promotion requires a valid Ed25519-signed reviewer decision for a live-source IOC with a `verified_malicious` verdict. Reviewer identity must be verified out of band and independent pull-request review must be enforced through GitHub branch protection. The project does not deploy blocklists.

## Features

- Explicit `sample` and `live` collection modes; sample mode is the safe default.
- Bounded URLhaus CSV collection with timeouts, redirect rejection, and response-size limits.
- URL, domain, and IP validation, normalization, and deduplication.
- UTC-normalized source timestamps and source-record provenance when supplied.
- Separate observed IOC feed, blocklist candidates, and approved blocklist outputs.
- Rejected-record reporting and staged output-file writes.
- Automated tests, dependency auditing, Bandit checks, and CodeQL analysis.
- Signed external audit checkpoints to detect audit-log tail truncation against a separately trusted key.
- Dependabot monitoring for Python dependencies and GitHub Actions.

## Repository rename

Existing clones can keep their local directory and branches. For HTTPS remotes, run
`git remote set-url origin https://github.com/mrrmoh/threat-intelligence-pipeline.git`.
For SSH, use `git@github.com:mrrmoh/threat-intelligence-pipeline.git` as the remote URL.

New feeds use the display name **Threat Intelligence Pipeline**. Update any filters
that match the previous feed name. The schema version, stable IOC IDs, signing
protocol identifiers and replay state remain unchanged. Keep existing trust keys
and consumer state.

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

Live mode selects URLhaus CSV rows marked online. It now requires an encrypted Ed25519
publication key and an independently trusted public key. Read the
[publication migration guide](PUBLICATION.md) before running it. Use a
dedicated output directory. Failed signing invalidates the previous publication.

```bash
python main.py --mode live --output-dir /secure/live-feed --signing-key /secure/publisher/publisher.pem --trusted-key /secure/trust/publisher.pub
```

Live collection uses explicit timeouts and a 5 MiB response limit. Redirects are not followed. A collection failure returns a non-zero exit code; it does not silently fall back to sample data. External service availability, access requirements, and source terms apply.

## Outputs

The default output directory is `warehouse/`:

- `ioc_feed.json`: observed, provenance-labelled IOC records.
- `blocklist_candidates.json`: observed IOCs without a final signed decision, including revoked indicators.
- `approved_blocklist.txt`: live-source IOCs whose latest valid signed decision is `approve` with a `verified_malicious` verdict. Collection age must be under 24 hours and approval age under 7 days. See [expiry rules](PUBLICATION.md#live-collection-and-approval-expiry).
- `threat_summary.json`: aggregate counts.
- `rejected_records.json` contains records rejected during validation.
- `publication.json` binds all five files. Live manifests require a signature. Default samples are unsigned.

The pipeline stages serialized output files before replacing destinations. Each individual replacement is atomic; the complete set of multiple output files is not a single transaction.

Risk scores and confidence remain unset until a calibrated, evidence-backed scoring method is implemented. Heuristic risk factors are informational and are not proof of maliciousness.

## Signed analyst review and blocklist promotion

The pipeline no longer trusts editable `analyst_status` or `status` fields to promote an IOC. Promotion requires a valid Ed25519-signed event in `review_events.jsonl`, verified against the trusted public keys in `reviewers.json`. The latest signed decision wins: approval requires the `verified_malicious` verdict; rejection removes an IOC from the review queue; revocation removes an approval and returns the IOC to the queue. Sample-origin indicators can never be approved.

### Provision a reviewer

Generate an encrypted key pair on the reviewer's trusted device. The CLI prompts for a passphrase twice; use a strong unique passphrase of at least 12 characters:

```bash
python review.py keygen --private-key /secure/location/analyst-private.pem
```

The command prints a public-key record containing `key_id` and `public_key`. The private key is encrypted at rest and the passphrase is prompted interactively (never supplied as a command-line argument). Keep the private key outside the repository, store it on an encrypted device, and maintain a secure backup. Never paste it or its passphrase into an issue, pull request, chat, or repository secret. The review command also prompts for the passphrase when signing. The public record must be added to `reviewers.json` with a unique `reviewer_id` and `"active": true`, through a separately reviewed repository change:

```json
{
  "reviewers": [
    {
      "reviewer_id": "analyst-01",
      "key_id": "PUBLIC_KEY_ID_FROM_KEYGEN",
      "public_key": "PUBLIC_KEY_FROM_KEYGEN",
      "active": true
    }
  ]
}
```

Before registering a key, a repository maintainer must verify the reviewer's identity and key ownership through a trusted out-of-band process. A reviewer ID is a registry label; a digital signature proves possession of the registered private key, not a person's real-world identity by itself.

### Record a decision

Refresh the feed and inspect its evidence without opening suspicious URLs:

```bash
python main.py --mode live --output-dir /secure/live-feed --signing-key /secure/publisher/publisher.pem --trusted-key /secure/trust/publisher.pub
```

Before first use, [initialise protected consumer state](PUBLICATION.md#consumer-replay-state)
with an independently confirmed current manifest digest. Reuse the same state path.
Inspect the signed publication before choosing an indicator. The command
prints a manifest digest and the stable IDs, types and values in that feed.

```bash
python review.py inspect --feed /secure/live-feed/ioc_feed.json --trusted-key /secure/trust/publisher.pub --max-age-seconds 900 --state /secure/consumer-state
```

Check the exact type and value against your evidence. Replace both placeholders
below with the selected ID and publication digest from that inspection.
If a refresh occurs, repeat the inspection and review the selection again.
Keep the inspected signed publication for audit purposes.

```bash
python review.py review \
  --feed /secure/live-feed/ioc_feed.json --trusted-key /secure/trust/publisher.pub --max-age-seconds 900 --state /secure/consumer-state \
  --ioc-id "SELECTED_STABLE_ID" --publication-sha256 "INSPECTED_MANIFEST_SHA256" \
  --decision approve \
  --verdict verified_malicious \
  --reviewer-id analyst-01 \
  --private-key /secure/location/analyst-private.pem \
  --evidence CASE-123 \
  --rationale "Independent source evidence confirms malicious activity."
```

Use `--decision reject --verdict benign`, `--decision reject --verdict unknown`, or `--decision revoke` for the corresponding decisions. Every event requires an evidence reference and a rationale. Only live-source IOCs can receive decisions.

The signed event is appended to `review_events.jsonl`. Submit registry and audit-log changes through pull requests.

Verify the complete chain and print a decision summary at any time:

```bash
python review.py verify --registry reviewers.json --log review_events.jsonl
```

The command exits non-zero if any event, signature, sequence number, or hash link fails verification. Configure `main` branch protection to require an approving review from a different trusted account as well as the CI checks; status checks alone do not provide independent human review. Do not merge a review-log change until its signature and audit-chain checks pass.

### Signed external audit checkpoints

The hash chain alone cannot detect truncation of its final events. `checkpoint.py` adds a signed checkpoint that records the verified event count, chain tip, repository name, commit SHA, UTC creation time, and checkpoint signing-key ID. Verification checks the checkpoint signature against a separately trusted public key, verifies the current review log, and confirms that the recorded chain tip still exists at the recorded event sequence. Later valid events may be appended.

**The checkpoint is only an independent trust anchor if its signing private key, trusted public key, and signed checkpoint file are controlled and retained independently of this repository.** Do not store all three in the same repository or under the same account/security boundary.

For new checkpoints, use `mrrmoh/threat-intelligence-pipeline`. For historical
checkpoints and their recovery operations, use the independently trusted repository
name in effect at creation, including `mrrmoh/phishing-intelligence-pipeline` for
pre-rename checkpoints. Never rewrite signed records or infer the expected name
from an untrusted file. Verify the latest trusted checkpoint before establishing
a new one under the renamed repository and retain both records.

Generate a dedicated checkpoint key pair on a trusted device:

```bash
python checkpoint.py keygen --private-key /secure/checkpoint/checkpoint-private.pem --public-key /secure/checkpoint/checkpoint-public.pem
```

Keep both key files outside the repository. Protect the encrypted private key and its unique passphrase. Provision the public key to verifiers through a separately authenticated channel; the public key embedded in a checkpoint is not a trust anchor.

After the corresponding audit-log change has been committed, create a new checkpoint. Use the full commit SHA that contains the log state being checkpointed, and choose a new output filename each time:

```bash
python checkpoint.py create --registry reviewers.json --log review_events.jsonl --private-key /secure/checkpoint/checkpoint-private.pem --repository mrrmoh/threat-intelligence-pipeline --commit-sha FULL_40_CHARACTER_COMMIT_SHA --output /secure/external-audit/checkpoint-000001.json
```

The command prompts for the private-key passphrase, verifies the entire review log, and refuses to overwrite an existing checkpoint. Transfer the signed JSON checkpoint to separately controlled, append-only or immutable storage. Keep the trusted public key in the verifier's independently controlled location.

Verify a later log against that checkpoint:

```bash
python checkpoint.py verify --checkpoint /secure/external-audit/checkpoint-000001.json --trusted-public-key /secure/trusted/checkpoint-public.pem --repository mrrmoh/threat-intelligence-pipeline --registry reviewers.json --log review_events.jsonl
```

Verification fails if the checkpoint signature is invalid, the current log is invalid, the log is shorter than the checkpoint, or the recorded chain tip is not present at its original sequence. A longer valid log is accepted and the output reports the number of later events.

The tool does not upload checkpoints, configure object-lock retention, or independently protect your storage. Those controls must be configured with the storage provider and credentials outside this repository.

### Audit and trust boundaries

- Ed25519 signatures bind the reviewer, decision, verdict, IOC fingerprint, evidence reference, rationale, timestamp, and previous event hash.
- The complete log is verified before any blocklist output is written. Invalid signatures, altered entries, sequence gaps, or broken hash links fail closed.
- The latest valid event per normalized IOC controls its state. Revoke returns it to the candidate queue.
- A lock file prevents simultaneous local writers. If a process crashes and leaves a stale lock, investigate that no writer is active before removing it.
- Key revocation disables future signing. Historical signatures remain verifiable against the registered public key; do not delete retired public keys from the registry.
- The system does not automatically deploy blocklists. Human review and operational approval remain separate from any downstream enforcement.

## Tests and security checks

With the development dependencies installed in your active environment, run
the release checks from the repository root.

```bash
python scripts/validate_release.py
```

PowerShell users can also run `./scripts/validate-release.ps1`. Both commands
stop on failure. They check staged and unstaged Git diffs, run pytest and
Bandit, verify the reviewer log, generate and verify temporary sample outputs,
and run pip-audit with network access. Stage new files for Git whitespace checks.
Neither command signs, pushes, merges or changes the live warehouse.

For a quick test run use

```bash
pytest -q
```

The GitHub Actions workflow also runs `pip-audit` against runtime dependencies, Bandit against selected Python files, the sample pipeline, and artifact upload. CodeQL performs scheduled and change-triggered static analysis. These checks reduce risk but do not prove the application is secure.

## Data handling and responsible use

- Treat live-source records as unverified observations until independently reviewed.
- Timestamp normalization checks syntax and timezone handling; it does not prove that source timestamps are truthful.
- Do not visit or resolve suspicious URLs as part of routine processing.
- Do not deploy generated blocklists directly to production.
- Reviewer attribution is key-based; human identity and key ownership require separate out-of-band validation.
- The audit log has no automated external checkpoint or immutable backup integration yet.
- Respect source terms, rate limits, and applicable laws.

## Project structure

```text
.
├── .github/workflows/
├── data/sample/sample_iocs.json
├── schemas/ioc-feed.schema.json
├── tests/
│   ├── test_pipeline.py
│   ├── test_review.py\n│   └── test_checkpoint.py
├── analyzer.py
├── etl.py
├── main.py
├── review.py
├── reviewers.json
├── review_events.jsonl
├── scraper.py
├── requirements.txt
├── requirements-dev.txt
└── warehouse/
```

See [LOCAL_REVIEW.md](LOCAL_REVIEW.md) for implementation evidence, verification status, and known limitations.

## License

MIT. See `LICENSE`.
