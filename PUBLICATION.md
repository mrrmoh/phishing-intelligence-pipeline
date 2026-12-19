# Output publication and consumption

Use a dedicated, private, local output directory per mode. The pipeline owns
the five existing output names, publication.json, .publication.lock and its
temporary directories. Do not point it at a directory containing unrelated
files under those names, use network shares or allow untrusted writers.
Keep sample and live output separate. The default warehouse remains shared
for backwards compatibility. Starting a sample run there invalidates any live
publication in that directory, even if collection then fails.

## Migrating to signed publications

Version 2 requires a publisher signature for live output. Upgrade readers and
publishers together. Plan a maintenance window and regenerate any version 1
live feeds from trusted inputs. Never sign a previously published directory.
Calling live mode without the key pair, or failing to unlock it, invalidates
the existing publication in the selected output directory before collection.
An older client cannot read the new envelope. Verify migration in a new
directory before switching consumers.

Use a different Ed25519 key per environment and feed. Never reuse SSH,
review, recovery or checkpoint keys. The publisher and review CLIs check
for overlap with the configured reviewer registry. Operators enforce the
other separations. The library signer callback must return a dedicated
Ed25519 private key from a trusted source. Never take a trust key from a
feed, its manifest or a key path supplied by the publisher at runtime.

### Disposable PowerShell drill

Use a private local directory outside the checkout with an appropriate Windows
ACL. This drill creates a temporary encrypted key pair and uses only sample
data. Enter a unique disposable passphrase when prompted. Input is hidden.
The public key from the same drill simulates independent provisioning.

```powershell
$root = Join-Path $env:TEMP ("signed-drill-" + [guid]::NewGuid().ToString())
New-Item -Path $root -ItemType Directory -ErrorAction Stop | Out-Null
python publication_keys.py --key-dir "$root\keys"
if ($LASTEXITCODE -ne 0) { throw 'Key generation failed' }
$common = @('--mode','sample','--output-dir',"$root\out",'--trusted-key',"$root\keys\publisher.pub")
python main.py @common --signing-key "$root\keys\publisher.pem"
if ($LASTEXITCODE -ne 0) { throw 'Publication failed' }
python publication.py @common --max-age-seconds 300
if ($LASTEXITCODE -ne 0) { throw 'Verification failed' }
```

Discard the drill directory when finished. Never deploy its key. The default
unsigned sample path remains available in CI. Supply a pinned key to require
signed samples. A signed sample without a pin is refused.

### Live provisioning

Run publication_keys.py once with a fresh --key-dir under a protected parent
on the publisher host. Protect the encrypted publisher.pem with filesystem
permissions, an independent passphrase and an encrypted backup. Share only
publisher.pub. Independently compare the displayed SHA-256 fingerprint of the
raw Ed25519 public key through a trusted channel before installing it at a
protected path on each reader and publisher. This fingerprint differs from a
hash of the PEM file. Keep keys outside the checkout and publication tree.
During rotation, pause consumption, provision the new pin, regenerate the
feed and verify it before resuming. Remove trust in any compromised key.

The CLI prompts interactively. Do not store the passphrase in scripts or
workflow logs. For unattended use, the Python API accepts signer= on
run_pipeline and build_outputs. Your callback must load and validate the
designated private key and fail closed. An unattended secret provider is
outside this patch. Review decisions now require --trusted-key and
--max-age-seconds and take --feed pointing to the signed set's ioc_feed.json.
Use `review.py inspect` with the same feed and trust settings first. Validate
the exact indicator type and value against independent evidence, then supply
its --ioc-id and that inspection's --publication-sha256 to `review.py review`.
Do not automatically refresh those arguments if a review fails.

## Stable indicator IDs and audit migration

The pipeline now emits ioc- followed by the full lowercase SHA-256 fingerprint
of the normalised type and value. Source details and row position do not
participate. Treat the ID as an opaque string. Regenerate older sequential-ID
feeds before new reviews. Avoid opening indicator URLs during inspection.

The CLI checks the digest of the exact signed publication.json bytes before
and after the passphrase prompt. Even a new publication of the same indicators
requires a fresh inspection. The signed version 2 audit event includes that
digest and the indicator fingerprint, type and value. Preserve the manifest,
all five files and the independently authenticated public key for historical
verification. The audit chain alone cannot reconstruct the inspected feed.

Upgrade all audit readers before emitting version 2 events. Existing version 1
entries remain verifiable without rewriting history. Earlier readers reject
version 2. The low-level append_review_event function still supports legacy
unbound events for compatibility and does not authenticate a publication on
its own. Use the CLI for publication-bound decisions. Decisions still follow
the indicator fingerprint across future feeds until a later decision changes
them. A digest cannot prove that a publication is the newest one available
or prevent a complete replay within its validity window.

The signature covers the domain prefix and deterministic UTF-8 JSON payload
including the version, key fingerprint, mode, generation time, run identifier
and SHA-256 hashes of all five files. A valid signature authenticates the
publisher. It cannot establish whether an indicator is malicious or whether
this is the newest signed run. An earlier complete set can still be replayed
within the accepted age window. Use a protected clock and short age limits.

## Consumer contract

A file's presence, timestamp or empty contents alone never authorise an update.
Migrate consumers before enabling unattended runs. Use the returned bytes from
one successful call. Do not verify a directory and subsequently reopen a file.

```python
from pathlib import Path
from publication import read_snapshot

from publication_keys import load_trusted

folder = Path("/secure/live-feed")
pin = load_trusted(Path("/secure/trust/publisher.pub"), folder)
snapshot = read_snapshot(folder, mode="live", max_age_seconds=900, trusted_key=pin)
approved = snapshot["approved_blocklist.txt"]
```

900 seconds is an example. Choose a maximum age for your schedule and risk.
The clock must be accurate. Age refers to output generation, not observation
age, decision expiry, revocations after publication or the latest checkpoint.
Recheck each time an update is needed. On any exception, stop the import and
alert the operator. Do not treat failure as a successful empty list or
automatically clear existing enforcement rules.

For an isolated PowerShell check use a fresh output directory.

```powershell
$out = Join-Path $env:TEMP ("pipeline-" + [guid]::NewGuid().ToString())
python main.py --mode sample --output-dir $out
if ($LASTEXITCODE -ne 0) { throw 'Sample failed' }
python publication.py --output-dir $out --mode sample --max-age-seconds 300
if ($LASTEXITCODE -ne 0) { throw 'Publication unavailable' }
```

The verifier can emit only the checked blocklist with --emit-blocklist.
Buffer its output and require exit code zero before installing it. Never
redirect directly onto a deployed list. A shell may truncate it on failure.

## Guarantees and recovery

The writer takes an exclusive lock before collection, removes the previous
manifest and clears an existing approved list. It stages all five files,
checks each installed file and publishes a new manifest last. Readers reject
locked, incomplete, changed, expired and wrong-mode publications. They check
SHA-256 for every file and reread the manifest. This gives cooperating readers
one consistent set of bytes. Individual paths can still contain a mix after
a failed update. Direct file readers cannot rely on these guarantees.

Unsigned sample hashes only detect inconsistency. For live sets the reader
verifies the signature against the pinned key before trusting any digest.
Protect local permissions and independently verify the signed review trail.
Directory synchronization does not guarantee survival of every power loss.

If a job fails, alert on the nonzero exit even when the filesystem failed
before lock acquisition. An earlier publication may remain readable until
its age limit in that case. After a hard stop, never remove a lock based
on its age alone. Stop scheduled writers, confirm no process is using the
directory and preserve it for diagnosis. Run the pipeline into a fresh
private directory, verify that set and switch consumers to the verified
directory. Do not recover by copying a previous manifest onto loose files.
