# Output publication and consumption

Use a dedicated, private, local output directory per mode. The pipeline owns
the five existing output names, publication.json, .publication.lock and its
temporary directories. Do not point it at a directory containing unrelated
files under those names, use network shares or allow untrusted writers.
Keep sample and live output separate. The default warehouse remains shared
for backwards compatibility. Starting a sample run there invalidates any live
publication in that directory, even if collection then fails.

## Consumer contract

A file's presence, timestamp or empty contents alone never authorise an update.
Migrate consumers before enabling unattended runs. Use the returned bytes from
one successful call. Do not verify a directory and subsequently reopen a file.

```python
from pathlib import Path
from publication import read_snapshot

snapshot = read_snapshot(Path("warehouse-live"), mode="live", max_age_seconds=900)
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

SHA-256 here detects inconsistent files. An operator able to replace both
files and manifest can forge a set or replay one within its age window.
Protect local permissions and independently verify the signed review trail.
This is neither remote authentication nor a guarantee against power loss.

If a job fails, alert on the nonzero exit even when the filesystem failed
before lock acquisition. An earlier publication may remain readable until
its age limit in that case. After a hard stop, never remove a lock based
on its age alone. Stop scheduled writers, confirm no process is using the
directory and preserve it for diagnosis. Run the pipeline into a fresh
private directory, verify that set and switch consumers to the verified
directory. Do not recover by copying a previous manifest onto loose files.
