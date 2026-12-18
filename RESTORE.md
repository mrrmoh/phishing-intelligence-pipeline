# Controlled final-newline restoration

Use this runbook for an isolated synthetic drill. Only an otherwise complete,
signed log missing its final LF qualifies. Never use this to truncate invalid
events, recover missing history or replace a log from an older checkpoint.

## Before the drill

Use a disposable local directory with private permissions. Stop all writers and
readers during the exercise. All cooperating processes must use the same lock.
Protect the log directory, ledger, registry, preview, backups and trust anchors
against substitution, symlinks and unauthorised writers. Do not use synced or
network folders. On Windows verify the parent ACL and resulting file ACL.
Replacement creates a new file and may change ownership, ACLs and metadata.
POSIX files are created with mode 0600 subject to umask. Directory sync is
POSIX only. Filesystem replacement is not a guarantee against power loss.

Follow RECOVERY_AUTH.md with synthetic data. Independently confirm the latest
checkpoint, repository, registry, role keys, clock and source digest. Protect
the single authoritative ledger against rollback or cloning. Retain the same
PowerShell variables and use the same machine and canonical target path.
The signed receipt covers acceptance of the preview. A separate signature
from the approver explicitly authorises installing it at the selected path.
Both actions must occur before the original approval expires.

## PowerShell drill

The target below must be the synthetic source used to generate the preview.
Keep $expected from independent source verification. Use a new permit name and
an unused backup directory name under a trusted existing parent.

```powershell
$target = Join-Path $root 'review_events.jsonl'
$permit = Join-Path $root 'install-permit.json'
$backup = Join-Path $root 'backup-001'
$install = $common + @('--log', $target, '--ledger', $ledger, '--receipt', "$root\signed.json")
python restore.py inspect @install
if ($LASTEXITCODE -ne 0) { throw 'Inspection failed' }
```

Check the printed absolute path, source digest, candidate digest and expiry.
Inspect briefly locks the target. It does not issue a permit or install data.
The approver performs this separate operation without sharing a private key.

```powershell
python restore.py permit @install --permit $permit --private "$root\approve.pem" --confirm $expected
if ($LASTEXITCODE -ne 0) { throw 'Permit failed' }
```

Only the following step replaces the synthetic target. It saves and verifies
the original, stages a copy on the same filesystem and records an attempt in
the ledger before replacement. The ledger entry records an attempt, not proof
of success. Anyone holding the permit and required files with ledger and log
write access can execute it while valid. Keep those permissions restricted.

```powershell
python restore.py apply @install --permit $permit --backup $backup --confirm $expected
if ($LASTEXITCODE -ne 0) { throw 'Stop and reconcile before any retry' }
python review.py verify --registry "$root\reviewers.json" --log $target
if ($LASTEXITCODE -ne 0) { throw 'Verification failed' }
Get-FileHash -Algorithm SHA256 -Path $target, "$backup\original.bin"
```

Match the target to the candidate digest and backup to the original digest.
Preserve the permit, receipt, ledger and backup. Never commit drill artifacts.

## Interrupted operation

Keep writers stopped. Preserve evidence and check for active locks. Do not
remove locks blindly. Compare target and backup hashes with signed evidence,
then verify the log and trusted checkpoint independently. If the target is
the candidate and verification succeeds, document the completed replacement.
If it is the original, establish why replacement failed and obtain fresh
approval and acceptance before another attempt. If neither matches or any
verification fails, quarantine the files for investigation. Never overwrite
unexpected data, reset the ledger or automatically roll back a changed log.
