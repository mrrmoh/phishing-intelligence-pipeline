# Signed acceptance of a recovery preview

This tool records approval of a specific newline repair and acceptance of that
approval. It never installs the candidate or writes to the live log. The existing
preview command still works independently. A preview alone carries no approval.

## Trust and storage

The example uses the renamed repository. For a checkpoint created under
`mrrmoh/phishing-intelligence-pipeline`, retain that independently trusted name
through preview, approval and restoration. See the [rename guidance](README.md#repository-rename).


Use a trusted local filesystem outside the checkout, with private directory
permissions or Windows ACLs. Do not use shared writable paths, network drives,
cloud sync or untrusted links. Protect the SQLite ledger from deletion, cloning,
rollback and unauthorised writers. Use a single authoritative ledger per deployment.
A copied or rolled-back ledger can allow reuse. Each approval has its own random
nonce. Another approval for the same evidence is a separate decision.

Independently authenticate the expected repository, reviewer registry, latest
signed checkpoint, checkpoint key and both recovery public keys. Never take
trust anchors from an untrusted preview. Key ownership and separation of human
duties are administrative responsibilities. Use different encrypted Ed25519
keys for the approver and the accepting operator. The tool rejects key overlap
with registered reviewers and the checkpoint key. It uses the system clock.
Keep it accurate. A signature proves key use, not identity or trusted time.

## PowerShell example for a controlled drill

Use synthetic records first. Use a fresh private directory on each signer's
trusted machine. The single-machine example assumes the directory already
exists and both roles are simulated. Never transfer private keys between roles.
Keep passphrases out of command lines. Run from the repository root.

```powershell
$tool = '.\recovery_auth.py'
$root = Join-Path $HOME 'recovery-drill'
$ledger = Join-Path $root 'state'
python $tool init --ledger $ledger
python $tool keygen --private "$root\approve.pem" --public "$root\approve.pub"
python $tool keygen --private "$root\accept.pem" --public "$root\accept.pub"
```

Run setup once. Stop on any error. Supply an existing preview directory
containing original.bin, candidate.jsonl and receipt.json from recovery.py.
The checkpoint must cover every signed event. The signed manifest binds the
exact preview files, registry and checkpoint bytes, repository and keys.
Preserve original line endings. Compare the hash with the independently
inspected source before approving. The source hash alone grants no authority.

```powershell
$common = @(
  '--repository', 'mrrmoh/threat-intelligence-pipeline',
  '--preview', "$root\preview",
  '--registry', "$root\reviewers.json",
  '--checkpoint', "$root\checkpoint.json",
  '--checkpoint-key', "$root\checkpoint.pub",
  '--approver-key', "$root\approve.pub",
  '--receipt-key', "$root\accept.pub",
  '--approval', "$root\approval.json"
)
$expected = Read-Host 'Independently verified source SHA-256 (lowercase)'
python $tool approve @common --ledger $ledger --private "$root\approve.pem" --expected-source $expected --ttl 900
if ($LASTEXITCODE -ne 0) { throw 'Approval failed' }
python $tool accept @common --ledger $ledger --private "$root\accept.pem" --receipt "$root\signed.json"
if ($LASTEXITCODE -ne 0) { throw 'Acceptance failed' }
python $tool verify @common --receipt "$root\signed.json"
```

The default validity period is 900 seconds, with a maximum of 3600.
Accept records the nonce and countersigned receipt in one SQLite transaction
before exporting. If export fails, retain all evidence and recover the recorded
receipt to a fresh path. Never reset the ledger simply to retry.

```powershell
python $tool export @common --ledger $ledger --receipt "$root\recovered.json"
python $tool verify @common --receipt "$root\recovered.json"
```

Verify works offline with the public keys, evidence, approval and signed receipt.
It checks that the signed acceptance time fell within the approval window.
It does not check the present ledger state, establish current authorisation,
prove the checkpoint is the latest or certify that restoration occurred.
If state is lost or may have been rolled back, suspend acceptance and investigate.
