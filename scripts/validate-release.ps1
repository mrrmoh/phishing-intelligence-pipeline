$ErrorActionPreference = 'Stop'
& python (Join-Path $PSScriptRoot 'validate_release.py')
if ($LASTEXITCODE -ne 0) { throw "Release validation failed ($LASTEXITCODE)" }
