param([Parameter(Mandatory=$true)][string]$Bundle)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
$bundlePath=(Resolve-Path -LiteralPath $Bundle).Path
if (git status --porcelain) { throw 'Checkout has uncommitted changes; stop.' }
git fetch $bundlePath refs/heads/main
if ($LASTEXITCODE -ne 0) { throw 'Bundle fetch failed.' }
git checkout --detach FETCH_HEAD
if ($LASTEXITCODE -ne 0) { throw 'Checkout failed.' }
py -3 -m venv .venv
if ($LASTEXITCODE -ne 0) { throw 'Venv creation failed.' }
& .\.venv\Scripts\python.exe -m pip install -e .
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
Write-Host 'Setup complete. Configure OpenCode as described in docs/DEVICE_SETUP.md.'
