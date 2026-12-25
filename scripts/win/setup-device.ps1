$ErrorActionPreference='Stop'
if (-not (Get-Command py -ErrorAction SilentlyContinue)) { throw 'FAIL: install Python 3.13.9 and the Python launcher from python.org.' }
& py -3.13 -I (Join-Path $PSScriptRoot 'setup-device.py')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
