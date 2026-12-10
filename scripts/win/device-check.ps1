$ErrorActionPreference='Stop'
$python=Join-Path $PSScriptRoot 'AnchorGate-device/.venv/Scripts/python.exe'
try {
    if (-not (Test-Path $python)) { throw 'Run setup-device.ps1 first.' }
    & $python (Join-Path $PSScriptRoot 'AnchorGate-device/scripts/device-check.py')
    if ($LASTEXITCODE -ne 0) { throw 'Python version or package imports failed.' }
    if (-not (Get-Command opencode -ErrorAction SilentlyContinue)) { throw 'OpenCode is not installed.' }
    & opencode --version
    if ($LASTEXITCODE -ne 0) { throw 'OpenCode could not start.' }
    Write-Host 'OK OpenCode installed. This offline check does not test the gateway or prove OpenCode network behavior.'
} catch { Write-Host "FAIL $($_.Exception.Message)"; exit 1 }
