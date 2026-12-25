$ErrorActionPreference='Stop'
$python=Join-Path $PSScriptRoot 'AnchorGate-device/.venv/Scripts/python.exe'
try {
    if (-not (Test-Path $python)) { throw 'Run setup-device.ps1 first.' }
    & $python -I (Join-Path $PSScriptRoot 'AnchorGate-device/scripts/device-check.py') --require-opencode
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host 'OK local checks. Test the gateway and OpenCode provider cache separately.'
} catch { Write-Host "FAIL $($_.Exception.Message)"; exit 1 }
