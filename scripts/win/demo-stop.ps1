$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$statePath=Join-Path $root 'data/demo-active/state.json'
if (-not (Test-Path $statePath)) { throw 'No demo state file found.' }
$state=Get-Content $statePath -Raw | ConvertFrom-Json
function Is-OurJob($job) {
    $p=Get-Process -Id $job.pid -ErrorAction SilentlyContinue
    return $p -and [Math]::Abs(($p.StartTime.ToUniversalTime()-[datetime]::Parse($job.start).ToUniversalTime()).TotalSeconds) -lt 2
}
# Stop capture through its stop file so it can perform the final sanitization.
New-Item -ItemType File -Force $state.stop_file | Out-Null
foreach ($job in @($state.jobs | Where-Object name -eq 'capture')) {
    if (Is-OurJob $job) { Wait-Process -Id $job.pid -Timeout 60 -ErrorAction Stop }
}
foreach ($job in @($state.jobs | Where-Object name -ne 'capture')) {
    if (Is-OurJob $job) { Stop-Process -Id $job.pid -ErrorAction Stop }
}
Remove-Item -LiteralPath $statePath
Write-Host '[demo] Stopped. Inspect data/demo-active/capture.out.log and capture.err.log for final sanitization. Firewall rules were not changed.'
