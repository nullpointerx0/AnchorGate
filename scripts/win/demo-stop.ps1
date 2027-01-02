param([string]$Python = (Join-Path $PSScriptRoot '../../.venv/Scripts/python.exe'))
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$statePath=Join-Path $root 'data/demo-active/state.json'
if (-not (Test-Path $statePath)) { throw 'No demo state file found.' }
$state=Get-Content $statePath -Raw | ConvertFrom-Json
if ($state.solo) { . "$PSScriptRoot/demo-python.ps1" }
function Is-OurJob($job) {
    $p=Get-Process -Id $job.pid -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    # PowerShell 7 reads ISO strings from JSON as DateTime; Windows PowerShell keeps the text.
    $started=if ($job.start -is [datetime]) { $job.start } else {
        [datetime]::Parse($job.start,[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind)
    }
    return [Math]::Abs(($p.StartTime.ToUniversalTime()-$started.ToUniversalTime()).TotalSeconds) -lt 2
}
# Stop capture through its stop file so it can perform the final sanitization.
$stopRequested=$false
try {
    New-Item -ItemType File -Force $state.stop_file | Out-Null
    $stopRequested=$true
} catch {
    if (-not $state.solo) { throw }
    Write-Warning "Could not write the solo capture stop file. $($_.Exception.Message)"
}
foreach ($job in @($state.jobs | Where-Object name -eq 'capture')) {
    if (Is-OurJob $job) {
        if ($state.solo) {
            if ($stopRequested) { Wait-Process -Id $job.pid -Timeout 30 -ErrorAction SilentlyContinue }
            if (Is-OurJob $job) {
                Write-Warning 'Solo capture did not stop in time. Check data/pcap/raw for pending sanitization.'
                Stop-SoloProcessTree $job.pid
            }
        } else { Wait-Process -Id $job.pid -Timeout 60 -ErrorAction Stop }
    }
}
foreach ($job in @($state.jobs | Where-Object name -ne 'capture')) {
    if (Is-OurJob $job) {
        if ($state.solo) { Stop-SoloProcessTree $job.pid; continue }
        Stop-Process -Id $job.pid -ErrorAction Stop
        # Stop-Process can return while Windows still holds the database open.
        Wait-Process -Id $job.pid -Timeout 10 -ErrorAction SilentlyContinue
    }
}
# Forced shutdown can leave committed sessions entirely in SQLite's WAL.
try {
    $db=$state.database
    if (-not $db -or -not (Test-Path -LiteralPath $db -PathType Leaf)) {
        throw "Recording database not found: $db"
    }
    $finalize=@'
from contextlib import closing
from pathlib import Path
import sqlite3, sys

path = Path(sys.argv[1]).resolve()
with closing(sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, timeout=10)) as db:
    if db.execute('PRAGMA journal_mode').fetchone() == ('wal',):
        result = db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
        if result != (0, 0, 0):
            sys.exit(f'WAL checkpoint incomplete: {result}')
    if db.execute('PRAGMA journal_mode=DELETE').fetchone() != ('delete',):
        sys.exit('Could not restore DELETE journal mode.')
if any(Path(str(path) + suffix).exists() for suffix in ('-wal', '-shm')):
    sys.exit('SQLite sidecars still present.')
'@
    if ($state.solo -and -not $PSBoundParameters.ContainsKey('Python')) { $Python=Get-VerificationPython $root }
    & $Python -I -c $finalize $db
    if ($LASTEXITCODE -ne 0) { throw "SQLite finalization exited with code $LASTEXITCODE." }
    Write-Host "[demo] Recording ready to copy: $db"
} catch {
    Write-Warning "[demo] Could not finalize recording $db. $($_.Exception.Message) Keep the .sqlite, -wal and -shm files together. Do not copy the .sqlite alone."
}
if ($state.peer_ip) {
    $summaryPath=Join-Path $state.run_dir 'summary.json'
    $summary=Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json
    $summary.ended=[DateTime]::UtcNow.ToString('o')
    $summary | ConvertTo-Json | Set-Content -LiteralPath $summaryPath -Encoding UTF8
    Write-Host "[demo] Stopped NetBird capture. Recording and logs: $($state.run_dir)"
} else {
    Write-Host '[demo] Stopped. Inspect data/demo-active/capture.out.log and capture.err.log for final sanitization. Firewall rules were not changed.'
}
Remove-Item -LiteralPath $statePath
