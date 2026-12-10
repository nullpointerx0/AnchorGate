param([string]$Package)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
$python=Join-Path $root '.venv/Scripts/python.exe'
$cli=Join-Path $root '.venv/Scripts/anchorgate.exe'
if (-not $Package) { $latest=Get-ChildItem 'dist/break-glass-*.zip' -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $latest) { throw 'No break-glass package found. Pass -Package explicitly.' }; $Package=$latest.FullName }
$Package=(Resolve-Path -LiteralPath $Package).Path
$run=Join-Path $root ('data/break-glass-run/'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $run | Out-Null
$clock=[System.Diagnostics.Stopwatch]::StartNew()
if ((Get-Item -LiteralPath $Package).PSIsContainer) { $packageRoot=$Package }
else {
    $packageRoot=Join-Path $run 'package'
    & $python -m anchorgate.breakglass unpack --zip $Package --root $packageRoot
    if ($LASTEXITCODE -ne 0) { throw 'Package extraction failed.' }
}
& $python -m anchorgate.breakglass check --root $packageRoot --scratch (Join-Path $run 'reextract')
if ($LASTEXITCODE -ne 0) { throw 'Offline verification failed; replay not started.' }
$port=18088
if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) { throw "Port $port is already in use; replay not started." }
$db=Join-Path $packageRoot 'sessions.sqlite'
$server=Start-Process $cli -ArgumentList @('serve','--replay',"`"$db`"",'--host','127.0.0.1','--port',"$port") -WorkingDirectory $root -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $run 'replay.out.log') -RedirectStandardError (Join-Path $run 'replay.err.log')
$ready=$false
for ($i=0; $i -lt 30; $i++) {
    try { $status=Invoke-RestMethod "http://127.0.0.1:$port/api/v1/status" -TimeoutSec 2 -Proxy $null; if ($status.replay) { $ready=$true; break } } catch { Start-Sleep -Seconds 1 }
}
if (-not $ready) { if (-not $server.HasExited) { Stop-Process -Id $server.Id }; throw "Replay failed; inspect $run/replay.err.log." }
$clock.Stop(); Write-Host "[break-glass] Replay ready in $([math]::Round($clock.Elapsed.TotalSeconds,1)) s. PID=$($server.Id). REPLAY badge must be visible."
Start-Process "http://127.0.0.1:$port/"
